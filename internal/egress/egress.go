package egress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// States reported in Status.State.
const (
	StateIdle     = "idle"     // nothing launched (SIM stopped)
	StateStarting = "starting" // launching / selecting a node
	StateUp       = "up"       // last health check passed
	StateDown     = "down"     // last health check failed or the core exited
	StateError    = "error"    // no usable node: the SIM is held stopped
)

// Status is the egress state exposed by the JSON API.
type Status struct {
	Proxy        string            `json:"proxy"`
	Kind         string            `json:"kind"`                 // socks5, link, subscription
	Mode         string            `json:"mode,omitempty"`       // direct, sing-box, sing-box+xray
	NodeSelect   string            `json:"node_select"`          // configured: auto or a node name
	Node         string            `json:"node,omitempty"`       // node in use
	Protocol     string            `json:"protocol,omitempty"`   // of the node in use
	Country      string            `json:"country,omitempty"`    // configured country
	SOCKSAddr    string            `json:"socks_addr,omitempty"` // what the core is given
	LocalPort    int               `json:"local_port,omitempty"` // sing-box inbound port
	State        string            `json:"state"`
	Error        string            `json:"error,omitempty"`
	LastCheck    *CheckResult      `json:"last_check,omitempty"`
	Restarts     int               `json:"restarts"`
	Subscription *SubscriptionInfo `json:"subscription,omitempty"`

	CountryCheck bool `json:"country_check,omitempty"`
}

// Egress owns one SIM's egress: node selection, the proxy-core children and
// health checks. It never offers a direct route: on failure it reports an
// error and the caller keeps the SIM stopped.
type Egress struct {
	sim     string
	sel     config.SIMEgress
	proxy   config.Proxy
	set     config.Egress
	lib     *Library
	dir     string
	log     *slog.Logger
	checkFn func(context.Context, string, CheckOptions) CheckResult
	changed chan struct{}

	op sync.Mutex // serializes Ensure / Check / Release / Close

	mu        sync.Mutex
	node      *Node
	mode      string
	addr      string // socks address handed to the core
	localPort int
	singbox   *child
	xray      *child
	state     string
	lastErr   string
	last      *CheckResult
	restarts  int
	closed    bool
}

// New builds the egress for sim, which must have sim.Egress set and have
// passed config validation.
func New(sim config.SIM, cfg *config.Config, lib *Library, log *slog.Logger) (*Egress, error) {
	if sim.Egress == nil {
		return nil, errors.New("sim has no egress")
	}
	var proxy *config.Proxy
	for i := range cfg.Proxies {
		if cfg.Proxies[i].Name == sim.Egress.Proxy {
			proxy = &cfg.Proxies[i]
		}
	}
	if proxy == nil {
		return nil, fmt.Errorf("unknown proxy %q", sim.Egress.Proxy)
	}
	if log == nil {
		log = slog.Default()
	}
	return &Egress{
		sim: sim.ID, sel: *sim.Egress, proxy: *proxy, set: cfg.Egress, lib: lib,
		dir: filepath.Join(cfg.DataDir, "egress", sim.ID), log: log.With("sim", sim.ID, "egress", proxy.Name),
		checkFn: CheckUDP, changed: make(chan struct{}, 1), state: StateIdle,
	}, nil
}

// Changed signals (coalesced) when a proxy core exits or comes back, so the
// owner can re-check without waiting for the next interval.
func (e *Egress) Changed() <-chan struct{} { return e.changed }

// Interval and FailThreshold expose the configured check cadence.
func (e *Egress) Interval() time.Duration { return e.set.CheckInterval }
func (e *Egress) FailThreshold() int      { return e.set.FailThreshold }

func (e *Egress) notify() {
	select {
	case e.changed <- struct{}{}:
	default:
	}
}

func (e *Egress) checkOptions() CheckOptions {
	e.mu.Lock()
	defer e.mu.Unlock()
	return CheckOptions{DNSTargets: e.set.DNSTargets, DNSQuery: e.set.DNSQuery, STUNTargets: e.set.STUNTargets,
		Timeout: e.set.CheckTimeout}
}

// Ensure makes the egress usable and returns the SOCKS5 host:port for the
// core. With a running, healthy node it returns at once; otherwise it
// (re)launches the selected node, or with node "auto" tries the nodes in
// order and keeps the first that passes the UDP health check. When none
// passes it tears everything down and returns an error.
func (e *Egress) Ensure(ctx context.Context) (string, error) {
	e.op.Lock()
	defer e.op.Unlock()
	if e.isClosed() {
		return "", errors.New("egress closed")
	}
	nodes, err := e.lib.Nodes(ctx, e.proxy.Name)
	if err != nil {
		e.setState(StateError, err.Error())
		return "", err
	}
	candidates, err := e.candidates(nodes)
	if err != nil {
		e.setState(StateError, err.Error())
		return "", err
	}
	e.mu.Lock()
	current, addr := e.node, e.addr
	e.mu.Unlock()
	if current != nil && e.launchedLocked() {
		for _, n := range candidates {
			// A refreshed subscription can keep the label and change the
			// actual endpoint, credentials or transport.
			if reflect.DeepEqual(n, current) {
				if res := e.checkLocked(ctx); res.OK {
					return addr, nil
				}
				break
			}
		}
	}
	e.setState(StateStarting, "")
	var failures []string
	for _, node := range candidates {
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err().Error())
			break
		}
		e.teardownLocked()
		addr, err := e.launchLocked(ctx, node)
		if err == nil {
			res := e.checkLocked(ctx)
			if res.OK {
				e.log.Info("egress up", "node", node.Name, "socks", addr, "latency_ms", res.LatencyMS)
				return addr, nil
			}
			err = errors.New(res.Error)
		}
		e.log.Warn("egress node unusable", "node", node.Name, "error", err)
		failures = append(failures, node.Name+": "+err.Error())
	}
	e.teardownLocked()
	msg := "no healthy node"
	if len(failures) == 1 {
		msg = failures[0]
	} else if len(failures) > 1 {
		msg = fmt.Sprintf("no healthy node among %d (first: %s)", len(failures), failures[0])
	}
	e.setState(StateError, msg)
	return "", errors.New(msg)
}

func (e *Egress) candidates(nodes []*Node) ([]*Node, error) {
	xray := e.set.Xray != ""
	sel := e.sel.Node
	var out []*Node
	var skipped []string
	for _, n := range nodes {
		if sel != "auto" && sel != "" && n.Name != sel {
			continue
		}
		if err := nodeUsable(n, xray); err != nil {
			skipped = append(skipped, n.Name+": "+err.Error())
			continue
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		if len(skipped) > 0 {
			return nil, fmt.Errorf("no usable node (%s)", skipped[0])
		}
		if sel != "auto" && sel != "" {
			return nil, fmt.Errorf("node %q not found in proxy %s", sel, e.proxy.Name)
		}
		return nil, fmt.Errorf("proxy %s has no nodes", e.proxy.Name)
	}
	return out, nil
}

func (e *Egress) isClosed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}

func (e *Egress) setState(state, msg string) {
	e.mu.Lock()
	e.state, e.lastErr = state, msg
	e.mu.Unlock()
}

// launchedLocked reports whether a node is launched and its cores run.
func (e *Egress) launchedLocked() bool {
	e.mu.Lock()
	sb, xr, node := e.singbox, e.xray, e.node
	e.mu.Unlock()
	if node == nil {
		return false
	}
	if sb != nil && !sb.running() {
		return false
	}
	if xr != nil && !xr.running() {
		return false
	}
	return true
}

func (e *Egress) launchLocked(ctx context.Context, node *Node) (string, error) {
	xray := e.set.Xray != ""
	if node.Protocol == "socks" && node.Username == "" && node.Password == "" {
		// Plain SOCKS5 needs no proxy core: hand it to the VoWiFi core as is.
		addr := net.JoinHostPort(node.Server, strconv.Itoa(node.Port))
		e.mu.Lock()
		e.node, e.mode, e.addr, e.localPort = node, "direct", addr, 0
		e.mu.Unlock()
		return addr, nil
	}
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(e.dir, 0o700)
	var (
		outbound map[string]any
		xrayKid  *child
		mode     = "sing-box"
	)
	if NeedsXray(node, xray) {
		mode = "sing-box+xray"
		xo, err := XrayOutbound(node, OutboundTag)
		if err != nil {
			return "", err
		}
		bin, err := exec.LookPath(e.set.Xray)
		if err != nil {
			return "", fmt.Errorf("xray executable %q not found", e.set.Xray)
		}
		port, err := freeLoopbackPort()
		if err != nil {
			return "", err
		}
		raw, err := MarshalConfig(XrayConfig(xo, port))
		if err != nil {
			return "", err
		}
		path := filepath.Join(e.dir, "xray.json")
		if err := writePrivate(path, raw); err != nil {
			return "", err
		}
		xrayKid = &child{name: "xray", bin: bin, args: []string{"run", "-config", path}, port: port, log: e.log, onExit: e.onChildExit}
		if err := xrayKid.start(ctx); err != nil {
			return "", err
		}
		outbound = ChainOutbound(OutboundTag, port)
	} else {
		var err error
		if outbound, err = SingBoxOutbound(node, OutboundTag); err != nil {
			return "", err
		}
	}
	bin, err := exec.LookPath(e.set.SingBox)
	if err != nil {
		if xrayKid != nil {
			xrayKid.stop()
		}
		return "", fmt.Errorf("sing-box executable %q not found", e.set.SingBox)
	}
	port, err := freeLoopbackPort()
	if err != nil {
		if xrayKid != nil {
			xrayKid.stop()
		}
		return "", err
	}
	raw, err := MarshalConfig(SingBoxConfig(outbound, port, e.set.LogLevel))
	if err == nil {
		err = writePrivate(filepath.Join(e.dir, "sing-box.json"), raw)
	}
	if err != nil {
		if xrayKid != nil {
			xrayKid.stop()
		}
		return "", err
	}
	sb := &child{name: "sing-box", bin: bin, args: []string{"run", "-c", filepath.Join(e.dir, "sing-box.json")}, port: port, log: e.log, onExit: e.onChildExit}
	if err := sb.start(ctx); err != nil {
		if xrayKid != nil {
			xrayKid.stop()
		}
		return "", err
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	e.mu.Lock()
	e.node, e.mode, e.addr, e.localPort, e.singbox, e.xray = node, mode, addr, port, sb, xrayKid
	e.mu.Unlock()
	return addr, nil
}

func (e *Egress) onChildExit(err error) {
	e.mu.Lock()
	if err != nil {
		e.restarts++
		e.state, e.lastErr = StateDown, err.Error()
	} else if e.state == StateDown {
		e.state, e.lastErr = StateStarting, "proxy core restarted; re-checking"
	}
	e.mu.Unlock()
	e.notify()
}

// teardownLocked stops the cores and forgets the node. Caller holds op.
func (e *Egress) teardownLocked() {
	e.mu.Lock()
	sb, xr := e.singbox, e.xray
	e.singbox, e.xray, e.node, e.addr, e.localPort, e.mode = nil, nil, nil, "", 0, ""
	e.mu.Unlock()
	if sb != nil {
		sb.stop()
	}
	if xr != nil {
		xr.stop()
	}
}

// Check runs one health check of the launched node without changing it.
func (e *Egress) Check(ctx context.Context) CheckResult {
	e.op.Lock()
	defer e.op.Unlock()
	return e.checkLocked(ctx)
}

func (e *Egress) checkLocked(ctx context.Context) CheckResult {
	e.mu.Lock()
	node, addr := e.node, e.addr
	e.mu.Unlock()
	var res CheckResult
	switch {
	case node == nil:
		res = CheckResult{At: time.Now().UTC(), Error: "egress not started"}
	case !e.launchedLocked():
		res = CheckResult{At: time.Now().UTC(), Error: "proxy core is not running"}
	default:
		res = e.probe(ctx, addr)
	}
	e.mu.Lock()
	e.last = &res
	if node != nil {
		if res.OK {
			e.state, e.lastErr = StateUp, ""
		} else {
			e.state, e.lastErr = StateDown, res.Error
		}
	}
	e.mu.Unlock()
	return res
}

// Release stops the cores (the SIM was stopped by the user).
func (e *Egress) Release() {
	e.op.Lock()
	defer e.op.Unlock()
	e.teardownLocked()
	e.setState(StateIdle, "")
}

// Close stops the cores for good.
func (e *Egress) Close() {
	e.op.Lock()
	defer e.op.Unlock()
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	e.teardownLocked()
	e.setState(StateIdle, "")
}

// Status returns a snapshot; it never blocks on a running Ensure.
func (e *Egress) Status() Status {
	e.mu.Lock()
	st := Status{
		Proxy: e.proxy.Name, Kind: e.proxy.Kind(), Mode: e.mode, NodeSelect: e.sel.Node, Country: e.sel.Country,
		SOCKSAddr: e.addr, LocalPort: e.localPort, State: e.state, Error: e.lastErr, Restarts: e.restarts,
	}
	st.CountryCheck = e.sel.CountryURL != ""
	if e.node != nil {
		st.Node, st.Protocol = e.node.Name, e.node.Protocol
	}
	if e.last != nil {
		last := *e.last
		st.LastCheck = &last
	}
	e.mu.Unlock()
	st.Subscription = e.lib.Info(e.proxy.Name)
	return st
}

// String renders a short description for logs.
func (s Status) String() string {
	parts := []string{s.Proxy, s.State}
	if s.Node != "" {
		parts = append(parts, s.Node)
	}
	return strings.Join(parts, "/")
}
