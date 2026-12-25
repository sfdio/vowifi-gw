package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sfdio/vowifi-gw/internal/store"
)

const (
	minLocalPort = 24000
	maxLocalPort = 24999
)

type Status struct {
	Available   bool       `json:"available"`
	Version     string     `json:"version"`
	BinaryPath  string     `json:"binary_path"`
	Running     bool       `json:"running"`
	ActiveCount int        `json:"active_count"`
	LastError   string     `json:"last_error,omitempty"`
	LastReload  *time.Time `json:"last_reload,omitempty"`
}

type ProbeResult struct {
	ProxyID   string `json:"proxy_id"`
	OK        bool   `json:"ok"`
	LatencyMs int    `json:"latency_ms"`
	ExitIP    string `json:"exit_ip,omitempty"`
	UDPOk     bool   `json:"udp_ok"`
	Error     string `json:"error,omitempty"`
}

// ProxyStore abstracts the shared proxy and country_exits persistence needed
// by proxy.Manager so both v1 *store.Store and v2 *store.V2Store work cleanly.
type ProxyStore interface {
	ListProxies() ([]store.Proxy, error)
	GetProxy(id string) (store.Proxy, error)
	UpdateProxyPort(id string, port int) error
	UpdateProxyHealth(id string, latencyMs int, exitIP, lastErr string) error
	ListCountryExits() ([]store.CountryExit, error)
}

type reloadListener struct {
	id uint64
	fn func()
}

type Manager struct {
	store     ProxyStore
	dataDir   string
	binPath   string
	version   string
	available bool
	logger    *slog.Logger

	mu           sync.Mutex
	cmd          *exec.Cmd
	exitCh       chan error
	running      bool
	lastError    string
	lastReload   *time.Time
	activeCount  int
	closed       bool
	nextListener uint64
	listeners    []reloadListener
}

func NewManager(st ProxyStore, dataDir, binOverride string, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	binPath := strings.TrimSpace(binOverride)
	if binPath == "" {
		if p, err := exec.LookPath("sing-box"); err == nil {
			binPath = p
		} else {
			binPath = "sing-box"
		}
	}
	version, avail := detectSingBox(binPath)
	return &Manager{
		store:     st,
		dataDir:   dataDir,
		binPath:   binPath,
		version:   version,
		available: avail,
		logger:    logger,
	}
}

func detectSingBox(binPath string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "version").Output()
	if err != nil {
		return "", false
	}
	firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	return firstLine, true
}

// AddReloadListener registers a callback invoked (without holding m.mu)
// whenever Reload completes, config changes are notified, or sing-box exits.
func (m *Manager) AddReloadListener(fn func()) func() {
	if fn == nil {
		return func() {}
	}
	m.mu.Lock()
	m.nextListener++
	id := m.nextListener
	m.listeners = append(m.listeners, reloadListener{id: id, fn: fn})
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		for i, l := range m.listeners {
			if l.id == id {
				m.listeners = append(m.listeners[:i], m.listeners[i+1:]...)
				break
			}
		}
		m.mu.Unlock()
	}
}

func (m *Manager) notifyReloadListeners() {
	m.mu.Lock()
	if m.closed || len(m.listeners) == 0 {
		m.mu.Unlock()
		return
	}
	callbacks := make([]func(), len(m.listeners))
	for i, l := range m.listeners {
		callbacks[i] = l.fn
	}
	m.mu.Unlock()
	for _, fn := range callbacks {
		fn()
	}
}

// NotifyConfigChanged informs registered listeners (e.g. ReaderManager) that
// proxy nodes or country_exits mappings changed in storage.
func (m *Manager) NotifyConfigChanged() {
	m.notifyReloadListeners()
}

// SetRunningStateForTest sets the simulated sing-box running state for unit tests.
func (m *Manager) SetRunningStateForTest(running bool) {
	m.mu.Lock()
	m.running = running
	m.mu.Unlock()
	m.notifyReloadListeners()
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Status{
		Available:   m.available,
		Version:     m.version,
		BinaryPath:  m.binPath,
		Running:     m.running,
		ActiveCount: m.activeCount,
		LastError:   m.lastError,
		LastReload:  m.lastReload,
	}
}

// BuildConfig creates a sing-box v1.14-compatible runtime configuration mapping
// each enabled proxy outbound to its own loopback SOCKS5 port.
func BuildConfig(proxies []store.Proxy) (map[string]any, int, error) {
	inbounds := make([]any, 0, len(proxies))
	outbounds := make([]any, 0, len(proxies)+1)
	rules := make([]any, 0, len(proxies))

	for _, p := range proxies {
		if !p.Enabled || p.LocalPort < minLocalPort || p.LocalPort > maxLocalPort {
			continue
		}
		var ob map[string]any
		if err := json.Unmarshal([]byte(p.OutboundJSON), &ob); err != nil {
			return nil, 0, fmt.Errorf("proxy %s invalid outbound JSON: %w", p.ID, err)
		}
		inTag := "in-" + p.ID
		outTag := "out-" + p.ID
		ob["tag"] = outTag
		inbounds = append(inbounds, map[string]any{
			"type":        "socks",
			"tag":         inTag,
			"listen":      "127.0.0.1",
			"listen_port": p.LocalPort,
		})
		outbounds = append(outbounds, ob)
		rules = append(rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": outTag,
		})
	}
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  "direct",
	})
	cfg := map[string]any{
		"log": map[string]any{
			"level": "warn",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"rules": rules,
			"final": "direct",
		},
	}
	return cfg, len(inbounds), nil
}

func (m *Manager) allocatePorts(proxies []store.Proxy) ([]store.Proxy, error) {
	used := make(map[int]bool)
	for _, p := range proxies {
		if p.LocalPort >= minLocalPort && p.LocalPort <= maxLocalPort && !used[p.LocalPort] {
			used[p.LocalPort] = true
		}
	}
	nextPort := minLocalPort
	for i := range proxies {
		if proxies[i].LocalPort >= minLocalPort && proxies[i].LocalPort <= maxLocalPort {
			continue
		}
		for nextPort <= maxLocalPort && used[nextPort] {
			nextPort++
		}
		if nextPort > maxLocalPort {
			return nil, errors.New("proxy: exhausted local SOCKS5 port range")
		}
		proxies[i].LocalPort = nextPort
		used[nextPort] = true
		if err := m.store.UpdateProxyPort(proxies[i].ID, nextPort); err != nil {
			return nil, err
		}
		nextPort++
	}
	return proxies, nil
}

// Reload validates config, stops any prior sing-box process via single-waiter
// handoff, writes singbox_runtime.json, starts sing-box, and waits for its
// first SOCKS5 port without holding m.mu across child wait or readiness polling.
func (m *Manager) Reload() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	proxies, err := m.store.ListProxies()
	if err != nil {
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}
	proxies, err = m.allocatePorts(proxies)
	if err != nil {
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}
	cfg, count, err := BuildConfig(proxies)
	if err != nil {
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}
	if count == 0 {
		m.activeCount = 0
		oldCmd, oldExit := m.detachProcessLocked()
		m.lastError = ""
		now := time.Now().UTC()
		m.lastReload = &now
		m.mu.Unlock()
		stopDetachedProcess(oldCmd, oldExit)
		m.notifyReloadListeners()
		return nil
	}
	if !m.available {
		m.lastError = "sing-box binary not found"
		m.mu.Unlock()
		return errors.New(m.lastError)
	}
	if err := os.MkdirAll(m.dataDir, 0o750); err != nil {
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}
	cfgPath := filepath.Join(m.dataDir, "singbox_runtime.json")
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}
	oldCmd, oldExit := m.detachProcessLocked()
	m.mu.Unlock()

	stopDetachedProcess(oldCmd, oldExit)

	var stderrBuf bytes.Buffer
	cmd := exec.Command(m.binPath, "run", "-c", cfgPath)
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		m.mu.Lock()
		m.activeCount = count
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}
	exitCh := make(chan error, 1)
	now := time.Now().UTC()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil
	}
	m.cmd = cmd
	m.exitCh = exitCh
	m.running = true
	m.activeCount = count
	m.lastError = ""
	m.lastReload = &now
	m.mu.Unlock()

	go func(c *exec.Cmd, buf *bytes.Buffer, ch chan error) {
		waitErr := c.Wait()
		msg := strings.TrimSpace(buf.String())
		if waitErr != nil && msg == "" {
			msg = waitErr.Error()
		}
		var reportErr error
		if waitErr != nil {
			reportErr = errors.New(msg)
		}
		var notifyExit bool
		m.mu.Lock()
		if m.cmd == c {
			m.cmd = nil
			m.exitCh = nil
			m.running = false
			if reportErr != nil && !m.closed {
				m.lastError = msg
				m.logger.Warn("sing-box exited", "error", msg)
			}
			notifyExit = !m.closed
		}
		m.mu.Unlock()
		ch <- reportErr
		close(ch)
		if notifyExit {
			m.notifyReloadListeners()
		}
	}(cmd, &stderrBuf, exitCh)

	// Wait briefly for the first loopback SOCKS5 port to open or fail fast.
	var firstPort int
	for _, p := range proxies {
		if p.Enabled && p.LocalPort >= minLocalPort {
			firstPort = p.LocalPort
			break
		}
	}
	if firstPort > 0 {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case exitErr := <-exitCh:
				if exitErr == nil {
					exitErr = errors.New("sing-box exited prematurely before opening SOCKS5 port")
				}
				m.mu.Lock()
				m.lastError = exitErr.Error()
				m.mu.Unlock()
				return fmt.Errorf("sing-box failed to start: %w", exitErr)
			default:
			}
			conn, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", firstPort), 100*time.Millisecond)
			if dErr == nil {
				_ = conn.Close()
				m.notifyReloadListeners()
				return nil
			}
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case exitErr := <-exitCh:
				timer.Stop()
				if exitErr == nil {
					exitErr = errors.New("sing-box exited prematurely before opening SOCKS5 port")
				}
				m.mu.Lock()
				m.lastError = exitErr.Error()
				m.mu.Unlock()
				return fmt.Errorf("sing-box failed to start: %w", exitErr)
			case <-timer.C:
			}
		}
		m.mu.Lock()
		curCmd, curExit := m.detachProcessLocked()
		m.lastError = fmt.Sprintf("sing-box did not open SOCKS5 port %d within 2s", firstPort)
		m.mu.Unlock()
		stopDetachedProcess(curCmd, curExit)
		return errors.New(m.lastError)
	}
	return nil
}

func (m *Manager) detachProcessLocked() (*exec.Cmd, chan error) {
	cmd := m.cmd
	ch := m.exitCh
	m.cmd = nil
	m.exitCh = nil
	m.running = false
	return cmd, ch
}

func stopDetachedProcess(cmd *exec.Cmd, exitCh chan error) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if exitCh == nil {
		_ = cmd.Process.Kill()
		return
	}
	select {
	case <-exitCh:
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		select {
		case <-exitCh:
		case <-time.After(time.Second):
		}
	}
}

func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	cmd, exitCh := m.detachProcessLocked()
	m.mu.Unlock()
	stopDetachedProcess(cmd, exitCh)
	return nil
}

var ErrWaitingProxy = errors.New("proxy: waiting for configured egress")

// ResolveForCard enforces Proxy Strategy A for v2 reader-centric cards:
// only explicit proxy_mode="direct" permits direct egress; proxy mode with
// empty/missing/disabled proxy_id, or auto mode with unknown MCC, unmapped
// country_exits, or unhealthy proxy/sing-box always returns ErrWaitingProxy
// and never falls back to country-tag matching or direct egress.
func (m *Manager) ResolveForCard(card store.SimCard) (addr string, proxyName string, resolvedMode string, reason string, err error) {
	mode := strings.ToLower(strings.TrimSpace(card.ProxyMode))
	if mode == "direct" {
		return "", "direct", "direct", "", nil
	}
	running := m.Status().Running
	if mode == "proxy" {
		pid := strings.TrimSpace(card.ProxyID)
		if pid == "" {
			return "", "", "proxy", "proxy_id is required in proxy mode", fmt.Errorf("%w: proxy_id is required in proxy mode", ErrWaitingProxy)
		}
		p, gErr := m.store.GetProxy(pid)
		if gErr != nil {
			r := fmt.Sprintf("proxy %s not found: %v", pid, gErr)
			return "", "", "proxy", r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
		}
		if !p.Enabled || p.LocalPort < minLocalPort || p.LocalPort > maxLocalPort {
			r := fmt.Sprintf("proxy %s is disabled or has no local port", p.Name)
			return "", p.Name, "proxy", r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
		}
		if !running {
			r := fmt.Sprintf("sing-box is not running for proxy %s", p.Name)
			return "", p.Name, "proxy", r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
		}
		return fmt.Sprintf("127.0.0.1:%d", p.LocalPort), p.Name, "proxy", "", nil
	}
	// auto mode: strictly explicit country_exits mapping only.
	country := MCCCountry(card.MCC)
	if country == "" {
		r := fmt.Sprintf("unknown MCC %q under auto mode", card.MCC)
		return "", "", "auto", r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
	}
	exits, lErr := m.store.ListCountryExits()
	if lErr != nil {
		r := fmt.Sprintf("failed to load country_exits: %v", lErr)
		return "", "", "country:" + country, r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
	}
	var mappedProxyID string
	for _, ce := range exits {
		if strings.EqualFold(strings.TrimSpace(ce.CountryCode), country) {
			mappedProxyID = strings.TrimSpace(ce.ProxyID)
			break
		}
	}
	if mappedProxyID == "" {
		r := fmt.Sprintf("no explicit country_exits mapping for %s", country)
		return "", "", "country:" + country, r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
	}
	p, gErr := m.store.GetProxy(mappedProxyID)
	if gErr != nil {
		r := fmt.Sprintf("country exit proxy %s for %s not found: %v", mappedProxyID, country, gErr)
		return "", "", "country:" + country, r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
	}
	if !p.Enabled || p.LocalPort < minLocalPort || p.LocalPort > maxLocalPort {
		r := fmt.Sprintf("country exit proxy %s for %s is disabled or has no local port", p.Name, country)
		return "", p.Name, "country:" + country, r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
	}
	if !running {
		r := fmt.Sprintf("sing-box is not running for country exit %s (%s)", country, p.Name)
		return "", p.Name, "country:" + country, r, fmt.Errorf("%w: %s", ErrWaitingProxy, r)
	}
	return fmt.Sprintf("127.0.0.1:%d", p.LocalPort), p.Name, "country:" + country, "", nil
}

// ResolveForLine returns the loopback SOCKS5 "127.0.0.1:<port>" string (without
// socks5:// scheme, matching core/proxy.go), human-readable label, and resolved mode.
func (m *Manager) ResolveForLine(line store.Line) (addr string, proxyName string, resolvedMode string, err error) {
	mode := strings.ToLower(strings.TrimSpace(line.ProxyMode))
	if mode == "direct" {
		return "", "direct", "direct", nil
	}
	if mode == "proxy" {
		if strings.TrimSpace(line.ProxyID) == "" {
			return "", "direct", "direct", nil
		}
		p, err := m.store.GetProxy(line.ProxyID)
		if err != nil {
			return "", "", "proxy", fmt.Errorf("proxy %s not found: %w", line.ProxyID, err)
		}
		if !p.Enabled || p.LocalPort <= 0 {
			return "", "", "proxy", fmt.Errorf("proxy %s is disabled or has no local port", p.Name)
		}
		return fmt.Sprintf("127.0.0.1:%d", p.LocalPort), p.Name, "proxy", nil
	}
	// auto: country exit by MCC
	country := MCCCountry(line.MCC)
	if country == "" {
		return "", "direct", "direct", nil
	}
	// Priority 1: explicit country_exits mapping
	if exits, err := m.store.ListCountryExits(); err == nil {
		for _, ce := range exits {
			if strings.EqualFold(ce.CountryCode, country) {
				p, gErr := m.store.GetProxy(ce.ProxyID)
				if gErr == nil && p.Enabled && p.LocalPort > 0 {
					return fmt.Sprintf("127.0.0.1:%d", p.LocalPort), p.Name, "country:" + country, nil
				}
			}
		}
	}
	// Priority 2: auto-match first enabled proxy tagged with the same country
	if proxies, err := m.store.ListProxies(); err == nil {
		for _, p := range proxies {
			if p.Enabled && p.LocalPort > 0 && strings.EqualFold(strings.TrimSpace(p.Country), country) {
				return fmt.Sprintf("127.0.0.1:%d", p.LocalPort), p.Name, "country:" + country, nil
			}
		}
	}
	// Priority 3: fall back to direct
	return "", "direct", "direct", nil
}

// SOCKS5URLByID resolves a proxy ID to a socks5h://127.0.0.1:<port> URL
// suitable for libcurl (lpac) so SM-DP+ DNS is resolved through sing-box.
func (m *Manager) SOCKS5URLByID(proxyID string) (string, string, error) {
	id := strings.TrimSpace(proxyID)
	if id == "" || strings.EqualFold(id, "direct") {
		return "", "direct", nil
	}
	p, err := m.store.GetProxy(id)
	if err != nil {
		return "", "", fmt.Errorf("proxy %s not found: %w", id, err)
	}
	if !p.Enabled || p.LocalPort < minLocalPort || p.LocalPort > maxLocalPort {
		return "", "", fmt.Errorf("proxy %s is disabled or has no active local port", p.Name)
	}
	return fmt.Sprintf("socks5h://127.0.0.1:%d", p.LocalPort), p.Name, nil
}

// ProbeProxy checks the proxy's local SOCKS5 TCP HTTP egress IP and UDP ASSOCIATE readiness.
func (m *Manager) ProbeProxy(ctx context.Context, proxyID string) (ProbeResult, error) {
	p, err := m.store.GetProxy(proxyID)
	if err != nil {
		return ProbeResult{ProxyID: proxyID, Error: err.Error()}, err
	}
	if p.LocalPort <= 0 {
		res := ProbeResult{ProxyID: proxyID, Error: "proxy has no assigned local port"}
		_ = m.store.UpdateProxyHealth(proxyID, 0, "", res.Error)
		return res, errors.New(res.Error)
	}
	socksAddr := fmt.Sprintf("127.0.0.1:%d", p.LocalPort)
	start := time.Now()
	udpOK := testSocks5UDPAssociate(socksAddr)

	dialer := &net.Dialer{Timeout: 6 * time.Second}
	tr := &http.Transport{
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5TCP(c, dialer, socksAddr, addr)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 8 * time.Second}

	var exitIP string
	var probeErr error
	for _, endpoint := range []string{"https://api.ipify.org", "http://ifconfig.me/ip"} {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if rErr != nil {
			probeErr = rErr
			continue
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			probeErr = dErr
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			candidate := strings.TrimSpace(string(body))
			if net.ParseIP(candidate) != nil {
				exitIP = candidate
				probeErr = nil
				break
			}
		}
		probeErr = fmt.Errorf("unexpected status %d from %s", resp.StatusCode, endpoint)
	}
	latency := int(time.Since(start).Milliseconds())
	res := ProbeResult{
		ProxyID:   proxyID,
		OK:        probeErr == nil && exitIP != "",
		LatencyMs: latency,
		ExitIP:    exitIP,
		UDPOk:     udpOK,
	}
	if probeErr != nil {
		res.Error = probeErr.Error()
	}
	_ = m.store.UpdateProxyHealth(proxyID, latency, exitIP, res.Error)
	return res, probeErr
}

func dialSOCKS5TCP(ctx context.Context, dialer *net.Dialer, socksAddr, targetAddr string) (net.Conn, error) {
	conn, err := dialer.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		_ = conn.Close()
		return nil, errors.New("socks5 greeting failed")
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect rejected: rep=0x%02x err=%v", hdr[1], err)
	}
	switch hdr[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, conn, 6)
	case 0x04:
		_, _ = io.CopyN(io.Discard, conn, 18)
	case 0x03:
		var ln [1]byte
		_, _ = io.ReadFull(conn, ln[:])
		_, _ = io.CopyN(io.Discard, conn, int64(ln[0])+2)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func testSocks5UDPAssociate(socksAddr string) bool {
	conn, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		return false
	}
	if _, err := conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return false
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return false
	}
	return hdr[0] == 0x05 && hdr[1] == 0x00
}
