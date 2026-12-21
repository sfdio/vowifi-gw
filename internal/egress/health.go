package egress

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Probe is one UDP round trip through the SOCKS5 relay.
type Probe struct {
	Kind   string `json:"kind"`   // dns or stun
	Target string `json:"target"` // host:port; hostnames are resolved by the proxy
}

// ProbeResult is the outcome of one probe.
type ProbeResult struct {
	Probe
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	Error     string `json:"error,omitempty"`
}

// CheckResult is one health check of an egress.
type CheckResult struct {
	At        time.Time     `json:"at"`
	OK        bool          `json:"ok"`
	LatencyMS int64         `json:"latency_ms,omitempty"` // fastest successful probe
	Error     string        `json:"error,omitempty"`
	Probes    []ProbeResult `json:"probes,omitempty"`

	ObservedCountry string `json:"observed_country,omitempty"`
}

// CheckOptions configures a health check.
type CheckOptions struct {
	DNSTargets  []string
	DNSQuery    string // name looked up by the DNS probe
	STUNTargets []string
	Timeout     time.Duration // whole check
	Username    string        // SOCKS5 RFC 1929 credentials, optional
	Password    string
}

// Default probe targets. Public, unauthenticated, UDP-only services.
var (
	DefaultDNSTargets  = []string{"1.1.1.1:53"}
	DefaultSTUNTargets = []string{"stun.cloudflare.com:3478"}
)

const defaultDNSQuery = "example.com"

// CheckUDP verifies that the SOCKS5 proxy at proxyAddr relays UDP: it sends a
// DNS A query and a STUN Binding Request through UDP ASSOCIATE. The egress is
// healthy when at least one probe gets a matching answer: some exits filter
// port 53 or STUN while carrying IKE fine, so neither probe decides alone.
// A TCP-only proxy, or one whose UDP relay is dead, fails every probe.
func CheckUDP(ctx context.Context, proxyAddr string, opt CheckOptions) CheckResult {
	if opt.Timeout <= 0 {
		opt.Timeout = 8 * time.Second
	}
	if opt.DNSQuery == "" {
		opt.DNSQuery = defaultDNSQuery
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	var probes []Probe
	for _, t := range opt.DNSTargets {
		probes = append(probes, Probe{Kind: "dns", Target: t})
	}
	for _, t := range opt.STUNTargets {
		probes = append(probes, Probe{Kind: "stun", Target: t})
	}
	result := CheckResult{At: time.Now().UTC()}
	if len(probes) == 0 {
		result.Error = "no probe targets configured"
		return result
	}
	results := make([]ProbeResult, len(probes))
	var wg sync.WaitGroup
	for i, probe := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = runProbe(ctx, proxyAddr, probe, opt)
		}()
	}
	wg.Wait()
	result.Probes = results
	var errs []string
	for _, r := range results {
		if r.OK {
			if !result.OK || r.LatencyMS < result.LatencyMS {
				result.LatencyMS = r.LatencyMS
			}
			result.OK = true
		} else {
			errs = append(errs, r.Kind+" "+r.Target+": "+r.Error)
		}
	}
	if !result.OK {
		result.Error = "UDP through proxy failed: " + strings.Join(errs, "; ")
	}
	return result
}

func runProbe(ctx context.Context, proxyAddr string, probe Probe, opt CheckOptions) ProbeResult {
	out := ProbeResult{Probe: probe}
	var (
		payload []byte
		verify  func([]byte) error
	)
	switch probe.Kind {
	case "dns":
		payload, verify = dnsProbe(opt.DNSQuery)
	case "stun":
		payload, verify = stunProbe()
	default:
		out.Error = "unknown probe"
		return out
	}
	started := time.Now()
	answer, err := udpRoundTrip(ctx, proxyAddr, opt.Username, opt.Password, probe.Target, payload)
	if err == nil {
		err = verify(answer)
	}
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.OK = true
	out.LatencyMS = max(1, time.Since(started).Milliseconds())
	return out
}

// udpRoundTrip opens a UDP association, sends payload to target and returns
// the first datagram that comes back from the relay.
func udpRoundTrip(ctx context.Context, proxyAddr, user, pass, target string, payload []byte) ([]byte, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(8 * time.Second)
	}
	var dialer net.Dialer
	control, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to SOCKS5 proxy: %w", err)
	}
	defer control.Close()
	_ = control.SetDeadline(deadline)
	relay, err := associate(control, user, pass)
	if err != nil {
		return nil, err
	}
	if relay.IP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(proxyAddr)
		ip := net.ParseIP(host)
		if ip == nil {
			addrs, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil || len(addrs) == 0 {
				return nil, errors.New("cannot resolve SOCKS5 relay host")
			}
			ip = addrs[0]
		}
		relay.IP = ip
	}
	header, err := socksUDPHeader(target)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		return nil, fmt.Errorf("udp relay: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(append(header, payload...)); err != nil {
		return nil, fmt.Errorf("udp relay send: %w", err)
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, errors.New("no answer (timeout)")
		}
		return nil, fmt.Errorf("udp relay receive: %w", err)
	}
	return stripSocksUDPHeader(buf[:n])
}

func associate(conn net.Conn, user, pass string) (*net.UDPAddr, error) {
	methods := []byte{0x00}
	if user != "" || pass != "" {
		methods = []byte{0x02}
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return nil, fmt.Errorf("socks5 greeting: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("socks5 greeting: %w", err)
	}
	if reply[0] != 0x05 {
		return nil, errors.New("not a SOCKS5 proxy")
	}
	switch reply[1] {
	case 0x00:
	case 0x02:
		if len(user) > 255 || len(pass) > 255 {
			return nil, errors.New("socks5 credentials too long")
		}
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return nil, fmt.Errorf("socks5 auth: %w", err)
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			return nil, fmt.Errorf("socks5 auth: %w", err)
		}
		if reply[1] != 0x00 {
			return nil, errors.New("socks5 username/password rejected")
		}
	default:
		return nil, errors.New("socks5 proxy accepts none of our auth methods")
	}
	if _, err := conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, fmt.Errorf("socks5 udp associate: %w", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, fmt.Errorf("socks5 udp associate: %w", err)
	}
	if head[1] != 0x00 {
		return nil, fmt.Errorf("socks5 udp associate refused (code %d): proxy has no UDP", head[1])
	}
	var ip net.IP
	switch head[3] {
	case 0x01:
		ip = make(net.IP, 4)
	case 0x04:
		ip = make(net.IP, 16)
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return nil, err
		}
		name := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(conn, name); err != nil {
			return nil, err
		}
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(string(name[:l[0]]), strconv.Itoa(int(binary.BigEndian.Uint16(name[l[0]:])))))
		if err != nil {
			return nil, errors.New("cannot resolve SOCKS5 relay address")
		}
		return addr, nil
	default:
		return nil, errors.New("socks5 relay address has unknown type")
	}
	if _, err := io.ReadFull(conn, ip); err != nil {
		return nil, err
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port))}, nil
}

// socksUDPHeader encodes RSV RSV FRAG ATYP DST.ADDR DST.PORT. Hostnames are
// sent as-is so the proxy resolves them (no local DNS lookup).
func socksUDPHeader(target string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("probe target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("probe target %q: bad port", target)
	}
	h := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			h = append(append(h, 0x01), v4...)
		} else {
			h = append(append(h, 0x04), ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("probe host too long")
		}
		h = append(append(h, 0x03, byte(len(host))), host...)
	}
	return binary.BigEndian.AppendUint16(h, uint16(port)), nil
}

func stripSocksUDPHeader(packet []byte) ([]byte, error) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 {
		return nil, errors.New("malformed SOCKS5 UDP reply")
	}
	if packet[2] != 0 {
		return nil, errors.New("fragmented SOCKS5 UDP reply")
	}
	offset := 4
	switch packet[3] {
	case 0x01:
		offset += 4
	case 0x04:
		offset += 16
	case 0x03:
		if len(packet) < 5 {
			return nil, errors.New("malformed SOCKS5 UDP reply")
		}
		offset += 1 + int(packet[4])
	default:
		return nil, errors.New("malformed SOCKS5 UDP reply")
	}
	offset += 2
	if len(packet) < offset {
		return nil, errors.New("malformed SOCKS5 UDP reply")
	}
	return packet[offset:], nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// dnsProbe builds an A query for name and a verifier for its answer.
func dnsProbe(name string) ([]byte, func([]byte) error) {
	id := randomBytes(2)
	q := append([]byte{}, id...)
	q = append(q, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0) // RD, QDCOUNT=1
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		q = append(append(q, byte(len(label))), label...)
	}
	q = append(q, 0, 0, 1, 0, 1) // root, QTYPE=A, QCLASS=IN
	return q, func(answer []byte) error {
		if len(answer) < 12 || !bytes.Equal(answer[:2], id) {
			return errors.New("DNS answer does not match the query")
		}
		if answer[2]&0x80 == 0 {
			return errors.New("DNS packet is not a response")
		}
		if rcode := answer[3] & 0x0f; rcode == 5 || rcode == 4 {
			return fmt.Errorf("DNS server refused the query (rcode %d)", rcode)
		}
		return nil
	}
}

var stunMagic = []byte{0x21, 0x12, 0xa4, 0x42}

// stunProbe builds a STUN Binding Request (RFC 5389) and its verifier.
func stunProbe() ([]byte, func([]byte) error) {
	txid := randomBytes(12)
	req := []byte{0x00, 0x01, 0x00, 0x00}
	req = append(req, stunMagic...)
	req = append(req, txid...)
	return req, func(answer []byte) error {
		if len(answer) < 20 || answer[0] != 0x01 || answer[1] != 0x01 || !bytes.Equal(answer[4:8], stunMagic) || !bytes.Equal(answer[8:20], txid) {
			return errors.New("STUN answer does not match the request")
		}
		return nil
	}
}
