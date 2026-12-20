package egress

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Fake SOCKS5 server modes.
const (
	modeHealthy   = "healthy"   // answers DNS and STUN probes itself
	modeDNSOnly   = "dnsonly"   // answers DNS only (STUN filtered)
	modeBlackhole = "blackhole" // accepts UDP ASSOCIATE, never answers
	modeTCPOnly   = "tcponly"   // refuses UDP ASSOCIATE
)

// serveFakeSOCKS is a tiny SOCKS5 server that never relays to the network:
// it plays the remote DNS/STUN server itself, so health checks are tested
// offline.
func serveFakeSOCKS(ln net.Listener, mode, user, pass string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleFakeSOCKS(conn, mode, user, pass)
	}
}

func handleFakeSOCKS(conn net.Conn, mode, user, pass string) {
	defer conn.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	want := byte(0x00)
	if user != "" {
		want = 0x02
	}
	offered := false
	for _, m := range methods {
		offered = offered || m == want
	}
	if !offered {
		_, _ = conn.Write([]byte{5, 0xff})
		return
	}
	_, _ = conn.Write([]byte{5, want})
	if want == 0x02 {
		b := make([]byte, 2)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		u := make([]byte, b[1])
		_, _ = io.ReadFull(conn, u)
		l := make([]byte, 1)
		_, _ = io.ReadFull(conn, l)
		p := make([]byte, l[0])
		_, _ = io.ReadFull(conn, p)
		if string(u) != user || string(p) != pass {
			_, _ = conn.Write([]byte{1, 1})
			return
		}
		_, _ = conn.Write([]byte{1, 0})
	}
	req := make([]byte, 10)
	if _, err := io.ReadFull(conn, req); err != nil || req[1] != 0x03 {
		return
	}
	if mode == modeTCPOnly {
		_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer udp.Close()
	port := udp.LocalAddr().(*net.UDPAddr).Port
	// Reply with 0.0.0.0 so clients exercise the "use the proxy host" rule.
	reply := []byte{5, 0, 0, 1, 0, 0, 0, 0}
	_, _ = conn.Write(binary.BigEndian.AppendUint16(reply, uint16(port)))
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			payload, err := stripSocksUDPHeader(buf[:n])
			if err != nil {
				continue
			}
			header := append([]byte(nil), buf[:n-len(payload)]...)
			var answer []byte
			switch {
			case len(payload) >= 20 && string(payload[4:8]) == string(stunMagic):
				if mode == modeHealthy {
					answer = append([]byte{0x01, 0x01, 0, 0}, payload[4:20]...)
				}
			case len(payload) >= 12:
				if mode == modeHealthy || mode == modeDNSOnly {
					answer = append([]byte(nil), payload...)
					answer[2] |= 0x80
				}
			}
			if answer != nil {
				_, _ = udp.WriteToUDP(append(header, answer...), from)
			}
		}
	}()
	_, _ = io.Copy(io.Discard, conn) // association lives as long as TCP
}

func startFakeSOCKS(t *testing.T, mode, user, pass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go serveFakeSOCKS(ln, mode, user, pass)
	return ln.Addr().String()
}

// ---- fake sing-box / xray executable ----
//
// The test binary doubles as a fake proxy core: TestMain runs fakeCoreMain
// when VOWIFID_FAKE_CORE is set. A shell wrapper (see fakeCoreScript) sets
// it, so Egress launches it like a real binary. The fake reads the config it
// is given, opens the SOCKS inbound and behaves according to the outbound's
// server address:
//
//	192.0.2.10  healthy
//	192.0.2.20  blackhole (UDP never answered)
//	192.0.2.30  rejects the config and exits at once
//	192.0.2.40  healthy, but crashes once ~300 ms after start
//	127.0.0.1   healthy (sing-box chained to the fake xray)

func TestMain(m *testing.M) {
	if os.Getenv("VOWIFID_FAKE_CORE") != "" {
		fakeCoreMain()
		return
	}
	os.Exit(m.Run())
}

func fakeCoreMain() {
	var path string
	for i, arg := range os.Args {
		if (arg == "-c" || arg == "-config") && i+1 < len(os.Args) {
			path = os.Args[i+1]
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FATAL fake: no config:", err)
		os.Exit(2)
	}
	var cfg struct {
		Inbounds []struct {
			ListenPort int `json:"listen_port"`
			Port       int `json:"port"`
		} `json:"inbounds"`
		Outbounds []struct {
			Server   string `json:"server"`
			Settings struct {
				Vnext []struct {
					Address string `json:"address"`
				} `json:"vnext"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Inbounds) != 1 || len(cfg.Outbounds) != 1 {
		fmt.Fprintln(os.Stderr, "FATAL fake: bad config")
		os.Exit(2)
	}
	port := cfg.Inbounds[0].ListenPort + cfg.Inbounds[0].Port
	server := cfg.Outbounds[0].Server
	if len(cfg.Outbounds[0].Settings.Vnext) == 1 {
		server = "192.0.2.10" // fake xray: always healthy
	}
	mode := modeHealthy
	switch server {
	case "192.0.2.20":
		mode = modeBlackhole
	case "192.0.2.30":
		fmt.Fprintln(os.Stderr, "FATAL[0000] fake: initialize outbound[0]: server refused")
		os.Exit(1)
	case "192.0.2.40":
		marker := filepath.Join(filepath.Dir(path), "crashed-once")
		if _, err := os.Stat(marker); err != nil {
			_ = os.WriteFile(marker, nil, 0o600)
			go func() {
				time.Sleep(300 * time.Millisecond)
				fmt.Fprintln(os.Stderr, "FATAL fake: simulated crash")
				os.Exit(3)
			}()
		}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "FATAL fake: listen:", err)
		os.Exit(2)
	}
	serveFakeSOCKS(ln, mode, "", "")
}

// fakeCoreScript writes an executable wrapper that runs this test binary
// as the fake proxy core.
func fakeCoreScript(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "fake-core")
	script := "#!/bin/sh\nVOWIFID_FAKE_CORE=1 exec '" + self + "' \"$@\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}
