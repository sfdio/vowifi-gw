package egress

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func fastCheck(user, pass string) CheckOptions {
	return CheckOptions{DNSTargets: []string{"1.1.1.1:53"}, STUNTargets: []string{"stun.example.com:3478"}, Timeout: 700 * time.Millisecond, Username: user, Password: pass}
}

func TestCheckUDPHealthy(t *testing.T) {
	addr := startFakeSOCKS(t, modeHealthy, "", "")
	res := CheckUDP(context.Background(), addr, fastCheck("", ""))
	if !res.OK || res.LatencyMS < 1 || len(res.Probes) != 2 || !res.Probes[0].OK || !res.Probes[1].OK {
		t.Fatalf("result=%+v", res)
	}
	if res.Probes[1].Kind != "stun" || res.Probes[1].Target != "stun.example.com:3478" {
		t.Fatalf("probes=%+v", res.Probes)
	}
}

func TestCheckUDPOneProbeIsEnough(t *testing.T) {
	addr := startFakeSOCKS(t, modeDNSOnly, "", "")
	res := CheckUDP(context.Background(), addr, fastCheck("", ""))
	if !res.OK || res.Probes[1].OK || !strings.Contains(res.Probes[1].Error, "timeout") {
		t.Fatalf("result=%+v", res)
	}
}

func TestCheckUDPFailures(t *testing.T) {
	cases := map[string]struct {
		addr string
		opt  CheckOptions
		want string
	}{
		"blackhole":  {startFakeSOCKS(t, modeBlackhole, "", ""), fastCheck("", ""), "timeout"},
		"tcp only":   {startFakeSOCKS(t, modeTCPOnly, "", ""), fastCheck("", ""), "udp associate refused"},
		"bad auth":   {startFakeSOCKS(t, modeHealthy, "u", "p"), fastCheck("u", "wrong"), "rejected"},
		"needs auth": {startFakeSOCKS(t, modeHealthy, "u", "p"), fastCheck("", ""), "auth methods"},
		"nothing":    {closedPort(t), fastCheck("", ""), "connect to SOCKS5 proxy"},
		"no targets": {startFakeSOCKS(t, modeHealthy, "", ""), CheckOptions{Timeout: time.Second}, "no probe targets"},
		"bad target": {startFakeSOCKS(t, modeHealthy, "", ""), CheckOptions{DNSTargets: []string{"1.1.1.1"}, Timeout: time.Second}, "missing port"},
	}
	for name, tc := range cases {
		started := time.Now()
		res := CheckUDP(context.Background(), tc.addr, tc.opt)
		if res.OK {
			t.Errorf("%s: reported healthy", name)
			continue
		}
		if !strings.Contains(res.Error, tc.want) {
			t.Errorf("%s: error %q lacks %q", name, res.Error, tc.want)
		}
		if time.Since(started) > 3*time.Second {
			t.Errorf("%s: check overran its timeout", name)
		}
	}
}

func TestCheckUDPWithAuth(t *testing.T) {
	addr := startFakeSOCKS(t, modeHealthy, "u", "p")
	if res := CheckUDP(context.Background(), addr, fastCheck("u", "p")); !res.OK {
		t.Fatalf("result=%+v", res)
	}
}

func closedPort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestSocksUDPHeader(t *testing.T) {
	for target, wantLen := range map[string]int{"192.0.2.1:53": 10, "[2001:db8::1]:53": 22, "stun.example.com:3478": 7 + len("stun.example.com")} {
		h, err := socksUDPHeader(target)
		if err != nil || len(h) != wantLen {
			t.Fatalf("%s: len=%d err=%v", target, len(h), err)
		}
		payload, err := stripSocksUDPHeader(append(h, 0xAB))
		if err != nil || len(payload) != 1 || payload[0] != 0xAB {
			t.Fatalf("%s: roundtrip payload=%x err=%v", target, payload, err)
		}
	}
	if _, err := stripSocksUDPHeader([]byte{0, 0, 1, 1, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("fragmented reply accepted")
	}
}
