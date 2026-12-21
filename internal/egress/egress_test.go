package egress

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

const (
	healthyLink   = "trojan://pw@192.0.2.10:443?security=tls&sni=t.example.com#good"
	blackholeLink = "trojan://pw@192.0.2.20:443?security=tls&sni=t.example.com#dead"
	rejectLink    = "trojan://pw@192.0.2.30:443?security=tls&sni=t.example.com#broken"
	crashLink     = "trojan://pw@192.0.2.40:443?security=tls&sni=t.example.com#flaky"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func init() {
	// Keep the crash-restart test fast.
	restartBackoff = func(int) time.Duration { return 50 * time.Millisecond }
}

// newTestEgress builds config from YAML with the fake core as sing-box.
func newTestEgress(t *testing.T, proxies, sel string, extra string) (*Egress, *config.Config) {
	t.Helper()
	core := fakeCoreScript(t)
	raw := fmt.Sprintf(`data_dir: %s
egress:
  sing_box: %s
  check_timeout: 1s
  dns_targets: ["1.1.1.1:53"]
  stun_targets: ["stun.example.com:3478"]
%s
proxies:
%s
sims:
  - id: sim1
    transport: {type: pcsc}
    egress: %s
`, t.TempDir(), core, extra, proxies, sel)
	cfg, err := config.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	lib, err := NewLibrary(cfg.Proxies, cfg.DataDir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg.SIMs[0], cfg, lib, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e, cfg
}

func listening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestEnsureHealthyNode(t *testing.T) {
	e, cfg := newTestEgress(t, "  - {name: hk, url: '"+healthyLink+"'}", "{proxy: hk, country: hk}", "")
	addr, err := e.Ensure(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(addr, "127.0.0.1:") || !listening(addr) {
		t.Fatalf("addr=%s", addr)
	}
	st := e.Status()
	if st.State != StateUp || st.Node != "good" || st.Protocol != "trojan" || st.Mode != "sing-box" || st.Country != "HK" || st.LocalPort == 0 || st.LastCheck == nil || !st.LastCheck.OK {
		t.Fatalf("status=%+v", st)
	}
	// The generated config is private and holds the outbound only.
	path := filepath.Join(cfg.DataDir, "egress", "sim1", "sing-box.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v", info.Mode().Perm())
	}
	if dir, _ := os.Stat(filepath.Dir(path)); dir.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", dir.Mode().Perm())
	}
	// A second Ensure keeps the running node.
	again, err := e.Ensure(ctx(t))
	if err != nil || again != addr {
		t.Fatalf("again=%s err=%v", again, err)
	}
	e.Release()
	if listening(addr) {
		t.Fatal("sing-box still listening after Release")
	}
	if st := e.Status(); st.State != StateIdle || st.LocalPort != 0 {
		t.Fatalf("after release: %+v", st)
	}
}

func subscriptionServer(t *testing.T, links ...string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	body := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestAutoPicksFirstHealthyNode(t *testing.T) {
	srv, _ := subscriptionServer(t, rejectLink, blackholeLink, healthyLink, crashLink)
	e, _ := newTestEgress(t, "  - {name: sub, url: '"+srv.URL+"/sub'}", "{proxy: sub, node: auto}", "")
	addr, err := e.Ensure(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	st := e.Status()
	if st.Node != "good" || st.State != StateUp || !listening(addr) {
		t.Fatalf("status=%+v", st)
	}
	if st.Subscription == nil || st.Subscription.Nodes != 4 || st.Subscription.FetchedAt == nil {
		t.Fatalf("subscription=%+v", st.Subscription)
	}
}

func TestFailClosedWhenNoHealthyNode(t *testing.T) {
	srv, _ := subscriptionServer(t, rejectLink, blackholeLink)
	e, _ := newTestEgress(t, "  - {name: sub, url: '"+srv.URL+"/sub'}", "{proxy: sub}", "")
	addr, err := e.Ensure(ctx(t))
	if err == nil || addr != "" {
		t.Fatalf("unhealthy egress accepted: %s", addr)
	}
	if !strings.Contains(err.Error(), "no healthy node among 2") || !strings.Contains(err.Error(), "server refused") {
		t.Fatalf("error=%v", err)
	}
	st := e.Status()
	if st.State != StateError || st.SOCKSAddr != "" || st.LocalPort != 0 || st.Node != "" {
		t.Fatalf("status=%+v", st)
	}
	// The blackhole node's sing-box was torn down: no port is left open.
	if res := e.Check(ctx(t)); res.OK {
		t.Fatal("check passed with nothing running")
	}
}

func TestFixedNodeIsNotSubstituted(t *testing.T) {
	srv, _ := subscriptionServer(t, healthyLink, blackholeLink)
	e, _ := newTestEgress(t, "  - {name: sub, url: '"+srv.URL+"/sub'}", "{proxy: sub, node: dead}", "")
	if _, err := e.Ensure(ctx(t)); err == nil {
		t.Fatal("fixed unhealthy node replaced by another one")
	}
	e2, _ := newTestEgress(t, "  - {name: sub, url: '"+srv.URL+"/sub'}", "{proxy: sub, node: missing}", "")
	if _, err := e2.Ensure(ctx(t)); err == nil || !strings.Contains(err.Error(), `node "missing" not found`) {
		t.Fatalf("err=%v", err)
	}
}

func TestCoreCrashIsRestartedAndSignalled(t *testing.T) {
	e, _ := newTestEgress(t, "  - {name: flaky, url: '"+crashLink+"'}", "{proxy: flaky}", "")
	addr, err := e.Ensure(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.Changed():
	case <-time.After(5 * time.Second):
		t.Fatal("crash not signalled")
	}
	// Restarted on the same port; health returns.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if res := e.Check(ctx(t)); res.OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not restarted: %+v", e.Status())
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := e.Status()
	if st.Restarts != 1 || st.SOCKSAddr != addr || st.State != StateUp {
		t.Fatalf("status=%+v", st)
	}
	e.Close()
	if listening(addr) {
		t.Fatal("child survived Close")
	}
}

func TestDirectSocksNeedsNoCore(t *testing.T) {
	addr := startFakeSOCKS(t, modeHealthy, "", "")
	e, _ := newTestEgress(t, "  - {name: vps, url: 'socks5://"+addr+"'}", "{proxy: vps}", "")
	e.set.SingBox = "/nonexistent/sing-box" // must not be needed
	got, err := e.Ensure(ctx(t))
	if err != nil || got != addr {
		t.Fatalf("got=%s err=%v", got, err)
	}
	if st := e.Status(); st.Mode != "direct" || st.LocalPort != 0 {
		t.Fatalf("status=%+v", st)
	}
	blackhole := startFakeSOCKS(t, modeBlackhole, "", "")
	e2, _ := newTestEgress(t, "  - {name: vps, url: 'socks5://"+blackhole+"'}", "{proxy: vps}", "")
	if _, err := e2.Ensure(ctx(t)); err == nil {
		t.Fatal("dead direct socks accepted")
	}
}

func TestMissingSingBoxFailsClosed(t *testing.T) {
	e, _ := newTestEgress(t, "  - {name: hk, url: '"+healthyLink+"'}", "{proxy: hk}", "")
	e.set.SingBox = "/nonexistent/sing-box"
	if _, err := e.Ensure(ctx(t)); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err=%v", err)
	}
}

func TestXrayChain(t *testing.T) {
	link := "vless://" + testUUID + "@192.0.2.10:443?security=reality&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&flow=xtls-rprx-vision#rx"
	core := fakeCoreScript(t)
	e, cfg := newTestEgress(t, "  - {name: rx, url: '"+link+"'}", "{proxy: rx}", "  xray: "+core)
	addr, err := e.Ensure(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if st := e.Status(); st.Mode != "sing-box+xray" || st.State != StateUp {
		t.Fatalf("status=%+v", st)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "egress", "sim1", "sing-box.json"))
	if err != nil || !strings.Contains(string(raw), `"server": "127.0.0.1"`) {
		t.Fatalf("sing-box not chained to xray: %s", raw)
	}
	if info, err := os.Stat(filepath.Join(cfg.DataDir, "egress", "sim1", "xray.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("xray config: %v", err)
	}
	e.Close()
	if listening(addr) {
		t.Fatal("chain survived Close")
	}
}

func TestSubscriptionCacheAndRefresh(t *testing.T) {
	srv, hits := subscriptionServer(t, healthyLink)
	dir := t.TempDir()
	proxies := []config.Proxy{{Name: "sub", URL: srv.URL + "/s", Refresh: time.Hour}}
	lib, err := NewLibrary(proxies, dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	lib.now = func() time.Time { return now }
	for range 3 {
		if nodes, err := lib.Nodes(context.Background(), "sub"); err != nil || len(nodes) != 1 {
			t.Fatalf("nodes=%v err=%v", nodes, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("fetched %d times within the refresh interval", hits.Load())
	}
	cache := filepath.Join(dir, "egress", "subscriptions", "sub.txt")
	if info, err := os.Stat(cache); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache: %v", err)
	}
	now = now.Add(2 * time.Hour)
	_, _ = lib.Nodes(context.Background(), "sub")
	if hits.Load() != 2 {
		t.Fatal("stale subscription not refreshed")
	}
	// Server gone: a new process still has the cached list.
	srv.Close()
	lib2, _ := NewLibrary(proxies, dir, quiet)
	nodes, err := lib2.Nodes(context.Background(), "sub")
	if err != nil || len(nodes) != 1 {
		t.Fatalf("cache fallback: nodes=%v err=%v", nodes, err)
	}
	if info := lib2.Info("sub"); info == nil || info.Error == "" {
		t.Fatalf("refresh error not reported: %+v", info)
	}
	// No cache and no server: error.
	lib3, _ := NewLibrary(proxies, t.TempDir(), quiet)
	if _, err := lib3.Nodes(context.Background(), "sub"); err == nil {
		t.Fatal("no nodes accepted")
	}
}

func TestSubscriptionRetryAfterColdStartFailure(t *testing.T) {
	var hits atomic.Int32
	var online atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, healthyLink)
	}))
	defer srv.Close()
	lib, err := NewLibrary([]config.Proxy{{Name: "sub", URL: srv.URL + "/s", Refresh: 6 * time.Hour}}, t.TempDir(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lib.now = func() time.Time { return now }
	nodes := func() ([]*Node, error) { return lib.Nodes(context.Background(), "sub") }
	for i, delay := range []time.Duration{30, 60, 120, 240, 300, 300} {
		if _, err := nodes(); err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("cold start: %v", err)
		}
		info := lib.Info("sub")
		now = now.Add(delay * time.Second)
		if info.FetchedAt != nil || info.RetryAt == nil || !info.RetryAt.Equal(now) {
			t.Fatalf("wrong backoff at step %d: %+v", i, info)
		}
		now = now.Add(-time.Second)
		if _, err := nodes(); err == nil || !strings.Contains(err.Error(), "503") || hits.Load() != int32(i+1) {
			t.Fatalf("lost failure or downloaded during backoff: hits=%d err=%v", hits.Load(), err)
		}
		now = now.Add(time.Second)
	}
	online.Store(true)
	if got, err := nodes(); err != nil || len(got) != 1 || hits.Load() != 7 {
		t.Fatalf("no recovery: hits=%d err=%v", hits.Load(), err)
	}
	success := now
	if info := lib.Info("sub"); info.Error != "" || info.RetryAt != nil || info.FetchedAt == nil || !info.FetchedAt.Equal(success) {
		t.Fatalf("success not recorded: %+v", info)
	}
	online.Store(false)
	now = now.Add(5 * time.Hour)
	if _, err := nodes(); err != nil || hits.Load() != 7 {
		t.Fatal("healthy subscription did not respect refresh interval")
	}
	now = now.Add(time.Hour)
	if got, err := nodes(); err != nil || len(got) != 1 || hits.Load() != 8 {
		t.Fatal("lost cached nodes on failure")
	}
	info := lib.Info("sub")
	if info.RetryAt == nil || !info.RetryAt.Equal(now.Add(30*time.Second)) || !info.FetchedAt.Equal(success) {
		t.Fatal("previous success time or reset backoff lost")
	}
}

func TestSameNameUpdatedNode(t *testing.T) {
	first := startFakeSOCKS(t, modeHealthy, "", "")
	second := startFakeSOCKS(t, modeHealthy, "", "")
	srv, _ := subscriptionServer(t, "socks5://"+first+"#same")
	e, _ := newTestEgress(t, "  - {name: sub, url: '"+srv.URL+"/sub'}", "{proxy: sub}", "")
	if got, err := e.Ensure(ctx(t)); err != nil || got != first {
		t.Fatalf("initial address %q: %v", got, err)
	}
	entry := e.lib.entries["sub"]
	replacement, err := ParseLink("socks5://" + second + "#same")
	if err != nil {
		t.Fatal(err)
	}
	entry.nodes = []*Node{replacement}
	if got, err := e.Ensure(ctx(t)); err != nil || got != second {
		t.Fatalf("refreshed address %q: %v", got, err)
	}
}

func TestValidate(t *testing.T) {
	bad := []struct{ proxies, sel, want string }{
		{"  - {name: x, url: 'vless://bad@vless.example.com:443'}", "{proxy: x}", "uuid"},
		{"  - {name: x, url: '" + healthyLink + "'}", "{proxy: x, node: other}", "does not match"},
		{"  - {name: x, url: 'vless://" + testUUID + "@vless.example.com:443?security=tls&type=xhttp'}", "{proxy: x}", "egress.xray"},
	}
	for _, tc := range bad {
		raw := "proxies:\n" + tc.proxies + "\nsims: [{transport: {type: pcsc}, egress: " + tc.sel + "}]\n"
		cfg, err := config.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err=%v", tc.proxies, err)
		}
	}
}

// TestRealSingBoxUDPRelay runs the real sing-box (when installed) with a
// generated config whose outbound is an authenticated SOCKS5 server (the
// local fake), and checks UDP DNS/STUN probes make it through end to end.
func TestRealSingBoxUDPRelay(t *testing.T) {
	bin := os.Getenv("VOWIFID_SINGBOX")
	if bin == "" {
		bin = "sing-box"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		t.Skip("sing-box not installed; skipping integration test")
	}
	upstream := startFakeSOCKS(t, modeHealthy, "user", "pass")
	e, _ := newTestEgress(t, "  - {name: vps, url: 'socks5://user:pass@"+upstream+"'}", "{proxy: vps}", "")
	e.set.SingBox = path
	addr, err := e.Ensure(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	st := e.Status()
	if st.Mode != "sing-box" || st.State != StateUp || addr == upstream {
		t.Fatalf("status=%+v", st)
	}
	for _, p := range st.LastCheck.Probes {
		if !p.OK {
			t.Fatalf("probe through real sing-box failed: %+v", p)
		}
	}
	e.Close()
	if listening(addr) {
		t.Fatal("sing-box survived Close")
	}
}
