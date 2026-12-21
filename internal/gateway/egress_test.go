package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/apdu"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/egress"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// fakeEgress is a scripted egress controller.
type fakeEgress struct {
	mu       sync.Mutex
	healthy  bool
	addr     string
	ensures  int
	released int
	closed   bool
	changed  chan struct{}
}

func (f *fakeEgress) Ensure(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensures++
	if !f.healthy {
		return "", errors.New("no healthy node")
	}
	return f.addr, nil
}
func (f *fakeEgress) Check(context.Context) egress.CheckResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.healthy {
		return egress.CheckResult{OK: true, LatencyMS: 5}
	}
	return egress.CheckResult{Error: "UDP through proxy failed"}
}
func (f *fakeEgress) Status() egress.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	state := egress.StateDown
	if f.healthy {
		state = egress.StateUp
	}
	return egress.Status{Proxy: "hk", Node: "node-1", State: state, SOCKSAddr: f.addr, LocalPort: 40001}
}
func (f *fakeEgress) Changed() <-chan struct{} { return f.changed }
func (f *fakeEgress) Interval() time.Duration  { return time.Hour }
func (f *fakeEgress) FailThreshold() int       { return 2 }
func (f *fakeEgress) Release() {
	f.mu.Lock()
	f.released++
	f.mu.Unlock()
}
func (f *fakeEgress) Close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}
func (f *fakeEgress) set(healthy bool) {
	f.mu.Lock()
	f.healthy = healthy
	f.mu.Unlock()
}

func newEgressSession(t *testing.T, eg *fakeEgress) (*Session, *fakeEngine) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	engine := &fakeEngine{}
	s := NewSession(config.SIM{ID: "sim1", Egress: &config.SIMEgress{Proxy: "hk", Node: "auto"}}, Deps{
		Store:         st,
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		Factory:       func(h mobilecore.Host) Engine { engine.host = h; return engine },
		OpenTransport: func(config.Transport) (apdu.Transport, error) { return nopTransport{resp: []byte{0x90, 0x00}}, nil },
		Egress:        func(config.SIM) Egress { return eg },
	})
	t.Cleanup(func() { _ = s.Close(); _ = st.Close() })
	return s, engine
}

func (f *fakeEngine) startCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.started)
}

func statusOf(t *testing.T, s *Session) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(s.Status(), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEgressFailClosedAtStart(t *testing.T) {
	eg := &fakeEgress{addr: "127.0.0.1:40001", changed: make(chan struct{}, 1)}
	s, engine := newEgressSession(t, eg)
	err := s.Start()
	if err == nil || !strings.Contains(err.Error(), "fail closed") {
		t.Fatalf("start with dead egress: %v", err)
	}
	if engine.startCount() != 0 {
		t.Fatal("engine started without a healthy egress")
	}
	st := statusOf(t, s)
	if st["egress_blocked"] != true || st["running"] != false || st["egress"].(map[string]any)["state"] != egress.StateDown {
		t.Fatalf("status=%v", st)
	}
	// Egress recovers: the held SIM starts, through the egress address only.
	eg.set(true)
	s.reconcileEgress(false)
	if engine.startCount() != 1 {
		t.Fatal("SIM not started after egress recovered")
	}
	var cfg map[string]any
	_ = json.Unmarshal([]byte(engine.started[0]), &cfg)
	if cfg["proxy"] != "127.0.0.1:40001" {
		t.Fatalf("engine proxy=%v", cfg["proxy"])
	}
	if st := statusOf(t, s); st["egress_blocked"] != false || st["running"] != true {
		t.Fatalf("status=%v", st)
	}
}

func TestEgressFailureStopsRunningSIM(t *testing.T) {
	eg := &fakeEgress{healthy: true, addr: "127.0.0.1:40001", changed: make(chan struct{}, 1)}
	s, engine := newEgressSession(t, eg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	eg.set(false)
	// One failed periodic check is tolerated (threshold 2) ...
	s.reconcileEgress(false)
	if st := statusOf(t, s); st["running"] != true {
		t.Fatal("stopped on first failed periodic check")
	}
	// ... the second stops the engine and holds it.
	s.reconcileEgress(false)
	st := statusOf(t, s)
	if st["running"] != false || st["egress_blocked"] != true {
		t.Fatalf("status=%v", st)
	}
	if engine.startCount() != 1 {
		t.Fatal("engine restarted while egress unhealthy")
	}
	// Recovery restarts it.
	eg.set(true)
	s.reconcileEgress(false)
	if engine.startCount() != 2 || statusOf(t, s)["running"] != true {
		t.Fatal("not restarted after recovery")
	}
}

func TestEgressCoreCrashStopsImmediately(t *testing.T) {
	eg := &fakeEgress{healthy: true, addr: "127.0.0.1:40001", changed: make(chan struct{}, 1)}
	s, _ := newEgressSession(t, eg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	eg.set(false)
	eg.changed <- struct{}{} // what Egress does when sing-box exits
	deadline := time.Now().Add(3 * time.Second)
	for statusOf(t, s)["running"] != false {
		if time.Now().After(deadline) {
			t.Fatal("SIM kept running after the proxy core died")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEgressStopAndClose(t *testing.T) {
	eg := &fakeEgress{healthy: true, addr: "127.0.0.1:40001", changed: make(chan struct{}, 1)}
	s, engine := newEgressSession(t, eg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	_ = s.Stop()
	eg.set(false)
	s.reconcileEgress(true) // a stopped SIM is left alone
	if engine.startCount() != 1 || eg.released != 1 {
		t.Fatalf("starts=%d released=%d", engine.startCount(), eg.released)
	}
	out, err := s.TestEgress(context.Background())
	if err != nil || !strings.Contains(string(out), `"local_port":40001`) {
		t.Fatalf("test egress: %s %v", out, err)
	}
	_ = s.Close()
	if !eg.closed {
		t.Fatal("egress not closed with the session")
	}
}

func TestTestEgressWithoutEgress(t *testing.T) {
	s, _, _ := newTestSession(t, config.SIM{ID: "sim1"})
	if _, err := s.TestEgress(context.Background()); err == nil {
		t.Fatal("no egress configured but test succeeded")
	}
}

func TestLiveProbeDoesNotReplaceRoute(t *testing.T) {
	eg := &fakeEgress{healthy: true, addr: "127.0.0.1:40001", changed: make(chan struct{}, 1)}
	s, engine := newEgressSession(t, eg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	for _, healthy := range []bool{false, false, true} {
		eg.set(healthy)
		raw, err := s.TestEgress(context.Background())
		var st egress.Status
		if err != nil || json.Unmarshal(raw, &st) != nil || st.LastCheck == nil || st.LastCheck.OK != healthy {
			t.Fatalf("probe: %s, %v", raw, err)
		}
	}
	eg.mu.Lock()
	defer eg.mu.Unlock()
	if eg.ensures != 1 || eg.released != 0 || engine.startCount() != 1 {
		t.Fatalf("manual check changed route: ensures=%d released=%d", eg.ensures, eg.released)
	}
}
