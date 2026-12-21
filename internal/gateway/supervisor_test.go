package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/apdu"
	"github.com/sfdio/vowifi-gw/internal/config"
)

// cardEngine behaves like the core at startup: it reads the card through the
// host and ends in a terminal failure when the reader fails, or reaches
// ready. failKind forces a terminal failure with that error_kind instead.
type cardEngine struct {
	host     mobilecore.Host
	mu       sync.Mutex
	status   map[string]any
	starts   atomic.Int32
	failKind string
	startErr error
}

func (e *cardEngine) set(status map[string]any) {
	e.mu.Lock()
	e.status = status
	e.mu.Unlock()
	raw, _ := json.Marshal(status)
	e.host.OnEvent(string(raw))
}

func (e *cardEngine) Start(cfg string) error {
	if e.startErr != nil {
		return e.startErr
	}
	e.starts.Add(1)
	var parsed struct {
		Generation int64 `json:"generation"`
	}
	_ = json.Unmarshal([]byte(cfg), &parsed)
	e.mu.Lock()
	e.status = map[string]any{"type": "status", "phase": "sim"}
	kind := e.failKind
	e.mu.Unlock()
	go func() {
		if kind != "" {
			e.set(map[string]any{"type": "status", "phase": "failed", "terminal": true, "error": "forced " + kind, "error_kind": kind})
			return
		}
		request, _ := json.Marshal(map[string]any{"commands": []string{"00A40004022F00"}, "generation": parsed.Generation})
		if _, err := e.host.ExchangeAPDUs(string(request)); err != nil {
			e.set(map[string]any{"type": "status", "phase": "failed", "terminal": true, "error": "read SIM: " + err.Error()})
			return
		}
		e.set(map[string]any{"type": "status", "phase": "ready"})
	}()
	return nil
}
func (e *cardEngine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status = map[string]any{"type": "status", "phase": "stopped"}
	return nil
}
func (e *cardEngine) Status() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.status == nil {
		return `{"type":"status","phase":"idle"}`
	}
	raw, _ := json.Marshal(e.status)
	return string(raw)
}
func (e *cardEngine) Command(string) (string, error) { return "{}", nil }
func (e *cardEngine) WriteCallPCM(int64, []byte) error {
	return nil
}
func (e *cardEngine) ReadCallPCM(int64) ([]byte, error) {
	return nil, nil
}

// flakyReader fails to open while unplugged or for the first n opens.
type flakyReader struct {
	failOpens atomic.Int32
	unplugged atomic.Bool
	opens     atomic.Int32
}

func (r *flakyReader) open(config.Transport) (apdu.Transport, error) {
	r.opens.Add(1)
	if r.unplugged.Load() {
		return nil, errors.New("no such device")
	}
	if r.failOpens.Add(-1) >= 0 {
		return nil, errors.New("reader init failed")
	}
	return nopTransport{resp: []byte{0x90, 0x00}}, nil
}

func (r *flakyReader) check(config.Transport) error {
	if r.unplugged.Load() {
		return errors.New("device absent")
	}
	return nil
}

func newSupervisedSession(t *testing.T, engine *cardEngine, reader *flakyReader, rec config.Recovery) *Session {
	t.Helper()
	if rec.InitialBackoff == 0 {
		rec.InitialBackoff, rec.MaxBackoff, rec.StableAfter = 10*time.Millisecond, 40*time.Millisecond, 50*time.Millisecond
	}
	s := NewSession(config.SIM{ID: "sim1", Transport: config.Transport{Type: "pcsc"}}, Deps{
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Factory:        func(h mobilecore.Host) Engine { engine.host = h; return engine },
		OpenTransport:  reader.open,
		DeviceCheck:    reader.check,
		Recovery:       rec,
		SuperviseEvery: 5 * time.Millisecond,
	})
	t.Cleanup(func() { _ = s.Close() })
	return s
}

type recoveryView struct {
	Phase    string `json:"phase"`
	Running  bool   `json:"running"`
	Recovery struct {
		State     string `json:"state"`
		Restarts  int    `json:"restarts"`
		Failures  int    `json:"consecutive_failures"`
		NextRetry string `json:"next_retry_at"`
		LastError string `json:"last_error"`
	} `json:"recovery"`
}

func view(t *testing.T, s *Session) recoveryView {
	t.Helper()
	var v recoveryView
	if err := json.Unmarshal(s.Status(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func TestSupervisorRestartsAfterReaderFailures(t *testing.T) {
	reader := &flakyReader{}
	reader.failOpens.Store(3)
	engine := &cardEngine{}
	s := newSupervisedSession(t, engine, reader, config.Recovery{})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "ready after 3 failed reader opens", func() bool { return view(t, s).Phase == "ready" })
	v := view(t, s)
	if v.Recovery.Restarts != 3 || engine.starts.Load() != 4 || !v.Running {
		t.Fatalf("restarts=%d starts=%d view=%+v", v.Recovery.Restarts, engine.starts.Load(), v)
	}
	if v.Recovery.Failures != 3 || !strings.Contains(v.Recovery.LastError, "reader init failed") {
		t.Fatalf("recovery %+v", v.Recovery)
	}
	// Stable in ready for stable_after: the backoff resets.
	eventually(t, "backoff reset after stable period", func() bool { return view(t, s).Recovery.Failures == 0 })
}

func TestSupervisorWaitsForUnpluggedDevice(t *testing.T) {
	reader := &flakyReader{}
	engine := &cardEngine{}
	s := newSupervisedSession(t, engine, reader, config.Recovery{})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "ready", func() bool { return view(t, s).Phase == "ready" })
	// Unplug: the next card access fails, the engine ends terminally.
	reader.unplugged.Store(true)
	_ = s.bridge.Close()
	engine.mu.Lock()
	engine.failKind = ""
	engine.mu.Unlock()
	engine.set(map[string]any{"type": "status", "phase": "failed", "terminal": true, "error": "APDU: device gone"})
	eventually(t, "waiting for the device", func() bool { return view(t, s).Recovery.State == recoveryWaitingDevice })
	startsWhileAbsent := engine.starts.Load()
	time.Sleep(60 * time.Millisecond)
	if engine.starts.Load() != startsWhileAbsent {
		t.Fatal("engine restarted while the device was absent")
	}
	// Re-plug: recovery restarts at once and the run reaches ready again.
	reader.unplugged.Store(false)
	eventually(t, "ready after replug", func() bool { v := view(t, s); return v.Phase == "ready" && v.Recovery.State == "" })
	if engine.starts.Load() != startsWhileAbsent+1 {
		t.Fatalf("starts %d -> %d", startsWhileAbsent, engine.starts.Load())
	}
}

func TestSupervisorDoesNotRetryConfigErrors(t *testing.T) {
	reader := &flakyReader{}
	engine := &cardEngine{failKind: "config"}
	s := newSupervisedSession(t, engine, reader, config.Recovery{})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "config_error", func() bool { return view(t, s).Recovery.State == recoveryConfigError })
	time.Sleep(60 * time.Millisecond)
	if engine.starts.Load() != 1 {
		t.Fatalf("config error retried: %d starts", engine.starts.Load())
	}
	// A synchronous Start validation error is also a config error.
	engine2 := &cardEngine{startErr: errors.New("proxy must be a SOCKS5 host:port")}
	s2 := newSupervisedSession(t, engine2, &flakyReader{}, config.Recovery{})
	if err := s2.Start(); err == nil {
		t.Fatal("start error swallowed")
	}
	eventually(t, "config_error on start", func() bool { return view(t, s2).Recovery.State == recoveryConfigError })
	// A manual start clears the hold (and fails the same way here).
	engine.mu.Lock()
	engine.failKind = ""
	engine.mu.Unlock()
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "ready after manual start", func() bool { return view(t, s).Phase == "ready" })
}

func TestSupervisorGivesUpAndReportsNextRetry(t *testing.T) {
	reader := &flakyReader{}
	reader.failOpens.Store(1 << 30)
	engine := &cardEngine{}
	s := newSupervisedSession(t, engine, reader, config.Recovery{InitialBackoff: 30 * time.Millisecond, MaxBackoff: 30 * time.Millisecond, StableAfter: time.Hour, GiveUpAfter: 150 * time.Millisecond})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "waiting with next retry", func() bool { v := view(t, s); return v.Recovery.State == recoveryWaiting && v.Recovery.NextRetry != "" })
	eventually(t, "gave up", func() bool { return view(t, s).Recovery.State == recoveryGaveUp })
	starts := engine.starts.Load()
	time.Sleep(80 * time.Millisecond)
	if engine.starts.Load() != starts || starts < 2 {
		t.Fatalf("starts=%d after give-up (was %d)", engine.starts.Load(), starts)
	}
}

func TestSupervisorLeavesStoppedAndEgressBlockedSessionsAlone(t *testing.T) {
	reader := &flakyReader{}
	engine := &cardEngine{failKind: "x"}
	s := newSupervisedSession(t, engine, reader, config.Recovery{})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	starts := engine.starts.Load()
	time.Sleep(60 * time.Millisecond)
	if engine.starts.Load() != starts {
		t.Fatal("a session the user stopped was restarted")
	}
	// Egress fail-closed: a blocked SIM is never started by the supervisor.
	fe := &fakeEgress{changed: make(chan struct{}, 1)} // unhealthy
	engine2 := &cardEngine{}
	blocked := NewSession(config.SIM{ID: "sim2", Transport: config.Transport{Type: "pcsc"}}, Deps{
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Factory: func(h mobilecore.Host) Engine { engine2.host = h; return engine2 }, OpenTransport: reader.open, DeviceCheck: reader.check,
		Egress: func(config.SIM) Egress { return fe }, SuperviseEvery: 5 * time.Millisecond,
		Recovery: config.Recovery{InitialBackoff: 10 * time.Millisecond, MaxBackoff: 10 * time.Millisecond},
	})
	defer blocked.Close()
	if err := blocked.Start(); err == nil {
		t.Fatal("started with an unhealthy egress")
	}
	time.Sleep(80 * time.Millisecond)
	if engine2.starts.Load() != 0 {
		t.Fatal("supervisor started a SIM held stopped by its egress")
	}
}

func TestRecoveryBackoff(t *testing.T) {
	s := &Session{recovery: config.Recovery{InitialBackoff: 5 * time.Second, MaxBackoff: 10 * time.Minute}}
	within := func(d, want time.Duration) bool { return d >= want*8/10 && d <= want*12/10 }
	if d := s.recoveryBackoff(1, ""); !within(d, 5*time.Second) {
		t.Fatalf("first %v", d)
	}
	if d := s.recoveryBackoff(4, ""); !within(d, 40*time.Second) {
		t.Fatalf("fourth %v", d)
	}
	if d := s.recoveryBackoff(30, ""); d > 10*time.Minute || d < 8*time.Minute {
		t.Fatalf("capped %v", d)
	}
	if d := s.recoveryBackoff(1, "auth"); d < 48*time.Second {
		t.Fatalf("auth failures must back off at least ~1m, got %v", d)
	}
}

func TestDeviceAvailableFollowsByIDSymlink(t *testing.T) {
	dir := t.TempDir()
	tty := dir + "/ttyUSB2"
	link := dir + "/usb-Quectel_EC25-if02-port0"
	if err := os.Symlink(tty, link); err != nil {
		t.Fatal(err)
	}
	at := config.Transport{Type: "at", Device: link}
	if DeviceAvailable(at, nil) == nil {
		t.Fatal("dangling by-id symlink reported present")
	}
	if err := os.WriteFile(tty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DeviceAvailable(at, nil); err != nil {
		t.Fatalf("re-appeared device not detected: %v", err)
	}
	reader := &flakyReader{}
	reader.unplugged.Store(true)
	if DeviceAvailable(config.Transport{Type: "pcsc"}, reader.open) == nil {
		t.Fatal("absent PC/SC reader reported present")
	}
	reader.unplugged.Store(false)
	if err := DeviceAvailable(config.Transport{Type: "pcsc"}, reader.open); err != nil {
		t.Fatal(err)
	}
}
