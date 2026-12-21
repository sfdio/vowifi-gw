package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/apdu"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/store"
)

type fakeEngine struct {
	mu       sync.Mutex
	host     mobilecore.Host
	started  []string
	commands []string
	status   string
	reply    string
	err      error
}

func (f *fakeEngine) Start(cfg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, cfg)
	f.status = `{"type":"status","phase":"sim"}`
	return nil
}
func (f *fakeEngine) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = `{"type":"status","phase":"stopped"}`
	return nil
}
func (f *fakeEngine) Status() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status == "" {
		return `{"type":"status","phase":"idle"}`
	}
	return f.status
}
func (f *fakeEngine) Command(req string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, req)
	return f.reply, f.err
}
func (f *fakeEngine) WriteCallPCM(int64, []byte) error {
	return nil
}
func (f *fakeEngine) ReadCallPCM(int64) ([]byte, error) {
	return nil, nil
}

type nopTransport struct{ resp []byte }

func (n nopTransport) Transmit(context.Context, []byte) ([]byte, error) { return n.resp, nil }
func (nopTransport) Close() error                                       { return nil }

func newTestSession(t *testing.T, cfg config.SIM) (*Session, *fakeEngine, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	engine := &fakeEngine{}
	s := NewSession(cfg, Deps{
		Store: st,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Factory: func(h mobilecore.Host) Engine {
			engine.host = h
			return engine
		},
		OpenTransport: func(config.Transport) (apdu.Transport, error) { return nopTransport{resp: []byte{0x90, 0x00}}, nil },
	})
	t.Cleanup(func() { _ = s.Close(); _ = st.Close() })
	return s, engine, st
}

func TestStartConfigAndGeneration(t *testing.T) {
	s, engine, _ := newTestSession(t, config.SIM{ID: "sim1", Proxy: "198.51.100.7:1080", EPDG: "epdg.example.test", EPDGPort: 4500, IMEI: "35000000000000", CarrierOverrides: "profiles: []", Card: map[string]string{"smsc": "+15550100999"}})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err == nil {
		t.Fatal("double start accepted")
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(engine.started[0]), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["generation"].(float64) != 2 || cfg["proxy"] != "198.51.100.7:1080" || cfg["epdg_port"].(float64) != 4500 || cfg["smsc"] != "+15550100999" || cfg["carrier_overrides_yaml"] != "profiles: []" {
		t.Fatalf("start config=%v", cfg)
	}
	// The host bridge serves exactly that generation.
	if _, err := engine.host.ExchangeAPDUs(`{"commands":["00A40004023F00"],"generation":1}`); !errors.Is(err, apdu.ErrStaleGeneration) {
		t.Fatalf("stale generation accepted: %v", err)
	}
	if out, err := engine.host.ExchangeAPDUs(`{"commands":["00A40004023F00"],"generation":2}`); err != nil || !strings.Contains(out, "9000") {
		t.Fatalf("out=%s err=%v", out, err)
	}
	_ = s.Stop()
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(engine.started[1], `"generation":3`) {
		t.Fatalf("restart did not bump generation: %s", engine.started[1])
	}
}

func TestStoreSMSIdempotent(t *testing.T) {
	s, engine, st := newTestSession(t, config.SIM{ID: "sim1"})
	event := `{"type":"sms","message_id":"m-1","sender":"+15550100001","content":"code 123456","at":"2026-01-02T03:04:05Z","generation":2}`
	for i := 0; i < 3; i++ {
		if err := engine.host.StoreSMS(event); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := st.ListSMS(context.Background(), "sim1", 0)
	if len(list) != 1 || list[0].Direction != "in" {
		t.Fatalf("list=%+v", list)
	}
	if err := engine.host.StoreSMS(`{"type":"sms","sender":"x"}`); err == nil {
		t.Fatal("SMS without message_id must be refused so the core withholds RP-ACK")
	}
	_ = s
}

func TestCallLogFromEvents(t *testing.T) {
	_, engine, st := newTestSession(t, config.SIM{ID: "sim1"})
	for _, state := range []string{"incoming", "incoming", "connecting", "active", "ended"} {
		started := ""
		if state == "active" || state == "ended" {
			started = "2026-01-02T03:04:10Z"
		}
		engine.host.OnEvent(`{"type":"status","phase":"ready","call":{"state":"` + state + `","direction":"incoming","peer":"+15550100002","call_id":"c-1","started_at":"` + started + `"}}`)
	}
	engine.host.OnEvent(`{"type":"sms"}`)
	engine.host.OnEvent(`not json`)
	deadline := time.Now().Add(2 * time.Second)
	for {
		calls, _ := st.ListCalls(context.Background(), "sim1", 0)
		if len(calls) == 1 && calls[0].State == "ended" {
			if calls[0].AnsweredAt != "2026-01-02T03:04:10Z" || calls[0].EndedAt == "" {
				t.Fatalf("call=%+v", calls[0])
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("calls=%+v", calls)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCloseWaitsForInitialSMSSweep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	started, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	var once sync.Once
	s := NewSession(config.SIM{ID: "sim1"}, Deps{
		Store:          st,
		SuperviseEvery: time.Hour,
		Recovery:       config.Recovery{Disabled: true},
		Factory:        func(h mobilecore.Host) Engine { return &fakeEngine{host: h} },
		Clock: func() time.Time {
			once.Do(func() {
				close(started)
				<-resume
			})
			return time.Now()
		},
	})
	defer s.Close()
	defer release()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("initial SMS sweep did not start")
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	<-s.done
	select {
	case <-closed:
		t.Fatal("Close returned while the startup sweep could still touch SQLite")
	case <-time.After(20 * time.Millisecond):
	}
	release()
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
}

func TestCloseDrainsCallsBeforeDatabaseRestart(t *testing.T) {
	s, _, st := newTestSession(t, config.SIM{ID: "sim1"})
	// Hold the only connection to force both queued and overflow writes.
	conn, err := st.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	count := cap(s.calls) + 3
	for i := range count {
		s.observeCall(&callStatusView{CallID: "call-" + strconv.Itoa(i), State: "ended"})
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not start")
	}
	s.observeCall(&callStatusView{CallID: "too-late", State: "ended"})
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("call writes did not drain")
	}
	rows, err := st.ListCalls(context.Background(), "sim1", 0)
	if err != nil || len(rows) != count {
		t.Fatalf("logged %d of %d accepted calls: %v", len(rows), count, err)
	}
}

func TestSendSMSAndCallActions(t *testing.T) {
	s, engine, st := newTestSession(t, config.SIM{ID: "sim1"})
	engine.reply = `{"message_id":"out-1","parts":1,"state":"accepted"}`
	if _, err := s.SendSMS(context.Background(), "+15550100003", "hi"); err != nil {
		t.Fatal(err)
	}
	list, _ := st.ListSMS(context.Background(), "sim1", 0)
	if len(list) != 1 || list[0].Direction != "out" || list[0].State != "accepted" {
		t.Fatalf("outbox=%+v", list)
	}
	engine.reply = `{"type":"status","phase":"ready"}`
	if _, err := s.CallAction("dial", "+15550100004", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CallAction("format-disk", "", ""); err == nil {
		t.Fatal("unknown action accepted")
	}
	if !strings.Contains(engine.commands[1], `"action":"dial"`) || !strings.Contains(engine.commands[1], "+15550100004") {
		t.Fatalf("commands=%v", engine.commands)
	}
	release, ok := s.AcquireAudio()
	if !ok {
		t.Fatal("audio not acquired")
	}
	if _, again := s.AcquireAudio(); again {
		t.Fatal("second audio client admitted")
	}
	release()
	if _, ok := s.AcquireAudio(); !ok {
		t.Fatal("audio not released")
	}
}

// TestRealEngineReportsReaderFailure wires the actual core engine to the
// host and checks that a reader that cannot be opened ends in phase failed
// (no SIM/ePDG is available in CI).
func TestRealEngineReportsReaderFailure(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewSession(config.SIM{ID: "sim1"}, Deps{
		Store:         st,
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		OpenTransport: func(config.Transport) (apdu.Transport, error) { return nil, errors.New("no reader in test") },
	})
	defer s.Close()
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		var status struct {
			Phase string `json:"phase"`
			Error string `json:"error"`
		}
		_ = json.Unmarshal(s.Status(), &status)
		if status.Phase == "failed" {
			if !strings.Contains(status.Error, "reader") {
				t.Fatalf("error=%q", status.Error)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("phase=%q", status.Phase)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRestartAfterTerminalFailure(t *testing.T) {
	s, engine, _ := newTestSession(t, config.SIM{ID: "sim1"})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	engine.mu.Lock()
	engine.status = `{"type":"status","phase":"ready"}`
	engine.mu.Unlock()
	if err := s.Start(); err == nil {
		t.Fatal("restart allowed while the engine runs")
	}
	engine.mu.Lock()
	engine.status = `{"type":"status","phase":"failed","terminal":true}`
	engine.mu.Unlock()
	if err := s.Start(); err != nil {
		t.Fatalf("restart after terminal failure: %v", err)
	}
	if len(engine.started) != 2 {
		t.Fatalf("starts=%d", len(engine.started))
	}
}
