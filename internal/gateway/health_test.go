package gateway

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/apdu"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

const readyStatus = `{"type":"status","phase":"ready","registered":true,"messaging_ready":true,"ike_sa_up":true,"last_register_at":"2026-01-02T03:00:00Z","last_path_ok_at":"2026-01-02T03:00:00Z"}`

func TestHealthAlertsOncePerEpisodeWithRecoveryNotice(t *testing.T) {
	var mu sync.Mutex
	var got []notify.Event
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var e notify.Event
		_ = json.NewDecoder(r.Body).Decode(&e)
		mu.Lock()
		got = append(got, e)
		mu.Unlock()
	}))
	defer hook.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n, err := notify.New(config.Notify{Webhook: &config.Webhook{URL: hook.URL}}, st.DB(), log, notify.Options{Poll: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	engine := &fakeEngine{}
	s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Notify: n, Log: log,
		Factory:        func(h mobilecore.Host) Engine { engine.host = h; return engine },
		OpenTransport:  func(config.Transport) (apdu.Transport, error) { return nopTransport{resp: []byte{0x90, 0x00}}, nil },
		Recovery:       config.Recovery{Disabled: true},
		SuperviseEvery: time.Hour, // evaluateHealth is driven by hand
		Health:         config.Health{AlertAfter: 10 * time.Minute, SelfCheckInterval: time.Minute},
	})
	defer s.Close()
	view := func() map[string]any {
		var status map[string]any
		_ = json.Unmarshal(s.Status(), &status)
		h, _ := status["health"].(map[string]any)
		return h
	}
	t0 := time.Unix(1_800_000_000, 0)
	s.evaluateHealth(t0)
	if v := view(); v["state"] != healthStopped {
		t.Fatalf("not started: %+v", v)
	}
	if err := s.Start(); err != nil { // phase "sim": registering
		t.Fatal(err)
	}
	s.evaluateHealth(t0)
	if v := view(); v["state"] != healthUnhealthy || !strings.Contains(v["reason"].(string), "phase sim") {
		t.Fatalf("starting: %+v", v)
	}
	s.evaluateHealth(t0.Add(9 * time.Minute))
	for _, d := range []time.Duration{10, 11, 30} {
		s.evaluateHealth(t0.Add(d * time.Minute))
	}
	if v := view(); v["alert"].(map[string]any)["sent"] != true {
		t.Fatalf("no alert recorded: %+v", v)
	}
	engine.mu.Lock()
	engine.status = readyStatus
	engine.mu.Unlock()
	s.evaluateHealth(t0.Add(31 * time.Minute))
	s.evaluateHealth(t0.Add(31*time.Minute + 30*time.Second)) // within the 1m self-check interval
	v := view()
	if v["state"] != healthHealthy || v["ims_registered"] != true || v["ike_sa_up"] != true || v["pcscf_reachable"] != true || v["last_register_at"] != "2026-01-02T03:00:00Z" {
		t.Fatalf("ready: %+v", v)
	}
	// The self-check ran once (interval 1m) with the current generation.
	deadline := time.Now().Add(5 * time.Second)
	for {
		engine.mu.Lock()
		cmds := append([]string(nil), engine.commands...)
		engine.mu.Unlock()
		if len(cmds) == 1 && strings.Contains(cmds[0], `"reason":"self_check"`) && strings.Contains(cmds[0], `"generation":`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("self-check commands %v", cmds)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Stopped by the user: no alert however long.
	_ = s.Stop()
	s.evaluateHealth(t0.Add(40 * time.Minute))
	s.evaluateHealth(t0.Add(90 * time.Minute))
	if v := view(); v["state"] != healthStopped {
		t.Fatalf("stopped: %+v", v)
	}
	waitDeliveries := func(want int) []notify.Event {
		deadline := time.Now().Add(5 * time.Second)
		for {
			mu.Lock()
			c := append([]notify.Event(nil), got...)
			mu.Unlock()
			if len(c) >= want || time.Now().After(deadline) {
				time.Sleep(30 * time.Millisecond)
				mu.Lock()
				defer mu.Unlock()
				return append([]notify.Event(nil), got...)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	events := waitDeliveries(2)
	if len(events) != 2 || events[0].State != "down" || events[1].State != "up" || events[0].Type != "health" || !strings.Contains(events[0].Detail, "phase sim") {
		t.Fatalf("health notifications %+v", events)
	}
}

func TestClassifyHealth(t *testing.T) {
	ready := coreHealth{Phase: "ready", Registered: true, MessagingReady: true}
	cases := []struct {
		c        coreHealth
		running  bool
		blocked  bool
		recState string
		ok       bool
		reason   string
	}{
		{ready, true, false, "", true, ""},
		{coreHealth{Phase: "ready", Registered: true, CheckingConnection: true}, true, false, "", true, ""},
		{coreHealth{Phase: "ready", Registered: true}, true, false, "", false, "transport not ready"},
		{coreHealth{Phase: "ready"}, true, false, "", false, "not registered"},
		{coreHealth{Phase: "ike", IKEStage: "ike_auth", Error: "timeout"}, true, false, "", false, "phase ike (ike_auth): timeout"},
		{ready, false, true, "", false, "egress"},
		{coreHealth{Phase: "failed"}, false, false, recoveryWaitingDevice, false, "reader / modem"},
	}
	for i, tc := range cases {
		ok, reason := classifyHealth(tc.c, tc.running, tc.blocked, tc.recState, "")
		if ok != tc.ok || !strings.Contains(reason, tc.reason) {
			t.Errorf("case %d: %v %q", i, ok, reason)
		}
	}
}

func TestHealthTracksLastActivity(t *testing.T) {
	s, engine, st := newTestSession(t, config.SIM{ID: "sim1", Transport: config.Transport{Type: "at", Device: "/dev/null"}})
	if err := engine.host.StoreSMS(`{"type":"sms","message_id":"m1","sender":"+15550100001","content":"hi","at":"2026-01-02T03:04:05Z"}`); err != nil {
		t.Fatal(err)
	}
	engine.host.OnEvent(`{"type":"status","phase":"ready","call":{"state":"incoming","direction":"incoming","peer":"+15550100002","call_id":"c1"}}`)
	h := s.healthView()
	if h["last_sms_in_at"] == "" || h["last_call_at"] == "" || h["last_sms_out_at"] != "" {
		t.Fatalf("activity %+v", h)
	}
	// After a restart the times come from the database.
	s2 := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Recovery: config.Recovery{Disabled: true},
		Factory: func(h mobilecore.Host) Engine { return &fakeEngine{} }})
	defer s2.Close()
	if v := s2.healthView(); v["last_sms_in_at"] != "2026-01-02T03:04:05Z" {
		t.Fatalf("seeded %+v", v)
	}
}
