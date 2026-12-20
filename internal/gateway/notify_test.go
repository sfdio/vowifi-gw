package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// TestNotificationsGoThroughOutboxOnce: a retransmitted SMS, a multipart SMS
// and an incoming call each notify exactly once.
func TestNotificationsGoThroughOutboxOnce(t *testing.T) {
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
	s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Notify: n, Log: log, Factory: func(h mobilecore.Host) Engine { engine.host = h; return engine }})
	defer s.Close()

	single := `{"type":"sms","message_id":"m1","sender":"+15550100001","content":"hi","at":"2026-01-02T03:04:05Z"}`
	for i := 0; i < 2; i++ {
		if err := engine.host.StoreSMS(single); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []string{partEvent("p2", 8, 5, 2, 2, "world"), partEvent("p1", 8, 5, 2, 1, "hello "), partEvent("p2", 8, 5, 2, 2, "world")} {
		if err := engine.host.StoreSMS(e); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		engine.host.OnEvent(`{"type":"status","phase":"ready","call":{"state":"incoming","direction":"incoming","peer":"+15550100002","call_id":"c1"}}`)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		count := len(got)
		mu.Unlock()
		if count >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("deliveries %+v, want 3", got)
	}
	contents := map[string]bool{}
	for _, e := range got {
		contents[e.Type+":"+e.Content] = true
	}
	if !contents["sms:hi"] || !contents["sms:hello world"] || !contents["call:"] {
		t.Fatalf("deliveries %+v", got)
	}
}

// TestSMSAndOutboxCommitTogether: the outbox row exists as soon as StoreSMS
// returns (before the RP-ACK), survives a restart with the worker down, and
// a message stored by an older version without its outbox row is queued
// when the network retransmits it.
func TestSMSAndOutboxCommitTogether(t *testing.T) {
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
	path := filepath.Join(t.TempDir(), "gw.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Notify{Webhook: &config.Webhook{URL: hook.URL}}
	n, err := notify.New(cfg, st.DB(), log, notify.Options{Poll: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	n.Close() // worker down: nothing is delivered before the "crash"
	engine := &fakeEngine{}
	s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Notify: n, Log: log, Factory: func(h mobilecore.Host) Engine { engine.host = h; return engine }})
	if err := engine.host.StoreSMS(`{"type":"sms","message_id":"m1","sender":"+15550100001","content":"hi","at":"2026-01-02T03:04:05Z"}`); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{partEvent("q1", 8, 6, 2, 1, "a"), partEvent("q2", 8, 6, 2, 2, "b")} {
		if err := engine.host.StoreSMS(e); err != nil {
			t.Fatal(err)
		}
	}
	var rows int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM notify_outbox WHERE status='pending'`).Scan(&rows)
	if rows != 2 {
		t.Fatalf("outbox rows after StoreSMS returned: %d, want 2", rows)
	}
	// A message an older version stored without queuing its notification.
	if _, err := st.SaveSMS(context.Background(), store.SMS{SIM: "sim1", MessageID: "legacy", Direction: "in", Peer: "+15550100003", Content: "lost"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.host.StoreSMS(`{"type":"sms","message_id":"legacy","sender":"+15550100003","content":"lost","at":"2026-01-02T03:04:06Z"}`); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	_ = st.Close()

	// "Restart": the pending rows are delivered once.
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n2, err := notify.New(cfg, st.DB(), log, notify.Options{Poll: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		c := len(got)
		mu.Unlock()
		if c >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	contents := map[string]int{}
	for _, e := range got {
		contents[e.Content]++
	}
	if len(got) != 3 || contents["hi"] != 1 || contents["ab"] != 1 || contents["lost"] != 1 {
		t.Fatalf("deliveries %+v", got)
	}
}

func TestBodySourceResolvesStoredSMS(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.SaveSMS(context.Background(), store.SMS{SIM: "sim1", MessageID: "concat-ab", Direction: "in", Peer: "x", Content: "full text"}); err != nil {
		t.Fatal(err)
	}
	src := BodySource(st)
	for key, want := range map[string]bool{"sms:sim1:concat-ab": true, "sms:sim1:concat-ab:r3": true, "sms:sim2:concat-ab": false, "call:sim1:concat-ab": false} {
		text, ok := src(context.Background(), notify.Event{Key: key, SIM: "sim1", Type: "sms"})
		if ok != want || (ok && text != "full text") {
			t.Errorf("%s: %q %v", key, text, ok)
		}
	}
}
