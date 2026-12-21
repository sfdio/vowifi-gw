package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/sfdio/vowifi-gw/internal/config"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func openDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "outbox.db")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func fastRetry(cfg config.Notify) config.Notify {
	cfg.Retry = config.Retry{Initial: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond, MaxAge: time.Hour}
	return cfg
}

func newNotifier(t *testing.T, cfg config.Notify, db *sql.DB) *Notifier {
	t.Helper()
	n, err := New(cfg, db, quiet, Options{Poll: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestDeliverTelegramAndWebhook(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.URL.Path] = string(body)
		got[r.URL.Path+"#auth"] = r.Header.Get("X-Auth")
		mu.Unlock()
	}))
	defer srv.Close()
	n := newNotifier(t, config.Notify{
		Telegram: &config.Telegram{BotToken: "123:fake", ChatID: "42", APIBase: srv.URL},
		Webhook:  &config.Webhook{URL: srv.URL + "/hook", Headers: map[string]string{"X-Auth": "fake"}},
	}, openDB(t, ""))
	if err := n.Deliver(context.Background(), Event{Type: "sms", SIM: "sim1", Peer: "+15550100001", Content: "hi"}); err != nil {
		t.Fatal(err)
	}
	form, _ := url.ParseQuery(got["/bot123:fake/sendMessage"])
	if form.Get("chat_id") != "42" || !strings.Contains(form.Get("text"), "+15550100001") {
		t.Fatalf("telegram form=%v", form)
	}
	var hook Event
	if err := json.Unmarshal([]byte(got["/hook"]), &hook); err != nil || hook.Content != "hi" || got["/hook#auth"] != "fake" {
		t.Fatalf("webhook=%q err=%v", got["/hook"], err)
	}
}

func TestDeliverErrorRedactsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	n := newNotifier(t, config.Notify{Telegram: &config.Telegram{BotToken: "999:secret-fake", ChatID: "1", APIBase: srv.URL}}, openDB(t, ""))
	err := n.Deliver(context.Background(), Event{Type: "call", SIM: "s", Peer: "p"})
	if err == nil || strings.Contains(err.Error(), "secret-fake") {
		t.Fatalf("err=%v", err)
	}
}

// flaky fails the first n requests with 503, then accepts.
type flaky struct {
	fails    int32
	requests atomic.Int32
	mu       sync.Mutex
	bodies   []string
}

func (f *flaky) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if f.requests.Add(1) <= f.fails {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	f.mu.Lock()
	f.bodies = append(f.bodies, string(body))
	f.mu.Unlock()
}

func (f *flaky) delivered() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.bodies...)
}

func TestRetriesWithBackoffUntilDelivered(t *testing.T) {
	sink := &flaky{fails: 3}
	srv := httptest.NewServer(sink)
	defer srv.Close()
	n := newNotifier(t, fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}}), openDB(t, ""))
	if err := n.Send(Event{Key: "sms:sim1:m1", Type: "sms", SIM: "sim1", Peer: "+15550100001", Content: "hello"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delivery after 3 failures", func() bool { return len(sink.delivered()) == 1 })
	// The sink records the body before returning its HTTP response. Only
	// then can the worker commit the result of that fourth attempt.
	waitFor(t, "delivery receipt committed", func() bool {
		items, err := n.List(context.Background(), StatusSent, 0)
		return err == nil && len(items) == 1
	})
	items, err := n.List(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Status != StatusSent || items[0].Attempts != 4 || items[0].LastError != "" {
		t.Fatalf("outbox %+v", items)
	}
	if sink.requests.Load() != 4 {
		t.Fatalf("requests=%d", sink.requests.Load())
	}
}

func TestDedupeByChannelAndKey(t *testing.T) {
	sink := &flaky{}
	srv := httptest.NewServer(sink)
	defer srv.Close()
	n := newNotifier(t, fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}}), openDB(t, ""))
	for i := 0; i < 3; i++ {
		if err := n.Send(Event{Key: "sms:sim1:same", Type: "sms", SIM: "sim1", Peer: "x", Content: "once"}); err != nil {
			t.Fatal(err)
		}
	}
	_ = n.Send(Event{Key: "sms:sim1:other", Type: "sms", SIM: "sim1", Peer: "x", Content: "twice"})
	waitFor(t, "two deliveries", func() bool { return len(sink.delivered()) == 2 })
	time.Sleep(50 * time.Millisecond)
	if got := len(sink.delivered()); got != 2 {
		t.Fatalf("delivered %d, want 2", got)
	}
}

func TestOutboxSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox.db")
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer down.Close()
	cfg := fastRetry(config.Notify{})
	cfg.Retry.Initial, cfg.Retry.MaxBackoff, cfg.Retry.MaxAge = time.Hour, time.Hour, 24*time.Hour // first retry far away
	cfg.Webhook = &config.Webhook{URL: down.URL}
	db := openDB(t, path)
	n, err := New(cfg, db, quiet, Options{Poll: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Send(Event{Key: "call:sim1:c1", Type: "call", SIM: "sim1", Peer: "+15550100002", State: "incoming"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first failed attempt", func() bool {
		items, _ := n.List(context.Background(), StatusPending, 0)
		return len(items) == 1 && items[0].Attempts == 1
	})
	n.Close()
	_ = db.Close()

	// Restart against a working endpoint, at a time the retry is due.
	sink := &flaky{}
	up := httptest.NewServer(sink)
	defer up.Close()
	cfg.Webhook = &config.Webhook{URL: up.URL}
	later := func() time.Time { return time.Now().Add(2 * time.Hour) }
	n2, err := New(cfg, openDB(t, path), quiet, Options{Poll: 20 * time.Millisecond, Now: later})
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()
	waitFor(t, "delivery after restart", func() bool { return len(sink.delivered()) == 1 })
	var e Event
	_ = json.Unmarshal([]byte(sink.delivered()[0]), &e)
	if e.Key != "call:sim1:c1" || e.Type != "call" {
		t.Fatalf("delivered %+v", e)
	}
}

func TestPermanentFailureAndManualRetry(t *testing.T) {
	var status atomic.Int32
	status.Store(400)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()
	n := newNotifier(t, fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}}), openDB(t, ""))
	_ = n.Send(Event{Key: "sms:sim1:p", Type: "sms", SIM: "sim1", Peer: "x"})
	waitFor(t, "permanent failure", func() bool {
		items, _ := n.List(context.Background(), StatusFailed, 0)
		return len(items) == 1
	})
	if hits.Load() != 1 {
		t.Fatalf("a 400 was retried %d times", hits.Load())
	}
	stats, _ := n.Stats(context.Background())
	if stats[StatusFailed] != 1 || stats[StatusPending] != 0 {
		t.Fatalf("stats %v", stats)
	}
	status.Store(200)
	moved, err := n.Retry(context.Background(), 0)
	if err != nil || moved != 1 {
		t.Fatalf("retry moved=%d err=%v", moved, err)
	}
	waitFor(t, "manual retry delivered", func() bool {
		items, _ := n.List(context.Background(), StatusSent, 0)
		return len(items) == 1
	})
}

func TestGivesUpAfterMaxAge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	cfg := fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}})
	cfg.Retry.MaxAge = 300 * time.Millisecond
	n := newNotifier(t, cfg, openDB(t, ""))
	_ = n.Send(Event{Key: "k", Type: "sms", SIM: "sim1", Peer: "x"})
	// On a slow machine the row may give up after the last 503 or be expired
	// before a further attempt; both are a give-up after max_age.
	waitFor(t, "failure after max_age", func() bool {
		items, _ := n.List(context.Background(), StatusFailed, 0)
		return len(items) == 1 && items[0].Attempts >= 1 &&
			(strings.Contains(items[0].LastError, "503") || strings.Contains(items[0].LastError, "expired"))
	})
}

func TestPrivacyPerChannel(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.URL.Path] = string(body)
		mu.Unlock()
	}))
	defer srv.Close()
	no := false
	n := newNotifier(t, fastRetry(config.Notify{
		Telegram: &config.Telegram{BotToken: "1:fake", ChatID: "1", APIBase: srv.URL, Privacy: config.Privacy{MaskCodes: true}},
		Webhook:  &config.Webhook{URL: srv.URL + "/hook", Privacy: config.Privacy{IncludeBody: &no}},
	}), openDB(t, ""))
	_ = n.Send(Event{Key: "sms:sim1:otp", Type: "sms", SIM: "sim1", Peer: "Bank", Content: "Your code is 482913. Call +15550100001 if not you."})
	waitFor(t, "both channels", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 2 })
	form, _ := url.ParseQuery(got["/bot1:fake/sendMessage"])
	text := form.Get("text")
	if strings.Contains(text, "482913") || !strings.Contains(text, "******") || !strings.Contains(text, "+15550100001") {
		t.Fatalf("telegram text not masked as expected: %q", text)
	}
	var hook Event
	_ = json.Unmarshal([]byte(got["/hook"]), &hook)
	if hook.Content != "" || !hook.BodyHidden || hook.Peer != "Bank" {
		t.Fatalf("webhook leaked body: %s", got["/hook"])
	}
	// The outbox itself never stores the hidden body.
	var payload string
	_ = n.db.QueryRow(`SELECT payload FROM notify_outbox WHERE channel='webhook'`).Scan(&payload)
	if strings.Contains(payload, "482913") {
		t.Fatal("hidden body persisted in the outbox")
	}
}

func TestMaskCodes(t *testing.T) {
	cases := map[string]string{
		"code 1234":             "code ****",
		"G-482913 is your code": "G-****** is your code",
		"123 456":               "*** ***",
		"12-34-56":              "**-**-**",
		"call 4155550100 now":   "call 4155550100 now",
		"pin 123":               "pin 123",
		"验证码：87654321，5分钟内有效": "验证码：********，5分钟内有效",
	}
	for in, want := range cases {
		if got := MaskCodes(in); got != want {
			t.Errorf("MaskCodes(%q)=%q want %q", in, got, want)
		}
	}
}

func outboxPayload(t *testing.T, db *sql.DB, key string) (string, bool) {
	t.Helper()
	var payload string
	var purged bool
	if err := db.QueryRow(`SELECT payload, body_purged FROM notify_outbox WHERE event_key=?`, key).Scan(&payload, &purged); err != nil {
		t.Fatal(err)
	}
	return payload, purged
}

func TestBodyPurgedAfterSentAndFailedAndRefilledOnRetry(t *testing.T) {
	var status atomic.Int32
	status.Store(200)
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()
	db := openDB(t, "")
	n := newNotifier(t, fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}}), db)
	n.SetBodySource(func(_ context.Context, e Event) (string, bool) {
		return "refetched 424242", e.Key == "sms:sim1:failed"
	})
	_ = n.Send(Event{Key: "sms:sim1:sent", Type: "sms", SIM: "sim1", Peer: "x", Content: "secret 111111"})
	waitFor(t, "sent", func() bool { items, _ := n.List(context.Background(), StatusSent, 0); return len(items) == 1 })
	if p, purged := outboxPayload(t, db, "sms:sim1:sent"); strings.Contains(p, "111111") || !purged {
		t.Fatalf("body kept after delivery: %s", p)
	}
	status.Store(400)
	_ = n.Send(Event{Key: "sms:sim1:failed", Type: "sms", SIM: "sim1", Peer: "x", Content: "secret 222222"})
	waitFor(t, "failed", func() bool { items, _ := n.List(context.Background(), StatusFailed, 0); return len(items) == 1 })
	if p, purged := outboxPayload(t, db, "sms:sim1:failed"); strings.Contains(p, "222222") || !purged {
		t.Fatalf("body kept after failure: %s", p)
	}
	// A manual retry fetches the text again from the body source.
	status.Store(200)
	if moved, _ := n.Retry(context.Background(), 0); moved != 1 {
		t.Fatal("not re-queued")
	}
	waitFor(t, "retry delivered", func() bool { items, _ := n.List(context.Background(), StatusSent, 0); return len(items) == 2 })
	mu.Lock()
	last := bodies[len(bodies)-1]
	mu.Unlock()
	if !strings.Contains(last, "refetched 424242") {
		t.Fatalf("retry sent %s", last)
	}
	// The API listing never carries bodies.
	items, _ := n.List(context.Background(), "", 0)
	raw, _ := json.Marshal(items)
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "refetched") {
		t.Fatalf("listing leaks bodies: %s", raw)
	}
}

func TestExpiredBeforeAttemptIsNotDelivered(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	db := openDB(t, "")
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	cfg := fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}})
	// Queue while the worker is down, then come back after max_age.
	n, err := New(cfg, db, quiet, Options{Poll: 20 * time.Millisecond, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	_ = n.Send(Event{Key: "sms:sim1:old", Type: "sms", SIM: "sim1", Peer: "x", Content: "code 123456"})
	mu.Lock()
	now = now.Add(2 * time.Hour)
	mu.Unlock()
	n2, err := New(cfg, db, quiet, Options{Poll: 20 * time.Millisecond, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()
	waitFor(t, "expiry", func() bool {
		items, _ := n2.List(context.Background(), StatusFailed, 0)
		return len(items) == 1 && strings.Contains(items[0].LastError, "expired")
	})
	if hits.Load() != 0 {
		t.Fatal("stale notification delivered after max_age")
	}
	if p, _ := outboxPayload(t, db, "sms:sim1:old"); strings.Contains(p, "123456") {
		t.Fatal("expired row kept its body")
	}
}

func TestRetryScheduledBeforeClockWentBackIsDue(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	db := openDB(t, "")
	n := newNotifier(t, fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}}), db)
	n.Close()
	_ = n.Send(Event{Key: "k", Type: "call", SIM: "sim1", Peer: "x"})
	// As if the retry was scheduled under a clock a day ahead.
	_, _ = db.Exec(`UPDATE notify_outbox SET next_attempt_at=next_attempt_at+86400000, deadline_at=deadline_at+86400000`)
	n2 := newNotifier(t, fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}}), db)
	_ = n2
	waitFor(t, "delivery", func() bool { return hits.Load() == 1 })
}

func TestPlainHTTPWebhookHidesBodyByDefault(t *testing.T) {
	yes := true
	for _, tc := range []struct {
		w    config.Webhook
		body bool
	}{
		{config.Webhook{URL: "https://hooks.example.invalid/x"}, true},
		{config.Webhook{URL: "http://127.0.0.1:9/x"}, true},
		{config.Webhook{URL: "http://localhost:9/x"}, true},
		{config.Webhook{URL: "http://hooks.example.invalid/x"}, false},
		{config.Webhook{URL: "http://192.0.2.10/x"}, false},
		{config.Webhook{URL: "http://192.0.2.10/x", Privacy: config.Privacy{IncludeBody: &yes}}, true},
	} {
		if got := tc.w.EffectivePrivacy().BodyIncluded(); got != tc.body {
			t.Errorf("%s include_body=%v, want %v", tc.w.URL, got, tc.body)
		}
	}
}

func TestTransportErrorDoesNotLeakWebhookURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := srv.URL
	srv.Close() // connection refused
	db := openDB(t, "")
	cfg := fastRetry(config.Notify{Webhook: &config.Webhook{URL: addr + "/hook?secret=topsecret"}})
	cfg.Retry.MaxAge = 30 * time.Millisecond
	n := newNotifier(t, cfg, db)
	_ = n.Send(Event{Key: "k", Type: "call", SIM: "sim1", Peer: "x"})
	waitFor(t, "failure", func() bool { items, _ := n.List(context.Background(), StatusFailed, 0); return len(items) == 1 })
	items, _ := n.List(context.Background(), StatusFailed, 0)
	if strings.Contains(items[0].LastError, "topsecret") || items[0].LastError == "" {
		t.Fatalf("last_error %q", items[0].LastError)
	}
}
