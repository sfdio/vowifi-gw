package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// A delivered notification whose "sent" write-back fails is not resent
// while the process runs: the write-back is retried until the database
// takes it, and every request carries a stable idempotency key so a
// receiver can drop the copy sent after a crash.
func TestSentWritebackFailureIsRetriedWithoutResend(t *testing.T) {
	db := openDB(t, "")
	var calls atomic.Int32
	var mu sync.Mutex
	var headers []http.Header
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		headers, bodies = append(headers, r.Header.Clone()), append(bodies, body)
		mu.Unlock()
		w.WriteHeader(204)
	}))
	defer srv.Close()
	n := newNotifier(t, fastRetry(config.Notify{Webhook: &config.Webhook{URL: srv.URL}}), db)
	if _, err := db.Exec(`CREATE TRIGGER fail_sent BEFORE UPDATE OF status ON notify_outbox WHEN NEW.status='sent' BEGIN SELECT RAISE(ABORT, 'database is locked (simulated)'); END`); err != nil {
		t.Fatal(err)
	}
	if err := n.Send(Event{Key: "sms:sim1:wb-1", Type: "sms", SIM: "sim1", Peer: "+15550100001", Content: "test only"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first delivery", func() bool { return calls.Load() == 1 })
	time.Sleep(300 * time.Millisecond) // many retry periods (fastRetry: 10–40ms)
	if c := calls.Load(); c != 1 {
		t.Fatalf("delivered %d times while the write-back failed", c)
	}
	if _, err := db.Exec(`DROP TRIGGER fail_sent`); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "write-back", func() bool {
		st, err := n.Stats(context.Background())
		return err == nil && st[StatusSent] == 1 && st[StatusPending] == 0
	})
	time.Sleep(100 * time.Millisecond)
	if c := calls.Load(); c != 1 {
		t.Fatalf("delivered %d times", c)
	}
	mu.Lock()
	defer mu.Unlock()
	if headers[0].Get("Idempotency-Key") != "sms:sim1:wb-1" || headers[0].Get("X-Vowifi-Event-Id") != "sms:sim1:wb-1" || bodies[0]["id"] != "sms:sim1:wb-1" {
		t.Fatalf("idempotency key missing: %v %v", headers[0], bodies[0])
	}
}

// A failed attempt whose retry write-back fails is not retried in a tight
// loop: the row waits for its backoff in memory.
func TestRetryWritebackFailureDoesNotSpin(t *testing.T) {
	db := openDB(t, "")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	cfg := config.Notify{Webhook: &config.Webhook{URL: srv.URL}, Retry: config.Retry{Initial: time.Second, MaxBackoff: time.Second, MaxAge: time.Hour}}
	n := newNotifier(t, cfg, db)
	if _, err := db.Exec(`CREATE TRIGGER fail_attempts BEFORE UPDATE OF attempts ON notify_outbox BEGIN SELECT RAISE(ABORT, 'database is locked (simulated)'); END`); err != nil {
		t.Fatal(err)
	}
	if err := n.Send(Event{Key: "sms:sim1:wb-2", Type: "sms", SIM: "sim1", Content: "test only"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first attempt", func() bool { return calls.Load() >= 1 })
	time.Sleep(300 * time.Millisecond)
	if c := calls.Load(); c != 1 {
		t.Fatalf("%d attempts within 300ms with a 1s backoff", c)
	}
}
