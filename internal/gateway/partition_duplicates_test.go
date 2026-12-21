package gateway

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// Use real StoreSMS and outbox, with a test clock and explicit sweeps.
// A loopback webhook returns 503 to keep queued rows visible.
func duplicateSession(t *testing.T) (*Session, *time.Time) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "parts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	t.Cleanup(h.Close)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	n, err := notify.New(config.Notify{Webhook: &config.Webhook{URL: h.URL}, Retry: config.Retry{Initial: time.Hour, MaxBackoff: time.Hour, MaxAge: 48 * time.Hour}}, st.DB(), logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	now := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)
	s := &Session{ID: "sim1", store: st, notify: n, log: logger, clock: func() time.Time { return now }, concatTimeout: 24 * time.Hour, health: newHealthMonitor(config.Health{})}
	return s, &now
}

func duplicateEvent(id, body, alpha, hexPayload string, total, seq int) string {
	raw := partEvent(id, 8, 99, total, seq, body)
	if alpha != "" {
		raw = strings.TrimSuffix(raw, "}") + fmt.Sprintf(`,"concat_alphabet":%q,"concat_payload":%q}`, alpha, hexPayload)
	}
	return raw
}

func duplicateCheck(t *testing.T, s *Session, waiting, visible int) {
	t.Helper()
	ctx := context.Background()
	open, err := s.store.OpenSMSParts(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.store.ListSMS(ctx, s.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	var queued int
	if err := s.store.DB().QueryRow("SELECT count(*) FROM notify_outbox").Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if open != waiting || len(rows) != visible || queued != visible {
		t.Fatalf("open=%d rows=%+v queued=%d want open=%d rows=queue=%d", open, rows, queued, waiting, visible)
	}
	for _, m := range rows {
		var count int
		if err := s.store.DB().QueryRow("SELECT count(*) FROM notify_outbox WHERE event_key=?", "sms:"+s.ID+":"+m.MessageID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("outbox row mismatch for %s: %d %v", m.MessageID, count, err)
		}
	}
}

// Same ID and changed ID, identical SCTS/text/sequence. The waiting
// record and original deadline must survive retransmission. At the exact
// deadline a failed enqueue must roll back, then a retry must deliver once.
func TestPartitionReviewDuplicateAtDeadline(t *testing.T) {
	s, now := duplicateSession(t)
	start := *now
	x := duplicateEvent("x", "X", "", "", 3, 2)
	alias := duplicateEvent("other", "X", "", "", 3, 2)
	send := func(offset time.Duration, event string) {
		t.Helper()
		*now = start.Add(offset)
		if err := s.StoreSMS(event); err != nil {
			t.Fatal(err)
		}
	}
	send(0, x)
	send(time.Hour, duplicateEvent("g", "G", "gsm7", "47", 3, 1))
	send(2*time.Hour, duplicateEvent("u", "U", "ucs2", "0055", 3, 1))
	send(23*time.Hour, x)
	send(24*time.Hour-time.Millisecond, alias)
	duplicateCheck(t, s, 3, 0)
	var old int64
	if err := s.store.DB().QueryRow("SELECT received_at FROM sms_parts WHERE message_id='x'").Scan(&old); err != nil || old != start.UnixMilli() {
		t.Fatalf("original segment changed: %d %v", old, err)
	}
	r, err := s.store.SweepSMSParts(context.Background(), s.ID, *now, s.concatTimeout, s.outboxHook)
	if err != nil || !r.Next.Equal(start.Add(24*time.Hour)) {
		t.Fatalf("deadline changed: %+v %v", r, err)
	}
	if _, err := s.store.DB().Exec("CREATE TRIGGER deny_outbox BEFORE INSERT ON notify_outbox BEGIN SELECT RAISE(ABORT,'temporary failure'); END"); err != nil {
		t.Fatal(err)
	}
	*now = start.Add(24 * time.Hour)
	if err := s.StoreSMS(x); err == nil {
		t.Fatal("expected rollback")
	}
	duplicateCheck(t, s, 3, 0)
	if _, err := s.store.DB().Exec("DROP TRIGGER deny_outbox"); err != nil {
		t.Fatal(err)
	}
	send(24*time.Hour, x)
	send(24*time.Hour+time.Second, alias)
	duplicateCheck(t, s, 2, 1)
	rows, err := s.store.ListSMS(context.Background(), s.ID, 10)
	if err != nil || len(rows) != 1 || rows[0].Content != store.IncompleteMarker+store.MissingPartMarker+"X"+store.MissingPartMarker {
		t.Fatalf("unknown part rows=%+v err=%v", rows, err)
	}
	t.Logf("original received_at unchanged, next=+24h, rollback then replay: %q, outbox=1", rows[0].Content)
}

// A pending known part is retransmitted under the same and a new ID.
// Deliver the tail, then repeat all inputs. No duplicate notification.
func TestPartitionReviewDuplicateBeforeCompletion(t *testing.T) {
	s, now := duplicateSession(t)
	start := *now
	a := duplicateEvent("first", "A", "ucs2", "0041", 2, 1)
	alias := duplicateEvent("alias", "A", "ucs2", "0041", 2, 1)
	b := duplicateEvent("second", "B", "ucs2", "0042", 2, 2)
	for i, e := range []string{a, a, alias, b, alias, a, b} {
		*now = start.Add(time.Duration(i) * time.Minute)
		if err := s.StoreSMS(e); err != nil {
			t.Fatal(err)
		}
		if i < 3 {
			duplicateCheck(t, s, 1, 0)
		} else {
			duplicateCheck(t, s, 0, 1)
		}
	}
	rows, err := s.store.ListSMS(context.Background(), s.ID, 10)
	if err != nil || len(rows) != 1 || rows[0].Content != "AB" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	t.Log("same-ID and different-ID replay, before and after completion: AB once, outbox=1")
}
