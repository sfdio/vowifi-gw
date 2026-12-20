package notify

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// Queue through the normal API, wait for a temporary HTTP failure, then
// reopen the notifier on the same SQLite database using a simulated clock.
func reviewPendingAfterRestart(t *testing.T, delay time.Duration, hideBody bool) []string {
	t.Helper()
	db := openDB(t, "")
	sink := &flaky{fails: 1}
	server := httptest.NewServer(sink)
	defer server.Close()
	cfg := config.Notify{Webhook: &config.Webhook{URL: server.URL}}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	n, err := New(cfg, db, quiet, Options{Now: func() time.Time { return base }})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.Send(Event{Key: "sms:sim1:test", Type: "sms", SIM: "sim1", Content: "sample 123456"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "temporary webhook failure", func() bool {
		items, err := n.List(context.Background(), StatusPending, 1)
		return err == nil && len(items) == 1 && items[0].Attempts == 1
	})
	n.Close()
	include := !hideBody
	cfg.Webhook = &config.Webhook{URL: server.URL, Privacy: config.Privacy{IncludeBody: &include}}
	after, err := New(cfg, db, quiet, Options{Now: func() time.Time { return base.Add(delay) }})
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	waitFor(t, "end of replay", func() bool {
		stats, err := after.Stats(context.Background())
		return err == nil && stats[StatusPending] == 0
	})
	return sink.delivered()
}

func TestReviewExpiredNotification(t *testing.T) {
	got := reviewPendingAfterRestart(t, 25*time.Hour, false)
	if len(got) > 0 {
		t.Fatalf("max_age=24h, successful deliveries at +25h: %d", len(got))
	}
}

func TestReviewStricterPrivacyAfterRestart(t *testing.T) {
	for _, body := range reviewPendingAfterRestart(t, time.Minute, true) {
		if strings.Contains(body, "sample 123456") {
			t.Fatal("pending SMS delivered with its original body after include_body was changed to false")
		}
	}
}
