package notify

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

func boolPtr(b bool) *bool { return &b }

// Rows queued under an older privacy configuration follow the current one:
// re-rendered at start-up (the database no longer holds a body the channel
// may not see) and again right before each attempt.
func TestPendingRowsFollowCurrentPrivacy(t *testing.T) {
	db := openDB(t, "")
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	slow := config.Retry{Initial: time.Hour, MaxBackoff: time.Hour, MaxAge: 24 * time.Hour}
	first, err := New(config.Notify{Webhook: &config.Webhook{URL: down.URL}, Telegram: &config.Telegram{BotToken: "0:test", ChatID: "1", APIBase: down.URL}, Retry: slow}, db, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Send(Event{Key: "sms:sim1:p1", Type: "sms", SIM: "sim1", Peer: "+15550100001", Content: "code 123456 test"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first attempts", func() bool {
		items, _ := first.List(context.Background(), StatusPending, 0)
		return len(items) == 2 && items[0].Attempts == 1 && items[1].Attempts == 1
	})
	first.Close()

	// Restart: mask_codes now on for the webhook, Telegram removed.
	second, err := New(config.Notify{Webhook: &config.Webhook{URL: down.URL, Privacy: config.Privacy{MaskCodes: true}}, Retry: slow}, db, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	waitFor(t, "start-up re-render", func() bool {
		p, _ := outboxPayloadChannel(t, db, ChannelWebhook, "sms:sim1:p1")
		return strings.Contains(p, "code ****** test")
	})
	waitFor(t, "unconfigured channel row failed", func() bool {
		var status, payload string
		_ = db.QueryRow(`SELECT status, payload FROM notify_outbox WHERE channel=?`, ChannelTelegram).Scan(&status, &payload)
		return status == StatusFailed && !strings.Contains(payload, "123456")
	})
	second.Close()

	// Restart: include_body false. Then a manual retry delivers it hidden.
	sink := &flaky{}
	up := httptest.NewServer(sink)
	defer up.Close()
	third := newNotifier(t, config.Notify{Webhook: &config.Webhook{URL: up.URL, Privacy: config.Privacy{IncludeBody: boolPtr(false)}}, Retry: slow}, db)
	if _, err := third.Retry(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE notify_outbox SET next_attempt_at=0 WHERE status='pending'`); err != nil {
		t.Fatal(err)
	}
	third.Kick()
	waitFor(t, "delivery", func() bool { return len(sink.delivered()) == 1 })
	if got := sink.delivered()[0]; strings.Contains(got, "code") || !strings.Contains(got, `"body_hidden":true`) {
		t.Fatalf("delivered %s", got)
	}
}

// A row queued with the body hidden gets the text (from the SMS store) when
// the channel now allows it, with the current masking.
func TestHiddenRowGetsBodyWhenNowAllowed(t *testing.T) {
	db := openDB(t, "")
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	slow := config.Retry{Initial: time.Hour, MaxBackoff: time.Hour, MaxAge: 24 * time.Hour}
	first, err := New(config.Notify{Webhook: &config.Webhook{URL: down.URL, Privacy: config.Privacy{IncludeBody: boolPtr(false)}}, Retry: slow}, db, quiet)
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Send(Event{Key: "sms:sim1:p2", Type: "sms", SIM: "sim1", Peer: "+15550100001", Content: "code 654321"})
	waitFor(t, "first attempt", func() bool {
		items, _ := first.List(context.Background(), StatusPending, 0)
		return len(items) == 1 && items[0].Attempts == 1
	})
	first.Close()
	sink := &flaky{}
	up := httptest.NewServer(sink)
	defer up.Close()
	n, err := New(config.Notify{Webhook: &config.Webhook{URL: up.URL, Privacy: config.Privacy{MaskCodes: true}}, Retry: slow}, db, quiet, Options{Poll: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.SetBodySource(func(_ context.Context, e Event) (string, bool) { return "code 654321", e.Key == "sms:sim1:p2" })
	if _, err := db.Exec(`UPDATE notify_outbox SET next_attempt_at=0`); err != nil {
		t.Fatal(err)
	}
	n.Kick()
	waitFor(t, "delivery", func() bool { return len(sink.delivered()) == 1 })
	if got := sink.delivered()[0]; !strings.Contains(got, "code ******") || strings.Contains(got, "body_hidden") {
		t.Fatalf("delivered %s", got)
	}
}

func outboxPayloadChannel(t *testing.T, db *sql.DB, channel, key string) (string, bool) {
	t.Helper()
	var payload string
	var purged bool
	if err := db.QueryRow(`SELECT payload, body_purged FROM notify_outbox WHERE channel=? AND event_key=?`, channel, key).Scan(&payload, &purged); err != nil {
		t.Fatal(err)
	}
	return payload, purged
}
