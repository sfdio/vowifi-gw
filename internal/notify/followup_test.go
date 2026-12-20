package notify

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// If marking an accepted notification as sent fails, avoid an immediate
// repeat HTTP request. The trigger is removed on the second request.
func TestFollowupSuccessfulWebhookWriteback(t *testing.T) {
	db := openDB(t, "")
	var calls atomic.Int32
	first := make(chan struct{}, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			first <- struct{}{}
		case 2:
			if _, err := db.Exec("DROP TRIGGER IF EXISTS busy_status"); err != nil {
				t.Error(err)
			}
		}
		w.WriteHeader(204)
	}))
	defer hook.Close()
	n, err := New(config.Notify{Webhook: &config.Webhook{URL: hook.URL}, Retry: config.Retry{Initial: 5 * time.Second}}, db, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if _, err = db.Exec("CREATE TRIGGER busy_status BEFORE UPDATE OF status ON notify_outbox WHEN NEW.status='sent' BEGIN SELECT RAISE(ABORT, 'simulated writeback failure'); END"); err != nil {
		t.Fatal(err)
	}
	if err = n.Send(Event{Key: "sms:sim1:sample", SIM: "sim1", Type: "sms", Content: "test only"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-first:
	case <-time.After(3 * time.Second):
		t.Fatal("first delivery did not run")
	}
	time.Sleep(300 * time.Millisecond)
	n.Close()
	if c := calls.Load(); c > 1 {
		t.Fatalf("successful Webhook received %d requests in 300ms despite 5s retry interval", c)
	}
}
