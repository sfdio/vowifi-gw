package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
)

// The tests state the expected behavior, so a failure reproduces a finding.
func TestReviewMultipartOutboxFailure(t *testing.T) {
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	t.Cleanup(hook.Close)
	s, _, st := newTestSession(t, config.SIM{ID: "sim1"})
	n, err := notify.New(config.Notify{Webhook: &config.Webhook{URL: hook.URL}}, st.DB(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	s.notify = n
	if err = s.StoreSMS(partEvent("one", 8, 3, 2, 1, "hello ")); err != nil {
		t.Fatal(err)
	}
	if _, err = st.DB().Exec("CREATE TRIGGER simulate_failure BEFORE INSERT ON notify_outbox BEGIN SELECT RAISE(ABORT,'simulated outbox failure'); END"); err != nil {
		t.Fatal(err)
	}
	last := partEvent("two", 8, 3, 2, 2, "world")
	firstErr := s.StoreSMS(last)
	if _, err = st.DB().Exec("DROP TRIGGER simulate_failure"); err != nil {
		t.Fatal(err)
	}
	if err = s.StoreSMS(last); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListSMS(context.Background(), "sim1", 10)
	if err != nil {
		t.Fatal(err)
	}
	var queued int
	if err := st.DB().QueryRow("SELECT count(*) FROM notify_outbox").Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || queued != 1 {
		t.Fatalf("last part result during failure=%v; after retransmission: sms=%d outbox=%d, want 1 of each", firstErr, len(rows), queued)
	}
}

func TestReviewDeviceAbsenceDeadline(t *testing.T) {
	now := time.Unix(1800000000, 0)
	absent := true
	e := &fakeEngine{status: `{"phase":"failed","terminal":true,"error":"reader unavailable"}`}
	s := NewSession(config.SIM{ID: "sim1"}, Deps{
		Recovery:       config.Recovery{GiveUpAfter: time.Minute},
		SuperviseEvery: time.Hour,
		Clock:          func() time.Time { return now },
		DeviceCheck: func(config.Transport) error {
			if absent {
				return errors.New("offline")
			}
			return nil
		},
	})
	defer s.Close()
	s.engine = e
	s.want = true
	s.superviseOnce()
	now = now.Add(10 * time.Second)
	s.superviseOnce()
	if s.rec.state != recoveryWaitingDevice {
		t.Fatalf("expected waiting_device, got %q", s.rec.state)
	}
	now = now.Add(2 * time.Minute)
	s.superviseOnce()
	state := s.rec.state
	absent = false
	s.superviseOnce()
	if state != recoveryGaveUp || len(e.started) != 0 {
		t.Fatalf("give_up_after=60s, state after 130s=%q, automatic starts after replug=%d", state, len(e.started))
	}
}

func TestReviewAuthRetryFloor(t *testing.T) {
	s := &Session{log: slog.Default()}
	s.recovery.ApplyDefaults()
	shortest := time.Hour
	for i := 0; i < 256; i++ {
		if d := s.recoveryBackoff(1, "auth"); d < shortest {
			shortest = d
		}
	}
	if shortest < time.Minute {
		t.Fatalf("min observed auth retry=%s, documented floor=1m", shortest)
	}
}
