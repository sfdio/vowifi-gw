package gateway

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// Temporary storage failure while enqueuing the initial health alert.
func TestFollowupHealthAlertAfterTemporaryWriteFailure(t *testing.T) {
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer hook.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n, err := notify.New(config.Notify{Webhook: &config.Webhook{URL: hook.URL}}, st.DB(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	engine := &fakeEngine{}
	s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Notify: n, SuperviseEvery: time.Hour,
		Factory:  func(h mobilecore.Host) Engine { engine.host = h; return engine },
		Recovery: config.Recovery{Disabled: true}, Health: config.Health{AlertAfter: time.Minute}})
	defer s.Close()
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1800000000, 0)
	s.evaluateHealth(start)
	if _, err = st.DB().Exec("CREATE TRIGGER busy_outbox BEFORE INSERT ON notify_outbox BEGIN SELECT RAISE(ABORT, 'simulated temporary failure'); END"); err != nil {
		t.Fatal(err)
	}
	s.evaluateHealth(start.Add(time.Minute))
	if _, err = st.DB().Exec("DROP TRIGGER busy_outbox"); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 5; i++ {
		s.evaluateHealth(start.Add(time.Duration(i) * time.Minute))
	}
	engine.mu.Lock()
	engine.status = readyStatus
	engine.mu.Unlock()
	s.evaluateHealth(start.Add(6 * time.Minute))
	var down, up int
	if err = st.DB().QueryRow("SELECT count(*) FROM notify_outbox WHERE event_key LIKE 'health:sim1:down:%'").Scan(&down); err != nil {
		t.Fatal(err)
	}
	if err = st.DB().QueryRow("SELECT count(*) FROM notify_outbox WHERE event_key LIKE 'health:sim1:up:%'").Scan(&up); err != nil {
		t.Fatal(err)
	}
	if down != 1 || up != 1 {
		t.Fatalf("after storage recovered, queued down=%d up=%d, want one of each", down, up)
	}
}
