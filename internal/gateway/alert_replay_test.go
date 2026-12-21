package gateway

import (
	"path/filepath"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// Two episodes recover while writing 'up' rows is unavailable. Both down
// alerts have already been queued. Use the project's loopback-only rig.
func TestEdgeTwoPendingRecoveryAlerts(t *testing.T) {
	r := openHealthRig(t, filepath.Join(t.TempDir(), "gw.db"))
	defer r.close()
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.st.DB().Exec("CREATE TRIGGER delay_up BEFORE INSERT ON notify_outbox WHEN NEW.event_key LIKE 'health:sim1:up:%' BEGIN SELECT RAISE(ABORT,'temporary up enqueue failure'); END"); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1800000000, 0)
	observe := func(minute int, status string) {
		r.engine.mu.Lock()
		r.engine.status = status
		r.engine.mu.Unlock()
		r.s.evaluateHealth(base.Add(time.Duration(minute) * time.Minute))
	}
	bad := `{"phase":"ike","registered":false}`
	observe(0, bad)
	observe(11, bad)
	observe(12, readyStatus)
	observe(13, bad)
	observe(24, bad)
	observe(25, readyStatus)
	if _, err := r.st.DB().Exec("DROP TRIGGER delay_up"); err != nil {
		t.Fatal(err)
	}
	observe(26, readyStatus)
	observe(27, readyStatus)
	down, up := r.count(t, "health:sim1:down:%"), r.count(t, "health:sim1:up:%")
	if down != 2 || up != 2 {
		t.Fatalf("two alert episodes after database recovery: down=%d up=%d, want 2/2", down, up)
	}
}

// Without any channel, a no-op Send must not count as an enqueued down
// alert. Enabling a channel during the same outage should not yield up alone.
func TestEdgeEnableChannelDuringOutage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	start := time.Unix(1800000000, 0)
	func() {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		n, err := notify.New(config.Notify{}, st.DB(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Notify: n, SuperviseEvery: time.Hour,
			Factory:  func(h mobilecore.Host) Engine { return &fakeEngine{host: h} },
			Recovery: config.Recovery{Disabled: true}, Health: config.Health{AlertAfter: 10 * time.Minute}})
		defer s.Close()
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		s.evaluateHealth(start)
		s.evaluateHealth(start.Add(11 * time.Minute))
	}()
	r := openHealthRig(t, path)
	defer r.close()
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(start.Add(12 * time.Minute))
	r.s.evaluateHealth(start.Add(24 * time.Minute))
	r.engine.mu.Lock()
	r.engine.status = readyStatus
	r.engine.mu.Unlock()
	r.s.evaluateHealth(start.Add(25 * time.Minute))
	down, up := r.count(t, "health:sim1:down:%"), r.count(t, "health:sim1:up:%")
	if down != 1 || up != 1 {
		t.Fatalf("channel enabled during outage: down=%d up=%d, want 1/1", down, up)
	}
}
