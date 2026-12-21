package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

func additionalDown(t *testing.T, r *healthRig, start time.Time) {
	t.Helper()
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(start)
	r.s.evaluateHealth(start.Add(11 * time.Minute))
	if c := r.count(t, "health:sim1:down:%"); c != 1 {
		t.Fatalf("expected 1 down, got %d", c)
	}
}

func additionalReady(t *testing.T, r *healthRig, now time.Time) {
	t.Helper()
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.engine.mu.Lock()
	r.engine.status = readyStatus
	r.engine.mu.Unlock()
	r.s.evaluateHealth(now)
}

// Stop is an explicit user action. Even with no health evaluation between
// Stop and Start, it ends the old spell without an up notification.
func TestAdditionalManualStopStartBetweenTicks(t *testing.T) {
	r := openHealthRig(t, filepath.Join(t.TempDir(), "gw.db"))
	defer r.close()
	start := time.Unix(1800000000, 0)
	additionalDown(t, r, start)
	if err := r.s.Stop(); err != nil {
		t.Fatal(err)
	}
	additionalReady(t, r, start.Add(11*time.Minute+time.Second))
	if c := r.count(t, "health:sim1:up:%"); c != 0 {
		t.Fatalf("manual stop/start between evaluations queued %d old recovery notices, want 0", c)
	}
}

// A down was queued, then up failed to enter the outbox. A startup with
// no channels must not mark this owed up as having entered the outbox.
func TestAdditionalPendingUpAcrossChannelGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	start := time.Unix(1800000000, 0)
	func() {
		r := openHealthRig(t, path)
		defer r.close()
		additionalDown(t, r, start)
		if _, err := r.st.DB().Exec("CREATE TRIGGER no_up BEFORE INSERT ON notify_outbox WHEN NEW.event_key LIKE 'health:sim1:up:%' BEGIN SELECT RAISE(ABORT,'temporary failure'); END"); err != nil {
			t.Fatal(err)
		}
		r.engine.mu.Lock()
		r.engine.status = readyStatus
		r.engine.mu.Unlock()
		r.s.evaluateHealth(start.Add(12 * time.Minute))
		if _, err := r.st.DB().Exec("DROP TRIGGER no_up"); err != nil {
			t.Fatal(err)
		}
		state, _, err := r.st.LoadHealthEpisode(context.Background(), "sim1")
		if err != nil || len(state.Pending) != 1 || r.count(t, "health:sim1:up:%") != 0 {
			t.Fatalf("expected one unqueued up, state=%+v err=%v", state, err)
		}
	}()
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
		r := &healthRig{st: st, n: n, engine: &fakeEngine{}}
		r.s = NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Notify: n, SuperviseEvery: time.Hour,
			Factory:  func(h mobilecore.Host) Engine { r.engine.host = h; return r.engine },
			Recovery: config.Recovery{Disabled: true}, Health: config.Health{AlertAfter: 10 * time.Minute}})
		defer r.s.Close()
		additionalReady(t, r, start.Add(13*time.Minute))
		state, _, err := st.LoadHealthEpisode(context.Background(), "sim1")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("with no channel: pending=%d up rows=%d", len(state.Pending), r.count(t, "health:sim1:up:%"))
	}()
	r := openHealthRig(t, path)
	defer r.close()
	additionalReady(t, r, start.Add(14*time.Minute))
	if c := r.count(t, "health:sim1:up:%"); c != 1 {
		t.Fatalf("after channel returned: up rows=%d, want 1", c)
	}
}
