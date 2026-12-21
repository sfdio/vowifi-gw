package gateway

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// healthRig is a session on a persistent store with a notifier whose
// channel never answers (rows stay queued, so they can be counted).
type healthRig struct {
	st     *store.Store
	n      *notify.Notifier
	engine *fakeEngine
	s      *Session
}

func openHealthRig(t *testing.T, path string) *healthRig {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	// 127.0.0.1:9 (discard) refuses: deliveries fail and stay pending.
	n, err := notify.New(config.Notify{Webhook: &config.Webhook{URL: "http://127.0.0.1:9/hook"}, Retry: config.Retry{Initial: time.Hour, MaxBackoff: time.Hour, MaxAge: 48 * time.Hour}}, st.DB(), log)
	if err != nil {
		t.Fatal(err)
	}
	r := &healthRig{st: st, n: n, engine: &fakeEngine{}}
	r.s = NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Notify: n, Log: log, SuperviseEvery: time.Hour,
		Factory:  func(h mobilecore.Host) Engine { r.engine.host = h; return r.engine },
		Recovery: config.Recovery{Disabled: true}, Health: config.Health{AlertAfter: 10 * time.Minute}})
	return r
}

func (r *healthRig) close() { r.s.Close(); r.n.Close(); _ = r.st.Close() }

func (r *healthRig) count(t *testing.T, like string) int {
	t.Helper()
	var c int
	if err := r.st.DB().QueryRow(`SELECT count(*) FROM notify_outbox WHERE event_key LIKE ?`, like).Scan(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

// An unhealthy spell that started before a restart keeps its start time:
// the alert is due alert_after from the real start, not from the restart.
func TestHealthEpisodeTimerSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	t0 := time.Unix(1_800_000_000, 0)
	r := openHealthRig(t, path)
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(t0)
	r.s.evaluateHealth(t0.Add(5 * time.Minute))
	r.close()

	r = openHealthRig(t, path)
	defer r.close()
	r.s.evaluateHealth(t0.Add(6 * time.Minute)) // before Start: not cleared
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(t0.Add(10 * time.Minute))
	if c := r.count(t, "health:sim1:down:%"); c != 1 {
		t.Fatalf("down alerts queued %d, want 1 at alert_after from the real start", c)
	}
	if c := r.count(t, "health:sim1:down:"+itoa(t0.UnixMilli())); c != 1 {
		t.Fatal("alert not keyed by the original episode")
	}
}

// An alert sent before a restart is followed by its recovery notice after
// the restart, and is not sent again.
func TestHealthRecoveryAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	t0 := time.Unix(1_800_000_000, 0)
	r := openHealthRig(t, path)
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(t0)
	r.s.evaluateHealth(t0.Add(11 * time.Minute))
	if c := r.count(t, "health:sim1:down:%"); c != 1 {
		t.Fatalf("down %d", c)
	}
	r.close()

	r = openHealthRig(t, path)
	defer r.close()
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(t0.Add(20 * time.Minute))
	r.engine.mu.Lock()
	r.engine.status = readyStatus
	r.engine.mu.Unlock()
	r.s.evaluateHealth(t0.Add(21 * time.Minute))
	if down, up := r.count(t, "health:sim1:down:%"), r.count(t, "health:sim1:up:%"); down != 1 || up != 1 {
		t.Fatalf("after restart: down=%d up=%d, want 1 and 1", down, up)
	}
	// Episode closed: nothing left to restore.
	r.close()
	r = openHealthRig(t, path)
	r.engine.status = readyStatus
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.engine.mu.Lock()
	r.engine.status = readyStatus
	r.engine.mu.Unlock()
	r.s.evaluateHealth(t0.Add(30 * time.Minute))
	if up := r.count(t, "health:sim1:up:%"); up != 1 {
		t.Fatalf("recovery sent again: %d", up)
	}
	r.close()
}

// Without a sent alert there is no recovery notice, also after a failed
// enqueue.
func TestHealthNoRecoveryWithoutAlert(t *testing.T) {
	r := openHealthRig(t, filepath.Join(t.TempDir(), "gw.db"))
	defer r.close()
	t0 := time.Unix(1_800_000_000, 0)
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(t0)
	if _, err := r.st.DB().Exec("CREATE TRIGGER no_outbox BEFORE INSERT ON notify_outbox BEGIN SELECT RAISE(ABORT, 'simulated'); END"); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(t0.Add(11 * time.Minute))
	if _, err := r.st.DB().Exec("DROP TRIGGER no_outbox"); err != nil {
		t.Fatal(err)
	}
	r.engine.mu.Lock()
	r.engine.status = readyStatus
	r.engine.mu.Unlock()
	r.s.evaluateHealth(t0.Add(12 * time.Minute))
	if down, up := r.count(t, "health:sim1:down:%"), r.count(t, "health:sim1:up:%"); down != 0 || up != 0 {
		t.Fatalf("down=%d up=%d, want no recovery for an alert never queued", down, up)
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// Recovery notices owed for two spells survive a restart together and are
// both queued once the outbox accepts them.
func TestHealthTwoPendingRecoveriesSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	t0 := time.Unix(1_800_000_000, 0)
	r := openHealthRig(t, path)
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.st.DB().Exec("CREATE TRIGGER no_up BEFORE INSERT ON notify_outbox WHEN NEW.event_key LIKE 'health:sim1:up:%' BEGIN SELECT RAISE(ABORT,'up unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	set := func(status string) {
		r.engine.mu.Lock()
		r.engine.status = status
		r.engine.mu.Unlock()
	}
	for _, spell := range []int{0, 20} {
		set(`{"phase":"ike","registered":false}`)
		r.s.evaluateHealth(t0.Add(time.Duration(spell) * time.Minute))
		r.s.evaluateHealth(t0.Add(time.Duration(spell+11) * time.Minute))
		set(readyStatus)
		r.s.evaluateHealth(t0.Add(time.Duration(spell+12) * time.Minute))
	}
	if up := r.count(t, "health:sim1:up:%"); up != 0 {
		t.Fatalf("up queued through the trigger: %d", up)
	}
	if _, err := r.st.DB().Exec("DROP TRIGGER no_up"); err != nil {
		t.Fatal(err)
	}
	r.close()

	r = openHealthRig(t, path)
	defer r.close()
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	set(readyStatus)
	r.s.evaluateHealth(t0.Add(40 * time.Minute))
	for _, since := range []int{0, 20} {
		if c := r.count(t, "health:sim1:up:"+itoa(t0.Add(time.Duration(since)*time.Minute).UnixMilli())); c != 1 {
			t.Fatalf("recovery notice of the spell at +%dm queued %d times, want 1", since, c)
		}
	}
	if e, ok, err := r.st.LoadHealthEpisode(context.Background(), "sim1"); err != nil || ok {
		t.Fatalf("owed notices left after queueing: %+v %v %v", e, ok, err)
	}
}
