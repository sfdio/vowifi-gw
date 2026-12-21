package gateway

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// openNoChannelRig is openHealthRig with no notification channel.
func openNoChannelRig(t *testing.T, path string) *healthRig {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n, err := notify.New(config.Notify{}, st.DB(), log)
	if err != nil {
		t.Fatal(err)
	}
	r := &healthRig{st: st, n: n, engine: &fakeEngine{}}
	r.s = NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Notify: n, Log: log, SuperviseEvery: time.Hour,
		Factory:  func(h mobilecore.Host) Engine { r.engine.host = h; return r.engine },
		Recovery: config.Recovery{Disabled: true}, Health: config.Health{AlertAfter: 10 * time.Minute}})
	return r
}

// The down alert went out, then the daemon restarted without a channel and
// the SIM recovered there. The recovery notice it owes is kept (in memory
// and in the store) until a channel exists again, then queued once.
func TestHealthRecoveryOwedWhileNoChannel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	t0 := time.Unix(1_800_000_000, 0)
	r := openHealthRig(t, path)
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.s.evaluateHealth(t0)
	r.s.evaluateHealth(t0.Add(11 * time.Minute))
	if c := r.count(t, "health:sim1:down:%"); c != 1 {
		t.Fatalf("down rows %d", c)
	}
	r.close() // daemon shutdown with the spell open

	r = openNoChannelRig(t, path)
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.engine.mu.Lock()
	r.engine.status = readyStatus
	r.engine.mu.Unlock()
	for i := 0; i < 3; i++ {
		r.s.evaluateHealth(t0.Add(time.Duration(12+i) * time.Minute))
	}
	e, _, err := r.st.LoadHealthEpisode(context.Background(), "sim1")
	if err != nil || len(e.Pending) != 1 || e.SinceMs != 0 {
		t.Fatalf("with no channel: episode %+v err %v, want the spell ended and one owed recovery notice", e, err)
	}
	if c := r.count(t, "health:sim1:up:%"); c != 0 {
		t.Fatalf("up rows with no channel: %d", c)
	}
	r.close()

	r = openHealthRig(t, path)
	defer r.close()
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.engine.mu.Lock()
	r.engine.status = readyStatus
	r.engine.mu.Unlock()
	r.s.evaluateHealth(t0.Add(20 * time.Minute))
	r.s.evaluateHealth(t0.Add(21 * time.Minute))
	if c := r.count(t, "health:sim1:up:%"); c != 1 {
		t.Fatalf("after the channel returned: up rows %d, want 1", c)
	}
	if e, _, _ := r.st.LoadHealthEpisode(context.Background(), "sim1"); len(e.Pending) != 0 {
		t.Fatalf("still owed after queuing: %+v", e)
	}
}
