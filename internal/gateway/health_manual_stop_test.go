package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A user's Stop ends the open spell at once and durably, with no recovery
// notice; a daemon shutdown (Close) keeps it, so the restarted daemon still
// sends the recovery notice it owes.
func TestHealthManualStopVersusShutdown(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		name   string
		manual bool
		ups    int
	}{{"manual stop", true, 0}, {"shutdown", false, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gw.db")
			r := openHealthRig(t, path)
			if err := r.s.Start(); err != nil {
				t.Fatal(err)
			}
			r.s.evaluateHealth(t0)
			r.s.evaluateHealth(t0.Add(11 * time.Minute))
			if c := r.count(t, "health:sim1:down:%"); c != 1 {
				t.Fatalf("down rows %d", c)
			}
			if tc.manual {
				if err := r.s.Stop(); err != nil {
					t.Fatal(err)
				}
				// Persisted before any further health evaluation.
				e, _, err := r.st.LoadHealthEpisode(context.Background(), "sim1")
				if err != nil || e.SinceMs != 0 || e.Alerted || len(e.Pending) != 0 {
					t.Fatalf("after Stop: %+v err %v, want no open spell and nothing owed", e, err)
				}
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
			r.s.evaluateHealth(t0.Add(12 * time.Minute))
			if c := r.count(t, "health:sim1:up:%"); c != tc.ups {
				t.Fatalf("up rows %d, want %d", c, tc.ups)
			}
		})
	}
}
