package store

import (
	"context"
	"testing"
)

// Several recovery notices can be owed at once, one per spell; a row
// written by a version with a single owed notice is still read.
func TestHealthPendingRecoveries(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if _, err := s.DB().Exec(`INSERT INTO health_episodes (sim, since_ms, alerted, up_since_ms, up_at_ms, up_detail) VALUES ('sim1', 0, 0, 1000, 2000, 'legacy')`); err != nil {
		t.Fatal(err)
	}
	e, ok, err := s.LoadHealthEpisode(ctx, "sim1")
	if err != nil || !ok || len(e.Pending) != 1 || e.Pending[0] != (PendingUp{1000, 2000, "legacy"}) {
		t.Fatalf("legacy %+v %v %v", e, ok, err)
	}
	e = HealthEpisode{SinceMs: 9000, Alerted: true, Pending: []PendingUp{{1000, 2000, "legacy"}, {3000, 4000, "second"}}}
	if err := s.SaveHealthEpisode(ctx, "sim1", e); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.LoadHealthEpisode(ctx, "sim1")
	if err != nil || !ok || !got.Equal(e) {
		t.Fatalf("round trip %+v %v %v", got, ok, err)
	}
	// The first notice is queued: only the second stays owed.
	e = HealthEpisode{Pending: []PendingUp{{3000, 4000, "second"}}}
	if err := s.SaveHealthEpisode(ctx, "sim1", e); err != nil {
		t.Fatal(err)
	}
	if got, ok, err = s.LoadHealthEpisode(ctx, "sim1"); err != nil || !ok || !got.Equal(e) {
		t.Fatalf("after first queued %+v %v %v", got, ok, err)
	}
	if err := s.SaveHealthEpisode(ctx, "sim1", HealthEpisode{}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err = s.LoadHealthEpisode(ctx, "sim1"); err != nil || ok {
		t.Fatalf("cleared episode still loaded: %v %v", ok, err)
	}
}
