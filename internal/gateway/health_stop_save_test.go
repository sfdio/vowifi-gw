package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A user's stop whose end of the spell cannot be saved reports it, and a
// clean Close saves it once storage works again.
func TestStopReportsUnsavedEndAndCloseSavesIt(t *testing.T) {
	r := openHealthRig(t, filepath.Join(t.TempDir(), "gw.db"))
	additionalDown(t, r, time.Unix(1800000000, 0))
	if _, err := r.st.DB().Exec("CREATE TRIGGER fail_episode_delete BEFORE DELETE ON health_episodes BEGIN SELECT RAISE(ABORT,'temporary failure'); END"); err != nil {
		t.Fatal(err)
	}
	if err := r.s.Stop(); err == nil {
		t.Fatal("Stop returned nil although the end of the spell was not saved")
	}
	if _, err := r.st.DB().Exec("DROP TRIGGER fail_episode_delete"); err != nil {
		t.Fatal(err)
	}
	if err := r.s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	e, found, err := r.st.LoadHealthEpisode(context.Background(), "sim1")
	if err != nil {
		t.Fatal(err)
	}
	if found && (e.SinceMs != 0 || e.Alerted) {
		t.Fatalf("ended spell not saved at Close: %+v", e)
	}
	r.n.Close()
	_ = r.st.Close()
}
