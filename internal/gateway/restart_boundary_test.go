package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// A process starts with an already complete pair held on disk. The initial
// sweep sees one more second of hold. No new arrival will set a timer.
// (AOSP model: there is no hold; the pair is stored when its second part
// arrives, before the restart, and the assertions still hold.)
func TestLifecycleHeldMessageAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.db")
	ctx := context.Background()
	origin := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	boot := origin.Add(10 * time.Minute)
	var due time.Time
	func() {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		for i, body := range []string{"one", "two"} {
			p := store.SMSPart{SIM: "sim1", MessageID: body, Sender: "+15550100001", Content: body, At: origin.Add(time.Duration(i) * 90 * time.Second).Format(time.RFC3339), RefBits: 8, Ref: 71, Total: 2, Seq: i + 1, LockingShift: -1, SingleShift: -1}
			res, err := st.SaveSMSPart(ctx, p, boot.Add(time.Duration(i-30)*time.Second), nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = res // res.SettleAt was removed with the hold: the pair is complete as soon as part two is stored
		}
		due = boot.Add(time.Second) // the hold the previous model reported
	}()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	start := time.Now()
	clock := func() time.Time { return boot.Add(time.Since(start)) }
	s := NewSession(config.SIM{ID: "sim1"}, Deps{Store: st, Clock: clock, SuperviseEvery: time.Hour, Recovery: config.Recovery{Disabled: true},
		Factory: func(h mobilecore.Host) Engine { return &fakeEngine{host: h} }})
	defer s.Close()
	for clock().Before(due.Add(1500 * time.Millisecond)) {
		list, err := st.ListSMS(ctx, "sim1", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) > 0 {
			if len(list) != 1 || list[0].Content != "onetwo" {
				t.Fatalf("unexpected rows: %+v", list)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	open, err := st.OpenSMSParts(ctx, "sim1")
	if err != nil {
		t.Fatal(err)
	}
	t.Fatalf("restart with 1s left on hold: no SMS after 2.5s, open parts=%d", open)
}

// A manual stop succeeded from the caller's perspective but episode
// deletion failed. Storage recovers before a clean shutdown, with no
// intervening periodic evaluation. The restart must not resurrect the
// manually stopped episode.
func TestLifecycleStopWriteFailureThenShutdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.db")
	start := time.Unix(1800000000, 0)
	func() {
		r := openHealthRig(t, path)
		defer r.close()
		additionalDown(t, r, start)
		if _, err := r.st.DB().Exec("CREATE TRIGGER delay_episode_delete BEFORE DELETE ON health_episodes BEGIN SELECT RAISE(ABORT,'temporary failure'); END"); err != nil {
			t.Fatal(err)
		}
		stopErr := r.s.Stop()
		if _, err := r.st.DB().Exec("DROP TRIGGER delay_episode_delete"); err != nil {
			t.Fatal(err)
		}
		e, found, err := r.st.LoadHealthEpisode(context.Background(), "sim1")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("Stop returned %v, persisted open=%v alerted=%v", stopErr, found && e.SinceMs != 0, e.Alerted)
	}()
	r := openHealthRig(t, path)
	defer r.close()
	additionalReady(t, r, start.Add(12*time.Minute))
	if c := r.count(t, "health:sim1:up:%"); c != 0 {
		t.Fatalf("manual stop, temporary write failure and clean shutdown produced %d stale up notices", c)
	}
}
