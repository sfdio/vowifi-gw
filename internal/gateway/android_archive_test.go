package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// Count both the records created immediately upon replacement and those
// created at timeout. A single loopback channel keeps the outbox observable.
func TestAndroidReviewDisplacedTextAndOutbox(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "archive.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	n, err := notify.New(config.Notify{Webhook: &config.Webhook{URL: srv.URL}, Retry: config.Retry{Initial: time.Hour, MaxBackoff: time.Hour, MaxAge: 48 * time.Hour}}, st.DB(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	now := time.Date(2026, 1, 2, 3, 14, 0, 0, time.UTC)
	for _, total := range []int{2, 3} {
		order := []string{"A1", "A2", "B1", "B2"}
		count, mixed, rowsSeen, queued, displaced := 0, 0, 0, 0, 0
		var walk func(int)
		walk = func(i int) {
			if i < len(order) {
				for j := i; j < len(order); j++ {
					order[i], order[j] = order[j], order[i]
					walk(i + 1)
					order[i], order[j] = order[j], order[i]
				}
				return
			}
			count++
			sim := fmt.Sprintf("parts%d-%d", total, count)
			s := &Session{ID: sim, store: st, notify: n}
			var batch []store.SMSPart
			for j, label := range order {
				offset := int(label[1] - '1')
				if label[0] == 'B' {
					offset += 240
				}
				p := store.SMSPart{SIM: sim, MessageID: label, Sender: "+15550100001", Content: label, At: now.Add(time.Duration(offset-600) * time.Second).Format(time.RFC3339), RefBits: 8, Ref: 73, Total: total, Seq: int(label[1] - '0'), LockingShift: -1, SingleShift: -1}
				batch = append(batch, p)
				res, err := st.SaveSMSPart(ctx, p, now.Add(time.Duration(j)*time.Second), s.outboxHook)
				if err != nil {
					t.Fatal(err)
				}
				displaced += len(res.Replaced)
			}
			if _, err := st.SweepSMSParts(ctx, sim, now.Add(25*time.Hour), 24*time.Hour, s.outboxHook); err != nil {
				t.Fatal(err)
			}
			for _, p := range batch {
				res, err := st.SaveSMSPart(ctx, p, now.Add(26*time.Hour), s.outboxHook)
				if err != nil || res.Inserted || len(res.Messages) != 0 {
					t.Fatalf("replay: %+v %v", res, err)
				}
			}
			rows, err := st.ListSMS(ctx, sim, 20)
			if err != nil {
				t.Fatal(err)
			}
			rowsSeen += len(rows)
			joint, hasMix := "", false
			for _, m := range rows {
				joint += m.Content + "|"
				if strings.Contains(m.Content, "A") && strings.Contains(m.Content, "B") {
					hasMix = true
				}
				var matches int
				if err := st.DB().QueryRow("SELECT count(*) FROM notify_outbox WHERE sim=? AND event_key=?", sim, "sms:"+sim+":"+m.MessageID).Scan(&matches); err != nil || matches != 1 {
					t.Fatalf("outbox row count %d err=%v", matches, err)
				}
			}
			if hasMix {
				mixed++
			}
			for _, id := range order {
				if strings.Count(joint, id) != 1 {
					t.Fatalf("order=%v missing or duplicated %s in %s", order, id, joint)
				}
			}
			var notifications int
			if err := st.DB().QueryRow("SELECT count(*) FROM notify_outbox WHERE sim=?", sim).Scan(&notifications); err != nil || notifications != len(rows) {
				t.Fatalf("outbox=%d rows=%d err=%v", notifications, len(rows), err)
			}
			queued += notifications
		}
		walk(0)
		t.Logf("total=%d permutations=%d mixed=%d displacements=%d SMS rows=%d outbox rows=%d all segment labels exactly once", total, count, mixed, displaced, rowsSeen, queued)
	}
}

// The old group reached the deadline but its sweep could not commit.
// A later arrival must not silently turn the stale group into a full SMS.
func TestAndroidReviewArrivalAfterFailedSweep(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "clock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	start := time.Date(2026, 1, 2, 3, 14, 0, 0, time.UTC)
	current := start
	s := &Session{ID: "sim1", store: st, concatTimeout: 24 * time.Hour, clock: func() time.Time { return current }, health: newHealthMonitor(config.Health{})}
	s.log = slog.Default()
	if err := s.StoreSMS(partEvent("old", 8, 76, 2, 1, "A1")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec("CREATE TRIGGER fail_sweep BEFORE INSERT ON sms BEGIN SELECT RAISE(ABORT,'temporary database failure'); END"); err != nil {
		t.Fatal(err)
	}
	current = start.Add(24 * time.Hour)
	if _, err := st.SweepSMSParts(ctx, s.ID, current, s.concatTimeout, s.outboxHook); err == nil {
		t.Fatal("expected failed sweep")
	}
	if _, err := st.DB().Exec("DROP TRIGGER fail_sweep"); err != nil {
		t.Fatal(err)
	}
	current = current.Add(5 * time.Second)
	tail := strings.Replace(partEvent("later", 8, 76, 2, 2, "B2"), "2026-01-02T03:04:02Z", "2026-01-03T03:14:04Z", 1)
	if err := s.StoreSMS(tail); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SweepSMSParts(ctx, s.ID, current.Add(time.Minute), s.concatTimeout, s.outboxHook); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListSMS(ctx, s.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	open, err := st.OpenSMSParts(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Content != store.IncompleteMarker+"A1"+store.MissingPartMarker || open != 1 {
		t.Fatalf("expected expired A1 and waiting B2, got rows=%+v open=%d", rows, open)
	}
}
