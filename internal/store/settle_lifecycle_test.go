package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The labels identify the original messages. The same sender and 8-bit
// reference are reused, as in the project's four-part permutation tests.
func lifecycleSegment(label string, n int, stamp time.Time) SMSPart {
	p := part(8, 73, n, int(label[1]-'0'), label)
	p.At, p.MessageID = stamp.UTC().Format(time.RFC3339), label
	return p
}

func lifecycleSweep(t *testing.T, s *Store, now time.Time) []string {
	t.Helper()
	ctx := context.Background()
	if _, err := s.ExpireSMSParts(ctx, "sim1", now, 24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSMS(ctx, "sim1", 20)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, m := range rows {
		texts = append(texts, m.Content)
	}
	return texts
}

// All four received parts have an unambiguous nearest neighbour but both
// third parts are missing. Expiry should not join parts 4 minutes apart
// when matching parts separated by 1 second are already present.
func TestLifecycleMissingThirdSegments(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	for i, v := range []struct {
		id      string
		seconds int
	}{{"A1", 0}, {"B2", 241}, {"A2", 1}, {"B1", 240}} {
		p := lifecycleSegment(v.id, 3, base.Add(time.Duration(v.seconds)*time.Second))
		save(t, s, p, now.Add(time.Duration(i)*time.Second))
	}
	texts := lifecycleSweep(t, s, now.Add(25*time.Hour))
	t.Logf("at timeout: %q", texts)
	for _, id := range []string{"A1", "A2", "B1", "B2"} {
		if strings.Count(strings.Join(texts, "|"), id) != 1 {
			t.Errorf("missing or duplicated: %s", id)
		}
	}
	for _, text := range texts {
		if strings.Contains(text, "A") && strings.Contains(text, "B") {
			t.Errorf("mixed messages in one incomplete row: %q", text)
		}
	}
}

// A1 and B2 are provisionally grouped. C1 also fits B2. On expiry
// the parts are split into separate incomplete rows. Only B2 is missing
// sequence 1, so late B1 must update that exact row and leave A1 intact.
func TestLifecycleLatePartAfterAmbiguousSplit(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	for i, v := range []struct {
		id      string
		seconds int
	}{{"A1", 0}, {"B2", 121}, {"C1", 240}} {
		save(t, s, lifecycleSegment(v.id, 2, base.Add(time.Duration(v.seconds)*time.Second)), now.Add(time.Duration(i)*time.Second))
	}
	before := lifecycleSweep(t, s, now.Add(25*time.Hour))
	t.Logf("before B1: %q", before)
	if len(before) != 3 {
		t.Fatalf("expected 3 separate incomplete rows, got %q", before)
	}
	var links int
	if err := s.DB().QueryRow("SELECT COUNT(DISTINCT assembled_id) FROM sms_parts WHERE sim='sim1'").Scan(&links); err != nil {
		t.Fatal(err)
	}
	t.Logf("distinct linked SMS IDs=%d for 3 rows", links)
	save(t, s, lifecycleSegment("B1", 2, base.Add(120*time.Second)), now.Add(26*time.Hour))
	texts := lifecycleSweep(t, s, now.Add(26*time.Hour+time.Minute))
	t.Logf("after B1: %q", texts)
	combined := strings.Join(texts, "|")
	for _, label := range []string{"A1", "B1", "B2", "C1"} {
		if n := strings.Count(combined, label); n != 1 {
			t.Errorf("part %s occurs %d times, want 1", label, n)
		}
	}
	if !strings.Contains(combined, "B1B2") {
		t.Error("late B1 did not finish B2")
	}
}

// Both second parts arrive ten seconds before the old first parts time
// out. A sweep while a unique full pairing is held should wait for both.
func TestLifecycleHoldOverlapsTimeout(t *testing.T) {
	s := open(t)
	s.SetConcatSettle(0, 30*time.Second)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	for i, v := range []struct {
		id      string
		seconds int
	}{{"A1", 0}, {"B1", 240}, {"A2", 1}, {"B2", 241}} {
		received := now.Add(time.Duration(i) * time.Second)
		if i >= 2 {
			received = received.Add(24*time.Hour - 12*time.Second)
		}
		p := lifecycleSegment(v.id, 2, base.Add(time.Duration(v.seconds)*time.Second))
		result, err := s.SaveSMSPart(context.Background(), p, received, nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 3 {
			t.Logf("both pairs present, hold ends %s", result.SettleAt.UTC())
		}
	}
	during := lifecycleSweep(t, s, now.Add(24*time.Hour+2*time.Second))
	after := lifecycleSweep(t, s, now.Add(24*time.Hour+35*time.Second))
	t.Logf("during hold: %q; after hold: %q", during, after)
	if len(during) != 0 {
		t.Error("published premature incomplete messages during hold")
	}
	if len(after) != 2 || !strings.Contains(fmt.Sprint(after), "A1A2") || !strings.Contains(fmt.Sprint(after), "B1B2") {
		t.Error("expected A1A2 and B1B2 after hold")
	}
}
