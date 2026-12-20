package store

import (
	"context"
	"testing"
	"time"
)

func TestReviewConcatReferenceReuseWithOpenGroup(t *testing.T) {
	s := open(t)
	now := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	old := part(8, 42, 2, 1, "A1")
	old.MessageID = "old-1"
	new1 := part(8, 42, 2, 1, "B1")
	new1.MessageID = "new-1"
	new1.At = "2026-01-02T15:04:01Z"
	new2 := part(8, 42, 2, 2, "B2")
	new2.MessageID = "new-2"
	new2.At = "2026-01-02T15:04:02Z"
	for i, p := range []SMSPart{old, new1, new2} {
		if i == 1 {
			now = now.Add(12 * time.Hour)
		}
		res, err := s.SaveSMSPart(context.Background(), p, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s inserted=%v", p.MessageID, res.Inserted)
		for _, m := range res.Messages {
			t.Logf("assembled=%q", m.Content)
			if m.Content == "A1B2" {
				t.Fatal("assembled unrelated messages as a single complete SMS: A1B2")
			}
		}
	}
}
