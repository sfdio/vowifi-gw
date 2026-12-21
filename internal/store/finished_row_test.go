package store

import (
	"context"
	"testing"
	"time"
)

// The message row decides whether a late part may rewrite it: parts that
// still say "open" (an earlier version, or a crash between the two writes in
// an older build) cannot make a finished message incomplete again.
func TestFinishedRowNotRewrittenWhenPartsDisagree(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	save(t, s, part(8, 62, 3, 1, "A"), base)
	msgs, err := s.ExpireSMSParts(ctx, "sim1", base.Add(25*time.Hour), 24*time.Hour, nil)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("timeout: %v %+v", err, msgs)
	}
	id := msgs[0].MessageID
	// Simulate a finished row the parts do not know about.
	if _, err := s.DB().Exec(`UPDATE sms SET content='ABC', incomplete=0 WHERE message_id=?`, id); err != nil {
		t.Fatal(err)
	}
	if m, _ := save(t, s, part(8, 62, 3, 2, "B"), base.Add(26*time.Hour)); m != nil {
		t.Fatalf("late part rewrote a finished row: %+v", m)
	}
	if got, _ := s.InboundSMSContent(ctx, "sim1", id); got != "ABC" {
		t.Fatalf("finished row is now %q", got)
	}
}
