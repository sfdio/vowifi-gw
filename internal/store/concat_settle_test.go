package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func settlePart(id string, seq int, text string, scts time.Time) SMSPart {
	p := part(8, 90, 2, seq, text)
	p.MessageID, p.At = id, scts.Format(time.RFC3339)
	return p
}

// A message whose parts are further apart than the part spread (but within
// the SCTS window) is held: completed by the sweep once the hold passed
// without a competing part, as a complete message.
func TestConcatLooseMessageCompletesAfterHold(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	scts := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := scts.Add(5 * time.Minute)
	save(t, s, settlePart("l1", 1, "Lima-1 ", scts), now)
	res, err := s.SaveSMSPart(ctx, settlePart("l2", 2, "Lima-2", scts.Add(90*time.Second)), now.Add(time.Second), nil)
	if err != nil || len(res.Messages) != 0 || !res.SettleAt.Equal(now.Add(time.Second+DefaultSettleHold)) {
		t.Fatalf("held part: %+v %v", res, err)
	}
	if out, _ := s.ExpireSMSParts(ctx, "sim1", now.Add(10*time.Second), 24*time.Hour, nil); len(out) != 0 {
		t.Fatalf("completed during the hold: %+v", out)
	}
	out, err := s.ExpireSMSParts(ctx, "sim1", res.SettleAt, 24*time.Hour, nil)
	if err != nil || len(out) != 1 || out[0].Content != "Lima-1 Lima-2" {
		t.Fatalf("after the hold: %+v %v", out, err)
	}
}

// Two messages whose parts could pair either way equally well: nothing
// decides, so at the timeout each part is stored on its own, never as a
// complete guess (the full held groups are split).
func TestConcatUndecidablePairsSplitAtTimeout(t *testing.T) {
	s := open(t)
	s.SetConcatSettle(0, 0) // hold every message, so the groups fill up
	ctx := context.Background()
	scts := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := scts.Add(time.Minute)
	for i, p := range []SMSPart{
		settlePart("a1", 1, "Alpha-1 ", scts), settlePart("a2", 2, "Alpha-2", scts.Add(5*time.Second)),
		settlePart("b1", 1, "Bravo-1 ", scts), settlePart("b2", 2, "Bravo-2", scts.Add(5*time.Second)),
	} {
		if m, _ := save(t, s, p, now.Add(time.Duration(i)*time.Second)); m != nil {
			t.Fatalf("completed while undecidable: %+v", m)
		}
	}
	out, err := s.ExpireSMSParts(ctx, "sim1", now.Add(25*time.Hour), 24*time.Hour, nil)
	if err != nil || len(out) != 4 {
		t.Fatalf("expired %+v %v", out, err)
	}
	for _, m := range out {
		if !strings.HasPrefix(m.Content, IncompleteMarker) || strings.Count(m.Content, "-") != 1 {
			t.Fatalf("not a single incomplete part: %q", m.Content)
		}
	}
}
