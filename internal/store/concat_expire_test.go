package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// One message with parts missing and nothing competing is still stored as
// one incomplete message, whatever the part spread.
func TestExpireUncontestedPartsStayTogether(t *testing.T) {
	for _, holdAll := range []bool{false, true} {
		s := open(t)
		if holdAll {
			s.SetConcatSettle(0, 0)
		}
		base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
		now := base.Add(10 * time.Minute)
		for i, seq := range []int{3, 1} {
			p := part(8, 9, 4, seq, fmt.Sprintf("x%d", seq))
			p.At = base.Add(time.Duration(seq) * 100 * time.Second).Format(time.RFC3339)
			save(t, s, p, now.Add(time.Duration(i)*time.Second))
		}
		rows, err := s.ExpireSMSParts(context.Background(), "sim1", now.Add(25*time.Hour), 24*time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Content != "[incomplete] x1[…]x3[…]" {
			t.Fatalf("holdAll=%v: %+v", holdAll, rows)
		}
	}
}

// A plan of several messages that waits for the hold marks every part of
// the plan pending, not only the parts of its first message that waits.
func TestHeldPlanMarksAllItsParts(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	mk := func(row int64, seq, sec int) storedPart {
		return storedPart{rowID: row, seq: seq, content: fmt.Sprint(row), at: base.Add(time.Duration(sec) * time.Second).Format(time.RFC3339), alphabet: "", lock: -1, shift: -1}
	}
	// A1 A2 within the part spread, B1 B2 exactly the part spread apart.
	pool := []storedPart{mk(1, 1, 0), mk(2, 2, 1), mk(3, 1, 240), mk(4, 2, 300)}
	chosen, pending := decideSettle(candidatesOf(pool, 2, DefaultSCTSWindow, DefaultPartSpread), false)
	if len(chosen) != 0 {
		t.Fatalf("completed %d messages during the hold", len(chosen))
	}
	for row := int64(1); row <= 4; row++ {
		if !pending[row] {
			t.Errorf("row %d of the held plan is not pending", row)
		}
	}
}
