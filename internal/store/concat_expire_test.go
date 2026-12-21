package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

type expireOutcome struct{ total, grouped, mixed, lost, fragmented int }

// missingThirdPermutations stores the first two parts of two 3-part
// messages A and B (same sender and reference, fictional data) in every
// arrival order and expires them. The parts of one message are 1 s apart
// (SCTS), the first parts of A and B gap apart.
func missingThirdPermutations(t *testing.T, s *Store, gap time.Duration) expireOutcome {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	names := []string{"A1", "A2", "B1", "B2"}
	var o expireOutcome
	var permute func(int)
	permute = func(n int) {
		if n < len(names) {
			for i := n; i < len(names); i++ {
				names[i], names[n] = names[n], names[i]
				permute(n + 1)
				names[i], names[n] = names[n], names[i]
			}
			return
		}
		o.total++
		sim := fmt.Sprintf("third-%s-%02d", gap, o.total)
		for i, id := range names {
			seq := int(id[1] - '0')
			p := part(8, 73, 3, seq, id)
			p.SIM, p.MessageID = sim, id
			stamp := base.Add(time.Duration(seq-1) * time.Second)
			if id[0] == 'B' {
				stamp = stamp.Add(gap)
			}
			p.At = stamp.Format(time.RFC3339)
			if _, err := s.SaveSMSPart(ctx, p, now.Add(time.Duration(i)*time.Second), nil); err != nil {
				t.Fatal(err)
			}
		}
		rows, err := s.ExpireSMSParts(ctx, sim, now.Add(25*time.Hour), 24*time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		var texts []string
		seen := map[string]bool{}
		for _, r := range rows {
			texts = append(texts, r.Content)
			seen[r.Content] = true
			if strings.Contains(r.Content, "A") && strings.Contains(r.Content, "B") {
				o.mixed++
				t.Errorf("gap %s order %v: mixed %q", gap, names, r.Content)
			}
		}
		joined := strings.Join(texts, "|")
		for _, id := range names {
			if strings.Count(joined, id) != 1 {
				o.lost++
				t.Errorf("gap %s order %v: %s missing or duplicated in %q", gap, names, id, joined)
				break
			}
		}
		switch {
		case len(rows) == 2 && seen["[incomplete] A1A2[…]"] && seen["[incomplete] B1B2[…]"]:
			o.grouped++
		case len(rows) == 4:
			o.fragmented++
		}
		if open, _ := s.OpenSMSParts(ctx, sim); open != 0 {
			t.Errorf("gap %s order %v: %d parts left open", gap, names, open)
		}
	}
	permute(0)
	return o
}

// Two 3-part messages that reused a reference both lose their third part.
// At the timeout no order joins parts of A with parts of B. With the
// default part spread the two pairs are within it of each other and
// nothing else is, so each pair is one incomplete message; with a part
// spread of 0 nothing is close enough to decide and every part is stored
// on its own.
func TestExpireMissingLastPartsNeverMixes(t *testing.T) {
	for _, holdAll := range []bool{false, true} {
		s := open(t)
		if holdAll {
			s.SetConcatSettle(0, 0)
		}
		gaps := []time.Duration{0, 30 * time.Second, 2 * time.Minute, 4 * time.Minute}
		if holdAll {
			gaps = []time.Duration{0, 4 * time.Minute} // keep the race runs short
		}
		for _, gap := range gaps {
			o := missingThirdPermutations(t, s, gap)
			t.Logf("holdAll=%v gap=%s orders=%d grouped=%d fragmented=%d mixed=%d lost=%d", holdAll, gap, o.total, o.grouped, o.fragmented, o.mixed, o.lost)
			if o.total != 24 {
				t.Fatalf("%d orders", o.total)
			}
			if !holdAll && gap >= 2*time.Minute && o.grouped != 24 {
				t.Errorf("gap %s: only %d/24 orders kept each pair together", gap, o.grouped)
			}
		}
	}
}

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

// The timeout of old parts waits while the hold of a part received since
// is running: a part arriving during the hold decides between them.
func TestExpiryWaitsForRunningHold(t *testing.T) {
	s := open(t)
	s.SetConcatSettle(0, 30*time.Second)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	t0 := base.Add(10 * time.Minute)
	seg := func(label string, sec int) SMSPart {
		p := part(8, 73, 2, int(label[1]-'0'), label)
		p.MessageID, p.At = label, base.Add(time.Duration(sec)*time.Second).Format(time.RFC3339)
		return p
	}
	save(t, s, seg("A1", 0), t0)
	save(t, s, seg("B1", 2), t0.Add(time.Second))
	save(t, s, seg("X2", 1), t0.Add(24*time.Hour-10*time.Second))
	if out, err := s.ExpireSMSParts(ctx, "sim1", t0.Add(24*time.Hour+2*time.Second), 24*time.Hour, nil); err != nil || len(out) != 0 {
		t.Fatalf("expired during the hold: %+v %v", out, err)
	}
	save(t, s, seg("Y2", 3), t0.Add(24*time.Hour+5*time.Second))
	out, err := s.ExpireSMSParts(ctx, "sim1", t0.Add(24*time.Hour+40*time.Second), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range out {
		got[m.Content] = true
	}
	if len(out) != 2 || !got["A1X2"] || !got["B1Y2"] {
		t.Fatalf("after the hold: %+v", out)
	}
}
