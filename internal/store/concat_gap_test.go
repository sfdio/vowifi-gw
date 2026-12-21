package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

type gapOutcome struct{ total, correct, mixed, incomplete, other int }

// gapPermutations stores two 2-part messages A and B with the same sender,
// reference and total in every arrival order. The parts of one message are
// 1 s apart (SCTS), the first parts of the two messages gap apart; all four
// arrive 1 s apart after both were sent.
func gapPermutations(t *testing.T, s *Store, gap time.Duration) gapOutcome {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	names := []string{"A1", "A2", "B1", "B2"}
	var o gapOutcome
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
		sim := fmt.Sprintf("gap-%s-%02d", gap, o.total)
		for j, id := range names {
			seq := int(id[1] - '0')
			p := part(8, 42, 2, seq, id)
			p.SIM, p.MessageID = sim, id
			stamp := base.Add(time.Duration(seq-1) * time.Second)
			if id[0] == 'B' {
				stamp = stamp.Add(gap)
			}
			p.At = stamp.Format(time.RFC3339)
			if _, err := s.SaveSMSPart(ctx, p, base.Add(gap+time.Minute+time.Duration(j)*time.Second), nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.ExpireSMSParts(ctx, sim, base.Add(gap+26*time.Hour), 24*time.Hour, nil); err != nil {
			t.Fatal(err)
		}
		rows, err := s.ListSMS(ctx, sim, 20)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		incompleteOnly := len(rows) > 0
		var texts []string
		for _, m := range rows {
			seen[m.Content] = true
			incompleteOnly = incompleteOnly && strings.HasPrefix(m.Content, IncompleteMarker)
			texts = append(texts, m.Content)
		}
		joined := strings.Join(texts, "|")
		for _, label := range names {
			if strings.Count(joined, label) != 1 {
				t.Errorf("gap %s order %v: part %s missing or duplicated in %q", gap, names, label, joined)
			}
		}
		if open, _ := s.OpenSMSParts(ctx, sim); open != 0 {
			t.Errorf("gap %s order %v: %d parts left open", gap, names, open)
		}
		switch {
		case seen["A1B2"] || seen["B1A2"]:
			o.mixed++
			t.Logf("gap %s mixed: %s -> %q", gap, strings.Join(names, " "), joined)
		case len(rows) == 2 && seen["A1A2"] && seen["B1B2"]:
			o.correct++
		case incompleteOnly:
			o.incomplete++
		default:
			o.other++
		}
	}
	permute(0)
	return o
}

var gapTable = []time.Duration{time.Second, 30 * time.Second, 2 * time.Minute, 4 * time.Minute, 6 * time.Minute, 30 * time.Minute}

// With the defaults (5 min window, 1 min part spread, 30 s hold) no order
// cross-assembles once the messages are further apart than the part
// spread. Closer than that, the two pairs are indistinguishable from one
// message as soon as the first two parts that arrive happen to complete
// one another (8 of 24 orders); that limit is logged, not asserted.
func TestConcatGapTableDefaults(t *testing.T) {
	s := open(t)
	for _, gap := range gapTable {
		o := gapPermutations(t, s, gap)
		t.Logf("defaults gap=%s orders=%d correct=%d mixed=%d incomplete_only=%d other=%d", gap, o.total, o.correct, o.mixed, o.incomplete, o.other)
		if o.total != 24 {
			t.Fatalf("gap %s: %d orders", gap, o.total)
		}
		if gap > DefaultPartSpread && o.mixed != 0 {
			t.Errorf("gap %s: cross-assembly in %d/24 orders", gap, o.mixed)
		}
		if gap > DefaultPartSpread && o.correct != 24 {
			t.Errorf("gap %s: only %d/24 orders gave both messages", gap, o.correct)
		}
	}
}

// With concat_part_spread 0 every multipart message waits for the hold, so
// no order cross-assembles at any gap (the parts arrive within the hold of
// each other).
func TestConcatGapTableHoldEveryMessage(t *testing.T) {
	s := open(t)
	s.SetConcatSettle(0, 0)
	for _, gap := range gapTable {
		o := gapPermutations(t, s, gap)
		t.Logf("spread=0 gap=%s orders=%d correct=%d mixed=%d incomplete_only=%d other=%d", gap, o.total, o.correct, o.mixed, o.incomplete, o.other)
		if o.total != 24 || o.mixed != 0 {
			t.Errorf("gap %s: cross-assembly in %d/%d orders", gap, o.mixed, o.total)
		}
	}
}
