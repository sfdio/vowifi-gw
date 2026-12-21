package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Two messages have the same sender, reference width, reference and total.
// Service-centre timestamps of each pair differ by one second, the messages
// by 30 minutes. The gateway starts receiving them after both were sent.
func TestEdgeAllFourPartArrivalOrders(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	names := []string{"A1", "A2", "B1", "B2"}
	s := open(t)
	mixed, correct, incomplete, other, total := 0, 0, 0, 0, 0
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
		total++
		sim := fmt.Sprintf("case-%02d", total)
		for j, id := range names {
			seq := int(id[1] - '0')
			p := part(8, 42, 2, seq, id)
			p.SIM, p.MessageID = sim, id
			stamp := base.Add(time.Duration(seq-1) * time.Second)
			if id[0] == 'B' {
				stamp = stamp.Add(30 * time.Minute)
			}
			p.At = stamp.Format(time.RFC3339)
			if _, err := s.SaveSMSPart(ctx, p, base.Add(31*time.Minute+time.Duration(j)*time.Second), nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.ExpireSMSParts(ctx, sim, base.Add(26*time.Hour), 24*time.Hour, nil); err != nil {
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
				t.Errorf("order %v: part %s missing or duplicated in %q", names, label, joined)
			}
		}
		switch {
		case seen["A1B2"] || seen["B1A2"]:
			mixed++
			t.Logf("mixed: %s -> %v", strings.Join(names, " "), seen)
		case len(rows) == 2 && seen["A1A2"] && seen["B1B2"]:
			correct++
		case incompleteOnly:
			incomplete++
		default:
			other++
		}
	}
	permute(0)
	t.Logf("orders=%d correct_pairs=%d mixed=%d incomplete_only=%d other=%d", total, correct, mixed, incomplete, other)
	if total != 24 || mixed > 0 {
		t.Errorf("cross-assembly in %d/%d permutations", mixed, total)
	}
}

// Part retention should never let a duplicate turn a complete SMS back into
// an incomplete one, even at the edge of the deduplication window.
func TestEdgeRetentionPreservesArchivedSMS(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	parts := []SMSPart{part(8, 53, 3, 1, "A"), part(8, 53, 3, 2, "B"), part(8, 53, 3, 3, "C")}
	for i, p := range parts {
		if _, err := s.SaveSMSPart(ctx, p, now.Add(time.Duration(i)*2*time.Minute), nil); err != nil {
			t.Fatal(err)
		}
	}
	before, err := s.ListSMS(ctx, "sim1", 10)
	if err != nil || len(before) != 1 || before[0].Content != "ABC" {
		t.Fatalf("setup %v %v", before, err)
	}
	cutoff := now.Add(7*24*time.Hour + 3*time.Minute)
	if _, err = s.ExpireSMSParts(ctx, "sim1", cutoff, 24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveSMSPart(ctx, parts[0], cutoff.Add(time.Second), nil); err != nil {
		t.Fatal(err)
	}
	after, err := s.ListSMS(ctx, "sim1", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range after {
		if m.MessageID == before[0].MessageID {
			if m.Content != "ABC" {
				t.Fatalf("archived row changed from ABC to %q after retention sweep and replay of part 1", m.Content)
			}
			return
		}
	}
	t.Fatal("original SMS disappeared")
}
