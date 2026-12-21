package store

import (
	"context"
	"testing"
	"time"
)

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
