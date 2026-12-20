package store

import (
	"context"
	"testing"
	"time"
)

// Two messages reuse a reference within the one-hour window. The carrier
// timestamps identify two pairs, but A2 reaches the gateway after B1.
func TestFollowupInterleavedReference(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	for _, in := range []struct {
		id              string
		seq             int
		stamp, received time.Duration
	}{
		{"A1", 1, 0, 0},
		{"B1", 1, 30 * time.Minute, 30 * time.Minute},
		{"A2", 2, time.Second, 30*time.Minute + 2*time.Second},
		{"B2", 2, 30*time.Minute + time.Second, 30*time.Minute + 3*time.Second},
	} {
		p := part(8, 42, 2, in.seq, in.id)
		p.MessageID = in.id
		p.At = base.Add(in.stamp).Format(time.RFC3339)
		res, err := s.SaveSMSPart(context.Background(), p, base.Add(in.received), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range res.Messages {
			t.Logf("received %s, assembled %q", in.id, m.Content)
		}
	}
	rows, err := s.ListSMS(context.Background(), "sim1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("no SMS retained")
	}
	for _, m := range rows {
		if m.Content == "A1B2" || m.Content == "B1A2" {
			t.Errorf("mixed two messages: %q", m.Content)
		}
	}
}
