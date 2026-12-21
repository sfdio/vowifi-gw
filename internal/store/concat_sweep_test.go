package store

import (
	"context"
	"testing"
	"time"
)

// SweepSMSParts reports the next deadline: the end of a running hold, else
// the timeout of the oldest open part, and zero once nothing is open.
func TestSweepReportsNextDeadline(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	t0 := base.Add(10 * time.Minute)
	r, err := s.SweepSMSParts(ctx, "sim1", t0, 24*time.Hour, nil)
	if err != nil || !r.Next.IsZero() {
		t.Fatalf("empty store: next %s, %v", r.Next, err)
	}
	// Two parts 90 s apart (SCTS): complete, but held for DefaultSettleHold.
	for i, body := range []string{"one", "two"} {
		p := part(8, 71, 2, i+1, body)
		p.MessageID, p.At = body, base.Add(time.Duration(i)*90*time.Second).Format(time.RFC3339)
		save(t, s, p, t0.Add(time.Duration(i)*time.Second))
	}
	// An unrelated open part of a 3-part message.
	lone := part(8, 72, 3, 1, "lone")
	lone.MessageID = "lone"
	save(t, s, lone, t0.Add(2*time.Second))
	r, err = s.SweepSMSParts(ctx, "sim1", t0.Add(5*time.Second), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := t0.Add(time.Second + DefaultSettleHold); len(r.Messages) != 0 || !r.Next.Equal(want) {
		t.Fatalf("during the hold: %d messages, next %s, want %s", len(r.Messages), r.Next, want)
	}
	r, err = s.SweepSMSParts(ctx, "sim1", r.Next, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := t0.Add(2*time.Second + 24*time.Hour); len(r.Messages) != 1 || r.Messages[0].Content != "onetwo" || !r.Next.Equal(want) {
		t.Fatalf("after the hold: %+v, next %s, want %s", r.Messages, r.Next, want)
	}
	r, err = s.SweepSMSParts(ctx, "sim1", r.Next, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Messages) != 1 || !r.Next.IsZero() {
		t.Fatalf("after the timeout: %+v, next %s", r.Messages, r.Next)
	}
}
