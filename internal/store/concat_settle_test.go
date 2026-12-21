package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

// With two known encodings under one key, unknown-encoding parts form an
// expiry partition of their own: each partition has its own deadline.
func TestSettleUnknownEncodingPartition(t *testing.T) {
	s := open(t)
	t0 := aospAt.Add(time.Minute)
	g := seg("g1", 8, 90, 3, 1, "G", 0)
	g.Alphabet, g.Payload = "gsm7", []byte{'G'}
	u := seg("u1", 8, 90, 3, 1, "U", 1)
	u.Alphabet, u.Payload = "ucs2", []byte{0, 'U'}
	x := seg("x2", 8, 90, 3, 2, "X", 2)
	mustSave(t, s, g, t0)
	mustSave(t, s, u, t0)
	mustSave(t, s, x, t0.Add(10*time.Hour))
	r, err := s.SweepSMSParts(context.Background(), "sim1", t0.Add(24*time.Hour), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Messages) != 2 || len(r.Expired) != 2 || openParts(t, s) != 1 || !r.Next.Equal(t0.Add(34*time.Hour)) {
		t.Fatalf("sweep: %+v open=%d", r, openParts(t, s))
	}
	for _, m := range r.Messages {
		if m.Content != IncompleteMarker+"G"+MissingPartMarker+MissingPartMarker && m.Content != IncompleteMarker+"U"+MissingPartMarker+MissingPartMarker {
			t.Fatalf("unexpected %q", m.Content)
		}
	}
}

// A new part settles the timed-out parts of its key in its own
// transaction. When that transaction fails, nothing is stored and the
// retry settles the same way.
func TestSaveSettlesExpiredAndStaysRetryable(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	t0 := aospAt
	mustSave(t, s, seg("a1", 8, 91, 2, 1, "A1", 0), t0)
	late := seg("b2", 8, 91, 2, 2, "B2", 90000)
	at := t0.Add(24*time.Hour + 5*time.Second)
	failing := func(context.Context, *sql.Tx, SMS) error { return errors.New("outbox down") }
	if _, err := s.SaveSMSPart(ctx, late, at, failing, ConcatTimeout(24*time.Hour)); err == nil {
		t.Fatal("expected the hook failure")
	}
	if rows, _ := s.ListSMS(ctx, "sim1", 10); len(rows) != 0 || openParts(t, s) != 1 {
		t.Fatalf("after failure: rows=%+v open=%d", rows, openParts(t, s))
	}
	res, err := s.SaveSMSPart(ctx, late, at, nil, ConcatTimeout(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Inserted || len(res.Messages) != 1 || len(res.Expired) != 1 || res.Messages[0].Content != IncompleteMarker+"A1"+MissingPartMarker || openParts(t, s) != 1 {
		t.Fatalf("retry: %+v open=%d", res, openParts(t, s))
	}
}

// A retransmission of a waiting part that arrives after the timeout is
// still a duplicate, and the part is settled as incomplete on the way.
func TestSaveDuplicateAfterTimeoutSettles(t *testing.T) {
	s := open(t)
	a := seg("a1", 8, 92, 2, 1, "A1", 0)
	mustSave(t, s, a, aospAt)
	res, err := s.SaveSMSPart(context.Background(), a, aospAt.Add(25*time.Hour), nil, ConcatTimeout(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Inserted || len(res.Messages) != 1 || len(res.Expired) != 1 || openParts(t, s) != 0 {
		t.Fatalf("retransmission after timeout: %+v open=%d", res, openParts(t, s))
	}
}
