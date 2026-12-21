package store

import (
	"context"
	"errors"
	"testing"
)

func TestConcurrentSMSClaims(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	claimOnce(t, s)
	if err := s.AllowSMSRetry(ctx, "a", "test-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReserveSMS(ctx, "a", "test-key", "456", "hello"); !errors.Is(err, ErrSubmissionConflict) {
		t.Fatalf("wrong recipient took retryable claim: %v", err)
	}
	claimOnce(t, s)
	if err := s.CompleteSMS(ctx, "a", "test-key", []byte(`{"message_id":"one"}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.AllowSMSRetry(ctx, "a", "test-key"); err == nil {
		t.Fatal("reopened a completed claim")
	}
}

func claimOnce(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	results := make(chan error, 12)
	for range cap(results) {
		go func() {
			_, err := s.ReserveSMS(ctx, "a", "test-key", "123", "hello")
			results <- err
		}()
	}
	winners := 0
	for range cap(results) {
		err := <-results
		if err == nil {
			winners++
		} else if !errors.Is(err, ErrSubmissionPending) {
			t.Fatal(err)
		}
	}
	if winners != 1 {
		t.Fatalf("got %d claims, want one", winners)
	}
	if _, err := s.ReserveSMS(ctx, "a", "test-key", "456", "hello"); !errors.Is(err, ErrSubmissionConflict) {
		t.Fatalf("reused key for a different recipient: %v", err)
	}
}

func TestSubmissionMigrationPreservesUnknownAndSuccessfulClaims(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	for _, key := range []string{"pending", "sent"} {
		if _, err := s.ReserveSMS(ctx, "a", key, "123", "hello"); err != nil {
			t.Fatal(err)
		}
	}
	const receipt = `{"message_id":"one"}`
	if err := s.CompleteSMS(ctx, "a", "sent", []byte(receipt)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("ALTER TABLE sms_submissions DROP COLUMN retryable"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateSubmissions(s.db); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ReserveSMS(ctx, "a", "pending", "123", "hello"); !errors.Is(err, ErrSubmissionPending) {
		t.Fatalf("old pending SMS unlocked: %v", err)
	}
	if out, err := s.ReserveSMS(ctx, "a", "sent", "123", "hello"); err != nil || string(out) != receipt {
		t.Fatalf("old receipt lost: %s %v", out, err)
	}
}
