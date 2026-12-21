package store

import (
	"context"
	"errors"
	"testing"
)

func TestConcurrentSMSClaims(t *testing.T) {
	s := open(t)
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
