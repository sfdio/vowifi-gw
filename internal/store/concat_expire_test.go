package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// One message with parts missing and nothing competing is still stored as
// one incomplete message. (Before the AOSP model this also ran with every
// message held, a setting that no longer exists.)
func TestExpireUncontestedPartsStayTogether(t *testing.T) {
	s := open(t)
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
		t.Fatalf("%+v", rows)
	}
}
