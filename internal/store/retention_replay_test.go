package store

import (
	"context"
	"testing"
	"time"
)

// An SMS completed by late parts keeps the ID assigned at the first
// timeout. Replaying that first subset after the parts are gone must not
// let subsequent parts overwrite the archived, complete message.
func TestAdditionalLateCompletionAfterFullPurge(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	a, b, c := part(8, 61, 3, 1, "A"), part(8, 61, 3, 2, "B"), part(8, 61, 3, 3, "C")
	expire := func(hours int) []SMS {
		t.Helper()
		msgs, err := s.ExpireSMSParts(ctx, "sim1", base.Add(time.Duration(hours)*time.Hour), 24*time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		return msgs
	}
	save(t, s, a, base)
	first := expire(25)
	if len(first) != 1 {
		t.Fatalf("initial timeout: %+v", first)
	}
	save(t, s, b, base.Add(26*time.Hour))
	full, _ := save(t, s, c, base.Add(27*time.Hour))
	if full == nil || full.Content != "ABC" || full.MessageID != first[0].MessageID {
		t.Fatalf("initial late completion: %+v", full)
	}
	expire(196) // 169 h since C, all three stored parts have expired.
	var count int
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM sms_parts WHERE sim='sim1'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("purge count=%d err=%v", count, err)
	}
	save(t, s, a, base.Add(197*time.Hour))
	again := expire(222)
	if len(again) > 0 {
		t.Logf("first ID=%s replay ID=%s replay text=%q", full.MessageID, again[0].MessageID, again[0].Content)
	}
	save(t, s, b, base.Add(223*time.Hour))
	rows, err := s.ListSMS(ctx, "sim1", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range rows {
		if m.MessageID == full.MessageID {
			if m.Content != "ABC" {
				t.Fatalf("archived ABC became %q after full purge, replay A, timeout, replay B", m.Content)
			}
			return
		}
	}
	t.Fatal("archived SMS disappeared")
}
