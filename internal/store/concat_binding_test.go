package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// bindSeg is part seq of the 2-part message label (fictional data), with
// the shared sender and reference 73 and the SCTS at base+offset.
func bindSeg(label string, seq int, base time.Time, offset time.Duration) SMSPart {
	p := part(8, 73, 2, seq, label)
	p.MessageID = label
	p.At = base.Add(offset).UTC().Format(time.RFC3339)
	return p
}

// linkCounts maps every stored message id to how many parts link to it.
func linkCounts(t *testing.T, s *Store) map[string]int {
	t.Helper()
	rows, err := s.DB().Query(`SELECT sms.message_id, (SELECT COUNT(*) FROM sms_parts WHERE sms_parts.sim=sms.sim AND sms_parts.assembled_id=sms.message_id) FROM sms WHERE sim='sim1'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			t.Fatal(err)
		}
		out[id] = n
	}
	return out
}

// A group split at the timeout gives every part its own message, and each
// message is linked from exactly its own part.
func TestSplitPartsLinkToTheirOwnMessage(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	save(t, s, bindSeg("A1", 1, base, 0), now)
	save(t, s, bindSeg("B2", 2, base, 121*time.Second), now.Add(time.Second))
	save(t, s, bindSeg("C1", 1, base, 240*time.Second), now.Add(2*time.Second))
	out, err := s.ExpireSMSParts(ctx, "sim1", now.Add(25*time.Hour), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 {
		t.Fatalf("expected 3 incomplete messages, got %+v", out)
	}
	links := linkCounts(t, s)
	for _, m := range out {
		if links[m.MessageID] != 1 {
			t.Errorf("%q is linked from %d parts, want 1", m.Content, links[m.MessageID])
		}
	}
}

// A database written by an earlier version can link two groups to one
// message. A late part that fits one of them is stored on its own; the
// shared message is never rewritten.
func TestLatePartLeavesSharedMessageAlone(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	save(t, s, bindSeg("A1", 1, base, 0), now)
	save(t, s, bindSeg("B2", 2, base, 121*time.Second), now.Add(time.Second))
	save(t, s, bindSeg("C1", 1, base, 240*time.Second), now.Add(2*time.Second))
	if _, err := s.ExpireSMSParts(ctx, "sim1", now.Add(25*time.Hour), 24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	// Reproduce the earlier version's state: B2 links to A1's message.
	if _, err := s.DB().Exec(`UPDATE sms_parts SET assembled_id=(SELECT assembled_id FROM sms_parts WHERE message_id='A1') WHERE message_id='B2'`); err != nil {
		t.Fatal(err)
	}
	res, err := s.SaveSMSPart(ctx, bindSeg("B1", 1, base, 120*time.Second), now.Add(26*time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Messages) != 1 || res.Messages[0].Revision != 0 || !strings.Contains(res.Messages[0].Content, "B1") || strings.Contains(res.Messages[0].Content, "B2") {
		t.Fatalf("late part should be stored on its own, got %+v", res.Messages)
	}
	list, err := s.ListSMS(ctx, "sim1", 10)
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, m := range list {
		all = append(all, m.Content)
	}
	if joined := strings.Join(all, "|"); strings.Count(joined, "A1") != 1 {
		t.Fatalf("A1's message was rewritten: %q", all)
	}
}
