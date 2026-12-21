package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// The message row decides whether a late part may rewrite it: parts that
// still say "open" (an earlier version, or a crash between the two writes in
// an older build) cannot make a finished message incomplete again.
func TestFinishedRowNotRewrittenWhenPartsDisagree(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	save(t, s, part(8, 62, 3, 1, "A"), base)
	msgs, err := s.ExpireSMSParts(ctx, "sim1", base.Add(25*time.Hour), 24*time.Hour, nil)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("timeout: %v %+v", err, msgs)
	}
	id := msgs[0].MessageID
	// Simulate a finished row the parts do not know about.
	if _, err := s.DB().Exec(`UPDATE sms SET content='ABC', incomplete=0 WHERE message_id=?`, id); err != nil {
		t.Fatal(err)
	}
	if m, _ := save(t, s, part(8, 62, 3, 2, "B"), base.Add(26*time.Hour)); m != nil {
		t.Fatalf("late part rewrote a finished row: %+v", m)
	}
	if got, _ := s.InboundSMSContent(ctx, "sim1", id); got != "ABC" {
		t.Fatalf("finished row is now %q", got)
	}
}

// A database from before sms.incomplete: a row stored incomplete with its
// group still linked is migrated as rewritable, and a late part completes it.
func TestIncompleteFlagMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
	save(t, s, part(8, 63, 2, 1, "A"), base)
	msgs, err := s.ExpireSMSParts(ctx, "sim1", base.Add(25*time.Hour), 24*time.Hour, nil)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("timeout: %v %+v", err, msgs)
	}
	// A message that merely starts with the marker text, no parts: stays final.
	if _, err := s.SaveSMS(ctx, SMS{SIM: "sim1", MessageID: "plain", Direction: "in", Peer: "+15550100002", Content: IncompleteMarker + "literal", At: "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`ALTER TABLE sms DROP COLUMN incomplete`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var plain, concat int
	if err := s.DB().QueryRow(`SELECT (SELECT incomplete FROM sms WHERE message_id='plain'), (SELECT incomplete FROM sms WHERE message_id=?)`, msgs[0].MessageID).Scan(&plain, &concat); err != nil {
		t.Fatal(err)
	}
	if plain != 0 || concat != 1 {
		t.Fatalf("migrated flags plain=%d concat=%d", plain, concat)
	}
	m, _ := save(t, s, part(8, 63, 2, 2, "B"), base.Add(26*time.Hour))
	if m == nil || m.Content != "AB" || m.MessageID != msgs[0].MessageID {
		t.Fatalf("late part after migration: %+v", m)
	}
}
