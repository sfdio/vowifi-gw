package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// The column migration of sms.incomplete, on its own (the review found the
// strictconcat TestIncompleteFlagMigration masked it: it dropped the column
// but kept user_version, so the migration never ran). Both a database at
// the current user_version and one at version 0 get the column back, and
// the flag is set from the marker only on a reassembled message.
func TestIncompleteColumnMigration(t *testing.T) {
	for _, version := range []int{concatModelVersion, 0} {
		t.Run(fmt.Sprintf("user_version=%d", version), func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "old.db")
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			base := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
			save(t, s, part(8, 63, 2, 1, "A"), base)
			msgs, err := s.ExpireSMSParts(ctx, "sim1", base.Add(25*time.Hour), 24*time.Hour, nil)
			if err != nil || len(msgs) != 1 {
				t.Fatalf("timeout: %v %+v", err, msgs)
			}
			// Starts with the marker text but is no reassembled message.
			if _, err := s.SaveSMS(ctx, SMS{SIM: "sim1", MessageID: "plain", Direction: "in", Peer: "+15550100002", Content: IncompleteMarker + "literal", At: "2026-01-01T00:00:00Z"}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.DB().Exec(`ALTER TABLE sms DROP COLUMN incomplete`); err != nil {
				t.Fatal(err)
			}
			if version == 0 {
				if _, err := s.DB().Exec(`PRAGMA user_version=0`); err != nil {
					t.Fatal(err)
				}
			}
			s.Close()
			s, err = Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var plain, concat int
			if err := s.DB().QueryRow(`SELECT (SELECT incomplete FROM sms WHERE message_id='plain'), (SELECT incomplete FROM sms WHERE message_id=?)`, msgs[0].MessageID).Scan(&plain, &concat); err != nil {
				t.Fatalf("sms.incomplete after reopening: %v", err)
			}
			if plain != 0 || concat != 1 {
				t.Fatalf("migrated flags plain=%d concat=%d", plain, concat)
			}
			var v int
			if err := s.DB().QueryRow(`PRAGMA user_version`).Scan(&v); err != nil || v != concatModelVersion {
				t.Fatalf("user_version=%d err=%v", v, err)
			}
			// The store keeps working on the migrated table.
			if m, _ := save(t, s, part(8, 64, 2, 1, "C"), base.Add(26*time.Hour)); m != nil {
				t.Fatalf("lone part stored as %+v", m)
			}
			if m, _ := save(t, s, part(8, 64, 2, 2, "D"), base.Add(26*time.Hour)); m == nil || m.Content != "CD" {
				t.Fatalf("pair after migration: %+v", m)
			}
		})
	}
}
