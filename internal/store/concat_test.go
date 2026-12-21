package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func part(bits, ref, total, seq int, content string) SMSPart {
	return SMSPart{SIM: "sim1", MessageID: fmt.Sprintf("p-%d-%d-%d-%d", bits, ref, total, seq), Sender: "+15550100001", Content: content, At: fmt.Sprintf("2026-01-02T03:04:0%dZ", seq), RefBits: bits, Ref: ref, Total: total, Seq: seq, LockingShift: -1, SingleShift: -1}
}

// save stores p and returns the single message it produced (nil if none).
func save(t *testing.T, s *Store, p SMSPart, now time.Time) (*SMS, bool) {
	t.Helper()
	res, err := s.SaveSMSPart(context.Background(), p, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	switch len(res.Messages) {
	case 0:
		return nil, res.Inserted
	case 1:
		return &res.Messages[0], res.Inserted
	}
	t.Fatalf("part produced %d messages: %+v", len(res.Messages), res.Messages)
	return nil, false
}

func TestConcatOutOfOrderAndDuplicates(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	order := []int{3, 1, 1, 2} // out of order, seq 1 retransmitted
	var complete *SMS
	for i, seq := range order {
		c, inserted := save(t, s, part(8, 42, 3, seq, []string{"", "Hello ", "long ", "world"}[seq]), now)
		if wantInserted := i != 2; inserted != wantInserted {
			t.Fatalf("part %d inserted=%v", seq, inserted)
		}
		if c != nil {
			if complete != nil {
				t.Fatal("assembled twice")
			}
			complete = c
		}
	}
	if complete == nil || complete.Content != "Hello long world" || complete.At != "2026-01-02T03:04:01Z" || complete.Peer != "+15550100001" {
		t.Fatalf("assembled %+v", complete)
	}
	list, _ := s.ListSMS(ctx, "sim1", 0)
	if len(list) != 1 || list[0].Content != "Hello long world" {
		t.Fatalf("stored %+v", list)
	}
	// A late retransmission of an assembled part is a duplicate, not a new message.
	if c, inserted := save(t, s, part(8, 42, 3, 2, "long "), now); inserted || c != nil {
		t.Fatalf("late duplicate: %v %v", c, inserted)
	}
	if n, _ := s.OpenSMSParts(ctx, "sim1"); n != 0 {
		t.Fatalf("%d parts left open", n)
	}
	// The same reference reused later (new part ids) forms a new message.
	p1, p2 := part(8, 42, 2, 1, "again "), part(8, 42, 2, 2, "later")
	p1.MessageID, p2.MessageID = "new-1", "new-2"
	save(t, s, p1, now)
	// The same part under a new id with the same text and SCTS is a
	// duplicate of the open sequence number.
	same := p1
	same.MessageID = "new-1-same"
	if _, inserted := save(t, s, same, now); inserted {
		t.Fatal("copy with identical text and timestamp accepted")
	}
	// Same text but another SCTS may be a second message built from the
	// same template: it is kept (its own group), never dropped.
	dup := p1
	dup.MessageID, dup.At = "new-1-copy", "2026-01-02T03:05:00Z"
	if _, inserted := save(t, s, dup, now); !inserted {
		t.Fatal("same-text part with another timestamp dropped")
	}
	// Both groups hold the same text, so filling either gives the same
	// message: the oldest is completed.
	if c, _ := save(t, s, p2, now); c == nil || c.Content != "again later" {
		t.Fatalf("reused reference: %+v", c)
	}
}

func TestConcatSenderNormalization(t *testing.T) {
	for _, tc := range [][2]string{
		{"+1 555-010-0001", "+15550100001"},
		{"tel:+15550100001", "+15550100001"},
		{"<sip:+15550100001@ims.example.invalid;user=phone>", "+15550100001"},
		// Without "+" the TON is unknown or national: another key.
		{"15550100001", "15550100001"},
		{"(555) 010-0001", "5550100001"},
		// Alphanumeric sender IDs are compared exactly.
		{"Example Bank", "a:Example Bank"},
		{"EXAMPLEBANK", "a:EXAMPLEBANK"},
		{" Shop-24 ", "a:Shop-24"},
	} {
		if got := NormalizeSender(tc[0]); got != tc[1] {
			t.Errorf("NormalizeSender(%q) = %q, want %q", tc[0], got, tc[1])
		}
	}
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	p1, p2 := part(8, 77, 2, 1, "x"), part(8, 77, 2, 2, "y")
	p2.Sender = "tel:+1-555-010-0001" // same originator, other format
	save(t, s, p1, now)
	if c, _ := save(t, s, p2, now); c == nil || c.Content != "xy" || c.Peer != "+15550100001" {
		t.Fatalf("parts with differently formatted sender not joined: %+v", c)
	}
}

func TestConcatJoinsRawPayloadBeforeDecoding(t *testing.T) {
	// A fake decoder that makes the join visible: it decodes the joined
	// bytes as UTF-8 (the real one is mobilecore.DecodeConcatUserData).
	SetConcatDecoder(func(alphabet string, payloads [][]byte, lock, shift int) (string, error) {
		var b []byte
		for _, p := range payloads {
			b = append(b, p...)
		}
		return alphabet + ":" + string(b), nil
	})
	defer SetConcatDecoder(nil)
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	euro := "€"
	p1, p2 := part(8, 3, 2, 1, "Hi\uFFFD"), part(8, 3, 2, 2, "\uFFFD!")
	p1.Alphabet, p1.Payload = "ucs2", []byte("Hi"+euro[:1])
	p2.Alphabet, p2.Payload = "ucs2", []byte(euro[1:]+"!")
	save(t, s, p1, now)
	if c, _ := save(t, s, p2, now); c == nil || c.Content != "ucs2:Hi€!" {
		t.Fatalf("joined %+v", c)
	}
	// A part without payload (alphabet unknown) falls back to the texts.
	u1, u2 := part(8, 5, 2, 1, "ab"), part(8, 5, 2, 2, "cd")
	u1.Alphabet, u1.Payload = "gsm7", []byte("ab")
	save(t, s, u1, now)
	if c, _ := save(t, s, u2, now); c == nil || c.Content != "abcd" {
		t.Fatalf("unknown alphabet %+v", c)
	}
	// Different alphabets are different messages: not joined.
	m1, m2 := part(8, 4, 2, 1, "ab"), part(8, 4, 2, 2, "cd")
	m1.Alphabet, m1.Payload = "gsm7", []byte("ab")
	m2.Alphabet, m2.Payload = "ucs2", []byte{0, 'c', 0, 'd'}
	save(t, s, m1, now)
	if c, _ := save(t, s, m2, now); c != nil {
		t.Fatalf("mixed alphabets joined: %+v", c)
	}
}

func TestConcat8And16BitReferencesAreDistinct(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	// Same numeric reference 7 in the 8-bit and 16-bit spaces, interleaved.
	steps := []SMSPart{part(16, 7, 2, 2, "B2"), part(8, 7, 2, 1, "A1"), part(16, 7, 2, 1, "B1"), part(8, 7, 2, 2, "A2"), part(16, 0x1234, 2, 1, "C1")}
	got := map[string]bool{}
	for _, p := range steps {
		if c, _ := save(t, s, p, now); c != nil {
			got[c.Content] = true
		}
	}
	if !got["A1A2"] || !got["B1B2"] || len(got) != 2 {
		t.Fatalf("assembled %v", got)
	}
	if n, _ := s.OpenSMSParts(ctx, "sim1"); n != 1 {
		t.Fatalf("open parts %d, want the lone 16-bit part", n)
	}
	// Same reference from another sender or SIM never merges.
	other := part(8, 9, 2, 1, "x")
	other.Sender = "+15550100002"
	if c, _ := save(t, s, other, now); c != nil {
		t.Fatal("merged across senders")
	}
	for _, bad := range []SMSPart{{SIM: "sim1", MessageID: "bad", Total: 2, Seq: 3}, {SIM: "sim1", MessageID: "bad0", Total: 2, Seq: 0}, {SIM: "sim1", MessageID: "badt", Total: 0, Seq: 0}} {
		if _, err := s.SaveSMSPart(ctx, bad, now, nil); err != ErrInvalidPart {
			t.Fatalf("invalid metadata %+v err=%v", bad, err)
		}
	}
}

func TestConcatMigratesOldPartsTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// The schema of the previous release, with an open part.
	if _, err := db.Exec(`CREATE TABLE sms_parts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, sim TEXT NOT NULL, sender TEXT NOT NULL, ref_bits INTEGER NOT NULL, ref INTEGER NOT NULL,
  total INTEGER NOT NULL, seq INTEGER NOT NULL, message_id TEXT NOT NULL, content TEXT NOT NULL, at TEXT NOT NULL,
  received_at INTEGER NOT NULL, assembled_id TEXT NOT NULL DEFAULT '', UNIQUE (sim, message_id));
CREATE UNIQUE INDEX sms_parts_open ON sms_parts(sim, sender, ref_bits, ref, total, seq) WHERE assembled_id='';
INSERT INTO sms_parts (sim, sender, ref_bits, ref, total, seq, message_id, content, at, received_at) VALUES ('sim1','+15550100001',8,1,2,1,'old-1','old ','2026-01-02T03:04:01Z',0);`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p2 := part(8, 1, 2, 2, "part")
	p2.Sender = "tel:+1-555-010-0001"
	if c, _ := save(t, s, p2, time.Unix(0, 0)); c == nil || c.Content != "old part" {
		t.Fatalf("migrated part not joined: %+v", c)
	}
}

func TestOutboxHookIsPartOfTheTransaction(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	fail := func(context.Context, *sql.Tx, SMS) error { return fmt.Errorf("outbox unavailable") }
	var queued []string
	ok := func(_ context.Context, tx *sql.Tx, m SMS) error {
		queued = append(queued, m.MessageID)
		_, err := tx.Exec(`SELECT 1`)
		return err
	}
	// Single SMS: a failed enqueue rolls the message back (no RP-ACK; the
	// network retransmits).
	m := SMS{SIM: "sim1", MessageID: "m1", Peer: "+15550100001", Content: "hi"}
	if _, err := s.SaveInboundSMS(ctx, m, fail); err == nil {
		t.Fatal("enqueue failure ignored")
	}
	if list, _ := s.ListSMS(ctx, "", 0); len(list) != 0 {
		t.Fatalf("message committed without its notification: %+v", list)
	}
	if inserted, err := s.SaveInboundSMS(ctx, m, ok); err != nil || !inserted {
		t.Fatal(err)
	}
	// A retransmission re-runs the (idempotent) enqueue.
	if inserted, err := s.SaveInboundSMS(ctx, m, ok); err != nil || inserted || len(queued) != 2 {
		t.Fatalf("retransmission: %v %v %v", inserted, err, queued)
	}

	// Multipart: the completing part rolls back with its message.
	save(t, s, part(8, 50, 2, 1, "a"), now)
	if _, err := s.SaveSMSPart(ctx, part(8, 50, 2, 2, "b"), now, fail); err == nil {
		t.Fatal("enqueue failure ignored")
	}
	if n, _ := s.OpenSMSParts(ctx, "sim1"); n != 1 {
		t.Fatalf("completing part committed without notification (open parts %d)", n)
	}
	res, err := s.SaveSMSPart(ctx, part(8, 50, 2, 2, "b"), now, ok)
	if err != nil || len(res.Messages) != 1 || queued[2] != res.Messages[0].MessageID {
		t.Fatalf("retransmitted part: %+v %v %v", res, err, queued)
	}

	// Timeout sweep: same rule.
	save(t, s, part(8, 51, 2, 1, "c"), now)
	if _, err := s.ExpireSMSParts(ctx, "sim1", now.Add(48*time.Hour), time.Hour, fail); err == nil {
		t.Fatal("enqueue failure ignored by sweep")
	}
	if n, _ := s.OpenSMSParts(ctx, "sim1"); n != 1 {
		t.Fatal("sweep committed without notification")
	}
	if out, err := s.ExpireSMSParts(ctx, "sim1", now.Add(48*time.Hour), time.Hour, ok); err != nil || len(out) != 1 {
		t.Fatalf("sweep retry: %+v %v", out, err)
	}
}

// A database from the release before explicit groups: open parts are
// regrouped and re-keyed with the stricter sender key, and a late part of
// a message still joins it.
func TestConcatMigratesToGroups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prev.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE sms_parts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, sim TEXT NOT NULL, sender TEXT NOT NULL, ref_bits INTEGER NOT NULL, ref INTEGER NOT NULL,
  total INTEGER NOT NULL, seq INTEGER NOT NULL, message_id TEXT NOT NULL, content TEXT NOT NULL, at TEXT NOT NULL,
  received_at INTEGER NOT NULL, assembled_id TEXT NOT NULL DEFAULT '', sender_key TEXT NOT NULL DEFAULT '',
  alphabet TEXT NOT NULL DEFAULT '', payload BLOB, lang_lock INTEGER NOT NULL DEFAULT -1, lang_shift INTEGER NOT NULL DEFAULT -1,
  UNIQUE (sim, message_id));
CREATE UNIQUE INDEX sms_parts_open_key ON sms_parts(sim, sender_key, ref_bits, ref, total, seq) WHERE assembled_id='';
INSERT INTO sms_parts (sim, sender, sender_key, ref_bits, ref, total, seq, message_id, content, at, received_at) VALUES
 ('sim1','+15550100001','15550100001',8,1,2,1,'prev-1','prev ','2026-01-02T03:04:01Z',0),
 ('sim1','15550100001','15550100001#9',8,1,2,1,'prev-x','other ','2026-01-02T03:04:01Z',0);`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p2 := part(8, 1, 2, 2, "part")
	if c, _ := save(t, s, p2, time.Unix(0, 0)); c == nil || c.Content != "prev part" {
		t.Fatalf("migrated part not joined: %+v", c)
	}
	if n, _ := s.OpenSMSParts(context.Background(), "sim1"); n != 1 {
		t.Fatalf("open parts %d, want the other sender's part", n)
	}
}

// Rows from before the complete flag: a finished group is complete when its
// message was stored without the incomplete marker.
func TestConcatMigrationMarksCompleteGroups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		schema,
		`CREATE TABLE sms_parts (id INTEGER PRIMARY KEY AUTOINCREMENT, sim TEXT NOT NULL, sender TEXT NOT NULL, ref_bits INTEGER NOT NULL, ref INTEGER NOT NULL, total INTEGER NOT NULL, seq INTEGER NOT NULL, message_id TEXT NOT NULL, content TEXT NOT NULL, at TEXT NOT NULL, received_at INTEGER NOT NULL, assembled_id TEXT NOT NULL DEFAULT '', sender_key TEXT NOT NULL DEFAULT '', alphabet TEXT NOT NULL DEFAULT '', payload BLOB, lang_lock INTEGER NOT NULL DEFAULT -1, lang_shift INTEGER NOT NULL DEFAULT -1, group_id TEXT NOT NULL DEFAULT '', standalone INTEGER NOT NULL DEFAULT 0, UNIQUE (sim, message_id))`,
		`INSERT INTO sms (sim, message_id, direction, peer, content, at, state) VALUES ('sim1','done','in','+15550100001','AB','2026-01-02T03:04:01Z',''), ('sim1','gap','in','+15550100001','[incomplete] C[…]','2026-01-02T03:04:01Z','')`,
		`INSERT INTO sms_parts (sim, sender, sender_key, ref_bits, ref, total, seq, message_id, content, at, received_at, assembled_id, group_id) VALUES
		 ('sim1','+15550100001','+15550100001',8,1,2,2,'d2','B','2026-01-02T03:04:02Z',1,'done','d1'),
		 ('sim1','+15550100001','+15550100001',8,2,2,1,'g1','C','2026-01-02T03:04:01Z',1,'gap','g1')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := map[string]bool{}
	rows, err := s.DB().Query(`SELECT message_id, complete FROM sms_parts`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		var c bool
		if err := rows.Scan(&id, &c); err != nil {
			t.Fatal(err)
		}
		got[id] = c
	}
	rows.Close()
	if !got["d2"] || got["g1"] {
		t.Fatalf("complete flags after migration: %v", got)
	}
}

// Parts that differ only in reference width can arrive under one id (from a
// core that left the width out of it): both are kept, each in its own
// message, and a retransmission of either is still a duplicate.
func TestConcatSameIDOtherReferenceWidth(t *testing.T) {
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	a8, a16 := part(8, 42, 2, 1, "A"), part(16, 42, 2, 1, "A")
	a16.MessageID = a8.MessageID
	x, y := part(8, 42, 2, 2, "X"), part(16, 42, 2, 2, "Y")
	for _, p := range []SMSPart{a8, a16} {
		if _, ins := save(t, s, p, now); !ins {
			t.Fatalf("width %d not stored", p.RefBits)
		}
	}
	for _, p := range []SMSPart{a8, a16} {
		if _, ins := save(t, s, p, now); ins {
			t.Fatalf("retransmission of width %d stored again", p.RefBits)
		}
	}
	got := map[string]bool{}
	for _, p := range []SMSPart{x, y} {
		if m, _ := save(t, s, p, now); m != nil {
			got[m.Content] = true
		}
	}
	if !got["AX"] || !got["AY"] {
		t.Fatalf("messages %v, want AX and AY", got)
	}
	// Width not reported (0) on either side keeps the id-only reading.
	z := part(0, 43, 2, 1, "Z")
	save(t, s, z, now)
	z8 := z
	z8.RefBits = 8
	if _, ins := save(t, s, z8, now); ins {
		t.Fatal("part with unreported width stored twice")
	}
}
