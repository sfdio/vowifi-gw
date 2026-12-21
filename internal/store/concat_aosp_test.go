package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests of the Android (AOSP) reassembly model. All data is fictional.

var aospAt = time.Date(2026, 5, 6, 7, 8, 0, 0, time.UTC)

// seg is part seq of an n-part message with reference ref from the
// fictional sender +15550100009; its SCTS is aospAt+sec seconds.
func seg(id string, bits, ref, n, seq int, text string, sec int) SMSPart {
	return SMSPart{SIM: "sim1", MessageID: id, Sender: "+15550100009", Content: text, At: aospAt.Add(time.Duration(sec) * time.Second).Format(time.RFC3339),
		RefBits: bits, Ref: ref, Total: n, Seq: seq, LockingShift: -1, SingleShift: -1}
}

func mustSave(t *testing.T, s *Store, p SMSPart, now time.Time) PartResult {
	t.Helper()
	res, err := s.SaveSMSPart(context.Background(), p, now, nil)
	if err != nil {
		t.Fatalf("save %s: %v", p.MessageID, err)
	}
	return res
}

func openParts(t *testing.T, s *Store) int {
	t.Helper()
	n, err := s.OpenSMSParts(context.Background(), "sim1")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Every arrival order of a 3-part message delivers it once, in sequence
// order, when its last part arrives.
func TestAOSPOutOfOrder(t *testing.T) {
	for _, order := range [][]int{{1, 2, 3}, {1, 3, 2}, {2, 1, 3}, {2, 3, 1}, {3, 1, 2}, {3, 2, 1}} {
		s := open(t)
		now := aospAt.Add(time.Minute)
		var got []SMS
		for i, seq := range order {
			res := mustSave(t, s, seg(fmt.Sprintf("o%d", seq), 8, 20, 3, seq, fmt.Sprintf("<%d>", seq), seq), now)
			if i < 2 && len(res.Messages) != 0 {
				t.Fatalf("order %v: delivered before the last part: %+v", order, res.Messages)
			}
			got = append(got, res.Messages...)
		}
		if len(got) != 1 || got[0].Content != "<1><2><3>" || strings.HasPrefix(got[0].Content, IncompleteMarker) {
			t.Fatalf("order %v: %+v", order, got)
		}
		if got[0].At != aospAt.Add(time.Second).Format(time.RFC3339) || got[0].Peer != "+15550100009" {
			t.Fatalf("order %v: at %s peer %s", order, got[0].At, got[0].Peer)
		}
		if n := openParts(t, s); n != 0 {
			t.Fatalf("order %v: %d parts left open", order, n)
		}
	}
}

// An exact duplicate (same key, sequence, SCTS and text) is dropped,
// whether its first copy is waiting or already delivered, and under the
// same or another core id.
func TestAOSPExactDuplicates(t *testing.T) {
	s := open(t)
	now := aospAt.Add(time.Minute)
	p1 := seg("d1", 8, 21, 2, 1, "Delta ", 0)
	mustSave(t, s, p1, now)
	again := p1
	again.MessageID = "d1-other-id"
	for _, p := range []SMSPart{p1, again} {
		if res := mustSave(t, s, p, now); res.Inserted || len(res.Replaced) != 0 || len(res.Messages) != 0 {
			t.Fatalf("waiting duplicate %s: %+v", p.MessageID, res)
		}
	}
	if res := mustSave(t, s, seg("d2", 8, 21, 2, 2, "two", 1), now); len(res.Messages) != 1 || res.Messages[0].Content != "Delta two" {
		t.Fatalf("completion: %+v", res)
	}
	// Retransmissions of delivered parts.
	for _, p := range []SMSPart{p1, again, seg("d2", 8, 21, 2, 2, "two", 1), seg("d2-other-id", 8, 21, 2, 2, "two", 1)} {
		if res := mustSave(t, s, p, now.Add(time.Hour)); res.Inserted || len(res.Messages) != 0 {
			t.Fatalf("delivered duplicate %s: %+v", p.MessageID, res)
		}
	}
	if n := openParts(t, s); n != 0 {
		t.Fatalf("%d parts open", n)
	}
	if got := storedContents(t, s); len(got) != 1 {
		t.Fatalf("stored %q", got)
	}
}

// Same key and sequence with other content (another text, or the same text
// with another SCTS) replaces the waiting part: the message is built from
// the newer one.
func TestAOSPReplaceOnConflict(t *testing.T) {
	s := open(t)
	now := aospAt.Add(time.Minute)
	mustSave(t, s, seg("r1-old", 8, 22, 2, 1, "Romeo-old ", 0), now)
	res := mustSave(t, s, seg("r1-new", 8, 22, 2, 1, "Romeo-new ", 30), now.Add(time.Second))
	if !res.Inserted || len(res.Replaced) != 1 || res.Replaced[0] != "r1-old" || len(res.Messages) != 1 || res.Messages[0].Content != IncompleteMarker+"Romeo-old "+MissingPartMarker {
		t.Fatalf("replacement: %+v", res)
	}
	if n := openParts(t, s); n != 1 {
		t.Fatalf("%d parts open, want only the replacement", n)
	}
	// Same text, another SCTS: also a conflict, not a duplicate.
	res = mustSave(t, s, seg("r1-newer", 8, 22, 2, 1, "Romeo-new ", 31), now.Add(2*time.Second))
	if !res.Inserted || len(res.Replaced) != 1 || res.Replaced[0] != "r1-new" || len(res.Messages) != 1 {
		t.Fatalf("same text, other SCTS: %+v", res)
	}
	res = mustSave(t, s, seg("r2", 8, 22, 2, 2, "two", 32), now.Add(3*time.Second))
	if len(res.Messages) != 1 || res.Messages[0].Content != "Romeo-new two" {
		t.Fatalf("completion: %+v", res)
	}
	// No text is lost: both displaced parts are kept as incomplete messages.
	all := strings.Join(storedContents(t, s), "|")
	if !strings.Contains(all, "Romeo-old") || strings.Count(all, IncompleteMarker) != 2 {
		t.Fatalf("displaced parts not kept: %q", all)
	}
}

// The same reference value in the 8-bit and the 16-bit space are two keys:
// interleaved, they neither join nor replace each other.
func TestAOSPReferenceWidthsAreDistinct(t *testing.T) {
	s := open(t)
	now := aospAt.Add(time.Minute)
	var got []string
	for _, p := range []SMSPart{
		seg("e1", 8, 23, 2, 1, "Eight-1 ", 0), seg("s1", 16, 23, 2, 1, "Sixteen-1 ", 0),
		seg("s2", 16, 23, 2, 2, "Sixteen-2", 1), seg("e2", 8, 23, 2, 2, "Eight-2", 1),
	} {
		res := mustSave(t, s, p, now)
		if len(res.Replaced) != 0 {
			t.Fatalf("%s replaced %v", p.MessageID, res.Replaced)
		}
		for _, m := range res.Messages {
			got = append(got, m.Content)
		}
	}
	if len(got) != 2 || got[0] != "Sixteen-1 Sixteen-2" || got[1] != "Eight-1 Eight-2" {
		t.Fatalf("messages %q", got)
	}
}

// Parts with different known encodings never join and never replace each
// other; a part whose encoding is unknown joins a known one.
func TestAOSPEncodingMismatch(t *testing.T) {
	s := open(t)
	now := aospAt.Add(time.Minute)
	enc := func(p SMSPart, alphabet string) SMSPart { p.Alphabet = alphabet; return p }
	g1 := enc(seg("g1", 8, 24, 2, 1, "Gsm-1 ", 0), "gsm7")
	u1 := enc(seg("u1", 8, 24, 2, 1, "Ucs-1 ", 0), "ucs2")
	u2 := enc(seg("u2", 8, 24, 2, 2, "Ucs-2", 1), "ucs2")
	for _, p := range []SMSPart{g1, u1} {
		if res := mustSave(t, s, p, now); !res.Inserted || len(res.Replaced) != 0 {
			t.Fatalf("%s: %+v", p.MessageID, res)
		}
	}
	if res := mustSave(t, s, u2, now); len(res.Messages) != 1 || res.Messages[0].Content != "Ucs-1 Ucs-2" {
		t.Fatalf("ucs2 pair: %+v", res)
	}
	// The GSM-7 first part is still waiting; a GSM-7 part 2 with another
	// national language table is another encoding.
	l2 := enc(seg("l2", 8, 24, 2, 2, "Lang-2", 1), "gsm7")
	l2.LockingShift = 1
	if res := mustSave(t, s, l2, now); len(res.Messages) != 0 || len(res.Replaced) != 0 {
		t.Fatalf("other language table joined: %+v", res)
	}
	if n := openParts(t, s); n != 2 {
		t.Fatalf("%d parts open, want both GSM-7 parts", n)
	}
	// Unknown encoding (a core that did not report it) is compatible with
	// every encoding: it replaces the waiting part 2 and joins GSM-7.
	res := mustSave(t, s, seg("x2", 8, 24, 2, 2, "Unknown-2", 1), now)
	if len(res.Messages) != 2 || res.Messages[1].Content != "Gsm-1 Unknown-2" || !strings.Contains(res.Messages[0].Content, "Lang-2") || len(res.Replaced) != 1 || res.Replaced[0] != "l2" {
		t.Fatalf("unknown encoding: %+v", res)
	}
	if n := openParts(t, s); n != 0 {
		t.Fatalf("%d parts open", n)
	}
}

// Missing parts: at the timeout the waiting parts of the key are stored as
// one incomplete message with gaps, once.
func TestAOSPTimeoutStoresIncomplete(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	t0 := aospAt.Add(time.Minute)
	mustSave(t, s, seg("t3", 16, 25, 4, 3, "Tango-3", 2), t0)
	mustSave(t, s, seg("t1", 16, 25, 4, 1, "Tango-1", 0), t0.Add(time.Minute))
	r, err := s.SweepSMSParts(ctx, "sim1", t0.Add(24*time.Hour-time.Second), 24*time.Hour, nil)
	if err != nil || len(r.Messages) != 0 || !r.Next.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("before the timeout: %+v %v", r, err)
	}
	r, err = s.SweepSMSParts(ctx, "sim1", t0.Add(24*time.Hour), 24*time.Hour, nil)
	if err != nil || len(r.Messages) != 1 || !r.Next.IsZero() {
		t.Fatalf("at the timeout: %+v %v", r, err)
	}
	if want := IncompleteMarker + "Tango-1" + MissingPartMarker + "Tango-3" + MissingPartMarker; r.Messages[0].Content != want {
		t.Fatalf("content %q, want %q", r.Messages[0].Content, want)
	}
	var flag int
	if err := s.DB().QueryRow(`SELECT incomplete FROM sms WHERE message_id=?`, r.Messages[0].MessageID).Scan(&flag); err != nil || flag != 1 {
		t.Fatalf("incomplete flag %d %v", flag, err)
	}
	if again, _ := s.ExpireSMSParts(ctx, "sim1", t0.Add(48*time.Hour), 24*time.Hour, nil); len(again) != 0 {
		t.Fatalf("stored twice: %+v", again)
	}
}

// Parts and deadlines survive a restart: the first sweep after it reports
// the deadline of the parts on disk and stores them when it comes.
func TestAOSPRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.db")
	ctx := context.Background()
	t0 := aospAt.Add(time.Minute)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	mustSave(t, s, seg("k1", 8, 26, 3, 1, "Kilo-1 ", 0), t0)
	_ = s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err := s.SweepSMSParts(ctx, "sim1", t0.Add(time.Hour), 24*time.Hour, nil)
	if err != nil || len(r.Messages) != 0 || !r.Next.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("after restart: %+v %v", r, err)
	}
	// The rest arrives after the restart and completes the message.
	mustSave(t, s, seg("k3", 8, 26, 3, 3, "Kilo-3", 2), t0.Add(2*time.Hour))
	if res := mustSave(t, s, seg("k2", 8, 26, 3, 2, "Kilo-2 ", 1), t0.Add(2*time.Hour)); len(res.Messages) != 1 || res.Messages[0].Content != "Kilo-1 Kilo-2 Kilo-3" {
		t.Fatalf("completion after restart: %+v", res)
	}
	// A lone part from before a restart times out after it.
	mustSave(t, s, seg("l1", 8, 27, 2, 1, "Lima-1 ", 0), t0)
	_ = s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.ExpireSMSParts(ctx, "sim1", t0.Add(24*time.Hour), 24*time.Hour, nil)
	if err != nil || len(out) != 1 || out[0].Content != IncompleteMarker+"Lima-1 "+MissingPartMarker {
		t.Fatalf("timeout after restart: %+v %v", out, err)
	}
}

// A delivered message is never rewritten: not by a retransmission of its
// parts, not by a later message reusing its reference, not by the sweep.
func TestAOSPCompletedRowImmutable(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := aospAt.Add(time.Minute)
	mustSave(t, s, seg("c1", 8, 28, 2, 1, "Charlie-1 ", 0), now)
	first := mustSave(t, s, seg("c2", 8, 28, 2, 2, "Charlie-2", 1), now).Messages
	if len(first) != 1 {
		t.Fatalf("first message: %+v", first)
	}
	// A new message reuses the reference an hour later.
	mustSave(t, s, seg("n1", 8, 28, 2, 1, "November-1 ", 3600), now.Add(time.Hour))
	second := mustSave(t, s, seg("n2", 8, 28, 2, 2, "November-2", 3601), now.Add(time.Hour)).Messages
	if len(second) != 1 || second[0].Content != "November-1 November-2" || second[0].MessageID == first[0].MessageID {
		t.Fatalf("second message: %+v", second)
	}
	mustSave(t, s, seg("c2", 8, 28, 2, 2, "Charlie-2", 1), now.Add(2*time.Hour))
	if _, err := s.ExpireSMSParts(ctx, "sim1", now.Add(30*24*time.Hour), 24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.InboundSMSContent(ctx, "sim1", first[0].MessageID); got != "Charlie-1 Charlie-2" {
		t.Fatalf("delivered message is now %q", got)
	}
	// After the retention window the parts are gone; the same parts again
	// make a new message under a new id, the old row stays as it was.
	mustSave(t, s, seg("c1", 8, 28, 2, 1, "Charlie-1 ", 0), now.Add(31*24*time.Hour))
	again := mustSave(t, s, seg("c2", 8, 28, 2, 2, "Charlie-2", 1), now.Add(31*24*time.Hour)).Messages
	if len(again) != 1 || again[0].MessageID == first[0].MessageID {
		t.Fatalf("replay after purge: %+v", again)
	}
	if got, _ := s.InboundSMSContent(ctx, "sim1", first[0].MessageID); got != "Charlie-1 Charlie-2" {
		t.Fatalf("delivered message is now %q", got)
	}
}

// A part arriving after its message was stored incomplete is a new
// message: it waits on its own and times out as its own incomplete
// message; the stored one is not changed.
func TestAOSPLatePartAfterTimeout(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	t0 := aospAt.Add(time.Minute)
	mustSave(t, s, seg("p1", 8, 29, 2, 1, "Papa-1 ", 0), t0)
	first, err := s.ExpireSMSParts(ctx, "sim1", t0.Add(24*time.Hour), 24*time.Hour, nil)
	if err != nil || len(first) != 1 {
		t.Fatalf("timeout: %+v %v", first, err)
	}
	if res := mustSave(t, s, seg("p2", 8, 29, 2, 2, "Papa-2", 1), t0.Add(25*time.Hour)); !res.Inserted || len(res.Messages) != 0 {
		t.Fatalf("late part: %+v", res)
	}
	// A retransmission of the timed-out part is a duplicate, it does not
	// complete the late one.
	if res := mustSave(t, s, seg("p1", 8, 29, 2, 1, "Papa-1 ", 0), t0.Add(25*time.Hour)); res.Inserted || len(res.Messages) != 0 {
		t.Fatalf("retransmission: %+v", res)
	}
	late, err := s.ExpireSMSParts(ctx, "sim1", t0.Add(49*time.Hour), 24*time.Hour, nil)
	if err != nil || len(late) != 1 || late[0].Content != IncompleteMarker+MissingPartMarker+"Papa-2" || late[0].MessageID == first[0].MessageID {
		t.Fatalf("late part at its timeout: %+v %v", late, err)
	}
	if got, _ := s.InboundSMSContent(ctx, "sim1", first[0].MessageID); got != IncompleteMarker+"Papa-1 "+MissingPartMarker {
		t.Fatalf("first message is now %q", got)
	}
}

// The sweep stores parts of different known encodings of one key as
// separate incomplete messages; an unknown-encoding part goes with the only
// known one.
func TestAOSPTimeoutKeepsEncodingsApart(t *testing.T) {
	s := open(t)
	t0 := aospAt.Add(time.Minute)
	g := seg("g1", 8, 30, 3, 1, "Golf-1 ", 0)
	g.Alphabet = "gsm7"
	u := seg("u2", 8, 30, 3, 2, "Uniform-2 ", 1)
	u.Alphabet = "ucs2"
	x := seg("x3", 8, 30, 3, 3, "Xray-3", 2)
	for _, p := range []SMSPart{g, u, x} {
		mustSave(t, s, p, t0)
	}
	out, err := s.ExpireSMSParts(context.Background(), "sim1", t0.Add(24*time.Hour), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range out {
		got[m.Content] = true
	}
	// Two known encodings: the unknown part is not guessed into either.
	if len(out) != 3 || !got[IncompleteMarker+"Golf-1 "+MissingPartMarker+MissingPartMarker] || !got[IncompleteMarker+MissingPartMarker+"Uniform-2 "+MissingPartMarker] || !got[IncompleteMarker+MissingPartMarker+MissingPartMarker+"Xray-3"] {
		t.Fatalf("expired %+v", out)
	}

	s = open(t)
	for _, p := range []SMSPart{g, x} {
		mustSave(t, s, p, t0)
	}
	out, err = s.ExpireSMSParts(context.Background(), "sim1", t0.Add(24*time.Hour), 24*time.Hour, nil)
	if err != nil || len(out) != 1 || out[0].Content != IncompleteMarker+"Golf-1 "+MissingPartMarker+"Xray-3" {
		t.Fatalf("one known encoding: %+v %v", out, err)
	}
}

// A database of the previous (grouped) model: waiting parts keep waiting
// under the new key, delivered parts still detect retransmissions, and two
// waiting parts with one sequence number (possible there) are both kept.
func TestAOSPMigratesGroupedModel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grouped.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	stamp := aospAt.Format(time.RFC3339)
	for _, q := range []string{
		schema,
		`CREATE TABLE sms_parts (id INTEGER PRIMARY KEY AUTOINCREMENT, sim TEXT NOT NULL, sender TEXT NOT NULL, ref_bits INTEGER NOT NULL, ref INTEGER NOT NULL, total INTEGER NOT NULL, seq INTEGER NOT NULL, message_id TEXT NOT NULL, content TEXT NOT NULL, at TEXT NOT NULL, received_at INTEGER NOT NULL, assembled_id TEXT NOT NULL DEFAULT '', sender_key TEXT NOT NULL DEFAULT '', alphabet TEXT NOT NULL DEFAULT '', payload BLOB, lang_lock INTEGER NOT NULL DEFAULT -1, lang_shift INTEGER NOT NULL DEFAULT -1, group_id TEXT NOT NULL DEFAULT '', standalone INTEGER NOT NULL DEFAULT 0, complete INTEGER NOT NULL DEFAULT 0, UNIQUE (sim, message_id))`,
		`CREATE UNIQUE INDEX sms_parts_open_group ON sms_parts(sim, group_id, seq) WHERE assembled_id=''`,
		`CREATE INDEX sms_parts_key ON sms_parts(sim, sender_key, ref_bits, ref, total)`,
		`INSERT INTO sms (sim, message_id, direction, peer, content, at, state, incomplete) VALUES ('sim1','concat-done','in','+15550100009','Done-1 Done-2','` + stamp + `','',0)`,
		`INSERT INTO sms_parts (sim, sender, sender_key, ref_bits, ref, total, seq, message_id, content, at, received_at, assembled_id, group_id, complete) VALUES
		 ('sim1','+15550100009','+15550100009',8,31,2,1,'done-1','Done-1 ','` + stamp + `',1000,'concat-done','gd',1),
		 ('sim1','+15550100009','+15550100009',8,31,2,2,'done-2','Done-2','` + stamp + `',1000,'concat-done','gd',1),
		 ('sim1','+15550100009','+15550100009',8,32,2,1,'w-a1','Whiskey-A1 ','` + stamp + `',2000,'','ga',0),
		 ('sim1','+15550100009','+15550100009',8,32,2,1,'w-b1','Whiskey-B1 ','` + stamp + `',3000,'','gb',0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var version int
	if err := s.DB().QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != concatModelVersion {
		t.Fatalf("user_version %d %v", version, err)
	}
	var cols int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sms_parts') WHERE name IN ('group_id','standalone','complete')`).Scan(&cols); err != nil || cols != 0 {
		t.Fatalf("old columns left: %d %v", cols, err)
	}
	now := time.UnixMilli(4000)
	if res := mustSave(t, s, seg("done-2-again", 8, 31, 2, 2, "Done-2", 0), now); res.Inserted {
		t.Fatalf("retransmission of a migrated delivered part: %+v", res)
	}
	// Part 2 completes the message with the part 1 received last; the
	// other part 1 keeps waiting and is stored at its timeout.
	res := mustSave(t, s, seg("w-b2", 8, 32, 2, 2, "Whiskey-B2", 1), now)
	if len(res.Messages) != 1 || res.Messages[0].Content != "Whiskey-B1 Whiskey-B2" {
		t.Fatalf("completion after migration: %+v", res)
	}
	out, err := s.ExpireSMSParts(context.Background(), "sim1", now.Add(24*time.Hour), 24*time.Hour, nil)
	if err != nil || len(out) != 1 || out[0].Content != IncompleteMarker+"Whiskey-A1 "+MissingPartMarker {
		t.Fatalf("other legacy part: %+v %v", out, err)
	}
	// Reopening does not migrate again.
	_ = s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	if got := storedContents(t, s); len(got) != 3 {
		t.Fatalf("stored %q", got)
	}
}

// Parts of many messages saved concurrently with sweeps: each message is
// delivered exactly once (run with -race).
func TestAOSPConcurrentSaves(t *testing.T) {
	s := open(t)
	now := aospAt.Add(time.Minute)
	const messages, parts = 12, 3
	var wg sync.WaitGroup
	var mu sync.Mutex
	delivered := map[string]int{}
	for m := 0; m < messages; m++ {
		for seq := 1; seq <= parts; seq++ {
			wg.Add(1)
			go func(m, seq int) {
				defer wg.Done()
				res, err := s.SaveSMSPart(context.Background(), seg(fmt.Sprintf("c%d-%d", m, seq), 16, 1000+m, parts, seq, fmt.Sprintf("[%d.%d]", m, seq), seq), now, nil)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				for _, msg := range res.Messages {
					delivered[msg.Content]++
				}
				mu.Unlock()
			}(m, seq)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.ExpireSMSParts(context.Background(), "sim1", now, 24*time.Hour, nil); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(delivered) != messages {
		t.Fatalf("delivered %v", delivered)
	}
	for m := 0; m < messages; m++ {
		if want := fmt.Sprintf("[%d.1][%d.2][%d.3]", m, m, m); delivered[want] != 1 {
			t.Fatalf("message %d delivered %d times", m, delivered[want])
		}
	}
}
