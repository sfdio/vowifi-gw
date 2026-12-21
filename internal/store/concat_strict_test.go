//go:build strictconcat

package store

// Concat tests whose expectations are stricter than the Android (AOSP)
// reassembly model this store follows, or that test behaviour of the
// previous model that was removed with it (SCTS window, part spread, hold,
// late-fill rewriting). They are kept, adapted only where they referred to
// removed settings or fields, and run with:
//
//	go test -tags strictconcat ./internal/store/
//
// where they are expected to FAIL: each failure is an accepted limitation,
// the same as on Android. See README section "已知限制" for the scenario and
// the reason of each.

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var _ = sql.ErrNoRows

// ---- from concat_test.go ----

func TestConcatReferenceReuseWhileOpenDoesNotMerge(t *testing.T) {
	s := open(t)
	// The widest window: parts 6 minutes apart could still be one
	// message, so B2 fits both A and B.
	// s.SetSCTSWindow(MaxSCTSWindow) (removed with the previous model)
	now := time.Unix(1_800_000_000, 0)
	// Message A: part 1 of 2 arrives, part 2 is lost.
	a1 := part(8, 5, 2, 1, "A-one ")
	save(t, s, a1, now)
	// Message B reuses reference 5: its part 1 has other text. It must not
	// be dropped as "already have seq 1", and A must not get B's part 2.
	b1, b2 := part(8, 5, 2, 1, "B-one "), part(8, 5, 2, 2, "B-two")
	b1.MessageID, b2.MessageID = "b1", "b2"
	b1.At, b2.At = "2026-01-02T03:10:00Z", "2026-01-02T03:10:00Z"
	res, err := s.SaveSMSPart(context.Background(), b1, now, nil)
	if err != nil || !res.Inserted || len(res.Messages) != 0 {
		t.Fatalf("B1: %+v %v", res, err)
	}
	// B2 could complete A (SCTS 6 minutes apart, within the window) as
	// well as B (same second, within the part spread). Only B is within
	// the part spread: B is completed, A is not touched.
	res, err = s.SaveSMSPart(context.Background(), b2, now, nil)
	if err != nil || !res.Inserted || len(res.Messages) != 1 || res.Messages[0].Content != "B-one B-two" {
		t.Fatalf("B2: %+v %v", res, err)
	}
	out, err := s.ExpireSMSParts(context.Background(), "sim1", now.Add(48*time.Hour), time.Hour, nil)
	if err != nil || len(out) != 1 || out[0].Content != IncompleteMarker+"A-one "+MissingPartMarker {
		t.Fatalf("expired %+v %v", out, err)
	}

	// Message C part 2 arrives; message D part 1 reuses the reference two
	// hours later (SCTS): different messages, not "C1+D2".
	c2 := part(8, 6, 2, 2, "C-two")
	save(t, s, c2, now)
	d1 := part(8, 6, 2, 1, "D-one ")
	d1.MessageID, d1.At = "d1", "2026-01-02T05:30:00Z"
	res, err = s.SaveSMSPart(context.Background(), d1, now, nil)
	if err != nil || len(res.Messages) != 0 {
		t.Fatalf("spread check: %+v %v", res, err)
	}
	if n, _ := s.OpenSMSParts(context.Background(), "sim1"); n != 2 {
		t.Fatalf("open parts %d, want C2 and D1 in separate groups", n)
	}
	out, _ = s.ExpireSMSParts(context.Background(), "sim1", now.Add(96*time.Hour), time.Hour, nil)
	if len(out) != 2 || strings.Contains(out[0].Content+out[1].Content, "D-one C-two") {
		t.Fatalf("expired %+v", out)
	}
}

func TestConcatTimeoutStoresIncompleteAndSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	start := time.Unix(1_800_000_000, 0)
	for _, seq := range []int{1, 3} {
		save(t, s, part(16, 300, 4, seq, fmt.Sprintf("P%d", seq)), start)
	}
	_ = s.Close()
	// Restart: parts were persisted.
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n, _ := s.OpenSMSParts(ctx, "sim1"); n != 2 {
		t.Fatalf("open parts after restart %d", n)
	}
	if out, err := s.ExpireSMSParts(ctx, "sim1", start.Add(23*time.Hour), 24*time.Hour, nil); err != nil || len(out) != 0 {
		t.Fatalf("expired early: %+v %v", out, err)
	}
	// Seq 2 arrives after restart; still incomplete.
	if c, _ := save(t, s, part(16, 300, 4, 2, "P2"), start.Add(time.Hour)); c != nil {
		t.Fatalf("%+v", c)
	}
	out, err := s.ExpireSMSParts(ctx, "sim1", start.Add(24*time.Hour), 24*time.Hour, nil)
	if err != nil || len(out) != 1 {
		t.Fatalf("expire: %+v %v", out, err)
	}
	want := IncompleteMarker + "P1P2P3" + MissingPartMarker
	if out[0].Content != want || !strings.HasPrefix(out[0].MessageID, "concat-") {
		t.Fatalf("incomplete message %+v, want %q", out[0], want)
	}
	if again, _ := s.ExpireSMSParts(ctx, "sim1", start.Add(25*time.Hour), 24*time.Hour, nil); len(again) != 0 {
		t.Fatal("expired twice")
	}
	// The missing part arriving after the sweep completes the stored
	// message (rewritten in place, Revision set) instead of opening a new
	// group that would time out as a second, broken message.
	c, inserted := save(t, s, part(16, 300, 4, 4, "P4"), start.Add(26*time.Hour))
	if !inserted || c == nil || c.Content != "P1P2P3P4" || c.MessageID != out[0].MessageID { // Revision field (removed with the previous model)
		t.Fatalf("late part: %+v", c)
	}
	list, _ := s.ListSMS(ctx, "sim1", 0)
	if len(list) != 1 || list[0].Content != "P1P2P3P4" {
		t.Fatalf("stored %+v", list)
	}
	if n, _ := s.OpenSMSParts(ctx, "sim1"); n != 0 {
		t.Fatalf("late part left %d open parts", n)
	}
	// Its retransmission is a duplicate.
	if c, inserted := save(t, s, part(16, 300, 4, 4, "P4"), start.Add(27*time.Hour)); c != nil || inserted {
		t.Fatalf("late retransmission: %+v", c)
	}
	// Finished parts are purged after the retention window.
	if _, err := s.ExpireSMSParts(ctx, "sim1", start.Add(9*24*time.Hour), 24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	var rows int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sms_parts`).Scan(&rows)
	if rows != 0 {
		t.Fatalf("%d finished parts not purged", rows)
	}
}

// With the default SCTS window a part 6 minutes away from an open group is
// not a candidate for it: B2 completes B instead of being ambiguous, and A
// stays open on its own.
func TestConcatDefaultSCTSWindowSeparatesReusedReference(t *testing.T) {
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	save(t, s, part(8, 5, 2, 1, "A-one "), now)
	b1, b2 := part(8, 5, 2, 1, "B-one "), part(8, 5, 2, 2, "B-two")
	b1.MessageID, b2.MessageID = "b1", "b2"
	b1.At, b2.At = "2026-01-02T03:10:00Z", "2026-01-02T03:10:01Z"
	if m, _ := save(t, s, b2, now); m != nil {
		t.Fatalf("B2 joined A: %+v", m)
	}
	if m, _ := save(t, s, b1, now); m == nil || m.Content != "B-one B-two" {
		t.Fatalf("B: %+v", m)
	}
	out, err := s.ExpireSMSParts(context.Background(), "sim1", now.Add(48*time.Hour), time.Hour, nil)
	if err != nil || len(out) != 1 || out[0].Content != IncompleteMarker+"A-one "+MissingPartMarker {
		t.Fatalf("expired %+v %v", out, err)
	}
	// (Checks of the sms.concat_scts_window setting (removed with the previous model).)
}

// Parts of a finished message are dropped together, by the last part's
// reception, and a database from an earlier version that already lost some
// parts of a complete message never has that message rewritten.
func TestConcatRetentionKeepsCompleteMessagesWhole(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	parts := []SMSPart{part(8, 61, 3, 1, "A"), part(8, 61, 3, 2, "B"), part(8, 61, 3, 3, "C")}
	for i, p := range parts {
		save(t, s, p, now.Add(time.Duration(i)*time.Hour))
	}
	countParts := func() int {
		var n int
		if err := s.DB().QueryRow(`SELECT COUNT(*) FROM sms_parts WHERE sim='sim1'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Past the window for parts 1 and 2 but not for part 3: all kept.
	if _, err := s.ExpireSMSParts(ctx, "sim1", now.Add(assembledPartRetention+90*time.Minute), time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if n := countParts(); n != 3 {
		t.Fatalf("%d parts left, want the whole message (3)", n)
	}
	// Simulate the per-part cleanup of earlier versions.
	if _, err := s.DB().Exec(`DELETE FROM sms_parts WHERE seq<3`); err != nil {
		t.Fatal(err)
	}
	p1 := parts[0]
	p1.MessageID = "retransmitted-under-new-id"
	if m, ins := save(t, s, p1, now.Add(2*time.Hour)); m != nil || ins {
		t.Fatalf("retransmission of a delivered part: %+v inserted=%v", m, ins)
	}
	rows, err := s.ListSMS(ctx, "sim1", 10)
	if err != nil || len(rows) != 1 || rows[0].Content != "ABC" {
		t.Fatalf("archived message %+v %v", rows, err)
	}
	// Past the window for the last part: the whole message's parts go.
	if _, err := s.ExpireSMSParts(ctx, "sim1", now.Add(assembledPartRetention+3*time.Hour), time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if n := countParts(); n != 0 {
		t.Fatalf("%d parts left after the window", n)
	}
}

// ---- from concat_interleave_test.go ----

// Two different messages from one sender with the same reference and total
// arrive interleaved (A1 B1 A2 B2): no part of A may end up in B.
func TestConcatInterleavedSameReferenceNeverCrossAssembles(t *testing.T) {
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	saveAll(t, s, now,
		ipart("a1", "+15550100001", 9, 2, 1, "Alpha-one ", at0),
		ipart("b1", "+15550100001", 9, 2, 1, "Bravo-one ", at0.Add(5*time.Second)),
		ipart("a2", "+15550100001", 9, 2, 2, "Alpha-two", at0.Add(time.Second)),
		ipart("b2", "+15550100001", 9, 2, 2, "Bravo-two", at0.Add(6*time.Second)),
	)
	if _, err := s.ExpireSMSParts(context.Background(), "sim1", now.Add(48*time.Hour), time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	got := storedContents(t, s)
	assertNoMix(t, got, "Alpha", "Bravo")
	// Nothing is lost either: every part's text is somewhere.
	all := strings.Join(got, "|")
	for _, want := range []string{"Alpha-one", "Alpha-two", "Bravo-one", "Bravo-two"} {
		if !strings.Contains(all, want) {
			t.Fatalf("%q lost: %q", want, got)
		}
	}
	if n, _ := s.OpenSMSParts(context.Background(), "sim1"); n != 0 {
		t.Fatalf("%d parts left open", n)
	}
}

// Two messages whose first parts have identical text (a common template)
// but different SCTS: the second first-part is not a duplicate to drop.
func TestConcatIdenticalFirstPartsOfTwoMessagesAreBothKept(t *testing.T) {
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	saveAll(t, s, now,
		ipart("a1", "+15550100001", 11, 2, 1, "Your code is ", at0),
		ipart("b1", "+15550100001", 11, 2, 1, "Your code is ", at0.Add(40*time.Second)),
		ipart("a2", "+15550100001", 11, 2, 2, "1111", at0.Add(time.Second)),
		ipart("b2", "+15550100001", 11, 2, 2, "2222", at0.Add(41*time.Second)),
	)
	got := storedContents(t, s)
	want := map[string]bool{"Your code is 1111": true, "Your code is 2222": true}
	if len(got) != 2 || !want[got[0]] || !want[got[1]] || got[0] == got[1] {
		t.Fatalf("stored %q, want both complete messages", got)
	}
	if n, _ := s.OpenSMSParts(context.Background(), "sim1"); n != 0 {
		t.Fatalf("%d parts left open", n)
	}
}

// A late part that could fill a gap of two different incomplete messages
// is not guessed into the newest one.
func TestConcatLateFillAmbiguousIsStoredStandalone(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	// X and Y (same key) both lose part 3 and are stored incomplete.
	saveAll(t, s, now,
		ipart("x1", "+15550100001", 12, 3, 1, "Xray-1 ", at0),
		ipart("x2", "+15550100001", 12, 3, 2, "Xray-2 ", at0),
		ipart("y1", "+15550100001", 12, 3, 1, "Yank-1 ", at0.Add(10*time.Second)),
	)
	if _, err := s.ExpireSMSParts(ctx, "sim1", now.Add(2*time.Hour), time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	res, err := s.SaveSMSPart(ctx, ipart("z3", "+15550100001", 12, 3, 3, "Zulu-3", at0.Add(20*time.Second)), now.Add(3*time.Hour), nil)
	if err != nil || !res.Inserted {
		t.Fatalf("late part: %+v %v", res, err)
	}
	got := storedContents(t, s)
	assertNoMix(t, got, "Xray", "Zulu")
	assertNoMix(t, got, "Yank", "Zulu")
	if !strings.Contains(strings.Join(got, "|"), IncompleteMarker+MissingPartMarker+MissingPartMarker+"Zulu-3") {
		t.Fatalf("ambiguous late part not stored on its own: %q", got)
	}
}

// ---- from concat_binding_test.go ----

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
	if len(res.Messages) != 1 || !strings.Contains(res.Messages[0].Content, "B1") || strings.Contains(res.Messages[0].Content, "B2") {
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

// ---- from concat_expire_test.go ----

type expireOutcome struct{ total, grouped, mixed, lost, fragmented int }

// missingThirdPermutations stores the first two parts of two 3-part
// messages A and B (same sender and reference, fictional data) in every
// arrival order and expires them. The parts of one message are 1 s apart
// (SCTS), the first parts of A and B gap apart.
func missingThirdPermutations(t *testing.T, s *Store, gap time.Duration) expireOutcome {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	names := []string{"A1", "A2", "B1", "B2"}
	var o expireOutcome
	var permute func(int)
	permute = func(n int) {
		if n < len(names) {
			for i := n; i < len(names); i++ {
				names[i], names[n] = names[n], names[i]
				permute(n + 1)
				names[i], names[n] = names[n], names[i]
			}
			return
		}
		o.total++
		sim := fmt.Sprintf("third-%s-%02d", gap, o.total)
		for i, id := range names {
			seq := int(id[1] - '0')
			p := part(8, 73, 3, seq, id)
			p.SIM, p.MessageID = sim, id
			stamp := base.Add(time.Duration(seq-1) * time.Second)
			if id[0] == 'B' {
				stamp = stamp.Add(gap)
			}
			p.At = stamp.Format(time.RFC3339)
			if _, err := s.SaveSMSPart(ctx, p, now.Add(time.Duration(i)*time.Second), nil); err != nil {
				t.Fatal(err)
			}
		}
		rows, err := s.ExpireSMSParts(ctx, sim, now.Add(25*time.Hour), 24*time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		var texts []string
		seen := map[string]bool{}
		for _, r := range rows {
			texts = append(texts, r.Content)
			seen[r.Content] = true
			if strings.Contains(r.Content, "A") && strings.Contains(r.Content, "B") {
				o.mixed++
				t.Errorf("gap %s order %v: mixed %q", gap, names, r.Content)
			}
		}
		joined := strings.Join(texts, "|")
		for _, id := range names {
			if strings.Count(joined, id) != 1 {
				o.lost++
				t.Errorf("gap %s order %v: %s missing or duplicated in %q", gap, names, id, joined)
				break
			}
		}
		switch {
		case len(rows) == 2 && seen["[incomplete] A1A2[…]"] && seen["[incomplete] B1B2[…]"]:
			o.grouped++
		case len(rows) == 4:
			o.fragmented++
		}
		if open, _ := s.OpenSMSParts(ctx, sim); open != 0 {
			t.Errorf("gap %s order %v: %d parts left open", gap, names, open)
		}
	}
	permute(0)
	return o
}

// Two 3-part messages that reused a reference both lose their third part.
// At the timeout no order joins parts of A with parts of B. With the
// default part spread the two pairs are within it of each other and
// nothing else is, so each pair is one incomplete message; with a part
// spread of 0 nothing is close enough to decide and every part is stored
// on its own.
func TestExpireMissingLastPartsNeverMixes(t *testing.T) {
	for _, holdAll := range []bool{false, true} {
		s := open(t)
		if holdAll {
			// s.SetConcatSettle(0, 0) (removed with the previous model)
		}
		gaps := []time.Duration{0, 30 * time.Second, 2 * time.Minute, 4 * time.Minute}
		if holdAll {
			gaps = []time.Duration{0, 4 * time.Minute} // keep the race runs short
		}
		for _, gap := range gaps {
			o := missingThirdPermutations(t, s, gap)
			t.Logf("holdAll=%v gap=%s orders=%d grouped=%d fragmented=%d mixed=%d lost=%d", holdAll, gap, o.total, o.grouped, o.fragmented, o.mixed, o.lost)
			if o.total != 24 {
				t.Fatalf("%d orders", o.total)
			}
			if !holdAll && gap >= 2*time.Minute && o.grouped != 24 {
				t.Errorf("gap %s: only %d/24 orders kept each pair together", gap, o.grouped)
			}
		}
	}
}

// The timeout of old parts waits while the hold of a part received since
// is running: a part arriving during the hold decides between them.
func TestExpiryWaitsForRunningHold(t *testing.T) {
	s := open(t)
	// s.SetConcatSettle(0, 30*time.Second) (removed with the previous model)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	t0 := base.Add(10 * time.Minute)
	seg := func(label string, sec int) SMSPart {
		p := part(8, 73, 2, int(label[1]-'0'), label)
		p.MessageID, p.At = label, base.Add(time.Duration(sec)*time.Second).Format(time.RFC3339)
		return p
	}
	save(t, s, seg("A1", 0), t0)
	save(t, s, seg("B1", 2), t0.Add(time.Second))
	save(t, s, seg("X2", 1), t0.Add(24*time.Hour-10*time.Second))
	if out, err := s.ExpireSMSParts(ctx, "sim1", t0.Add(24*time.Hour+2*time.Second), 24*time.Hour, nil); err != nil || len(out) != 0 {
		t.Fatalf("expired during the hold: %+v %v", out, err)
	}
	save(t, s, seg("Y2", 3), t0.Add(24*time.Hour+5*time.Second))
	out, err := s.ExpireSMSParts(ctx, "sim1", t0.Add(24*time.Hour+40*time.Second), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range out {
		got[m.Content] = true
	}
	if len(out) != 2 || !got["A1X2"] || !got["B1Y2"] {
		t.Fatalf("after the hold: %+v", out)
	}
}

// ---- from concat_gap_test.go ----

type gapOutcome struct{ total, correct, mixed, incomplete, other int }

// gapPermutations stores two 2-part messages A and B with the same sender,
// reference and total in every arrival order. The parts of one message are
// 1 s apart (SCTS), the first parts of the two messages gap apart; all four
// arrive 1 s apart after both were sent.
func gapPermutations(t *testing.T, s *Store, gap time.Duration) gapOutcome {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	names := []string{"A1", "A2", "B1", "B2"}
	var o gapOutcome
	var permute func(int)
	permute = func(n int) {
		if n < len(names) {
			for i := n; i < len(names); i++ {
				names[i], names[n] = names[n], names[i]
				permute(n + 1)
				names[i], names[n] = names[n], names[i]
			}
			return
		}
		o.total++
		sim := fmt.Sprintf("gap-%s-%02d", gap, o.total)
		for j, id := range names {
			seq := int(id[1] - '0')
			p := part(8, 42, 2, seq, id)
			p.SIM, p.MessageID = sim, id
			stamp := base.Add(time.Duration(seq-1) * time.Second)
			if id[0] == 'B' {
				stamp = stamp.Add(gap)
			}
			p.At = stamp.Format(time.RFC3339)
			if _, err := s.SaveSMSPart(ctx, p, base.Add(gap+time.Minute+time.Duration(j)*time.Second), nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.ExpireSMSParts(ctx, sim, base.Add(gap+26*time.Hour), 24*time.Hour, nil); err != nil {
			t.Fatal(err)
		}
		rows, err := s.ListSMS(ctx, sim, 20)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		incompleteOnly := len(rows) > 0
		var texts []string
		for _, m := range rows {
			seen[m.Content] = true
			incompleteOnly = incompleteOnly && strings.HasPrefix(m.Content, IncompleteMarker)
			texts = append(texts, m.Content)
		}
		joined := strings.Join(texts, "|")
		for _, label := range names {
			if strings.Count(joined, label) != 1 {
				t.Errorf("gap %s order %v: part %s missing or duplicated in %q", gap, names, label, joined)
			}
		}
		if open, _ := s.OpenSMSParts(ctx, sim); open != 0 {
			t.Errorf("gap %s order %v: %d parts left open", gap, names, open)
		}
		switch {
		case seen["A1B2"] || seen["B1A2"]:
			o.mixed++
			t.Logf("gap %s mixed: %s -> %q", gap, strings.Join(names, " "), joined)
		case len(rows) == 2 && seen["A1A2"] && seen["B1B2"]:
			o.correct++
		case incompleteOnly:
			o.incomplete++
		default:
			o.other++
		}
	}
	permute(0)
	return o
}

var gapTable = []time.Duration{time.Second, 30 * time.Second, 2 * time.Minute, 4 * time.Minute, 6 * time.Minute, 30 * time.Minute}

// With the defaults (5 min window, 1 min part spread, 30 s hold) no order
// cross-assembles once the messages are further apart than the part
// spread. Closer than that, the two pairs are indistinguishable from one
// message as soon as the first two parts that arrive happen to complete
// one another (8 of 24 orders); that limit is logged, not asserted.
func TestConcatGapTableDefaults(t *testing.T) {
	s := open(t)
	for _, gap := range gapTable {
		o := gapPermutations(t, s, gap)
		t.Logf("defaults gap=%s orders=%d correct=%d mixed=%d incomplete_only=%d other=%d", gap, o.total, o.correct, o.mixed, o.incomplete, o.other)
		if o.total != 24 {
			t.Fatalf("gap %s: %d orders", gap, o.total)
		}
		if gap > time.Minute /* former DefaultPartSpread */ && o.mixed != 0 {
			t.Errorf("gap %s: cross-assembly in %d/24 orders", gap, o.mixed)
		}
		if gap > time.Minute /* former DefaultPartSpread */ && o.correct != 24 {
			t.Errorf("gap %s: only %d/24 orders gave both messages", gap, o.correct)
		}
	}
}

// With concat_part_spread 0 every multipart message waits for the hold, so
// no order cross-assembles at any gap (the parts arrive within the hold of
// each other).
func TestConcatGapTableHoldEveryMessage(t *testing.T) {
	s := open(t)
	// s.SetConcatSettle(0, 0) (removed with the previous model)
	for _, gap := range gapTable {
		o := gapPermutations(t, s, gap)
		t.Logf("spread=0 gap=%s orders=%d correct=%d mixed=%d incomplete_only=%d other=%d", gap, o.total, o.correct, o.mixed, o.incomplete, o.other)
		if o.total != 24 || o.mixed != 0 {
			t.Errorf("gap %s: cross-assembly in %d/%d orders", gap, o.mixed, o.total)
		}
	}
}

// ---- from concat_settle_test.go ----

func settlePart(id string, seq int, text string, scts time.Time) SMSPart {
	p := part(8, 90, 2, seq, text)
	p.MessageID, p.At = id, scts.Format(time.RFC3339)
	return p
}

// A message whose parts are further apart than the part spread (but within
// the SCTS window) is held: completed by the sweep once the hold passed
// without a competing part, as a complete message.
func TestConcatLooseMessageCompletesAfterHold(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	scts := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := scts.Add(5 * time.Minute)
	save(t, s, settlePart("l1", 1, "Lima-1 ", scts), now)
	res, err := s.SaveSMSPart(ctx, settlePart("l2", 2, "Lima-2", scts.Add(90*time.Second)), now.Add(time.Second), nil)
	settleAt := now.Add(time.Second + 30*time.Second) // former SettleAt: reception + DefaultSettleHold
	if err != nil || len(res.Messages) != 0 {
		t.Fatalf("held part: %+v %v", res, err)
	}
	if out, _ := s.ExpireSMSParts(ctx, "sim1", now.Add(10*time.Second), 24*time.Hour, nil); len(out) != 0 {
		t.Fatalf("completed during the hold: %+v", out)
	}
	out, err := s.ExpireSMSParts(ctx, "sim1", settleAt, 24*time.Hour, nil)
	if err != nil || len(out) != 1 || out[0].Content != "Lima-1 Lima-2" {
		t.Fatalf("after the hold: %+v %v", out, err)
	}
}

// Two messages whose parts could pair either way equally well: nothing
// decides, so at the timeout each part is stored on its own, never as a
// complete guess (the full held groups are split).
func TestConcatUndecidablePairsSplitAtTimeout(t *testing.T) {
	s := open(t)
	// s.SetConcatSettle(0, 0) (removed with the previous model): hold every message, so the groups fill up
	ctx := context.Background()
	scts := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := scts.Add(time.Minute)
	for i, p := range []SMSPart{
		settlePart("a1", 1, "Alpha-1 ", scts), settlePart("a2", 2, "Alpha-2", scts.Add(5*time.Second)),
		settlePart("b1", 1, "Bravo-1 ", scts), settlePart("b2", 2, "Bravo-2", scts.Add(5*time.Second)),
	} {
		if m, _ := save(t, s, p, now.Add(time.Duration(i)*time.Second)); m != nil {
			t.Fatalf("completed while undecidable: %+v", m)
		}
	}
	out, err := s.ExpireSMSParts(ctx, "sim1", now.Add(25*time.Hour), 24*time.Hour, nil)
	if err != nil || len(out) != 4 {
		t.Fatalf("expired %+v %v", out, err)
	}
	for _, m := range out {
		if !strings.HasPrefix(m.Content, IncompleteMarker) || strings.Count(m.Content, "-") != 1 {
			t.Fatalf("not a single incomplete part: %q", m.Content)
		}
	}
}

// ---- from concat_sweep_test.go ----

// SweepSMSParts reports the next deadline: the end of a running hold, else
// the timeout of the oldest open part, and zero once nothing is open.
func TestSweepReportsNextDeadline(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	t0 := base.Add(10 * time.Minute)
	r, err := s.SweepSMSParts(ctx, "sim1", t0, 24*time.Hour, nil)
	if err != nil || !r.Next.IsZero() {
		t.Fatalf("empty store: next %s, %v", r.Next, err)
	}
	// Two parts 90 s apart (SCTS): complete, but held for DefaultSettleHold.
	for i, body := range []string{"one", "two"} {
		p := part(8, 71, 2, i+1, body)
		p.MessageID, p.At = body, base.Add(time.Duration(i)*90*time.Second).Format(time.RFC3339)
		save(t, s, p, t0.Add(time.Duration(i)*time.Second))
	}
	// An unrelated open part of a 3-part message.
	lone := part(8, 72, 3, 1, "lone")
	lone.MessageID = "lone"
	save(t, s, lone, t0.Add(2*time.Second))
	r, err = s.SweepSMSParts(ctx, "sim1", t0.Add(5*time.Second), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := t0.Add(time.Second + 30*time.Second /* former DefaultSettleHold */); len(r.Messages) != 0 || !r.Next.Equal(want) {
		t.Fatalf("during the hold: %d messages, next %s, want %s", len(r.Messages), r.Next, want)
	}
	r, err = s.SweepSMSParts(ctx, "sim1", r.Next, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := t0.Add(2*time.Second + 24*time.Hour); len(r.Messages) != 1 || r.Messages[0].Content != "onetwo" || !r.Next.Equal(want) {
		t.Fatalf("after the hold: %+v, next %s, want %s", r.Messages, r.Next, want)
	}
	r, err = s.SweepSMSParts(ctx, "sim1", r.Next, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Messages) != 1 || !r.Next.IsZero() {
		t.Fatalf("after the timeout: %+v, next %s", r.Messages, r.Next)
	}
}

// ---- from settle_lifecycle_test.go ----

// The labels identify the original messages. The same sender and 8-bit
// reference are reused, as in the project's four-part permutation tests.
func lifecycleSegment(label string, n int, stamp time.Time) SMSPart {
	p := part(8, 73, n, int(label[1]-'0'), label)
	p.At, p.MessageID = stamp.UTC().Format(time.RFC3339), label
	return p
}

func lifecycleSweep(t *testing.T, s *Store, now time.Time) []string {
	t.Helper()
	ctx := context.Background()
	if _, err := s.ExpireSMSParts(ctx, "sim1", now, 24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSMS(ctx, "sim1", 20)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, m := range rows {
		texts = append(texts, m.Content)
	}
	return texts
}

// All four received parts have an unambiguous nearest neighbour but both
// third parts are missing. Expiry should not join parts 4 minutes apart
// when matching parts separated by 1 second are already present.
func TestLifecycleMissingThirdSegments(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	for i, v := range []struct {
		id      string
		seconds int
	}{{"A1", 0}, {"B2", 241}, {"A2", 1}, {"B1", 240}} {
		p := lifecycleSegment(v.id, 3, base.Add(time.Duration(v.seconds)*time.Second))
		save(t, s, p, now.Add(time.Duration(i)*time.Second))
	}
	texts := lifecycleSweep(t, s, now.Add(25*time.Hour))
	t.Logf("at timeout: %q", texts)
	for _, id := range []string{"A1", "A2", "B1", "B2"} {
		if strings.Count(strings.Join(texts, "|"), id) != 1 {
			t.Errorf("missing or duplicated: %s", id)
		}
	}
	for _, text := range texts {
		if strings.Contains(text, "A") && strings.Contains(text, "B") {
			t.Errorf("mixed messages in one incomplete row: %q", text)
		}
	}
}

// A1 and B2 are provisionally grouped. C1 also fits B2. On expiry
// the parts are split into separate incomplete rows. Only B2 is missing
// sequence 1, so late B1 must update that exact row and leave A1 intact.
func TestLifecycleLatePartAfterAmbiguousSplit(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	for i, v := range []struct {
		id      string
		seconds int
	}{{"A1", 0}, {"B2", 121}, {"C1", 240}} {
		save(t, s, lifecycleSegment(v.id, 2, base.Add(time.Duration(v.seconds)*time.Second)), now.Add(time.Duration(i)*time.Second))
	}
	before := lifecycleSweep(t, s, now.Add(25*time.Hour))
	t.Logf("before B1: %q", before)
	if len(before) != 3 {
		t.Fatalf("expected 3 separate incomplete rows, got %q", before)
	}
	var links int
	if err := s.DB().QueryRow("SELECT COUNT(DISTINCT assembled_id) FROM sms_parts WHERE sim='sim1'").Scan(&links); err != nil {
		t.Fatal(err)
	}
	t.Logf("distinct linked SMS IDs=%d for 3 rows", links)
	save(t, s, lifecycleSegment("B1", 2, base.Add(120*time.Second)), now.Add(26*time.Hour))
	texts := lifecycleSweep(t, s, now.Add(26*time.Hour+time.Minute))
	t.Logf("after B1: %q", texts)
	combined := strings.Join(texts, "|")
	for _, label := range []string{"A1", "B1", "B2", "C1"} {
		if n := strings.Count(combined, label); n != 1 {
			t.Errorf("part %s occurs %d times, want 1", label, n)
		}
	}
	if !strings.Contains(combined, "B1B2") {
		t.Error("late B1 did not finish B2")
	}
}

// Both second parts arrive ten seconds before the old first parts time
// out. A sweep while a unique full pairing is held should wait for both.
func TestLifecycleHoldOverlapsTimeout(t *testing.T) {
	s := open(t)
	// s.SetConcatSettle(0, 30*time.Second) (removed with the previous model)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	now := base.Add(10 * time.Minute)
	for i, v := range []struct {
		id      string
		seconds int
	}{{"A1", 0}, {"B1", 240}, {"A2", 1}, {"B2", 241}} {
		received := now.Add(time.Duration(i) * time.Second)
		if i >= 2 {
			received = received.Add(24*time.Hour - 12*time.Second)
		}
		p := lifecycleSegment(v.id, 2, base.Add(time.Duration(v.seconds)*time.Second))
		result, err := s.SaveSMSPart(context.Background(), p, received, nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 3 {
			t.Logf("both pairs present, messages %+v", result.Messages) // SettleAt (removed with the previous model)
		}
	}
	during := lifecycleSweep(t, s, now.Add(24*time.Hour+2*time.Second))
	after := lifecycleSweep(t, s, now.Add(24*time.Hour+35*time.Second))
	t.Logf("during hold: %q; after hold: %q", during, after)
	if len(during) != 0 {
		t.Error("published premature incomplete messages during hold")
	}
	if len(after) != 2 || !strings.Contains(fmt.Sprint(after), "A1A2") || !strings.Contains(fmt.Sprint(after), "B1B2") {
		t.Error("expected A1A2 and B1B2 after hold")
	}
}

// ---- from delivery_order_test.go ----

// Two messages have the same sender, reference width, reference and total.
// Service-centre timestamps of each pair differ by one second, the messages
// by 30 minutes. The gateway starts receiving them after both were sent.
func TestEdgeAllFourPartArrivalOrders(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	names := []string{"A1", "A2", "B1", "B2"}
	s := open(t)
	mixed, correct, incomplete, other, total := 0, 0, 0, 0, 0
	var permute func(int)
	permute = func(n int) {
		if n < len(names) {
			for i := n; i < len(names); i++ {
				names[i], names[n] = names[n], names[i]
				permute(n + 1)
				names[i], names[n] = names[n], names[i]
			}
			return
		}
		total++
		sim := fmt.Sprintf("case-%02d", total)
		for j, id := range names {
			seq := int(id[1] - '0')
			p := part(8, 42, 2, seq, id)
			p.SIM, p.MessageID = sim, id
			stamp := base.Add(time.Duration(seq-1) * time.Second)
			if id[0] == 'B' {
				stamp = stamp.Add(30 * time.Minute)
			}
			p.At = stamp.Format(time.RFC3339)
			if _, err := s.SaveSMSPart(ctx, p, base.Add(31*time.Minute+time.Duration(j)*time.Second), nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.ExpireSMSParts(ctx, sim, base.Add(26*time.Hour), 24*time.Hour, nil); err != nil {
			t.Fatal(err)
		}
		rows, err := s.ListSMS(ctx, sim, 20)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		incompleteOnly := len(rows) > 0
		var texts []string
		for _, m := range rows {
			seen[m.Content] = true
			incompleteOnly = incompleteOnly && strings.HasPrefix(m.Content, IncompleteMarker)
			texts = append(texts, m.Content)
		}
		joined := strings.Join(texts, "|")
		for _, label := range names {
			if strings.Count(joined, label) != 1 {
				t.Errorf("order %v: part %s missing or duplicated in %q", names, label, joined)
			}
		}
		switch {
		case seen["A1B2"] || seen["B1A2"]:
			mixed++
			t.Logf("mixed: %s -> %v", strings.Join(names, " "), seen)
		case len(rows) == 2 && seen["A1A2"] && seen["B1B2"]:
			correct++
		case incompleteOnly:
			incomplete++
		default:
			other++
		}
	}
	permute(0)
	t.Logf("orders=%d correct_pairs=%d mixed=%d incomplete_only=%d other=%d", total, correct, mixed, incomplete, other)
	if total != 24 || mixed > 0 {
		t.Errorf("cross-assembly in %d/%d permutations", mixed, total)
	}
}

// ---- from finished_row_test.go ----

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

// ---- from retention_replay_test.go ----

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

// ---- from followup_test.go ----

// Two messages reuse a reference within the one-hour window. The carrier
// timestamps identify two pairs, but A2 reaches the gateway after B1.
func TestFollowupInterleavedReference(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	for _, in := range []struct {
		id              string
		seq             int
		stamp, received time.Duration
	}{
		{"A1", 1, 0, 0},
		{"B1", 1, 30 * time.Minute, 30 * time.Minute},
		{"A2", 2, time.Second, 30*time.Minute + 2*time.Second},
		{"B2", 2, 30*time.Minute + time.Second, 30*time.Minute + 3*time.Second},
	} {
		p := part(8, 42, 2, in.seq, in.id)
		p.MessageID = in.id
		p.At = base.Add(in.stamp).Format(time.RFC3339)
		res, err := s.SaveSMSPart(context.Background(), p, base.Add(in.received), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range res.Messages {
			t.Logf("received %s, assembled %q", in.id, m.Content)
		}
	}
	rows, err := s.ListSMS(context.Background(), "sim1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("no SMS retained")
	}
	for _, m := range rows {
		if m.Content == "A1B2" || m.Content == "B1A2" {
			t.Errorf("mixed two messages: %q", m.Content)
		}
	}
}
