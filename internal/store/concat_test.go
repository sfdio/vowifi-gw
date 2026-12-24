package store

import (
	"context"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
)

func openConcatTestStore(t *testing.T) (*Store, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "concat.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	line, err := st.CreateLine(Line{Name: "L1"})
	if err != nil {
		t.Fatal(err)
	}
	return st, path, line.ID
}

func TestConcatOutOfOrderAndDuplicateAfterAssembly(t *testing.T) {
	SetConcatDecoder(mobilecore.DecodeConcatUserData)
	t.Cleanup(func() { SetConcatDecoder(nil) })
	st, _, lineID := openConcatTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	p2Bytes, _ := hex.DecodeString("597d") // 好
	p1Bytes, _ := hex.DecodeString("4f60") // 你

	// Order: 2, 1, 2 (dup)
	r1, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: lineID, SIM: "simA", MessageID: "m2", Sender: "+15550001", At: now.Format(time.RFC3339),
		RefBits: 8, Ref: 12, Total: 2, Seq: 2, Content: "好", Alphabet: "ucs2", Payload: p2Bytes,
	}, now, nil, ConcatTimeout(5*time.Minute))
	if err != nil || !r1.Inserted || len(r1.Messages) != 0 {
		t.Fatalf("part 2 unexpected: %+v err=%v", r1, err)
	}
	r2, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: lineID, SIM: "simA", MessageID: "m1", Sender: "+15550001", At: now.Format(time.RFC3339),
		RefBits: 8, Ref: 12, Total: 2, Seq: 1, Content: "你", Alphabet: "ucs2", Payload: p1Bytes,
	}, now.Add(time.Second), nil, ConcatTimeout(5*time.Minute))
	if err != nil || !r2.Inserted || len(r2.Messages) != 1 || r2.Messages[0].Body != "你好" {
		t.Fatalf("part 1 completion unexpected: %+v err=%v", r2, err)
	}
	// Duplicate retransmission after assembly (even with a different message_id but same seq/content/time).
	r3, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: lineID, SIM: "simA", MessageID: "m2-dup", Sender: "+15550001", At: now.Format(time.RFC3339),
		RefBits: 8, Ref: 12, Total: 2, Seq: 2, Content: "好", Alphabet: "ucs2", Payload: p2Bytes,
	}, now.Add(2*time.Second), nil, ConcatTimeout(5*time.Minute))
	if err != nil || r3.Inserted || len(r3.Messages) != 0 {
		t.Fatalf("dup part 2 should be ignored: %+v err=%v", r3, err)
	}
	msgs, err := st.ListMessages(lineID, 10)
	if err != nil || len(msgs) != 1 || msgs[0].Body != "你好" {
		t.Fatalf("expected 1 message 你好, got %+v err=%v", msgs, err)
	}
}

func TestConcatReplacementRefBitsSenderKindAndSIMIsolation(t *testing.T) {
	st, _, lineID := openConcatTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Same key & seq with different content displaces earlier part as incomplete rather than dropping text.
	_, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: lineID, SIM: "simA", MessageID: "r1a", Sender: "+15550002", At: now.Format(time.RFC3339),
		RefBits: 8, Ref: 5, Total: 2, Seq: 1, Content: "OLD", Alphabet: "ucs2",
	}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: lineID, SIM: "simA", MessageID: "r1b", Sender: "+15550002", At: now.Add(time.Minute).Format(time.RFC3339),
		RefBits: 8, Ref: 5, Total: 2, Seq: 1, Content: "NEW", Alphabet: "ucs2",
	}, now.Add(time.Second), nil)
	if err != nil || len(rep.Replaced) != 1 || len(rep.Messages) != 1 || !rep.Messages[0].Incomplete || !strings.Contains(rep.Messages[0].Body, "OLD") {
		t.Fatalf("expected displacement of OLD as incomplete, got %+v err=%v", rep, err)
	}

	// 8-bit vs 16-bit ref widths and alphanumeric vs numeric sender kinds do not join.
	_, err = st.SaveSMSPart(ctx, SMSPart{
		LineID: lineID, SIM: "simA", MessageID: "w8", Sender: "1234", SenderKind: SenderAlphanumeric,
		RefBits: 8, Ref: 7, Total: 2, Seq: 1, Content: "A", Alphabet: "ucs2",
	}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	rDiff, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: lineID, SIM: "simA", MessageID: "w16", Sender: "1234", SenderKind: "national",
		RefBits: 16, Ref: 7, Total: 2, Seq: 2, Content: "B", Alphabet: "ucs2",
	}, now, nil)
	if err != nil || len(rDiff.Messages) != 0 {
		t.Fatalf("distinct ref_bits/sender_kind must not join: %+v err=%v", rDiff, err)
	}

	// Different SIM IDs on the same line do not join.
	rSim, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: lineID, SIM: "simB", MessageID: "sb2", Sender: "+15550002", At: now.Add(time.Minute).Format(time.RFC3339),
		RefBits: 8, Ref: 5, Total: 2, Seq: 2, Content: "B2", Alphabet: "ucs2",
	}, now.Add(2*time.Second), nil)
	if err != nil || len(rSim.Messages) != 0 {
		t.Fatalf("distinct SIMs must not join: %+v err=%v", rSim, err)
	}
}

func TestConcatAmbiguityTimeoutRestartAndCrossPartUnicode(t *testing.T) {
	SetConcatDecoder(mobilecore.DecodeConcatUserData)
	t.Cleanup(func() { SetConcatDecoder(nil) })

	path := filepath.Join(t.TempDir(), "persist.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	line, err := st.CreateLine(Line{Name: "L"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Cross-part UTF-16 surrogate pair 😀 = U+1F600 = D83D DE00
	hi, _ := hex.DecodeString("d83d")
	lo, _ := hex.DecodeString("de00")
	if _, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: line.ID, SIM: "simU", MessageID: "u1", Sender: "+15550009", At: now.Format(time.RFC3339),
		RefBits: 8, Ref: 33, Total: 2, Seq: 1, Content: "\ufffd", Alphabet: "ucs2", Payload: hi,
	}, now, nil); err != nil {
		t.Fatal(err)
	}
	// Simulate restart before second part arrives.
	_ = st.Close()
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	res, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: line.ID, SIM: "simU", MessageID: "u2", Sender: "+15550009", At: now.Format(time.RFC3339),
		RefBits: 8, Ref: 33, Total: 2, Seq: 2, Content: "\ufffd", Alphabet: "ucs2", Payload: lo,
	}, now.Add(2*time.Second), nil)
	if err != nil || len(res.Messages) != 1 || res.Messages[0].Body != "😀" {
		t.Fatalf("cross-part surrogate pair across restart failed: %+v err=%v", res, err)
	}

	// Encoding ambiguity: unknown encoding next to gsm7 and ucs2 waits on its own deadline.
	if _, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: line.ID, SIM: "simM", MessageID: "e1", Sender: "+15550010",
		RefBits: 8, Ref: 40, Total: 2, Seq: 1, Content: "g", Alphabet: "gsm7", LockingShift: -1, SingleShift: -1,
	}, now, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: line.ID, SIM: "simM", MessageID: "e2", Sender: "+15550010",
		RefBits: 8, Ref: 40, Total: 2, Seq: 1, Content: "u", Alphabet: "ucs2",
	}, now, nil); err != nil {
		t.Fatal(err)
	}
	unk, err := st.SaveSMSPart(ctx, SMSPart{
		LineID: line.ID, SIM: "simM", MessageID: "e3", Sender: "+15550010",
		RefBits: 8, Ref: 40, Total: 2, Seq: 2, Content: "?", Alphabet: "",
	}, now.Add(10*time.Second), nil)
	if err != nil || len(unk.Messages) != 0 {
		t.Fatalf("ambiguous unknown part must not guess completion: %+v err=%v", unk, err)
	}

	// SweepAllSMSParts expires the timed-out parts with incomplete & missing markers.
	expired, err := st.SweepAllSMSParts(ctx, now.Add(5*time.Minute), 5*time.Minute)
	if err != nil || len(expired) != 2 {
		t.Fatalf("expected 2 expired encoding families before unknown deadline, got %+v err=%v", expired, err)
	}
	for _, m := range expired {
		if !m.Incomplete || !strings.HasPrefix(m.Body, IncompleteMarker) || !strings.Contains(m.Body, MissingPartMarker) {
			t.Fatalf("unexpected incomplete marker in %+v", m)
		}
	}
	openLeft, err := st.OpenSMSParts(ctx, line.ID, "simM")
	if err != nil || openLeft != 1 {
		t.Fatalf("expected ambiguous unknown part still open, got %d err=%v", openLeft, err)
	}
	expired2, err := st.SweepAllSMSParts(ctx, now.Add(6*time.Minute), 5*time.Minute)
	if err != nil || len(expired2) != 1 || !strings.Contains(expired2[0].Body, "?") {
		t.Fatalf("expected ambiguous unknown part expired on its own deadline, got %+v err=%v", expired2, err)
	}
}
