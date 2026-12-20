package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func part(bits, ref, total, seq int, content string) SMSPart {
	return SMSPart{SIM: "sim1", MessageID: fmt.Sprintf("p-%d-%d-%d-%d", bits, ref, total, seq), Sender: "+15550100001", Content: content, At: fmt.Sprintf("2026-01-02T03:04:0%dZ", seq), RefBits: bits, Ref: ref, Total: total, Seq: seq}
}

func TestConcatOutOfOrderAndDuplicates(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	order := []int{3, 1, 1, 2} // out of order, seq 1 retransmitted
	var complete *SMS
	for i, seq := range order {
		c, inserted, err := s.SaveSMSPart(ctx, part(8, 42, 3, seq, []string{"", "Hello ", "long ", "world"}[seq]), now)
		if err != nil {
			t.Fatal(err)
		}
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
	if c, inserted, err := s.SaveSMSPart(ctx, part(8, 42, 3, 2, "long "), now); err != nil || inserted || c != nil {
		t.Fatalf("late duplicate: %v %v %v", c, inserted, err)
	}
	if n, _ := s.OpenSMSParts(ctx, "sim1"); n != 0 {
		t.Fatalf("%d parts left open", n)
	}
	// The same reference reused later (new part ids) forms a new message.
	p1, p2 := part(8, 42, 2, 1, "again "), part(8, 42, 2, 2, "later")
	p1.MessageID, p2.MessageID = "new-1", "new-2"
	if _, _, err := s.SaveSMSPart(ctx, p1, now); err != nil {
		t.Fatal(err)
	}
	// Same open sequence number under a different id is ignored.
	dup := p1
	dup.MessageID, dup.Content = "new-1-copy", "garbage"
	if _, inserted, _ := s.SaveSMSPart(ctx, dup, now); inserted {
		t.Fatal("second copy of an open sequence accepted")
	}
	if c, _, err := s.SaveSMSPart(ctx, p2, now); err != nil || c == nil || c.Content != "again later" {
		t.Fatalf("reused reference: %+v %v", c, err)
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
		c, _, err := s.SaveSMSPart(ctx, p, now)
		if err != nil {
			t.Fatal(err)
		}
		if c != nil {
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
	if c, _, _ := s.SaveSMSPart(ctx, other, now); c != nil {
		t.Fatal("merged across senders")
	}
	if _, _, err := s.SaveSMSPart(ctx, SMSPart{SIM: "sim1", MessageID: "bad", Total: 2, Seq: 3}, now); err != ErrInvalidPart {
		t.Fatalf("invalid metadata err=%v", err)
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
		if _, _, err := s.SaveSMSPart(ctx, part(16, 300, 4, seq, fmt.Sprintf("P%d", seq)), start); err != nil {
			t.Fatal(err)
		}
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
	if out, err := s.ExpireSMSParts(ctx, "sim1", start.Add(23*time.Hour), 24*time.Hour); err != nil || len(out) != 0 {
		t.Fatalf("expired early: %+v %v", out, err)
	}
	// Seq 2 arrives after restart; still incomplete.
	if c, _, err := s.SaveSMSPart(ctx, part(16, 300, 4, 2, "P2"), start.Add(time.Hour)); err != nil || c != nil {
		t.Fatalf("%+v %v", c, err)
	}
	out, err := s.ExpireSMSParts(ctx, "sim1", start.Add(24*time.Hour), 24*time.Hour)
	if err != nil || len(out) != 1 {
		t.Fatalf("expire: %+v %v", out, err)
	}
	want := IncompleteMarker + "P1P2P3" + MissingPartMarker
	if out[0].Content != want || !strings.HasPrefix(out[0].MessageID, "concat-") {
		t.Fatalf("incomplete message %+v, want %q", out[0], want)
	}
	if again, _ := s.ExpireSMSParts(ctx, "sim1", start.Add(25*time.Hour), 24*time.Hour); len(again) != 0 {
		t.Fatal("expired twice")
	}
	// The missing part arriving late (within the duplicate window) is a new
	// open fragment, not a rewrite of the stored message.
	list, _ := s.ListSMS(ctx, "sim1", 0)
	if len(list) != 1 || list[0].Content != want {
		t.Fatalf("stored %+v", list)
	}
	// Finished parts are purged after the retention window.
	if _, err := s.ExpireSMSParts(ctx, "sim1", start.Add(9*24*time.Hour), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var rows int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sms_parts`).Scan(&rows)
	if rows != 0 {
		t.Fatalf("%d finished parts not purged", rows)
	}
}
