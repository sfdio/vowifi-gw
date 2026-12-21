package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// at0 is the service-centre timestamp the interleaving tests start from.
var at0 = time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)

func ipart(id, sender string, ref, total, seq int, content string, scts time.Time) SMSPart {
	p := SMSPart{SIM: "sim1", MessageID: id, Sender: sender, Content: content, RefBits: 8, Ref: ref, Total: total, Seq: seq, LockingShift: -1, SingleShift: -1}
	if !scts.IsZero() {
		p.At = scts.Format(time.RFC3339)
	}
	return p
}

// saveAll stores parts in order and returns every SMS row afterwards plus
// every message the saves reported.
func saveAll(t *testing.T, s *Store, now time.Time, parts ...SMSPart) []SMS {
	t.Helper()
	var reported []SMS
	for _, p := range parts {
		res, err := s.SaveSMSPart(context.Background(), p, now, nil)
		if err != nil {
			t.Fatalf("save %s: %v", p.MessageID, err)
		}
		reported = append(reported, res.Messages...)
	}
	return reported
}

func storedContents(t *testing.T, s *Store) []string {
	t.Helper()
	list, err := s.ListSMS(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range list {
		out = append(out, m.Content)
	}
	return out
}

func assertNoMix(t *testing.T, contents []string, a, b string) {
	t.Helper()
	for _, c := range contents {
		if strings.Contains(c, a) && strings.Contains(c, b) {
			t.Fatalf("parts of two messages assembled together: %q (all: %q)", c, contents)
		}
	}
}

// A late part whose alphabet does not match the incomplete message is a
// different message.
func TestConcatLateFillRequiresCompatibleEncoding(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	p1 := ipart("e1", "+15550100001", 13, 2, 1, "Echo-1 ", at0)
	p1.Alphabet, p1.Payload = "gsm7", []byte("Echo-1 ")
	saveAll(t, s, now, p1)
	if _, err := s.ExpireSMSParts(ctx, "sim1", now.Add(2*time.Hour), time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	p2 := ipart("f2", "+15550100001", 13, 2, 2, "Foxtrot-2", at0.Add(30*time.Second))
	p2.Alphabet, p2.Payload = "ucs2", []byte{0, 'F'}
	saveAll(t, s, now.Add(3*time.Hour), p2)
	assertNoMix(t, storedContents(t, s), "Echo", "Foxtrot")
}

// Without a usable service-centre timestamp a part cannot be matched to a
// message closed long ago: the zero time is "unknown", not "equal".
func TestConcatUnknownTimestampDoesNotLateFill(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	zero := time.Time{}.Format(time.RFC3339)
	g1 := ipart("g1", "+15550100001", 14, 2, 1, "Golf-1 ", time.Time{})
	g1.At = zero
	saveAll(t, s, now, g1)
	if _, err := s.ExpireSMSParts(ctx, "sim1", now.Add(25*time.Hour), 24*time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	h2 := ipart("h2", "+15550100001", 14, 2, 2, "Hotel-2", time.Time{})
	h2.At = zero
	saveAll(t, s, now.Add(72*time.Hour), h2)
	assertNoMix(t, storedContents(t, s), "Golf", "Hotel")
}

// Senders that only look alike after normalization are different
// originators: international vs unknown-TON digits, and alphanumeric
// sender IDs differing in case or spacing.
func TestConcatDistinctSendersDoNotCollapse(t *testing.T) {
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	saveAll(t, s, now,
		ipart("i1", "+15550100001", 15, 2, 1, "India-1 ", at0),
		ipart("j2", "15550100001", 15, 2, 2, "Juliet-2", at0),
		ipart("k1", "ExampleBank", 16, 2, 1, "Kilo-1 ", at0),
		ipart("l2", "EXAMPLE BANK", 16, 2, 2, "Lima-2", at0),
	)
	got := storedContents(t, s)
	assertNoMix(t, got, "India", "Juliet")
	assertNoMix(t, got, "Kilo", "Lima")
}

// The same reference on two SIMs never merges.
func TestConcatInterleavedAcrossSIMs(t *testing.T) {
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	m1 := ipart("m1", "+15550100001", 17, 2, 1, "Mike-1 ", at0)
	n2 := ipart("n2", "+15550100001", 17, 2, 2, "November-2", at0)
	n2.SIM = "sim2"
	saveAll(t, s, now, m1, n2)
	assertNoMix(t, storedContents(t, s), "Mike", "November")
}

// An alphanumeric sender ID made only of digits and a numeric short code
// with the same digits are different originators when the core reports the
// type of number.
func TestConcatSenderKindSeparatesDigitOnlyAlphanumeric(t *testing.T) {
	s := open(t)
	now := time.Unix(1_800_000_000, 0)
	o1 := ipart("o1", "12345", 18, 2, 1, "Oscar-1 ", at0)
	o1.SenderKind = SenderAlphanumeric
	p2 := ipart("p2", "12345", 18, 2, 2, "Papa-2", at0)
	p2.SenderKind = "abbreviated"
	saveAll(t, s, now, o1, p2)
	assertNoMix(t, storedContents(t, s), "Oscar", "Papa")
	if SenderKey("tel:+1-555-010-0001", SenderInternational) != SenderKey("15550100001", SenderInternational) {
		t.Fatal("international number with and without + differ")
	}
}
