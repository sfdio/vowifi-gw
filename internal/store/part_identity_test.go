package store

import (
	"context"
	"sort"
	"testing"
	"time"
)

func identityPart(id, sender, kind, alphabet string, seq int, text string) SMSPart {
	p := part(8, 77, 2, seq, text)
	p.MessageID, p.Sender, p.SenderKind, p.Alphabet, p.At = id, sender, kind, alphabet, "2026-01-02T03:04:00Z"
	return p
}

func contents(t *testing.T, s *Store) []string {
	t.Helper()
	list, err := s.ListSMS(context.Background(), "sim1", 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range list {
		out = append(out, m.Content)
	}
	sort.Strings(out)
	return out
}

// Ids from an earlier core left out the type of number and the encoding:
// two different first parts can arrive under one id. Both layers of
// duplicate detection and the grouping use the same criteria, so each part
// is kept, and a retransmission of either is still recognized.
func TestPartIdentitySharedOldID(t *testing.T) {
	for _, tc := range []struct {
		name           string
		kind1, kind2   string
		alpha1, alpha2 string
	}{
		{"sender kind", "", SenderAlphanumeric, "ucs2", "ucs2"},
		{"encoding", "", "", "ucs2", "gsm7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t)
			now := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
			a1 := identityPart("old-1", "88", tc.kind1, tc.alpha1, 1, "A")
			b1 := identityPart("old-1", "88", tc.kind2, tc.alpha2, 1, "A")
			a2 := identityPart("a-2", "88", tc.kind1, tc.alpha1, 2, "X")
			b2 := identityPart("b-2", "88", tc.kind2, tc.alpha2, 2, "Y")
			for _, p := range []SMSPart{a1, b1, a1, b1, a2, b2, b1} {
				save(t, s, p, now)
			}
			got := contents(t, s)
			if len(got) != 2 || got[0] != "AX" || got[1] != "AY" {
				t.Fatalf("got %q, want AX and AY", got)
			}
			if n, _ := s.OpenSMSParts(context.Background(), "sim1"); n != 0 {
				t.Fatalf("open parts %d", n)
			}
		})
	}
}

// A part stored under an id from an earlier version is retransmitted under
// the new id: same sequence, text and timestamp with an equal or unknown
// encoding is a retransmission; another encoding is a different part.
func TestPartIdentityRetransmissionAcrossIDFormats(t *testing.T) {
	for _, tc := range []struct {
		stored, again string
		dup           bool
	}{
		{"ucs2", "ucs2", true},
		{"", "ucs2", true},
		{"ucs2", "", true},
		{"ucs2", "gsm7", false},
	} {
		s := open(t)
		now := time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC)
		save(t, s, identityPart("old-format", "+15550100001", "", tc.stored, 1, "A"), now)
		_, inserted := save(t, s, identityPart("new-format", "+15550100001", "", tc.again, 1, "A"), now)
		if inserted == tc.dup {
			t.Errorf("stored %q again %q: inserted=%v, want dup=%v", tc.stored, tc.again, inserted, tc.dup)
		}
	}
}
