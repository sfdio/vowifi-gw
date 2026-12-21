package store

import (
	"context"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// G and U use the same sender, reference, total and first sequence
// number, with different known alphabets. X has no encoding metadata.
func partitionSegment(id, alphabet string, total, seq int) SMSPart {
	p := seg(id, 8, 97, total, seq, id, seq)
	p.Alphabet = alphabet
	switch alphabet {
	case "gsm7":
		p.Payload = []byte(id)
	case "ucs2":
		for _, b := range []byte(id) {
			p.Payload = append(p.Payload, 0, b)
		}
	}
	return p
}

func partitionPut(t *testing.T, s *Store, p SMSPart, hour int) PartResult {
	t.Helper()
	r, err := s.SaveSMSPart(context.Background(), p, aospAt.Add(time.Duration(hour)*time.Hour), nil, ConcatTimeout(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func partitionTick(t *testing.T, s *Store, h int) SweepResult {
	t.Helper()
	r, err := s.SweepSMSParts(context.Background(), "sim1", aospAt.Add(time.Duration(h)*time.Hour), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func partitionTexts(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.ListSMS(context.Background(), "sim1", 20)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.Content)
	}
	sort.Strings(out)
	return out
}

// Identical inputs and wall clock. Only the schedule of housekeeping
// changes. A previously ambiguous X should have its own 34h deadline.
func TestPartitionReviewStaggeredExpiry(t *testing.T) {
	test := func(schedule []int) []string {
		s := open(t)
		partitionPut(t, s, partitionSegment("G", "gsm7", 3, 1), 0)
		partitionPut(t, s, partitionSegment("U", "ucs2", 3, 1), 4)
		partitionPut(t, s, partitionSegment("X", "", 3, 2), 10)
		for _, h := range schedule {
			r := partitionTick(t, s, h)
			t.Logf("schedule=%v at +%dh rows=%q open=%d next=%v", schedule, h, partitionTexts(t, s), openParts(t, s), r.Next.UTC())
		}
		return partitionTexts(t, s)
	}
	regular := test([]int{24, 28, 34})
	missed := test([]int{28, 34})
	once := test([]int{34})
	if !reflect.DeepEqual(regular, once) || !reflect.DeepEqual(missed, once) || len(once) != 3 {
		t.Fatalf("expiry depends on sweep schedule: regular=%q missed=%q one sweep=%q", regular, missed, once)
	}
}

// The unknown piece is older than the remaining known piece. Closing G
// must not shorten U's advertised timeout after the store is reopened.
func TestPartitionReviewRestartAfterFirstExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.db")
	func() {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		partitionPut(t, s, partitionSegment("G", "gsm7", 3, 1), 0)
		partitionPut(t, s, partitionSegment("X", "", 3, 2), 4)
		partitionPut(t, s, partitionSegment("U", "ucs2", 3, 1), 10)
		r := partitionTick(t, s, 24)
		if len(r.Messages) != 1 || !r.Next.Equal(aospAt.Add(28*time.Hour)) {
			t.Fatalf("setup: %+v", r)
		}
	}()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	partitionTick(t, s, 25)
	r := partitionTick(t, s, 28)
	t.Logf("at X deadline: rows=%q open=%d next=%s", partitionTexts(t, s), openParts(t, s), r.Next.UTC())
	if len(r.Messages) != 1 || r.Messages[0].Content != IncompleteMarker+MissingPartMarker+"X"+MissingPartMarker || openParts(t, s) != 1 || !r.Next.Equal(aospAt.Add(34*time.Hour)) {
		t.Error("18-hour-old U expired with X after restart; expected U to keep its +34h deadline")
	}
}

// Both known encodings are present when X times out first. Also cover
// distinct language tables of the same GSM-7 alphabet as two encodings.
func TestPartitionReviewUnknownExpiresFirst(t *testing.T) {
	for _, kind := range []string{"ucs2", "gsm7"} {
		s := open(t)
		u := partitionSegment("U", kind, 3, 1)
		if kind == "gsm7" {
			u.SingleShift = 1
		}
		partitionPut(t, s, partitionSegment("X", "", 3, 2), 0)
		partitionPut(t, s, partitionSegment("G", "gsm7", 3, 1), 4)
		partitionPut(t, s, u, 10)
		for i, h := range []int{24, 28, 34} {
			r := partitionTick(t, s, h)
			want := []string{MissingPartMarker + "X" + MissingPartMarker, "G" + MissingPartMarker + MissingPartMarker, "U" + MissingPartMarker + MissingPartMarker}[i]
			if len(r.Messages) != 1 || r.Messages[0].Content != IncompleteMarker+want || len(r.Expired) != 1 || openParts(t, s) != 2-i {
				t.Fatalf("%s +%dh %+v", kind, h, r)
			}
			next := []time.Time{aospAt.Add(28 * time.Hour), aospAt.Add(34 * time.Hour), {}}[i]
			if !r.Next.Equal(next) {
				t.Fatalf("next=%s want %s", r.Next, next)
			}
		}
	}
	// X and Y must share a single independent deadline, even with three
	// known families. Slot 4 is absent, so no early completion is possible.
	s := open(t)
	partitionPut(t, s, partitionSegment("X", "", 4, 2), 0)
	partitionPut(t, s, partitionSegment("G", "gsm7", 4, 1), 1)
	partitionPut(t, s, partitionSegment("U", "ucs2", 4, 1), 2)
	third := partitionSegment("L", "gsm7", 4, 1)
	third.LockingShift = 1
	partitionPut(t, s, third, 3)
	partitionPut(t, s, partitionSegment("Y", "", 4, 3), 10)
	r := partitionTick(t, s, 24)
	if len(r.Messages) != 1 || r.Messages[0].Content != IncompleteMarker+MissingPartMarker+"XY"+MissingPartMarker || len(r.Expired) != 1 || openParts(t, s) != 3 || !r.Next.Equal(aospAt.Add(25*time.Hour)) {
		t.Fatalf("two unknown pieces should expire together: %+v", r)
	}
	t.Logf("three known families, two unknown pieces: %q open=%d next=%v", r.Messages[0].Content, openParts(t, s), r.Next.UTC())
}

// With zero or one known encoding, X shares the one timeout. With
// several known encodings it can still finish one unique complete set.
func TestPartitionReviewAllowedJoins(t *testing.T) {
	for _, alphabet := range []string{"", "gsm7"} {
		s := open(t)
		partitionPut(t, s, partitionSegment("A", alphabet, 3, 1), 0)
		partitionPut(t, s, partitionSegment("X", "", 3, 2), 10)
		r := partitionTick(t, s, 24)
		if len(r.Messages) != 1 || r.Messages[0].Content != IncompleteMarker+"AX"+MissingPartMarker || !r.Next.IsZero() {
			t.Fatalf("alphabet=%q %+v", alphabet, r)
		}
	}
	s := open(t)
	partitionPut(t, s, partitionSegment("G", "gsm7", 3, 1), 0)
	partitionPut(t, s, partitionSegment("U", "ucs2", 3, 1), 1)
	partitionPut(t, s, partitionSegment("X", "", 3, 2), 2)
	r := partitionPut(t, s, partitionSegment("Z", "ucs2", 3, 3), 3)
	if len(r.Messages) != 1 || r.Messages[0].Content != "UXZ" || openParts(t, s) != 1 {
		t.Fatalf("unique completion: %+v", r)
	}
}

// The README permits completion before timeout. Record, without imposing
// an additional policy, which encoding wins when *both* can be completed.
func TestPartitionReviewTwoPossibleCompletions(t *testing.T) {
	for _, order := range []string{"GU", "UG"} {
		s := open(t)
		for i, sym := range order {
			alphabet := map[rune]string{'G': "gsm7", 'U': "ucs2"}[sym]
			partitionPut(t, s, partitionSegment(string(sym), alphabet, 2, 1), i)
		}
		r := partitionPut(t, s, partitionSegment("X", "", 2, 2), 2)
		t.Logf("order=%sX completed=%q open=%d", order, partitionTexts(t, s), openParts(t, s))
		if len(r.Messages) > 1 {
			t.Fatal("same X used more than once")
		}
		partitionTick(t, s, 27)
		t.Logf("order=%sX final=%q", order, partitionTexts(t, s))
	}
}

// A wildcard in the same position as two distinct known pieces is a
// replacement, not an identical retransmission. Observe the displacement.
func TestPartitionReviewUnknownSameSequence(t *testing.T) {
	s := open(t)
	partitionPut(t, s, partitionSegment("G", "gsm7", 3, 1), 0)
	partitionPut(t, s, partitionSegment("U", "ucs2", 3, 1), 1)
	r := partitionPut(t, s, partitionSegment("X", "", 3, 1), 2)
	t.Logf("same sequence: replaced=%v rows=%q open=%d", r.Replaced, partitionTexts(t, s), openParts(t, s))
	if len(r.Messages)+openParts(t, s) != 3 {
		t.Fatal("a part was lost or counted twice")
	}
}

// Probe every assignment of the three arrival times. The schedules
// differ only in how the same-key state is settled. In "replay" the
// exact same pending/recent X is offered at each deadline.
func TestPartitionReviewSettlementMatrix(t *testing.T) {
	count := 0
	for _, order := range []string{"GUX", "UGX", "GXU", "UXG", "XGU", "XUG"} {
		run := func(mode string) []string {
			s := open(t)
			p := map[rune]SMSPart{'G': partitionSegment("G", "gsm7", 3, 1), 'U': partitionSegment("U", "ucs2", 3, 1), 'X': partitionSegment("X", "", 3, 2)}
			for i, ch := range order {
				partitionPut(t, s, p[ch], []int{0, 4, 10}[i])
			}
			for _, h := range []int{24, 28, 34} {
				switch mode {
				case "tick":
					partitionTick(t, s, h)
				case "late":
					if h == 34 {
						partitionTick(t, s, h)
					}
				case "replay":
					r := partitionPut(t, s, p['X'], h)
					if r.Inserted || len(r.Replaced) != 0 {
						t.Fatalf("duplicate inserted: %+v", r)
					}
				}
			}
			if openParts(t, s) != 0 {
				t.Fatalf("%s %s still waiting", order, mode)
			}
			rows := partitionTexts(t, s)
			joined := strings.Join(rows, "|")
			for _, ch := range order {
				if strings.Count(joined, string(ch)) != 1 {
					t.Fatalf("missing or duplicated %c in %q", ch, rows)
				}
			}
			return rows
		}
		regular, late, replay := run("tick"), run("late"), run("replay")
		if !reflect.DeepEqual(regular, late) {
			count++
		}
		t.Logf("%s scheduled=%q delayed=%q duplicate=%q", order, regular, late, replay)
		if !reflect.DeepEqual(regular, replay) {
			t.Error("sweep and duplicate settlement disagree at equal instants")
		}
	}
	t.Logf("regular vs delayed output differs in %d/6 orders", count)
}
