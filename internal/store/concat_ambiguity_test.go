package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

// Tests for the ambiguity rules (follow-up to the 759403a partition
// review): an unknown-encoding part that ever waited beside two or more
// known encodings keeps its own deadline; an unknown-encoding part
// completes a message early or replaces a waiting part only when that is
// the only choice.

const ambTimeout = 24 * time.Hour

// ambPart is part seq of an n-part message with reference ref; alphabet ""
// is unknown, "gsm7x" is GSM-7 with another single-shift table.
func ambPart(id, alphabet string, ref, n, seq int) SMSPart {
	p := seg(id, 8, ref, n, seq, id, seq)
	switch alphabet {
	case "gsm7x":
		p.Alphabet, p.SingleShift = "gsm7", 1
	default:
		p.Alphabet = alphabet
	}
	return p
}

type ambArrival struct {
	p   SMSPart
	min int // minutes after aospAt
}

// ambRun stores arrivals and sweeps at the given minutes (each sweep after
// the arrivals at or before it), optionally reopening the database before
// every sweep. It returns the notified bodies in notification order and
// the Next of the last sweep.
func ambRun(t *testing.T, arrivals []ambArrival, sweeps []int, restart bool) ([]string, time.Time) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "amb.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var events []string
	hook := func(_ context.Context, _ *sql.Tx, m SMS) error {
		events = append(events, m.Content)
		return nil
	}
	at := func(m int) time.Time { return aospAt.Add(time.Duration(m) * time.Minute) }
	var next time.Time
	i := 0
	for _, sw := range sweeps {
		for ; i < len(arrivals) && arrivals[i].min <= sw; i++ {
			if _, err := s.SaveSMSPart(ctx, arrivals[i].p, at(arrivals[i].min), hook, ConcatTimeout(ambTimeout)); err != nil {
				t.Fatal(err)
			}
		}
		if restart {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if s, err = Open(path); err != nil {
				t.Fatal(err)
			}
		}
		r, err := s.SweepSMSParts(ctx, "sim1", at(sw), ambTimeout, hook)
		if err != nil {
			t.Fatal(err)
		}
		next = r.Next
	}
	if i != len(arrivals) {
		t.Fatal("arrivals after the last sweep")
	}
	return events, next
}

// The same arrivals give the same messages, in the same notification
// order, and the same next deadline, whether sweeps run every 10 minutes,
// only at the end, or with a restart before every sweep. Two keys
// interleave so that deadlines of different keys fall into one late sweep.
func TestAmbiguityScheduleIndependent(t *testing.T) {
	perms := [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	times := []int{0, 4*60 + 7, 10 * 60}
	for _, perm := range perms {
		for _, end := range []int{29 * 60, 40 * 60} {
			syms := []SMSPart{ambPart("G", "gsm7", 97, 3, 1), ambPart("U", "ucs2", 97, 3, 1), ambPart("X", "", 97, 3, 2)}
			var arr []ambArrival
			for i, p := range syms {
				arr = append(arr, ambArrival{p, times[perm[i]]})
			}
			// Second key: its deadlines fall between those of the first.
			arr = append(arr,
				ambArrival{ambPart("H", "gsm7x", 98, 2, 1), 60},
				ambArrival{ambPart("V", "ucs2", 98, 2, 1), 5 * 60},
				ambArrival{ambPart("Y", "", 98, 2, 2), 6 * 60})
			sortArrivals(arr)
			var every []int
			for m := 0; m <= end; m += 10 {
				every = append(every, m)
			}
			want, wantNext := ambRun(t, arr, every, false)
			for name, run := range map[string]func() ([]string, time.Time){
				"one late sweep": func() ([]string, time.Time) { return ambRun(t, arr, []int{10 * 60, end}, false) },
				"restart hourly": func() ([]string, time.Time) { return ambRun(t, arr, hourly(end), true) },
				"deadlines only": func() ([]string, time.Time) {
					return ambRun(t, arr, []int{10 * 60, 24 * 60, 25 * 60, 28*60 + 7, 29 * 60, end}, false)
				},
			} {
				got, next := run()
				if !reflect.DeepEqual(got, want) || !next.Equal(wantNext) {
					t.Errorf("perm %v until %dh, %s: events %q next %v, every 10 min: %q next %v", perm, end/60, name, got, next, want, wantNext)
				}
			}
			if end == 40*60 && len(want) != 6 {
				t.Errorf("perm %v: want six incomplete messages, got %q", perm, want)
			}
		}
	}
}

func sortArrivals(a []ambArrival) {
	sort.SliceStable(a, func(i, j int) bool { return a[i].min < a[j].min })
}

func hourly(end int) []int {
	var out []int
	for m := 0; m <= end; m += 60 {
		out = append(out, m)
	}
	return out
}

// One late sweep stores what is due in deadline order across keys, as
// sweeps at every deadline would: key 97 holds the first and the last
// deadline, key 98 the one between.
func TestAmbiguityLateSweepDeadlineOrder(t *testing.T) {
	arr := []ambArrival{
		{ambPart("A", "ucs2", 97, 2, 1), 0},
		{ambPart("B", "ucs2", 98, 2, 1), 60},
		{ambPart("C", "gsm7", 97, 2, 1), 120},
	}
	want := []string{IncompleteMarker + "A" + MissingPartMarker, IncompleteMarker + "B" + MissingPartMarker, IncompleteMarker + "C" + MissingPartMarker}
	for name, sweeps := range map[string][]int{
		"late":    {120, 50 * 60},
		"on time": {120, 24 * 60, 25 * 60, 26 * 60},
	} {
		if got, _ := ambRun(t, arr, sweeps, false); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: order %q, want %q", name, got, want)
		}
	}
}

func ambAmbiguous(t *testing.T, s *Store, id string) bool {
	t.Helper()
	var a bool
	if err := s.DB().QueryRow(`SELECT ambiguous FROM sms_parts WHERE message_id=?`, id).Scan(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

func ambSave(t *testing.T, s *Store, p SMSPart, min int) PartResult {
	t.Helper()
	r, err := s.SaveSMSPart(context.Background(), p, aospAt.Add(time.Duration(min)*time.Minute), nil, ConcatTimeout(ambTimeout))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ambSweep(t *testing.T, s *Store, min int) SweepResult {
	t.Helper()
	r, err := s.SweepSMSParts(context.Background(), "sim1", aospAt.Add(time.Duration(min)*time.Minute), ambTimeout, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ambBodies(r []SMS) []string {
	var out []string
	for _, m := range r {
		out = append(out, m.Content)
	}
	return out
}

// Two possible completions: none is chosen, all three parts wait and time
// out on their own deadlines (X marked ambiguous). A later part that
// completes one encoding from its own parts does not hand X to the other
// one, neither on arrival nor on a sweep after that encoding expired.
func TestAmbiguityNoGuessCompletion(t *testing.T) {
	s := open(t)
	ambSave(t, s, ambPart("G", "gsm7", 97, 2, 1), 0)
	ambSave(t, s, ambPart("U", "ucs2", 97, 2, 1), 60)
	if r := ambSave(t, s, ambPart("X", "", 97, 2, 2), 120); len(r.Messages) != 0 || !ambAmbiguous(t, s, "X") {
		t.Fatalf("X completed a message with two candidates: %+v", r)
	}
	r := ambSave(t, s, ambPart("Z", "ucs2", 97, 2, 2), 180)
	if got := ambBodies(r.Messages); !reflect.DeepEqual(got, []string{"UZ"}) || openParts(t, s) != 2 {
		t.Fatalf("Z: %q open=%d", got, openParts(t, s))
	}
	// G and X: the only possible completion now, but it is not made by a
	// sweep: X keeps its own deadline.
	if r := ambSweep(t, s, 200); len(r.Messages) != 0 || !r.Next.Equal(aospAt.Add(24*time.Hour)) {
		t.Fatalf("sweep completed G with X: %+v", r)
	}
	r1 := ambSweep(t, s, 24*60)
	r2 := ambSweep(t, s, 26*60)
	got := append(ambBodies(r1.Messages), ambBodies(r2.Messages)...)
	want := []string{IncompleteMarker + "G" + MissingPartMarker, IncompleteMarker + MissingPartMarker + "X"}
	if !reflect.DeepEqual(got, want) || openParts(t, s) != 0 {
		t.Fatalf("expiry %q, want %q", got, want)
	}

	// The same, at startup: a completion an earlier version left waiting
	// is delivered by the sweep only when it is the only one. Parts that
	// wait beside two known encodings at startup are marked ambiguous
	// (migration) and then complete nothing on a sweep, as above.
	for _, tc := range []struct {
		name  string
		parts []SMSPart
		want  []string
	}{
		{"one candidate", []SMSPart{ambPart("G", "gsm7", 97, 2, 1), ambPart("X", "", 97, 2, 2)}, []string{"GX"}},
		{"two candidates", []SMSPart{ambPart("G", "gsm7", 97, 2, 1), ambPart("U", "ucs2", 97, 2, 1), ambPart("X", "", 97, 2, 2)}, nil},
		{"own parts", []SMSPart{ambPart("G", "gsm7", 97, 2, 1), ambPart("U", "ucs2", 97, 2, 1), ambPart("X", "", 97, 2, 2), ambPart("H", "gsm7", 97, 2, 2)}, []string{"GH"}},
	} {
		path := filepath.Join(t.TempDir(), "legacy.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, p := range tc.parts {
			legacyPart(t, s, p, i)
		}
		_ = s.Close()
		if s, err = Open(path); err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if got := ambBodies(ambSweep(t, s, 10).Messages); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: startup %q, want %q", tc.name, got, tc.want)
		}
	}
}

// legacyPart stores p as an earlier version left it: waiting, unmarked,
// whatever else waits under its key.
func legacyPart(t *testing.T, s *Store, p SMSPart, min int) {
	t.Helper()
	tx, err := s.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := insertPart(context.Background(), tx, p.key(), p, aospAt.Add(time.Duration(min)*time.Minute), false); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// Same sequence number. An unknown-encoding part replaces a waiting part
// only when the parts at that number have at most one known encoding; an
// ambiguous part is replaced by none and does not displace a known part
// when a message of that encoding completes.
func TestAmbiguityReplacement(t *testing.T) {
	s := open(t)
	ambSave(t, s, ambPart("G", "gsm7", 97, 2, 1), 0)
	if r := ambSave(t, s, ambPart("X", "", 97, 2, 1), 10); !reflect.DeepEqual(r.Replaced, []string{"G"}) || ambAmbiguous(t, s, "X") {
		t.Fatalf("one known candidate: %+v", r)
	}

	s = open(t)
	ambSave(t, s, ambPart("G", "gsm7", 97, 2, 1), 0)
	ambSave(t, s, ambPart("U", "ucs2", 97, 2, 1), 10)
	if r := ambSave(t, s, ambPart("X", "", 97, 2, 1), 20); len(r.Replaced) != 0 || len(r.Messages) != 0 || !ambAmbiguous(t, s, "X") {
		t.Fatalf("two known candidates: %+v", r)
	}
	// Another unknown part at that number: also beside them, also marked.
	if r := ambSave(t, s, ambPart("Y", "", 97, 2, 1), 30); len(r.Replaced) != 0 || !ambAmbiguous(t, s, "Y") {
		t.Fatalf("second unknown part: %+v", r)
	}
	// A known part replaces its own encoding's part, never X or Y.
	if r := ambSave(t, s, ambPart("G2", "gsm7", 97, 2, 1), 40); !reflect.DeepEqual(r.Replaced, []string{"G"}) {
		t.Fatalf("known replacement: %+v", r)
	}
	// G2 and H complete GSM-7; the newer X and Y do not displace G2.
	if r := ambSave(t, s, ambPart("H", "gsm7", 97, 2, 2), 50); !reflect.DeepEqual(ambBodies(r.Messages), []string{"G2H"}) {
		t.Fatalf("completion: %q", ambBodies(r.Messages))
	}
	// X and Y share the unknown partition (deadline of X, 24h20m); U keeps
	// its own (24h10m).
	r := ambSweep(t, s, 24*60+10)
	if got := ambBodies(r.Messages); !reflect.DeepEqual(got, []string{IncompleteMarker + "U" + MissingPartMarker}) || !r.Next.Equal(aospAt.Add(24*time.Hour+20*time.Minute)) {
		t.Fatalf("U expiry: %q next %v", got, r.Next)
	}
	r = ambSweep(t, s, 24*60+20)
	// One message per part (one sequence number): the newer first, as
	// splitExpired always does.
	want := []string{IncompleteMarker + "Y" + MissingPartMarker, IncompleteMarker + "X" + MissingPartMarker}
	if got := ambBodies(r.Messages); !reflect.DeepEqual(got, want) || openParts(t, s) != 0 {
		t.Fatalf("unknown expiry: %q, want %q", got, want)
	}
}

// Databases without sms_parts.ambiguous get it, and waiting
// unknown-encoding parts beside two known encodings are marked, at the
// current user_version and from version 0.
func TestAmbiguityColumnMigration(t *testing.T) {
	for _, version := range []int{concatModelVersion, 0} {
		path := filepath.Join(t.TempDir(), "old.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		legacyPart(t, s, ambPart("G", "gsm7", 97, 3, 1), 0)
		legacyPart(t, s, ambPart("X", "", 97, 3, 2), 240)
		legacyPart(t, s, ambPart("U", "ucs2", 97, 3, 1), 600)
		legacyPart(t, s, ambPart("Z", "", 98, 3, 2), 0)
		legacyPart(t, s, ambPart("K", "gsm7", 98, 3, 1), 0)
		for _, q := range []string{`ALTER TABLE sms_parts DROP COLUMN ambiguous`, fmt.Sprintf(`PRAGMA user_version=%d`, version)} {
			if _, err := s.DB().Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err = Open(path); err != nil {
			t.Fatal(err)
		}
		if !ambAmbiguous(t, s, "X") || ambAmbiguous(t, s, "Z") {
			t.Fatalf("version %d: marks X=%v Z=%v", version, ambAmbiguous(t, s, "X"), ambAmbiguous(t, s, "Z"))
		}
		// G expires alone; X keeps its own deadline (+28h), not U's.
		r := ambSweep(t, s, 24*60)
		if got := ambBodies(r.Messages); len(got) != 2 || got[0] != IncompleteMarker+"G"+MissingPartMarker+MissingPartMarker || !r.Next.Equal(aospAt.Add(28*time.Hour)) {
			t.Fatalf("version %d: %q next %v", version, got, r.Next)
		}
		_ = s.Close()
	}
}
