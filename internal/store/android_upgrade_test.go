package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var previousBoot = time.Date(2026, 1, 2, 3, 14, 0, 0, time.UTC)

// The source DB was generated through 41da6e6's public store functions.
// Each test migrates a fresh copy with the current Open().
func migratedReviewStore(t *testing.T) *Store {
	t.Helper()
	db, err := os.ReadFile(filepath.Join("testdata", "from-41da6e6.db"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "upgrade.db")
	if err = os.WriteFile(path, db, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func androidRows(t *testing.T, s *Store, sim string) []string {
	t.Helper()
	rows, err := s.ListSMS(context.Background(), sim, 20)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, m := range rows {
		texts = append(texts, m.Content)
	}
	return texts
}

func androidSweep(t *testing.T, s *Store, sim string, now time.Time) SweepResult {
	t.Helper()
	res, err := s.SweepSMSParts(context.Background(), sim, now, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Q1 and Q2 were both durably stored before shutdown. Their prior 30s
// hold is long over. No new segment will arrive to call completeSet.
func TestAndroidReviewUpgradeAlreadyComplete(t *testing.T) {
	s := migratedReviewStore(t)
	res := androidSweep(t, s, "ready", previousBoot.Add(2*time.Minute))
	startup := androidRows(t, s, "ready")
	t.Logf("after startup at +2m: texts=%q next=%s", startup, res.Next.UTC())
	androidSweep(t, s, "ready", previousBoot.Add(25*time.Hour))
	later := androidRows(t, s, "ready")
	t.Logf("after +25h: texts=%q", later)
	if len(startup) != 1 || startup[0] != "Q1Q2" {
		t.Error("already complete pair was not delivered at startup")
	}
	if len(later) != 1 || later[0] != "Q1Q2" {
		t.Error("expected exactly one complete stored message")
	}
}

// The old DB contains A1 followed by B1, then B2. The documented
// migration rule chooses the most recently received sequence 1.
func TestAndroidReviewUpgradeLastReceived(t *testing.T) {
	s := migratedReviewStore(t)
	androidSweep(t, s, "choices", previousBoot.Add(2*time.Minute))
	androidSweep(t, s, "choices", previousBoot.Add(25*time.Hour))
	texts := androidRows(t, s, "choices")
	t.Logf("B2 arrived before upgrade: %q", texts)
	if len(texts) != 2 || !(texts[0] == "B1B2" || texts[1] == "B1B2") || !(texts[0] == IncompleteMarker+"A1"+MissingPartMarker || texts[1] == IncompleteMarker+"A1"+MissingPartMarker) {
		t.Fatal("migration should pair B1 with B2 and preserve displaced A1")
	}
}

// Control for the preceding cases: B2 arrives after the new process
// starts. Also verify deduplication of a previously delivered segment.
func TestAndroidReviewUpgradeNewArrivalAndReplay(t *testing.T) {
	s := migratedReviewStore(t)
	at := previousBoot.Add(2 * time.Minute)
	androidSweep(t, s, "after", at)
	p := SMSPart{SIM: "after", Sender: "+15550100001", MessageID: "B2", Content: "B2", At: "2026-01-02T03:08:01Z", RefBits: 8, Ref: 72, Total: 2, Seq: 2, Alphabet: "ucs2", Payload: []byte{0, 'B', 0, '2'}, LockingShift: -1, SingleShift: -1}
	mustSave(t, s, p, at)
	androidSweep(t, s, "after", previousBoot.Add(25*time.Hour))
	texts := androidRows(t, s, "after")
	t.Logf("B2 arrived after upgrade: %q", texts)
	if len(texts) != 2 || !(texts[0] == "B1B2" || texts[1] == "B1B2") {
		t.Fatal("wrong pair after upgrade")
	}
	p.SIM, p.MessageID, p.Content, p.At, p.Payload = "delivered", "D2", "D2", "2026-01-02T03:04:01Z", []byte{0, 'D', 0, '2'}
	result := mustSave(t, s, p, at)
	old := androidRows(t, s, "delivered")
	if result.Inserted || len(result.Messages) > 0 || len(old) != 1 || old[0] != "D1D2" {
		t.Fatalf("replay=%+v old=%q", result, old)
	}
}

// Two incompatible encodings never form one message. A fresh part
// should not expire because another encoding reached its timeout.
func TestAndroidReviewDifferentEncodingDeadlines(t *testing.T) {
	s := open(t)
	t0 := aospAt.Add(time.Minute)
	old := seg("old-gsm", 8, 53, 2, 1, "G", 0)
	old.Alphabet, old.Payload = "gsm7", []byte{'G'}
	fresh := seg("ucs-1", 8, 53, 2, 1, "U", 86399)
	fresh.Alphabet, fresh.Payload = "ucs2", []byte{0, 'U'}
	tail := seg("ucs-2", 8, 53, 2, 2, "V", 86401)
	tail.Alphabet, tail.Payload = "ucs2", []byte{0, 'V'}
	mustSave(t, s, old, t0)
	mustSave(t, s, fresh, t0.Add(24*time.Hour-time.Second))
	r := androidSweep(t, s, "sim1", t0.Add(24*time.Hour))
	t.Logf("at age 1s of U: rows=%q open=%d next=%s", androidRows(t, s, "sim1"), openParts(t, s), r.Next.UTC())
	mustSave(t, s, tail, t0.Add(24*time.Hour+time.Second))
	texts := androidRows(t, s, "sim1")
	if len(r.Messages) != 1 || len(texts) != 2 || !(texts[0] == "UV" || texts[1] == "UV") || openParts(t, s) != 0 {
		t.Fatalf("expected expired G and intact UV; got %q, open=%d", texts, openParts(t, s))
	}
}
