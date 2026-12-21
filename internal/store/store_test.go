package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenWaitsForBriefLockBeforeSettingWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	old.SetMaxOpenConns(1)
	if _, err := old.Exec("CREATE TABLE existing (x INTEGER); BEGIN EXCLUSIVE; INSERT INTO existing VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	time.AfterFunc(75*time.Millisecond, func() {
		_, err := old.Exec("COMMIT")
		released <- err
	})
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	var x int
	if err := s.DB().QueryRow("SELECT x FROM existing").Scan(&x); err != nil || x != 1 {
		t.Fatalf("previous transaction lost: x=%d err=%v", x, err)
	}
}

func TestSMSIdempotent(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	m := SMS{SIM: "sim1", MessageID: "msg-1", Direction: "in", Peer: "+15550100001", Content: "hello 你好", At: "2026-01-02T03:04:05Z"}
	for i, want := range []bool{true, false, false} {
		inserted, err := s.SaveSMS(ctx, m)
		if err != nil || inserted != want {
			t.Fatalf("save #%d inserted=%v err=%v", i, inserted, err)
		}
	}
	// Same message_id on another SIM or direction is a different message.
	if ok, _ := s.SaveSMS(ctx, SMS{SIM: "sim2", MessageID: "msg-1", Direction: "in", Peer: "x", Content: "y"}); !ok {
		t.Fatal("per-SIM uniqueness too broad")
	}
	if _, err := s.SaveSMS(ctx, SMS{SIM: "sim1", Direction: "in"}); err != ErrEmptyMessageID {
		t.Fatalf("empty id err=%v", err)
	}
	list, err := s.ListSMS(ctx, "sim1", 0)
	if err != nil || len(list) != 1 || list[0].Content != "hello 你好" {
		t.Fatalf("list=%+v err=%v", list, err)
	}
	all, _ := s.ListSMS(ctx, "", 0)
	if len(all) != 2 {
		t.Fatalf("all=%d", len(all))
	}
}

func TestCallLogUpsert(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	steps := []Call{
		{SIM: "sim1", CallID: "c1", Direction: "incoming", Peer: "+15550100002", State: "incoming", StartedAt: "2026-01-02T03:04:05Z"},
		{SIM: "sim1", CallID: "c1", Direction: "incoming", State: "active", AnsweredAt: "2026-01-02T03:04:10Z"},
		{SIM: "sim1", CallID: "c1", Direction: "incoming", State: "active", AnsweredAt: "2026-01-02T03:09:00Z"},
		{SIM: "sim1", CallID: "c1", Direction: "incoming", State: "ended", EndedAt: "2026-01-02T03:05:00Z"},
		// A late worker must not revive an ended call.
		{SIM: "sim1", CallID: "c1", Direction: "incoming", State: "active"},
	}
	for _, c := range steps {
		if err := s.UpsertCall(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	calls, err := s.ListCalls(ctx, "sim1", 10)
	if err != nil || len(calls) != 1 {
		t.Fatalf("calls=%+v err=%v", calls, err)
	}
	c := calls[0]
	if c.State != "ended" || c.Peer != "+15550100002" || c.AnsweredAt != "2026-01-02T03:04:10Z" || c.EndedAt != "2026-01-02T03:05:00Z" || c.StartedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("call=%+v", c)
	}
}

func TestHistoryPerSIMAndGlobalOrder(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	const at = "2026-01-02T03:04:05Z"
	for i, sim := range []string{"A", "B", "A", "B"} {
		id := []string{"first", "second", "third", "fourth"}[i]
		if _, err := s.SaveSMS(ctx, SMS{SIM: sim, MessageID: id, Direction: "in", At: at}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertCall(ctx, Call{SIM: sim, CallID: id, StartedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	for sim, want := range map[string]string{"": "fourth", "A": "third", "B": "fourth"} {
		msgs, err := s.ListSMS(ctx, sim, 1)
		if err != nil || len(msgs) != 1 || msgs[0].MessageID != want {
			t.Fatalf("SIM %q: SMS = %+v, err = %v", sim, msgs, err)
		}
		calls, err := s.ListCalls(ctx, sim, 1)
		if err != nil || len(calls) != 1 || calls[0].CallID != want {
			t.Fatalf("SIM %q: calls = %+v, err = %v", sim, calls, err)
		}
	}
}
