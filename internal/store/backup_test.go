package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupRotateIsReadableAndBounded(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if _, err := s.SaveSMS(ctx, SMS{SIM: "sim1", MessageID: "m1", Direction: "in", Peer: "+15550100001", Content: "kept"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var last string
	for i := 0; i < 5; i++ {
		path, err := s.BackupRotate(ctx, dir, 3, start.Add(time.Duration(i)*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		last = path
	}
	if names := listBackups(dir); len(names) != 3 || names[2] != filepath.Base(last) {
		t.Fatalf("backups %v", names)
	}
	info, _ := os.Stat(last)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v", info.Mode())
	}
	restored, err := Open(last)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	list, err := restored.ListSMS(ctx, "sim1", 0)
	if err != nil || len(list) != 1 || list[0].Content != "kept" {
		t.Fatalf("restored %+v %v", list, err)
	}
}
