package store

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Ping checks that the database answers (systemd watchdog health check).
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

// Backup writes a consistent, compacted copy of the database to dst with
// VACUUM INTO (safe while the gateway keeps writing). dst must not exist.
func (s *Store) Backup(ctx context.Context, dst string) error {
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dst); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	return os.Chmod(dst, 0o600) // messages are private
}

const backupPrefix, backupSuffix = "vowifid-", ".db"

// RunBackups writes a backup into dir every interval (the first one at once
// when the newest backup is older than interval) and keeps the newest keep
// files, until ctx ends.
func (s *Store) RunBackups(ctx context.Context, dir string, interval time.Duration, keep int, log *slog.Logger) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Warn("database backups disabled", "error", err)
		return
	}
	wait := time.Duration(0)
	if newest := newestBackup(dir); !newest.IsZero() && time.Since(newest) < interval {
		wait = interval - time.Since(newest)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = interval
		if path, err := s.BackupRotate(ctx, dir, keep, time.Now()); err != nil {
			log.Warn("database backup failed", "error", err)
		} else {
			log.Info("database backup written", "path", path)
		}
	}
}

// BackupRotate writes one timestamped backup into dir and deletes all but
// the newest keep backups.
func (s *Store) BackupRotate(ctx context.Context, dir string, keep int, now time.Time) (string, error) {
	path := filepath.Join(dir, backupPrefix+now.UTC().Format("20060102T150405Z")+backupSuffix)
	_ = os.Remove(path) // same-second rerun
	if err := s.Backup(ctx, path); err != nil {
		return "", err
	}
	backups := listBackups(dir)
	for len(backups) > keep && keep > 0 {
		_ = os.Remove(filepath.Join(dir, backups[0]))
		backups = backups[1:]
	}
	return path, nil
}

// listBackups returns backup file names oldest first (the names sort by time).
func listBackups(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if name := e.Name(); !e.IsDir() && strings.HasPrefix(name, backupPrefix) && strings.HasSuffix(name, backupSuffix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func newestBackup(dir string) time.Time {
	names := listBackups(dir)
	if len(names) == 0 {
		return time.Time{}
	}
	info, err := os.Stat(filepath.Join(dir, names[len(names)-1]))
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}
