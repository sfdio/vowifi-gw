package store

import (
	"context"
	"database/sql"
	"errors"
)

const healthSchema = `
CREATE TABLE IF NOT EXISTS health_episodes (
  sim TEXT PRIMARY KEY,
  since_ms INTEGER NOT NULL DEFAULT 0,
  alerted INTEGER NOT NULL DEFAULT 0,
  up_since_ms INTEGER NOT NULL DEFAULT 0,
  up_at_ms INTEGER NOT NULL DEFAULT 0,
  up_detail TEXT NOT NULL DEFAULT ''
);
`

// HealthEpisode is a SIM's alert state that must survive a restart: the
// open unhealthy spell (SinceMs 0: none) and whether its "down" alert was
// queued, and a recovery notice still to queue for an earlier spell
// (UpSinceMs 0: none).
type HealthEpisode struct {
	SinceMs   int64
	Alerted   bool
	UpSinceMs int64
	UpAtMs    int64
	UpDetail  string
}

// LoadHealthEpisode returns the saved episode of sim, if any.
func (s *Store) LoadHealthEpisode(ctx context.Context, sim string) (HealthEpisode, bool, error) {
	var e HealthEpisode
	err := s.db.QueryRowContext(ctx, `SELECT since_ms, alerted, up_since_ms, up_at_ms, up_detail FROM health_episodes WHERE sim=?`, sim).Scan(&e.SinceMs, &e.Alerted, &e.UpSinceMs, &e.UpAtMs, &e.UpDetail)
	if errors.Is(err, sql.ErrNoRows) {
		return e, false, nil
	}
	return e, err == nil, err
}

// SaveHealthEpisode stores e for sim; an empty episode deletes the row.
func (s *Store) SaveHealthEpisode(ctx context.Context, sim string, e HealthEpisode) error {
	if e.SinceMs == 0 && e.UpSinceMs == 0 {
		_, err := s.db.ExecContext(ctx, `DELETE FROM health_episodes WHERE sim=?`, sim)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO health_episodes (sim, since_ms, alerted, up_since_ms, up_at_ms, up_detail) VALUES (?,?,?,?,?,?)
ON CONFLICT (sim) DO UPDATE SET since_ms=excluded.since_ms, alerted=excluded.alerted, up_since_ms=excluded.up_since_ms, up_at_ms=excluded.up_at_ms, up_detail=excluded.up_detail`,
		sim, e.SinceMs, e.Alerted, e.UpSinceMs, e.UpAtMs, e.UpDetail)
	return err
}
