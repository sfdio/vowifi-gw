package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
)

// health_episodes.up_* held the single recovery notice owed before
// health_pending_up existed; it is read once and then left zero.
const healthSchema = `
CREATE TABLE IF NOT EXISTS health_episodes (
  sim TEXT PRIMARY KEY,
  since_ms INTEGER NOT NULL DEFAULT 0,
  alerted INTEGER NOT NULL DEFAULT 0,
  up_since_ms INTEGER NOT NULL DEFAULT 0,
  up_at_ms INTEGER NOT NULL DEFAULT 0,
  up_detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS health_pending_up (
  sim TEXT NOT NULL,
  since_ms INTEGER NOT NULL,
  at_ms INTEGER NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (sim, since_ms)
);
`

// HealthEpisode is a SIM's alert state that must survive a restart: the
// open unhealthy spell (SinceMs 0: none) and whether its "down" alert was
// queued, and the recovery notices still to queue for earlier spells, one
// per spell, oldest first.
type HealthEpisode struct {
	SinceMs int64
	Alerted bool
	Pending []PendingUp
}

// PendingUp is a recovery notice owed for the spell that started at
// SinceMs and ended at AtMs.
type PendingUp struct {
	SinceMs int64
	AtMs    int64
	Detail  string
}

// Equal reports whether e and o hold the same state.
func (e HealthEpisode) Equal(o HealthEpisode) bool {
	if e.SinceMs != o.SinceMs || e.Alerted != o.Alerted || len(e.Pending) != len(o.Pending) {
		return false
	}
	for i := range e.Pending {
		if e.Pending[i] != o.Pending[i] {
			return false
		}
	}
	return true
}

// LoadHealthEpisode returns the saved episode of sim, if any.
func (s *Store) LoadHealthEpisode(ctx context.Context, sim string) (HealthEpisode, bool, error) {
	var e HealthEpisode
	var legacy PendingUp
	found := true
	err := s.db.QueryRowContext(ctx, `SELECT since_ms, alerted, up_since_ms, up_at_ms, up_detail FROM health_episodes WHERE sim=?`, sim).Scan(&e.SinceMs, &e.Alerted, &legacy.SinceMs, &legacy.AtMs, &legacy.Detail)
	if errors.Is(err, sql.ErrNoRows) {
		found = false
	} else if err != nil {
		return e, false, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT since_ms, at_ms, detail FROM health_pending_up WHERE sim=? ORDER BY since_ms`, sim)
	if err != nil {
		return e, false, err
	}
	defer rows.Close()
	have := map[int64]bool{}
	for rows.Next() {
		var p PendingUp
		if err := rows.Scan(&p.SinceMs, &p.AtMs, &p.Detail); err != nil {
			return e, false, err
		}
		have[p.SinceMs] = true
		e.Pending = append(e.Pending, p)
	}
	if err := rows.Err(); err != nil {
		return e, false, err
	}
	if legacy.SinceMs != 0 && !have[legacy.SinceMs] {
		e.Pending = append(e.Pending, legacy)
		sort.Slice(e.Pending, func(i, j int) bool { return e.Pending[i].SinceMs < e.Pending[j].SinceMs })
	}
	return e, found || len(e.Pending) > 0, nil
}

// SaveHealthEpisode stores e for sim in one transaction: the open spell
// (an empty one deletes the row) and exactly e.Pending as the owed
// recovery notices.
func (s *Store) SaveHealthEpisode(ctx context.Context, sim string, e HealthEpisode) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if e.SinceMs == 0 {
		_, err = tx.ExecContext(ctx, `DELETE FROM health_episodes WHERE sim=?`, sim)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO health_episodes (sim, since_ms, alerted, up_since_ms, up_at_ms, up_detail) VALUES (?,?,?,0,0,'')
ON CONFLICT (sim) DO UPDATE SET since_ms=excluded.since_ms, alerted=excluded.alerted, up_since_ms=0, up_at_ms=0, up_detail=''`,
			sim, e.SinceMs, e.Alerted)
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM health_pending_up WHERE sim=?`, sim); err != nil {
		return err
	}
	for _, p := range e.Pending {
		if _, err := tx.ExecContext(ctx, `INSERT INTO health_pending_up (sim, since_ms, at_ms, detail) VALUES (?,?,?,?) ON CONFLICT (sim, since_ms) DO UPDATE SET at_ms=excluded.at_ms, detail=excluded.detail`, sim, p.SinceMs, p.AtMs, p.Detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}
