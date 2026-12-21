// Package store persists SMS and the call log in SQLite (modernc.org/sqlite,
// pure Go, no cgo).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
}

// SMS is one stored message.
type SMS struct {
	ID        int64  `json:"id"`
	SIM       string `json:"sim"`
	MessageID string `json:"message_id"`
	Direction string `json:"direction"` // "in" or "out"
	Peer      string `json:"peer"`
	Content   string `json:"content"`
	At        string `json:"at"`
	State     string `json:"state,omitempty"`
}

// Call is one call-log row.
type Call struct {
	ID         int64  `json:"id"`
	SIM        string `json:"sim"`
	CallID     string `json:"call_id"`
	Direction  string `json:"direction"`
	Peer       string `json:"peer"`
	State      string `json:"state"`
	StartedAt  string `json:"started_at"`
	AnsweredAt string `json:"answered_at,omitempty"`
	EndedAt    string `json:"ended_at,omitempty"`
	Error      string `json:"error,omitempty"`
}

const schema = `
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS sms (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sim TEXT NOT NULL,
  message_id TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('in','out')),
  peer TEXT NOT NULL,
  content TEXT NOT NULL,
  at TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT '',
  incomplete INTEGER NOT NULL DEFAULT 0,
  UNIQUE (sim, direction, message_id)
);
CREATE TABLE IF NOT EXISTS calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sim TEXT NOT NULL,
  call_id TEXT NOT NULL,
  direction TEXT NOT NULL,
  peer TEXT NOT NULL,
  state TEXT NOT NULL,
  started_at TEXT NOT NULL,
  answered_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  UNIQUE (sim, call_id)
);
CREATE INDEX IF NOT EXISTS sms_at ON sms(at);
CREATE INDEX IF NOT EXISTS calls_started ON calls(started_at);
CREATE INDEX IF NOT EXISTS sms_sim_at_id ON sms(sim, at DESC, id DESC);
CREATE INDEX IF NOT EXISTS calls_sim_started_id ON calls(sim, started_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS sms_submissions (
  sim TEXT NOT NULL,
  request_key TEXT NOT NULL,
  fingerprint BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  response TEXT,
  retryable INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (sim, request_key)
) WITHOUT ROWID;
`

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // serialize writers; SQLite is single-writer anyway.
	if _, err := db.Exec(schema + concatSchema + healthSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: migrate: %w", err)
	}
	if err := migrateConcat(context.Background(), db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: migrate sms_parts: %w", err)
	}
	if err := migrateSubmissions(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: migrate sms_submissions: %w", err)
	}
	// Messages are private: keep the database owner-only.
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Chmod(path+suffix, 0o600)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// DB exposes the database to packages that keep their own tables in it
// (the notification outbox).
func (s *Store) DB() *sql.DB { return s.db }

// ErrEmptyMessageID guards the uniqueness contract of the core ABI.
var ErrEmptyMessageID = errors.New("store: message_id is required")

// SaveSMS stores a message idempotently: a duplicate message_id is not an
// error and reports inserted=false. It returns only after the commit.
func (s *Store) SaveSMS(ctx context.Context, m SMS) (inserted bool, err error) {
	if m.MessageID == "" {
		return false, ErrEmptyMessageID
	}
	if m.At == "" {
		m.At = time.Now().UTC().Format(time.RFC3339)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO sms (sim, message_id, direction, peer, content, at, state) VALUES (?,?,?,?,?,?,?) ON CONFLICT (sim, direction, message_id) DO NOTHING`,
		m.SIM, m.MessageID, m.Direction, m.Peer, m.Content, m.At, m.State)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SaveInboundSMS stores a received message and runs hook (the notification
// outbox insert) in the same transaction. hook also runs when the message
// is a duplicate: its outbox insert is idempotent, and this re-queues a
// notification lost by an earlier crash between storing and queuing.
// The caller acknowledges the SMS to the network only after a nil return.
func (s *Store) SaveInboundSMS(ctx context.Context, m SMS, hook OutboxHook) (inserted bool, err error) {
	if m.MessageID == "" {
		return false, ErrEmptyMessageID
	}
	if m.At == "" {
		m.At = time.Now().UTC().Format(time.RFC3339)
	}
	m.Direction = "in"
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `INSERT INTO sms (sim, message_id, direction, peer, content, at, state) VALUES (?,?,?,?,?,?,?) ON CONFLICT (sim, direction, message_id) DO NOTHING`,
		m.SIM, m.MessageID, m.Direction, m.Peer, m.Content, m.At, m.State)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if err := runHook(ctx, tx, hook, []SMS{m}); err != nil {
		return false, err
	}
	return n == 1, tx.Commit()
}

// InboundSMSContent returns the text of a stored received message.
func (s *Store) InboundSMSContent(ctx context.Context, sim, messageID string) (string, bool) {
	var content string
	err := s.db.QueryRowContext(ctx, `SELECT content FROM sms WHERE sim=? AND direction='in' AND message_id=?`, sim, messageID).Scan(&content)
	return content, err == nil
}

// LastActivity returns the newest received SMS, sent SMS and call times
// stored for sim (zero when none or unparsable).
func (s *Store) LastActivity(ctx context.Context, sim string) (smsIn, smsOut, call time.Time, err error) {
	parse := func(v sql.NullString) time.Time {
		if !v.Valid {
			return time.Time{}
		}
		t, _ := time.Parse(time.RFC3339Nano, v.String)
		return t
	}
	var in, out, c sql.NullString
	if err = s.db.QueryRowContext(ctx, `SELECT (SELECT MAX(at) FROM sms WHERE sim=? AND direction='in'), (SELECT MAX(at) FROM sms WHERE sim=? AND direction='out'), (SELECT MAX(started_at) FROM calls WHERE sim=?)`, sim, sim, sim).Scan(&in, &out, &c); err != nil {
		return
	}
	return parse(in), parse(out), parse(c), nil
}

// ListSMS returns newest first.
func (s *Store) ListSMS(ctx context.Context, sim string, limit int) ([]SMS, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	const fields = `SELECT id, sim, message_id, direction, peer, content, at, state FROM sms`
	const order = ` ORDER BY at DESC, id DESC LIMIT ?`
	query, args := fields+order, []any{limit}
	if sim != "" {
		query, args = fields+` WHERE sim=?`+order, []any{sim, limit}
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SMS{}
	for rows.Next() {
		var m SMS
		if err := rows.Scan(&m.ID, &m.SIM, &m.MessageID, &m.Direction, &m.Peer, &m.Content, &m.At, &m.State); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// UpsertCall records a call-state observation. The first observation creates
// the row; later ones update state, answer and end times.
func (s *Store) UpsertCall(ctx context.Context, c Call) error {
	if c.CallID == "" {
		return errors.New("store: call_id is required")
	}
	if c.StartedAt == "" {
		c.StartedAt = time.Now().UTC().Format(time.RFC3339)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO calls (sim, call_id, direction, peer, state, started_at, answered_at, ended_at, error) VALUES (?,?,?,?,?,?,?,?,?)
ON CONFLICT (sim, call_id) DO UPDATE SET
  state=CASE WHEN calls.state IN ('ended','failed') THEN calls.state ELSE excluded.state END,
  peer=CASE WHEN excluded.peer<>'' THEN excluded.peer ELSE calls.peer END,
  answered_at=CASE WHEN calls.answered_at='' THEN excluded.answered_at ELSE calls.answered_at END,
  ended_at=CASE WHEN calls.ended_at='' THEN excluded.ended_at ELSE calls.ended_at END,
  error=CASE WHEN excluded.error<>'' THEN excluded.error ELSE calls.error END`,
		c.SIM, c.CallID, c.Direction, c.Peer, c.State, c.StartedAt, c.AnsweredAt, c.EndedAt, c.Error)
	return err
}

// ListCalls returns newest first.
func (s *Store) ListCalls(ctx context.Context, sim string, limit int) ([]Call, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	const fields = `SELECT id, sim, call_id, direction, peer, state, started_at, answered_at, ended_at, error FROM calls`
	const order = ` ORDER BY started_at DESC, id DESC LIMIT ?`
	query, args := fields+order, []any{limit}
	if sim != "" {
		query, args = fields+` WHERE sim=?`+order, []any{sim, limit}
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Call{}
	for rows.Next() {
		var c Call
		if err := rows.Scan(&c.ID, &c.SIM, &c.CallID, &c.Direction, &c.Peer, &c.State, &c.StartedAt, &c.AnsweredAt, &c.EndedAt, &c.Error); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
