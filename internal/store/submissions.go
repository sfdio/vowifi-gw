package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrSubmissionConflict = errors.New("idempotency key already used for another SMS")
	ErrSubmissionPending  = errors.New("SMS submission in progress or outcome unknown; check history before sending again")
)

// Earlier versions did not distinguish a rejected request from a lost reply.
// Keep every old pending claim locked, including when restoring an old backup.
func migrateSubmissions(db *sql.DB) error {
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('sms_submissions') WHERE name='retryable')`).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	_, err := db.Exec(`ALTER TABLE sms_submissions ADD COLUMN retryable INTEGER NOT NULL DEFAULT 0`)
	return err
}

// ReserveSMS commits a per-SIM claim BEFORE talking to IMS. Only the claim
// winner gets a nil response and nil error. No DB lock spans the network call.
// A crash or ambiguous network failure leaves the claim in place: automatic
// expiry or retry could charge the subscriber twice.
func (s *Store) ReserveSMS(ctx context.Context, sim, key, to, text string) (json.RawMessage, error) {
	payload, err := json.Marshal([2]string{to, text})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	res, err := s.db.ExecContext(ctx, `INSERT INTO sms_submissions (sim, request_key, fingerprint, created_at)
VALUES (?, ?, ?, ?) ON CONFLICT (sim, request_key) DO UPDATE SET retryable=0, created_at=excluded.created_at
WHERE sms_submissions.retryable=1 AND sms_submissions.response IS NULL
  AND sms_submissions.fingerprint=excluded.fingerprint`, sim, key, sum[:], time.Now().Unix())
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 1 {
		return nil, err
	}
	var saved []byte
	var response sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT fingerprint, response FROM sms_submissions WHERE sim=? AND request_key=?`, sim, key).Scan(&saved, &response)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(saved, sum[:]) {
		return nil, ErrSubmissionConflict
	}
	if !response.Valid {
		return nil, ErrSubmissionPending
	}
	return json.RawMessage(response.String), nil
}

// AllowSMSRetry is called only by the claim owner after a definite pre-send
// failure. Preserve the fingerprint so the key cannot authorize a different SMS.
func (s *Store) AllowSMSRetry(ctx context.Context, sim, key string) error {
	return s.finishSMS(ctx, sim, key, nil, true)
}

// CompleteSMS saves the engine's acknowledgement for an exact replay.
func (s *Store) CompleteSMS(ctx context.Context, sim, key string, response json.RawMessage) error {
	if !json.Valid(response) {
		return errors.New("invalid SMS acknowledgement")
	}
	return s.finishSMS(ctx, sim, key, string(response), false)
}

func (s *Store) finishSMS(ctx context.Context, sim, key string, response any, retryable bool) error {
	result, err := s.db.ExecContext(ctx, `UPDATE sms_submissions SET response=?, retryable=?
WHERE sim=? AND request_key=? AND response IS NULL AND retryable=0`, response, retryable, sim, key)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("no pending SMS submission")
	}
	return nil
}
