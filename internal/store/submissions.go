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

// ReserveSMS commits a per-SIM claim BEFORE talking to IMS. Only the insert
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
VALUES (?, ?, ?, ?) ON CONFLICT (sim, request_key) DO NOTHING`, sim, key, sum[:], time.Now().Unix())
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

// CompleteSMS saves the engine's acknowledgement for an exact replay.
func (s *Store) CompleteSMS(ctx context.Context, sim, key string, response json.RawMessage) error {
	if !json.Valid(response) {
		return errors.New("invalid SMS acknowledgement")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE sms_submissions SET response=? WHERE sim=? AND request_key=? AND response IS NULL`, string(response), sim, key)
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
