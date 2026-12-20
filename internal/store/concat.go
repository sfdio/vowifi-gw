package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// IncompleteMarker prefixes a concatenated SMS stored after its reassembly
// timeout with parts still missing; MissingPartMarker stands for each gap.
const (
	IncompleteMarker  = "[incomplete] "
	MissingPartMarker = "[…]"
)

// assembledPartRetention keeps the parts of a finished message so a late
// network retransmission of one of them is recognized as a duplicate instead
// of opening a new, never-completing message.
const assembledPartRetention = 7 * 24 * time.Hour

const concatSchema = `
CREATE TABLE IF NOT EXISTS sms_parts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sim TEXT NOT NULL,
  sender TEXT NOT NULL,
  ref_bits INTEGER NOT NULL,
  ref INTEGER NOT NULL,
  total INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  message_id TEXT NOT NULL,
  content TEXT NOT NULL,
  at TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  assembled_id TEXT NOT NULL DEFAULT '',
  UNIQUE (sim, message_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS sms_parts_open ON sms_parts(sim, sender, ref_bits, ref, total, seq) WHERE assembled_id='';
CREATE INDEX IF NOT EXISTS sms_parts_received ON sms_parts(received_at);
`

// SMSPart is one segment of a concatenated (UDH IEI 0x00 / 0x08) SMS.
type SMSPart struct {
	SIM       string
	MessageID string // the core's idempotent per-part id
	Sender    string
	Content   string
	At        string // service-centre timestamp of this part
	RefBits   int    // 8 or 16 (0 when the core did not say)
	Ref       int
	Total     int
	Seq       int
}

type partKey struct {
	sim, sender     string
	refBits, ref, n int
}

func (p SMSPart) key() partKey { return partKey{p.SIM, p.Sender, p.RefBits, p.Ref, p.Total} }

// ErrInvalidPart rejects concatenation metadata out of range.
var ErrInvalidPart = errors.New("store: invalid SMS part metadata")

// SaveSMSPart durably stores one part. Parts are keyed by (sim, sender,
// reference bits, reference, total, sequence); a retransmitted part (same
// message_id) or a second copy of an open sequence number is ignored
// (inserted=false). When the last missing part arrives the message is
// assembled in order, stored as one SMS row in the same transaction and
// returned (complete != nil); the caller notifies it exactly once.
func (s *Store) SaveSMSPart(ctx context.Context, p SMSPart, now time.Time) (complete *SMS, inserted bool, err error) {
	if p.MessageID == "" {
		return nil, false, ErrEmptyMessageID
	}
	if p.Total < 1 || p.Total > 255 || p.Seq < 1 || p.Seq > p.Total || p.Ref < 0 || p.Ref > 65535 {
		return nil, false, ErrInvalidPart
	}
	if p.At == "" {
		p.At = now.UTC().Format(time.RFC3339)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `INSERT INTO sms_parts (sim, sender, ref_bits, ref, total, seq, message_id, content, at, received_at) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		p.SIM, p.Sender, p.RefBits, p.Ref, p.Total, p.Seq, p.MessageID, p.Content, p.At, now.UnixMilli())
	if err != nil {
		return nil, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, false, tx.Commit()
	}
	parts, err := openParts(ctx, tx, p.key())
	if err != nil {
		return nil, false, err
	}
	if len(parts) == p.Total {
		if complete, err = assemble(ctx, tx, p.key(), parts, false); err != nil {
			return nil, false, err
		}
	}
	return complete, true, tx.Commit()
}

type storedPart struct {
	seq                    int
	messageID, content, at string
	receivedAt             int64
}

func openParts(ctx context.Context, tx *sql.Tx, k partKey) ([]storedPart, error) {
	rows, err := tx.QueryContext(ctx, `SELECT seq, message_id, content, at, received_at FROM sms_parts WHERE sim=? AND sender=? AND ref_bits=? AND ref=? AND total=? AND assembled_id='' ORDER BY seq`, k.sim, k.sender, k.refBits, k.ref, k.n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var parts []storedPart
	for rows.Next() {
		var p storedPart
		if err := rows.Scan(&p.seq, &p.messageID, &p.content, &p.at, &p.receivedAt); err != nil {
			return nil, err
		}
		parts = append(parts, p)
	}
	return parts, rows.Err()
}

// assemble joins parts (sorted by seq) into one SMS row and closes the group.
func assemble(ctx context.Context, tx *sql.Tx, k partKey, parts []storedPart, incomplete bool) (*SMS, error) {
	ids := make([]string, 0, len(parts))
	var body strings.Builder
	if incomplete {
		body.WriteString(IncompleteMarker)
	}
	next := 1
	for _, part := range parts {
		for ; next < part.seq; next++ {
			body.WriteString(MissingPartMarker)
		}
		body.WriteString(part.content)
		next = part.seq + 1
		ids = append(ids, part.messageID)
	}
	if incomplete {
		for ; next <= k.n; next++ {
			body.WriteString(MissingPartMarker)
		}
	}
	sort.Strings(ids)
	digest := sha256.Sum256([]byte(strings.Join(ids, ",")))
	at := parts[0].at
	for _, part := range parts {
		if part.at < at {
			at = part.at
		}
	}
	m := &SMS{SIM: k.sim, MessageID: "concat-" + hex.EncodeToString(digest[:16]), Direction: "in", Peer: k.sender, Content: body.String(), At: at}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sms (sim, message_id, direction, peer, content, at, state) VALUES (?,?,?,?,?,?,?) ON CONFLICT (sim, direction, message_id) DO NOTHING`,
		m.SIM, m.MessageID, m.Direction, m.Peer, m.Content, m.At, ""); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sms_parts SET assembled_id=? WHERE sim=? AND sender=? AND ref_bits=? AND ref=? AND total=? AND assembled_id=''`, m.MessageID, k.sim, k.sender, k.refBits, k.ref, k.n); err != nil {
		return nil, err
	}
	return m, nil
}

// ExpireSMSParts stores every open message of sim whose first part arrived
// before now-timeout as an SMS marked IncompleteMarker (gaps shown as
// MissingPartMarker) and returns those rows for notification. It also drops
// parts of finished messages older than the duplicate-detection window.
func (s *Store) ExpireSMSParts(ctx context.Context, sim string, now time.Time, timeout time.Duration) ([]SMS, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	cutoff := now.Add(-timeout).UnixMilli()
	rows, err := tx.QueryContext(ctx, `SELECT sender, ref_bits, ref, total FROM sms_parts WHERE sim=? AND assembled_id='' GROUP BY sender, ref_bits, ref, total HAVING MIN(received_at) <= ?`, sim, cutoff)
	if err != nil {
		return nil, err
	}
	var keys []partKey
	for rows.Next() {
		k := partKey{sim: sim}
		if err := rows.Scan(&k.sender, &k.refBits, &k.ref, &k.n); err != nil {
			rows.Close()
			return nil, err
		}
		keys = append(keys, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []SMS
	for _, k := range keys {
		parts, err := openParts(ctx, tx, k)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 {
			continue
		}
		m, err := assemble(ctx, tx, k, parts, len(parts) < k.n)
		if err != nil {
			return nil, fmt.Errorf("store: expire SMS parts: %w", err)
		}
		out = append(out, *m)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sms_parts WHERE sim=? AND assembled_id<>'' AND received_at < ?`, sim, now.Add(-assembledPartRetention).UnixMilli()); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// OpenSMSParts counts parts waiting for the rest of their message.
func (s *Store) OpenSMSParts(ctx context.Context, sim string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sms_parts WHERE (?='' OR sim=?) AND assembled_id=''`, sim, sim).Scan(&n)
	return n, err
}
