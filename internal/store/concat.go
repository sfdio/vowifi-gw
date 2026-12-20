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
	"sync/atomic"
	"time"
	"unicode"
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

// maxPartSpread bounds how far apart the service-centre timestamps of parts
// of one message can be. All parts of a message are submitted together, so
// their SCTS differ by seconds; a part an hour away from an open group with
// the same reference is a different message that reused the reference.
const maxPartSpread = time.Hour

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
  sender_key TEXT NOT NULL DEFAULT '',
  alphabet TEXT NOT NULL DEFAULT '',
  payload BLOB,
  lang_lock INTEGER NOT NULL DEFAULT -1,
  lang_shift INTEGER NOT NULL DEFAULT -1,
  UNIQUE (sim, message_id)
);
CREATE INDEX IF NOT EXISTS sms_parts_received ON sms_parts(received_at);
CREATE INDEX IF NOT EXISTS sms_parts_assembled ON sms_parts(sim, assembled_id);
`

// migrateConcat brings an sms_parts table from an earlier version up to
// date: the raw-payload columns, and the reassembly key on the normalized
// sender instead of the sender string as received.
func migrateConcat(ctx context.Context, db *sql.DB) error {
	have := map[string]bool{}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(sms_parts)`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()
	for _, col := range []struct{ name, ddl string }{
		{"sender_key", `ALTER TABLE sms_parts ADD COLUMN sender_key TEXT NOT NULL DEFAULT ''`},
		{"alphabet", `ALTER TABLE sms_parts ADD COLUMN alphabet TEXT NOT NULL DEFAULT ''`},
		{"payload", `ALTER TABLE sms_parts ADD COLUMN payload BLOB`},
		{"lang_lock", `ALTER TABLE sms_parts ADD COLUMN lang_lock INTEGER NOT NULL DEFAULT -1`},
		{"lang_shift", `ALTER TABLE sms_parts ADD COLUMN lang_shift INTEGER NOT NULL DEFAULT -1`},
	} {
		if !have[col.name] {
			if _, err := db.ExecContext(ctx, col.ddl); err != nil {
				return err
			}
		}
	}
	// Fill sender_key for rows written before it existed.
	rows, err = db.QueryContext(ctx, `SELECT id, sender FROM sms_parts WHERE sender_key=''`)
	if err != nil {
		return err
	}
	type fix struct {
		id  int64
		key string
	}
	var fixes []fix
	for rows.Next() {
		var f fix
		var sender string
		if err := rows.Scan(&f.id, &sender); err != nil {
			rows.Close()
			return err
		}
		f.key = NormalizeSender(sender)
		fixes = append(fixes, f)
	}
	rows.Close()
	for _, f := range fixes {
		if _, err := db.ExecContext(ctx, `UPDATE sms_parts SET sender_key=? WHERE id=?`, f.key, f.id); err != nil {
			return err
		}
	}
	// Normalizing may make two open parts collide; keep such leftovers apart
	// (they expire as incomplete) rather than fail the unique index.
	if _, err := db.ExecContext(ctx, `UPDATE sms_parts SET sender_key = sender_key || '#' || id WHERE assembled_id='' AND id NOT IN (SELECT MIN(id) FROM sms_parts WHERE assembled_id='' GROUP BY sim, sender_key, ref_bits, ref, total, seq)`); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `DROP INDEX IF EXISTS sms_parts_open;
CREATE UNIQUE INDEX IF NOT EXISTS sms_parts_open_key ON sms_parts(sim, sender_key, ref_bits, ref, total, seq) WHERE assembled_id='';`)
	return err
}

// NormalizeSender is the sender as a reassembly key: the same originator can
// reach the gateway as "+15550100001", "tel:+1-555-010-0001",
// "sip:+15550100001@ims.example;user=phone" or (TON unknown) "15550100001"
// for different parts of one message. Numeric senders reduce to their
// digits; alphanumeric ones are case-folded with spaces removed.
func NormalizeSender(sender string) string {
	s := strings.TrimSpace(sender)
	if i := strings.IndexByte(s, '<'); i >= 0 {
		if j := strings.IndexByte(s[i:], '>'); j > 0 {
			s = s[i+1 : i+j]
		}
	}
	lower := strings.ToLower(s)
	for _, scheme := range []string{"tel:", "sip:", "sips:"} {
		if strings.HasPrefix(lower, scheme) {
			s = s[len(scheme):]
			if at := strings.IndexByte(s, '@'); at >= 0 {
				s = s[:at]
			}
			break
		}
	}
	if semi := strings.IndexByte(s, ';'); semi >= 0 {
		s = s[:semi]
	}
	var digits strings.Builder
	numeric := s != ""
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits.WriteRune(r)
		case r == '+' || r == '-' || r == ' ' || r == '.' || r == '(' || r == ')':
		default:
			numeric = false
		}
	}
	if numeric && digits.Len() > 0 {
		return digits.String()
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, strings.TrimSpace(sender))
}

// SMSPart is one segment of a concatenated (UDH IEI 0x00 / 0x08) SMS.
type SMSPart struct {
	SIM       string
	MessageID string // the core's idempotent per-part id
	Sender    string
	Content   string // this part decoded on its own
	At        string // service-centre timestamp of this part
	RefBits   int    // 8 or 16 (0 when the core did not say)
	Ref       int
	Total     int
	Seq       int
	// Alphabet ("gsm7", "ucs2", "8bit") and Payload are the part's undecoded
	// user data when the core provides it. Parts that all have it are
	// joined before decoding, which keeps a GSM-7 escape or a UTF-16
	// surrogate pair straddling a part boundary intact.
	Alphabet     string
	Payload      []byte
	LockingShift int // GSM-7 national language tables, -1 when absent
	SingleShift  int
}

type partKey struct {
	sim, senderKey  string
	refBits, ref, n int
}

func (p SMSPart) key() partKey {
	return partKey{p.SIM, NormalizeSender(p.Sender), p.RefBits, p.Ref, p.Total}
}

// ErrInvalidPart rejects concatenation metadata out of range.
var ErrInvalidPart = errors.New("store: invalid SMS part metadata")

// ConcatDecoder decodes the joined payloads of consecutive parts.
type ConcatDecoder func(alphabet string, payloads [][]byte, lockingShift, singleShift int) (string, error)

var concatDecoder atomic.Pointer[ConcatDecoder]

// SetConcatDecoder installs the decoder used to join raw part payloads
// (mobilecore.DecodeConcatUserData). Without one, decoded part texts are
// concatenated.
func SetConcatDecoder(d ConcatDecoder) {
	if d == nil {
		concatDecoder.Store(nil)
		return
	}
	concatDecoder.Store(&d)
}

// PartResult is the outcome of SaveSMSPart.
type PartResult struct {
	// Inserted is false for a retransmission of a part already stored.
	Inserted bool
	// Messages lists every SMS row this part created or rewrote, to be
	// notified: the completed message; an older open message with the same
	// reference that this part proved to be a different message (stored
	// incomplete); or a message stored incomplete after the timeout that a
	// late part completed or extended (Revision > 0).
	Messages []SMS
}

// SaveSMSPart durably stores one part, keyed by (sim, normalized sender,
// reference bits, reference, total, sequence), in one transaction with any
// message it completes. A retransmitted part (same message_id) or a second
// copy of an open sequence number with identical text is ignored.
//
// hook (may be nil) runs inside the same transaction for every message in
// the result, so the message and its notification outbox rows commit
// together: a crash leaves both or neither, and the caller acknowledges the
// part to the network only after this returns nil.
func (s *Store) SaveSMSPart(ctx context.Context, p SMSPart, now time.Time, hook OutboxHook) (PartResult, error) {
	var res PartResult
	if p.MessageID == "" {
		return res, ErrEmptyMessageID
	}
	if p.Total < 1 || p.Total > 255 || p.Seq < 1 || p.Seq > p.Total || p.Ref < 0 || p.Ref > 65535 {
		return res, ErrInvalidPart
	}
	if p.At == "" {
		p.At = now.UTC().Format(time.RFC3339)
	}
	k := p.key()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sms_parts WHERE sim=? AND message_id=?`, p.SIM, p.MessageID).Scan(&exists); err != nil {
		return res, err
	}
	if exists > 0 {
		return res, tx.Commit() // retransmission
	}

	open, err := loadParts(ctx, tx, `sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=? AND assembled_id=''`, k.sim, k.senderKey, k.refBits, k.ref, k.n)
	if err != nil {
		return res, err
	}
	if len(open) > 0 {
		sameSeq := -1
		for i, o := range open {
			if o.seq == p.Seq {
				sameSeq = i
			}
		}
		if sameSeq >= 0 && open[sameSeq].content == p.Content && NormalizeSender(open[sameSeq].sender) == k.senderKey && withinSpread(open, p.At) {
			// The same part resubmitted with a new timestamp: a duplicate.
			return res, tx.Commit()
		}
		if sameSeq >= 0 || !withinSpread(open, p.At) {
			// The reference was reused by a different message while the
			// old one was still open: close the old one as it is.
			m, err := s.assemble(ctx, tx, k, open, "")
			if err != nil {
				return res, err
			}
			res.Messages = append(res.Messages, *m)
			open = nil
		}
	}

	if len(open) == 0 {
		// A part that arrives after its message was stored incomplete
		// (timeout sweep) completes that message instead of opening a new
		// group that would itself time out as a second, broken message.
		if m, ok, err := s.attachLate(ctx, tx, k, p, now); err != nil {
			return res, err
		} else if ok {
			res.Inserted = true
			res.Messages = append(res.Messages, *m)
			if err := runHook(ctx, tx, hook, res.Messages); err != nil {
				return PartResult{}, err
			}
			return res, tx.Commit()
		}
	}

	if err := insertPart(ctx, tx, k, p, now, ""); err != nil {
		return res, err
	}
	res.Inserted = true
	open = append(open, storedPart{seq: p.Seq, messageID: p.MessageID, sender: p.Sender, content: p.Content, at: p.At, alphabet: p.Alphabet, payload: p.Payload, lock: langOrNone(p, true), shift: langOrNone(p, false)})
	sort.Slice(open, func(i, j int) bool { return open[i].seq < open[j].seq })
	if len(open) == p.Total {
		m, err := s.assemble(ctx, tx, k, open, "")
		if err != nil {
			return res, err
		}
		res.Messages = append(res.Messages, *m)
	}
	if err := runHook(ctx, tx, hook, res.Messages); err != nil {
		return PartResult{}, err
	}
	return res, tx.Commit()
}

// OutboxHook queues the notification of m inside the transaction that
// stores m.
type OutboxHook func(ctx context.Context, tx *sql.Tx, m SMS) error

func runHook(ctx context.Context, tx *sql.Tx, hook OutboxHook, msgs []SMS) error {
	if hook == nil {
		return nil
	}
	for _, m := range msgs {
		if err := hook(ctx, tx, m); err != nil {
			return fmt.Errorf("store: queue notification: %w", err)
		}
	}
	return nil
}

func langOrNone(p SMSPart, locking bool) int {
	if p.Alphabet != "gsm7" {
		return -1
	}
	if locking {
		return p.LockingShift
	}
	return p.SingleShift
}

func insertPart(ctx context.Context, tx *sql.Tx, k partKey, p SMSPart, now time.Time, assembledID string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO sms_parts (sim, sender, sender_key, ref_bits, ref, total, seq, message_id, content, at, received_at, assembled_id, alphabet, payload, lang_lock, lang_shift) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.SIM, p.Sender, k.senderKey, p.RefBits, p.Ref, p.Total, p.Seq, p.MessageID, p.Content, p.At, now.UnixMilli(), assembledID, p.Alphabet, p.Payload, langOrNone(p, true), langOrNone(p, false))
	return err
}

// attachLate adds p to the newest message of the same key that was stored
// incomplete, when p fills one of its gaps and was submitted together with
// its other parts (SCTS within maxPartSpread). The SMS row is rewritten.
func (s *Store) attachLate(ctx context.Context, tx *sql.Tx, k partKey, p SMSPart, now time.Time) (*SMS, bool, error) {
	var assembledID string
	err := tx.QueryRowContext(ctx, `SELECT assembled_id FROM sms_parts WHERE sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=? AND assembled_id<>'' GROUP BY assembled_id HAVING COUNT(*) < ? ORDER BY MAX(received_at) DESC LIMIT 1`,
		k.sim, k.senderKey, k.refBits, k.ref, k.n, k.n).Scan(&assembledID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	parts, err := loadParts(ctx, tx, `sim=? AND assembled_id=?`, k.sim, assembledID)
	if err != nil {
		return nil, false, err
	}
	for _, o := range parts {
		if o.seq == p.Seq {
			return nil, false, nil
		}
	}
	if !withinSpread(parts, p.At) {
		return nil, false, nil
	}
	if err := insertPart(ctx, tx, k, p, now, assembledID); err != nil {
		return nil, false, err
	}
	parts = append(parts, storedPart{seq: p.Seq, messageID: p.MessageID, sender: p.Sender, content: p.Content, at: p.At, alphabet: p.Alphabet, payload: p.Payload, lock: langOrNone(p, true), shift: langOrNone(p, false)})
	sort.Slice(parts, func(i, j int) bool { return parts[i].seq < parts[j].seq })
	m, err := s.assemble(ctx, tx, k, parts, assembledID)
	if err != nil {
		return nil, false, err
	}
	m.Revision = len(parts)
	return m, true, nil
}

type storedPart struct {
	seq                   int
	messageID, sender     string
	content, at, alphabet string
	payload               []byte
	lock, shift           int
	receivedAt            int64
}

func loadParts(ctx context.Context, tx *sql.Tx, where string, args ...any) ([]storedPart, error) {
	rows, err := tx.QueryContext(ctx, `SELECT seq, message_id, sender, content, at, alphabet, payload, lang_lock, lang_shift, received_at FROM sms_parts WHERE `+where+` ORDER BY seq`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var parts []storedPart
	for rows.Next() {
		var p storedPart
		if err := rows.Scan(&p.seq, &p.messageID, &p.sender, &p.content, &p.at, &p.alphabet, &p.payload, &p.lock, &p.shift, &p.receivedAt); err != nil {
			return nil, err
		}
		parts = append(parts, p)
	}
	return parts, rows.Err()
}

func parseAt(at string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, at)
	return t, err == nil
}

// withinSpread reports whether at lies within maxPartSpread of every part.
// Unparseable timestamps never split a group.
func withinSpread(parts []storedPart, at string) bool {
	t, ok := parseAt(at)
	if !ok {
		return true
	}
	for _, o := range parts {
		if ot, ok := parseAt(o.at); ok {
			if d := t.Sub(ot); d > maxPartSpread || d < -maxPartSpread {
				return false
			}
		}
	}
	return true
}

// joinText decodes consecutive parts: from their joined raw payloads when
// all of them carry one in the same alphabet, else from their own texts.
func joinText(run []storedPart) string {
	if d := concatDecoder.Load(); d != nil && len(run) > 0 && run[0].alphabet != "" {
		payloads := make([][]byte, 0, len(run))
		same := true
		for _, p := range run {
			if p.alphabet != run[0].alphabet || p.payload == nil || p.lock != run[0].lock || p.shift != run[0].shift {
				same = false
				break
			}
			payloads = append(payloads, p.payload)
		}
		if same {
			if text, err := (*d)(run[0].alphabet, payloads, run[0].lock, run[0].shift); err == nil {
				return text
			}
		}
	}
	var b strings.Builder
	for _, p := range run {
		b.WriteString(p.content)
	}
	return b.String()
}

// assemble joins parts (sorted by seq) into one SMS row and closes the group.
// Missing sequence numbers make it incomplete. With id set it rewrites that
// existing message instead of creating one.
func (s *Store) assemble(ctx context.Context, tx *sql.Tx, k partKey, parts []storedPart, id string) (*SMS, error) {
	incomplete := len(parts) < k.n
	var body strings.Builder
	if incomplete {
		body.WriteString(IncompleteMarker)
	}
	next := 1
	for i := 0; i < len(parts); {
		for ; next < parts[i].seq; next++ {
			body.WriteString(MissingPartMarker)
		}
		j := i + 1
		for j < len(parts) && parts[j].seq == parts[j-1].seq+1 {
			j++
		}
		body.WriteString(joinText(parts[i:j]))
		next = parts[j-1].seq + 1
		i = j
	}
	for ; incomplete && next <= k.n; next++ {
		body.WriteString(MissingPartMarker)
	}
	at, earliest := parts[0].at, time.Time{}
	for _, part := range parts {
		if t, ok := parseAt(part.at); ok && (earliest.IsZero() || t.Before(earliest)) {
			earliest, at = t, part.at
		}
	}
	if id == "" {
		ids := make([]string, 0, len(parts))
		for _, part := range parts {
			ids = append(ids, part.messageID)
		}
		sort.Strings(ids)
		digest := sha256.Sum256([]byte(strings.Join(ids, ",")))
		id = "concat-" + hex.EncodeToString(digest[:16])
		m := &SMS{SIM: k.sim, MessageID: id, Direction: "in", Peer: parts[0].sender, Content: body.String(), At: at}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sms (sim, message_id, direction, peer, content, at, state) VALUES (?,?,?,?,?,?,?) ON CONFLICT (sim, direction, message_id) DO NOTHING`,
			m.SIM, m.MessageID, m.Direction, m.Peer, m.Content, m.At, ""); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sms_parts SET assembled_id=? WHERE sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=? AND assembled_id=''`, m.MessageID, k.sim, k.senderKey, k.refBits, k.ref, k.n); err != nil {
			return nil, err
		}
		return m, nil
	}
	m := &SMS{SIM: k.sim, MessageID: id, Direction: "in", Peer: parts[0].sender, Content: body.String(), At: at}
	if _, err := tx.ExecContext(ctx, `UPDATE sms SET content=?, at=?, peer=? WHERE sim=? AND direction='in' AND message_id=?`, m.Content, m.At, m.Peer, m.SIM, m.MessageID); err != nil {
		return nil, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM sms WHERE sim=? AND direction='in' AND message_id=?`, m.SIM, m.MessageID).Scan(&m.ID); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return m, nil
}

// ExpireSMSParts stores every open message of sim whose first part arrived
// before now-timeout as an SMS marked IncompleteMarker (gaps shown as
// MissingPartMarker) and returns those rows for notification. It also drops
// parts of finished messages older than the duplicate-detection window.
// hook runs in the same transaction for each of them (see SaveSMSPart).
func (s *Store) ExpireSMSParts(ctx context.Context, sim string, now time.Time, timeout time.Duration, hook OutboxHook) ([]SMS, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	cutoff := now.Add(-timeout).UnixMilli()
	rows, err := tx.QueryContext(ctx, `SELECT sender_key, ref_bits, ref, total FROM sms_parts WHERE sim=? AND assembled_id='' GROUP BY sender_key, ref_bits, ref, total HAVING MIN(received_at) <= ?`, sim, cutoff)
	if err != nil {
		return nil, err
	}
	var keys []partKey
	for rows.Next() {
		k := partKey{sim: sim}
		if err := rows.Scan(&k.senderKey, &k.refBits, &k.ref, &k.n); err != nil {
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
		parts, err := loadParts(ctx, tx, `sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=? AND assembled_id=''`, k.sim, k.senderKey, k.refBits, k.ref, k.n)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 {
			continue
		}
		m, err := s.assemble(ctx, tx, k, parts, "")
		if err != nil {
			return nil, fmt.Errorf("store: expire SMS parts: %w", err)
		}
		out = append(out, *m)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sms_parts WHERE sim=? AND assembled_id<>'' AND received_at < ?`, sim, now.Add(-assembledPartRetention).UnixMilli()); err != nil {
		return nil, err
	}
	if err := runHook(ctx, tx, hook, out); err != nil {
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
