package store

// Reassembly of concatenated SMS (3GPP TS 23.040, UDH IEI 0x00 / 0x08),
// ported from commit 74e3135's internal/store/concat.go and adapted to
// per-line + per-SIM isolation on vowifi-gw's messages/sms_parts schema.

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

	"github.com/google/uuid"
)

const (
	IncompleteMarker  = "[incomplete] "
	MissingPartMarker = "[…]"
)

const assembledPartRetention = 7 * 24 * time.Hour
const maxReceiveSpread = time.Hour

const (
	SenderAlphanumeric  = "alphanumeric"
	SenderInternational = "international"
)

var (
	ErrEmptyMessageID   = errors.New("store: empty message_id")
	ErrEmptyLineID      = errors.New("store: empty line_id")
	ErrInvalidPart      = errors.New("store: invalid SMS part metadata")
	ErrSIMOwnerMismatch = errors.New("store: SMS part SIM identity does not match card_iccid")
)

func NormalizeSender(sender string) string { return SenderKey(sender, "") }

func SenderKey(sender, kind string) string {
	raw := strings.TrimSpace(sender)
	if kind == SenderAlphanumeric {
		return "a:" + raw
	}
	s := raw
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
	s = strings.TrimSpace(s)
	var digits strings.Builder
	numeric := s != ""
	plus := false
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits.WriteRune(r)
		case r == '+' && i == 0:
			plus = true
		case r == '-' || r == ' ' || r == '.' || r == '(' || r == ')':
		default:
			numeric = false
		}
	}
	if !numeric || digits.Len() == 0 {
		return "a:" + raw
	}
	switch {
	case plus || kind == SenderInternational:
		return "+" + digits.String()
	case kind != "":
		return kind + ":" + digits.String()
	}
	return digits.String()
}

type SMSPart struct {
	LineID       string
	CardICCID    string
	ReaderID     string
	SIM          string
	MessageID    string
	Sender       string
	SenderKind   string
	Content      string
	At           string
	RefBits      int
	Ref          int
	Total        int
	Seq          int
	Alphabet     string
	Payload      []byte
	LockingShift int
	SingleShift  int
}

func validateOwnerCol(col string) (string, error) {
	switch col {
	case "line_id", "card_iccid":
		return col, nil
	default:
		return "", fmt.Errorf("store: invalid sms owner column %q", col)
	}
}

type partKey struct {
	lineID, sim, senderKey string
	refBits, ref, n        int
}

func (p SMSPart) key() partKey {
	sim := p.SIM
	if sim == "" {
		sim = p.LineID
	}
	return partKey{p.LineID, sim, SenderKey(p.Sender, p.SenderKind), p.RefBits, p.Ref, p.Total}
}

type ConcatDecoder func(alphabet string, payloads [][]byte, lockingShift, singleShift int) (string, error)

var concatDecoder atomic.Pointer[ConcatDecoder]

func SetConcatDecoder(d ConcatDecoder) {
	if d == nil {
		concatDecoder.Store(nil)
		return
	}
	concatDecoder.Store(&d)
}

type PartResult struct {
	Inserted bool
	Messages []Message
	Replaced []string
	Expired  []string
}

type PartOption func(*partOptions)

type partOptions struct {
	timeout time.Duration
}

func ConcatTimeout(d time.Duration) PartOption {
	return func(o *partOptions) { o.timeout = d }
}

type OutboxHook func(ctx context.Context, tx *sql.Tx, m Message) error

func runHook(ctx context.Context, tx *sql.Tx, hook OutboxHook, msgs []Message) error {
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

func (s *Store) SaveSMSPart(ctx context.Context, p SMSPart, now time.Time, hook OutboxHook, opts ...PartOption) (PartResult, error) {
	return saveSMSPartWithCol(ctx, s.db, "line_id", p, now, hook, opts...)
}

func normalizeV2CardAndSIM(cardICCID, fallbackLineID, sim string) (string, string, error) {
	card := strings.TrimSpace(cardICCID)
	if card == "" {
		card = strings.TrimSpace(fallbackLineID)
	}
	if card == "" {
		return "", "", ErrEmptyLineID
	}
	if strings.HasPrefix(card, "unassigned:") {
		return "", "", ErrInvalidTarget
	}
	canonicalSIM := strings.ToLower(iccidSHA256Hex(card))
	trimmedSIM := strings.TrimSpace(sim)
	if trimmedSIM == "" || strings.EqualFold(trimmedSIM, canonicalSIM) || trimmedSIM == card {
		return card, canonicalSIM, nil
	}
	return "", "", fmt.Errorf("%w: card=%s", ErrSIMOwnerMismatch, card)
}

// SaveSMSPart stores and reassembles concatenated SMS parts in the v2 schema
// keyed by card_iccid (falling back to p.LineID when p.CardICCID is empty).
// Contradictory SIM evidence is rejected before writing to SQLite, and accepted
// equivalent representations are canonicalized to lowercase SHA-256 hex.
func (s *V2Store) SaveSMSPart(ctx context.Context, p SMSPart, now time.Time, hook OutboxHook, opts ...PartOption) (PartResult, error) {
	cardICCID, canonicalSIM, err := normalizeV2CardAndSIM(p.CardICCID, p.LineID, p.SIM)
	if err != nil {
		return PartResult{}, err
	}
	p.LineID = cardICCID
	p.SIM = canonicalSIM
	return saveSMSPartWithCol(ctx, s.db, "card_iccid", p, now, hook, opts...)
}

func saveSMSPartWithCol(ctx context.Context, db *sql.DB, ownerCol string, p SMSPart, now time.Time, hook OutboxHook, opts ...PartOption) (PartResult, error) {
	var res PartResult
	var err error
	if ownerCol, err = validateOwnerCol(ownerCol); err != nil {
		return res, err
	}
	var cfg partOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	if strings.TrimSpace(p.LineID) == "" {
		return res, ErrEmptyLineID
	}
	if p.SIM == "" {
		p.SIM = p.LineID
	}
	if p.MessageID == "" {
		return res, ErrEmptyMessageID
	}
	if p.Total < 1 || p.Total > 255 || p.Seq < 1 || p.Seq > p.Total || p.Ref < 0 || p.Ref > 65535 {
		return res, ErrInvalidPart
	}
	k := p.key()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	keyWhere := ownerCol + `=? AND sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=?`
	waiting, err := loadPartsWithCol(ctx, tx, ownerCol, keyWhere+` AND assembled_id=''`, k.lineID, k.sim, k.senderKey, k.refBits, k.ref, k.n)
	if err != nil {
		return res, err
	}
	settled, _, err := settleKeyWithCol(ctx, tx, ownerCol, k, waiting, now, cfg.timeout)
	if err != nil {
		return res, err
	}
	if err := settled.expireWithCol(ctx, tx, ownerCol, now); err != nil {
		return res, err
	}
	res.Messages, res.Expired = settled.messages, settled.expired

	me := storedPart{
		seq:        p.Seq,
		messageID:  p.MessageID,
		sender:     p.Sender,
		content:    p.Content,
		at:         p.At,
		alphabet:   p.Alphabet,
		payload:    p.Payload,
		lock:       langOrNone(p, true),
		shift:      langOrNone(p, false),
		receivedAt: now.UnixMilli(),
		key:        k,
	}
	switch id, dup, err := partStorageIDWithCol(ctx, tx, ownerCol, k, p, me); {
	case err != nil:
		return res, err
	case dup:
		return res.commit(ctx, tx, hook)
	default:
		p.MessageID, me.messageID = id, id
	}

	all, err := loadPartsWithCol(ctx, tx, ownerCol, keyWhere, k.lineID, k.sim, k.senderKey, k.refBits, k.ref, k.n)
	if err != nil {
		return res, err
	}
	for _, o := range all {
		if o.seq == me.seq && compatibleParts(o, me) && o.content == me.content && sameTime(o, me) {
			return res.commit(ctx, tx, hook)
		}
	}
	var waitingNow []storedPart
	for _, o := range all {
		if o.assembledID == "" {
			waitingNow = append(waitingNow, o)
		}
	}
	var open []storedPart
	for _, o := range waitingNow {
		if replaceable(waitingNow, o, me) {
			m, err := assembleWithCol(ctx, tx, ownerCol, k, []storedPart{o}, now)
			if err != nil {
				return res, err
			}
			res.Messages = append(res.Messages, *m)
			res.Replaced = append(res.Replaced, o.messageID)
			continue
		}
		open = append(open, o)
	}
	var marked []int64
	open, me, marked = markAmbiguous(open, me)
	for _, id := range marked {
		if _, err := tx.ExecContext(ctx, `UPDATE sms_parts SET ambiguous=1 WHERE id=? AND assembled_id=''`, id); err != nil {
			return res, err
		}
	}
	if me.rowID, err = insertPartWithCol(ctx, tx, ownerCol, k, p, now, me.ambiguous); err != nil {
		return res, err
	}
	res.Inserted = true
	if parts := completeSet(append(open, me), me, k.n); parts != nil {
		m, err := assembleWithCol(ctx, tx, ownerCol, k, parts, now, p.ReaderID)
		if err != nil {
			return res, err
		}
		res.Messages = append(res.Messages, *m)
	}
	return res.commit(ctx, tx, hook)
}

func (res PartResult) commit(ctx context.Context, tx *sql.Tx, hook OutboxHook) (PartResult, error) {
	if err := commitWithHook(ctx, tx, hook, res.Messages); err != nil {
		return PartResult{}, err
	}
	return res, nil
}

func commitWithHook(ctx context.Context, tx *sql.Tx, hook OutboxHook, msgs []Message) error {
	if err := runHook(ctx, tx, hook, msgs); err != nil {
		return err
	}
	return tx.Commit()
}

func newerPart(a, b storedPart) bool {
	return a.receivedAt > b.receivedAt || a.receivedAt == b.receivedAt && a.rowID > b.rowID
}

func latestPerSeq(parts []storedPart) []storedPart {
	bySeq := map[int]storedPart{}
	for _, o := range parts {
		if q, ok := bySeq[o.seq]; !ok || newerPart(o, q) {
			bySeq[o.seq] = o
		}
	}
	out := make([]storedPart, 0, len(bySeq))
	for _, o := range bySeq {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

func replaceable(waiting []storedPart, o, me storedPart) bool {
	if o.seq != me.seq || !compatibleParts(o, me) || o.ambiguous {
		return false
	}
	if me.encoding() != "" {
		return true
	}
	known := map[string]bool{}
	for _, w := range waiting {
		if e := w.encoding(); w.seq == me.seq && e != "" {
			known[e] = true
		}
	}
	return len(known) <= 1
}

func markAmbiguous(open []storedPart, me storedPart) ([]storedPart, storedPart, []int64) {
	me.rowID = 0
	all := append(append([]storedPart(nil), open...), me)
	ids := toMarkAmbiguous(all)
	if len(ids) == 0 {
		return open, me, nil
	}
	mark := map[int64]bool{}
	var marked []int64
	for _, id := range ids {
		mark[id] = true
		if id != 0 {
			marked = append(marked, id)
		}
	}
	out := make([]storedPart, len(open))
	for i, o := range open {
		o.ambiguous = o.ambiguous || mark[o.rowID]
		out[i] = o
	}
	me.ambiguous = me.ambiguous || mark[0]
	return out, me, marked
}

func toMarkAmbiguous(parts []storedPart) []int64 {
	ambiguous := len(knownEncodings(parts)) >= 2
	for _, o := range parts {
		ambiguous = ambiguous || o.ambiguous
	}
	if !ambiguous {
		return nil
	}
	var ids []int64
	for _, o := range parts {
		if o.encoding() == "" && !o.ambiguous {
			ids = append(ids, o.rowID)
		}
	}
	return ids
}

func selectFor(parts []storedPart, f string) []storedPart {
	if f == "" {
		return latestPerSeq(parts)
	}
	own := map[int]bool{}
	for _, o := range parts {
		if o.encoding() == f {
			own[o.seq] = true
		}
	}
	var in []storedPart
	for _, o := range parts {
		switch e := o.encoding(); {
		case e == f:
			in = append(in, o)
		case e == "" && !(o.ambiguous && own[o.seq]):
			in = append(in, o)
		}
	}
	return latestPerSeq(in)
}

func completions(parts []storedPart, n int) [][]storedPart {
	var out [][]storedPart
	for _, f := range knownEncodings(parts) {
		if sel := selectFor(parts, f); len(sel) == n {
			out = append(out, sel)
		}
	}
	return out
}

func usesUnknown(sel []storedPart, ambiguousOnly bool) bool {
	for _, p := range sel {
		if p.encoding() == "" && (!ambiguousOnly || p.ambiguous) {
			return true
		}
	}
	return false
}

func hasPart(sel []storedPart, rowID int64) bool {
	for _, p := range sel {
		if p.rowID == rowID {
			return true
		}
	}
	return false
}

func completeSet(open []storedPart, me storedPart, n int) []storedPart {
	all := completions(open, n)
	for _, sel := range all {
		if !hasPart(sel, me.rowID) {
			continue
		}
		if !usesUnknown(sel, false) || len(all) == 1 {
			return sel
		}
	}
	return nil
}

func completeGroups(parts []storedPart, n int) (groups [][]storedPart, rest []storedPart) {
	rest = parts
	for {
		all := completions(rest, n)
		var found []storedPart
		for _, sel := range all {
			if !usesUnknown(sel, false) {
				found = sel
				break
			}
		}
		if found == nil && len(all) == 1 && !usesUnknown(all[0], true) {
			found = all[0]
		}
		if found == nil {
			return groups, rest
		}
		groups = append(groups, found)
		rest = withoutParts(rest, found)
	}
}

func withoutParts(parts, drop []storedPart) []storedPart {
	gone := map[int64]bool{}
	for _, p := range drop {
		gone[p.rowID] = true
	}
	var out []storedPart
	for _, p := range parts {
		if !gone[p.rowID] {
			out = append(out, p)
		}
	}
	return out
}

func knownEncodings(parts []storedPart) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		if e := p.encoding(); e != "" && !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	sort.Strings(out)
	return out
}

func partStorageIDWithCol(ctx context.Context, tx *sql.Tx, ownerCol string, k partKey, p SMSPart, me storedPart) (id string, dup bool, err error) {
	for _, id := range []string{p.MessageID, partIdentityID(k, p), partEncodingID(k, p)} {
		stored, found, err := partByIDWithCol(ctx, tx, ownerCol, k.lineID, k.sim, id)
		if err != nil || !found {
			return id, false, err
		}
		if stored.sameIdentity(k, me) {
			return "", true, nil
		}
	}
	return "", true, nil
}

type identityRow struct {
	refBits   int
	senderKey string
	part      storedPart
}

func (r identityRow) sameIdentity(k partKey, me storedPart) bool {
	return (r.refBits == k.refBits || r.refBits == 0 || k.refBits == 0) &&
		r.senderKey == k.senderKey && compatibleParts(r.part, me)
}

func partByIDWithCol(ctx context.Context, tx *sql.Tx, ownerCol, ownerID, sim, id string) (identityRow, bool, error) {
	var r identityRow
	err := tx.QueryRowContext(ctx, `SELECT ref_bits, sender_key, alphabet, lang_lock, lang_shift FROM sms_parts WHERE `+ownerCol+`=? AND sim=? AND message_id=? LIMIT 1`, ownerID, sim, id).
		Scan(&r.refBits, &r.senderKey, &r.part.alphabet, &r.part.lock, &r.part.shift)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

func partIdentityID(k partKey, p SMSPart) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%d\x00%d\x00%d", p.MessageID, k.lineID, k.senderKey, k.refBits, k.ref, k.n, p.Seq)))
	return p.MessageID + "#" + hex.EncodeToString(digest[:8])
}

func partEncodingID(k partKey, p SMSPart) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%d", partIdentityID(k, p), p.Alphabet, langOrNone(p, true), langOrNone(p, false))))
	return p.MessageID + "#" + hex.EncodeToString(digest[:8])
}

func compatibleParts(a, b storedPart) bool {
	ea, eb := a.encoding(), b.encoding()
	return ea == "" || eb == "" || ea == eb
}

func sameTime(a, b storedPart) bool {
	ta, oka := sctsOf(a.at)
	tb, okb := sctsOf(b.at)
	if oka && okb {
		return ta.Equal(tb)
	}
	d := time.Duration(a.receivedAt-b.receivedAt) * time.Millisecond
	return !oka && !okb && a.at == b.at && d <= maxReceiveSpread && d >= -maxReceiveSpread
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

func insertPartWithCol(ctx context.Context, tx *sql.Tx, ownerCol string, k partKey, p SMSPart, now time.Time, ambiguous bool) (int64, error) {
	r, err := tx.ExecContext(ctx, `INSERT INTO sms_parts (`+ownerCol+`, sim, sender, sender_key, ref_bits, ref, total, seq, message_id, content, at, received_at, alphabet, payload, lang_lock, lang_shift, ambiguous) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		k.lineID, k.sim, p.Sender, k.senderKey, p.RefBits, p.Ref, p.Total, p.Seq, p.MessageID, p.Content, p.At, now.UnixMilli(), p.Alphabet, p.Payload, langOrNone(p, true), langOrNone(p, false), boolInt(ambiguous))
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

type storedPart struct {
	rowID                 int64
	key                   partKey
	seq                   int
	messageID, sender     string
	content, at, alphabet string
	payload               []byte
	lock, shift           int
	receivedAt            int64
	assembledID           string
	ambiguous             bool
}

func (p storedPart) encoding() string {
	if p.alphabet == "" {
		return ""
	}
	return fmt.Sprintf("%s/%d/%d", p.alphabet, p.lock, p.shift)
}

func loadPartsWithCol(ctx context.Context, tx *sql.Tx, ownerCol, where string, args ...any) ([]storedPart, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, `+ownerCol+`, sim, sender_key, ref_bits, ref, total, seq, message_id, sender, content, at, alphabet, payload, lang_lock, lang_shift, received_at, assembled_id, ambiguous FROM sms_parts WHERE `+where+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var parts []storedPart
	for rows.Next() {
		var p storedPart
		var ambig int
		if err := rows.Scan(&p.rowID, &p.key.lineID, &p.key.sim, &p.key.senderKey, &p.key.refBits, &p.key.ref, &p.key.n, &p.seq, &p.messageID, &p.sender, &p.content, &p.at, &p.alphabet, &p.payload, &p.lock, &p.shift, &p.receivedAt, &p.assembledID, &ambig); err != nil {
			return nil, err
		}
		p.ambiguous = ambig != 0
		parts = append(parts, p)
	}
	return parts, rows.Err()
}

func sctsOf(at string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil || t.Year() < 1990 {
		return time.Time{}, false
	}
	return t, true
}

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

func assembleWithCol(ctx context.Context, tx *sql.Tx, ownerCol string, k partKey, parts []storedPart, persistedAt time.Time, readerIDs ...string) (*Message, error) {
	readerID := ""
	if len(readerIDs) > 0 {
		readerID = strings.TrimSpace(readerIDs[0])
	}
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
	createdAt := time.Time{}
	firstReceived := parts[0].receivedAt
	for _, part := range parts {
		if t, ok := sctsOf(part.at); ok && (createdAt.IsZero() || t.Before(createdAt)) {
			createdAt = t.UTC()
		}
		if part.receivedAt < firstReceived {
			firstReceived = part.receivedAt
		}
	}
	if createdAt.IsZero() {
		createdAt = time.UnixMilli(firstReceived).UTC()
	}
	ids := make([]string, 0, len(parts))
	for _, part := range parts {
		ids = append(ids, part.messageID)
	}
	sort.Strings(ids)
	base := k.lineID + "\x00" + k.sim + "\x00" + strings.Join(ids, ",")
	m := &Message{
		ID:         "msg-" + uuid.NewString(),
		LineID:     k.lineID,
		Direction:  "in",
		Peer:       parts[0].sender,
		Body:       body.String(),
		Status:     "received",
		Read:       false,
		Incomplete: incomplete,
		CreatedAt:  createdAt,
	}
	for n := 0; ; n++ {
		seed := base
		if n > 0 {
			seed = fmt.Sprintf("%s\x00%d", base, n)
		}
		digest := sha256.Sum256([]byte(seed))
		m.DedupKey = "concat-" + hex.EncodeToString(digest[:16])
		var r sql.Result
		var err error
		if ownerCol == "card_iccid" {
			pMs := persistedAt.UTC().UnixMilli()
			if persistedAt.IsZero() {
				pMs = time.Now().UTC().UnixMilli()
			}
			r, err = tx.ExecContext(ctx, `INSERT INTO messages (id, card_iccid, reader_id, direction, peer, body, status, dedup_key, read, incomplete, created_at, persisted_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (dedup_key) DO NOTHING`,
				m.ID, m.LineID, readerID, m.Direction, m.Peer, m.Body, m.Status, m.DedupKey, boolInt(m.Read), boolInt(m.Incomplete), m.CreatedAt.UnixMilli(), pMs)
		} else {
			r, err = tx.ExecContext(ctx, `INSERT INTO messages (id, `+ownerCol+`, direction, peer, body, status, dedup_key, read, incomplete, created_at) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT (dedup_key) DO NOTHING`,
				m.ID, m.LineID, m.Direction, m.Peer, m.Body, m.Status, m.DedupKey, boolInt(m.Read), boolInt(m.Incomplete), m.CreatedAt.UnixMilli())
		}
		if err != nil {
			return nil, err
		}
		if added, err := r.RowsAffected(); err != nil {
			return nil, err
		} else if added == 1 {
			break
		}
		if n >= 1000 {
			return nil, fmt.Errorf("store: no free id for reassembled SMS %s", base)
		}
	}
	for _, part := range parts {
		r, err := tx.ExecContext(ctx, `UPDATE sms_parts SET assembled_id=? WHERE id=? AND `+ownerCol+`=? AND sim=? AND assembled_id=''`, m.DedupKey, part.rowID, k.lineID, k.sim)
		if err != nil {
			return nil, err
		}
		if n, err := r.RowsAffected(); err != nil {
			return nil, err
		} else if n != 1 {
			return nil, fmt.Errorf("store: SMS part row %d is not open, cannot bind it to %s", part.rowID, m.DedupKey)
		}
	}
	return m, nil
}

func (s *Store) ExpireSMSParts(ctx context.Context, lineID, sim string, now time.Time, timeout time.Duration, hook OutboxHook) ([]Message, error) {
	r, err := s.SweepSMSParts(ctx, lineID, sim, now, timeout, hook)
	return r.Messages, err
}

type SweepResult struct {
	Messages []Message
	Expired  []string
	Next     time.Time
}

func (s *Store) SweepSMSParts(ctx context.Context, lineID, sim string, now time.Time, timeout time.Duration, hook OutboxHook) (SweepResult, error) {
	return sweepSMSPartsWithCol(ctx, s.db, "line_id", lineID, sim, now, timeout, hook)
}

func (s *V2Store) SweepSMSParts(ctx context.Context, cardICCID, sim string, now time.Time, timeout time.Duration, hook OutboxHook) (SweepResult, error) {
	card, canonicalSIM, err := normalizeV2CardAndSIM(cardICCID, "", sim)
	if err != nil {
		return SweepResult{}, err
	}
	return sweepSMSPartsWithCol(ctx, s.db, "card_iccid", card, canonicalSIM, now, timeout, hook)
}

func sweepSMSPartsWithCol(ctx context.Context, db *sql.DB, ownerCol, ownerID, sim string, now time.Time, timeout time.Duration, hook OutboxHook) (SweepResult, error) {
	var res SweepResult
	var err error
	if ownerCol, err = validateOwnerCol(ownerCol); err != nil {
		return res, err
	}
	if sim == "" {
		sim = ownerID
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()
	open, err := loadPartsWithCol(ctx, tx, ownerCol, ownerCol+`=? AND sim=? AND assembled_id=''`, ownerID, sim)
	if err != nil {
		return res, err
	}
	var keys []partKey
	byKey := map[partKey][]storedPart{}
	for _, p := range open {
		if _, ok := byKey[p.key]; !ok {
			keys = append(keys, p.key)
		}
		byKey[p.key] = append(byKey[p.key], p)
	}
	var next time.Time
	var all settledKey
	for _, k := range keys {
		settled, n, err := settleKeyWithCol(ctx, tx, ownerCol, k, byKey[k], now, timeout)
		if err != nil {
			return res, err
		}
		all.messages = append(all.messages, settled.messages...)
		all.due = append(all.due, settled.due...)
		next = earliest(next, n)
	}
	if err := all.expireWithCol(ctx, tx, ownerCol, now); err != nil {
		return res, err
	}
	res.Messages, res.Expired = all.messages, all.expired
	if _, err := tx.ExecContext(ctx, `DELETE FROM sms_parts WHERE `+ownerCol+`=? AND sim=? AND assembled_id IN (SELECT assembled_id FROM sms_parts WHERE `+ownerCol+`=? AND sim=? AND assembled_id<>'' GROUP BY assembled_id HAVING MAX(received_at) < ?)`, ownerID, sim, ownerID, sim, now.Add(-assembledPartRetention).UnixMilli()); err != nil {
		return res, err
	}
	if err := commitWithHook(ctx, tx, hook, res.Messages); err != nil {
		return SweepResult{}, err
	}
	res.Next = next
	return res, nil
}

// SweepAllSMSParts sweeps every (line_id, sim) pair that currently holds open SMS parts.
func (s *Store) SweepAllSMSParts(ctx context.Context, now time.Time, timeout time.Duration) ([]Message, error) {
	type pair struct{ lineID, sim string }
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT line_id, sim FROM sms_parts WHERE assembled_id=''`)
	if err != nil {
		return nil, err
	}
	var pairs []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.lineID, &p.sim); err != nil {
			_ = rows.Close()
			return nil, err
		}
		pairs = append(pairs, p)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	var out []Message
	for _, p := range pairs {
		res, err := s.SweepSMSParts(ctx, p.lineID, p.sim, now, timeout, nil)
		if err != nil {
			return out, err
		}
		out = append(out, res.Messages...)
	}
	return out, nil
}

// SweepAllSMSParts sweeps every active (card_iccid, sim) pair in the v2 schema
// while skipping quarantined unassigned:* buckets.
func (s *V2Store) SweepAllSMSParts(ctx context.Context, now time.Time, timeout time.Duration) ([]Message, error) {
	type pair struct{ cardICCID, sim string }
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT card_iccid, sim FROM sms_parts WHERE assembled_id='' AND card_iccid NOT LIKE 'unassigned:%'`)
	if err != nil {
		return nil, err
	}
	var pairs []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.cardICCID, &p.sim); err != nil {
			_ = rows.Close()
			return nil, err
		}
		pairs = append(pairs, p)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	var out []Message
	for _, p := range pairs {
		res, err := s.SweepSMSParts(ctx, p.cardICCID, p.sim, now, timeout, nil)
		if err != nil {
			return out, err
		}
		out = append(out, res.Messages...)
	}
	return out, nil
}

type settledKey struct {
	messages []Message
	expired  []string
	due      []dueParts
}

type dueParts struct {
	deadline int64
	key      partKey
	parts    []storedPart
}

func (s *settledKey) expireWithCol(ctx context.Context, tx *sql.Tx, ownerCol string, persistedAt time.Time) error {
	sort.SliceStable(s.due, func(i, j int) bool { return s.due[i].deadline < s.due[j].deadline })
	for _, d := range s.due {
		for _, msg := range splitExpired(d.parts) {
			m, err := assembleWithCol(ctx, tx, ownerCol, d.key, msg, persistedAt)
			if err != nil {
				return err
			}
			s.messages = append(s.messages, *m)
			s.expired = append(s.expired, m.DedupKey)
		}
	}
	s.due = nil
	return nil
}

func settleKeyWithCol(ctx context.Context, tx *sql.Tx, ownerCol string, k partKey, parts []storedPart, now time.Time, timeout time.Duration) (settledKey, time.Time, error) {
	var out settledKey
	groups, rest := completeGroups(parts, k.n)
	for _, g := range groups {
		m, err := assembleWithCol(ctx, tx, ownerCol, k, g, now)
		if err != nil {
			return out, time.Time{}, err
		}
		out.messages = append(out.messages, *m)
	}
	if timeout <= 0 || len(rest) == 0 {
		return out, time.Time{}, nil
	}
	cutoff := now.Add(-timeout).UnixMilli()
	var next time.Time
	for _, part := range expiryPartitions(rest) {
		first := part[0].receivedAt
		for _, p := range part {
			first = min(first, p.receivedAt)
		}
		if first > cutoff {
			next = earliest(next, time.UnixMilli(first).Add(timeout))
			continue
		}
		out.due = append(out.due, dueParts{deadline: first + timeout.Milliseconds(), key: k, parts: part})
	}
	return out, next, nil
}

func expiryPartitions(parts []storedPart) [][]storedPart {
	known := knownEncodings(parts)
	join := len(known) == 1
	for _, p := range parts {
		join = join && !p.ambiguous
	}
	families := map[string][]storedPart{}
	for _, p := range parts {
		e := p.encoding()
		if e == "" && join {
			e = known[0]
		}
		families[e] = append(families[e], p)
	}
	order := known
	if order[0] != "" {
		order = append(order, "")
	}
	var out [][]storedPart
	for _, f := range order {
		if len(families[f]) > 0 {
			out = append(out, families[f])
		}
	}
	return out
}

func splitExpired(parts []storedPart) [][]storedPart {
	var out [][]storedPart
	for rest := parts; len(rest) > 0; {
		msg := latestPerSeq(rest)
		out = append(out, msg)
		rest = withoutParts(rest, msg)
	}
	return out
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func (s *Store) OpenSMSParts(ctx context.Context, lineID, sim string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sms_parts WHERE (?='' OR line_id=?) AND (?='' OR sim=?) AND assembled_id=''`, lineID, lineID, sim, sim).Scan(&n)
	return n, err
}
