package store

// Reassembly of concatenated SMS (3GPP TS 23.040, UDH IEI 0x00 / 0x08).
//
// The model is the one Android uses for inbound SMS (AOSP
// frameworks/opt/telephony: InboundSmsHandler, InboundSmsTracker and
// SmsBroadcastUndelivered, Copyright (C) 2013 The Android Open Source
// Project, Apache License 2.0). Its behaviour was ported to this store; the
// Go code was written for it and is not a translation of the Java code. See
// NOTICE.
//
//   - Every segment is stored in a raw table (sms_parts) before it is
//     acknowledged, keyed by the reassembly key: SIM, sender, reference,
//     total, and sequence number.
//   - Exact duplicate (same key, sequence, service-centre timestamp and text,
//     whether the earlier copy is still waiting or was already delivered):
//     dropped.
//   - Same key and sequence with other content while the earlier segment is
//     still waiting: the new one takes its place. Android discards the
//     earlier segment; this gateway stores it on its own as an incomplete
//     message instead, so no text is lost.
//   - Once every sequence 1..total of a key is present, the segments are
//     joined in sequence order, stored as one SMS and notified once; the
//     segments are closed (Android: marked deleted) and kept for duplicate
//     detection.
//   - Where Android deletes segments left incomplete for 7 days, this
//     gateway stores them, after sms.concat_timeout, as one message marked
//     IncompleteMarker with MissingPartMarker for every gap: text is never
//     dropped silently. A segment arriving after that is a new message.
//     The timeout runs per expiry partition (parts of one compatible
//     encoding, see expiryPartitions), and is applied both by the sweep and,
//     for the new part's key, on arrival (settleKey), so a missed or failed
//     sweep never lets a late segment join timed-out ones.
//   - Complete messages found among waiting segments (an earlier version
//     held them before delivery) are delivered by the next sweep, as
//     Android's SmsBroadcastUndelivered does at startup.
//   - Between waiting segments with one sequence number (only an earlier
//     version leaves them), the one received last wins everywhere
//     (latestPerSeq).
//   - Android lets an exact duplicate of a segment that is still waiting
//     enter its replace path; this gateway drops it like an exact duplicate
//     of a delivered segment, so the waiting copy is kept and nothing is
//     stored twice.
//
// On top of Android's key the gateway keeps distinct what is cheap to tell
// apart and never differs between parts of one message: the reference width
// (8 or 16 bit), the sender's type of number (SenderKey) and the encoding
// (alphabet and GSM-7 language tables; segments with different known
// encodings never join, an unknown encoding joins any).
//
// A segment of unknown encoding is never assigned to an encoding by
// guessing:
//
//   - once segments of two or more known encodings waited beside it, it is
//     marked ambiguous (persisted) and keeps its own timeout, whatever
//     expires, completes or restarts later (markAmbiguous,
//     expiryPartitions), so the result does not depend on sweep timing;
//   - it completes a message early only when that is the one message the
//     waiting segments can complete (completeSet, completeGroups);
//   - it replaces a waiting segment of its sequence number only when those
//     have at most one known encoding, and an ambiguous segment is
//     replaced by none (replaceable).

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
)

// IncompleteMarker prefixes a concatenated SMS stored after its reassembly
// timeout with parts still missing; MissingPartMarker stands for each gap.
const (
	IncompleteMarker  = "[incomplete] "
	MissingPartMarker = "[…]"
)

// assembledPartRetention keeps the parts of a delivered message (Android:
// raw rows marked deleted) so a late network retransmission of one of them
// is recognized as a duplicate instead of opening a new message. A
// message's parts are dropped together, by its last part's reception.
const assembledPartRetention = 7 * 24 * time.Hour

// maxReceiveSpread bounds how far apart two copies of a part without a
// usable service-centre timestamp may have been received to count as one.
const maxReceiveSpread = time.Hour

// concatModelVersion is stored in PRAGMA user_version once sms_parts has
// the layout of this model.
const concatModelVersion = 1

// sms_parts holds every received part: open while assembled_id is empty,
// closed (delivered in the sms row assembled_id) otherwise. Its indexes are
// created by migrateConcat, after the columns of older layouts are added.
const concatSchema = `
CREATE TABLE IF NOT EXISTS sms_parts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sim TEXT NOT NULL,
  sender TEXT NOT NULL,
  sender_key TEXT NOT NULL DEFAULT '',
  ref_bits INTEGER NOT NULL,
  ref INTEGER NOT NULL,
  total INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  message_id TEXT NOT NULL,
  content TEXT NOT NULL,
  at TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  assembled_id TEXT NOT NULL DEFAULT '',
  alphabet TEXT NOT NULL DEFAULT '',
  payload BLOB,
  lang_lock INTEGER NOT NULL DEFAULT -1,
  lang_shift INTEGER NOT NULL DEFAULT -1,
  ambiguous INTEGER NOT NULL DEFAULT 0,
  UNIQUE (sim, message_id)
);
`

// Sender kinds the core reports for the originating address (TP-OA type of
// number). Empty means not reported; the kind is then inferred from the
// address text.
const (
	SenderAlphanumeric  = "alphanumeric"
	SenderInternational = "international"
)

// NormalizeSender is the sender as a reassembly key (see SenderKey) when
// the core did not report the type of number.
func NormalizeSender(sender string) string { return SenderKey(sender, "") }

// SenderKey is the sender as a reassembly key. It only removes formatting
// that cannot distinguish two originators: "+15550100001",
// "tel:+1-555-010-0001" and "<sip:+15550100001@ims.example;user=phone>" are
// one key. It deliberately keeps apart what may be different originators:
// an international number and the same digits without "+" (TON unknown or
// national), a numeric short code and an alphanumeric sender ID made of
// digits, and alphanumeric IDs differing in case or spacing. Parts of one
// message carry the identical TP-OA, so a stricter key never splits a real
// message; a looser one can join two.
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

// SMSPart is one segment of a concatenated (UDH IEI 0x00 / 0x08) SMS.
type SMSPart struct {
	SIM       string
	MessageID string // the core's idempotent per-part id
	Sender    string
	// SenderKind is the type of number of Sender as the core reported it
	// (SenderAlphanumeric, SenderInternational, "national", …; "" if
	// unknown). It keeps distinct originators apart in the reassembly key.
	SenderKind string
	Content    string // this part decoded on its own
	// At is the service-centre timestamp of this part (RFC 3339; Android's
	// "date"). Empty, unparseable or zero means unknown.
	At      string
	RefBits int // 8 or 16 (0 when the core did not say)
	Ref     int
	Total   int
	Seq     int
	// Alphabet ("gsm7", "ucs2", "8bit") and Payload are the part's undecoded
	// user data when the core provides it. Parts that all have it are
	// joined before decoding, which keeps a GSM-7 escape or a UTF-16
	// surrogate pair straddling a part boundary intact.
	Alphabet     string
	Payload      []byte
	LockingShift int // GSM-7 national language tables, -1 when absent
	SingleShift  int
}

// partKey is the reassembly key without the sequence number and encoding.
type partKey struct {
	sim, senderKey  string
	refBits, ref, n int
}

func (p SMSPart) key() partKey {
	return partKey{p.SIM, SenderKey(p.Sender, p.SenderKind), p.RefBits, p.Ref, p.Total}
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
	// Inserted is false for a duplicate of a part already stored.
	Inserted bool
	// Messages are the messages to notify, in the order they were stored:
	// waiting parts of the same key settled before this part was handled
	// (see ConcatTimeout), any displaced part stored on its own as an
	// incomplete message, and last the message this part completed (at
	// most one).
	Messages []SMS
	// Replaced lists the ids of waiting parts this part replaced: same
	// key and sequence number with other content. Each was stored on its own
	// as an incomplete message (in Messages) rather than dropped.
	Replaced []string
	// Expired lists the MessageIDs of the Messages stored incomplete because
	// their parts had waited for the timeout (see ConcatTimeout).
	Expired []string
}

// PartOption adjusts SaveSMSPart.
type PartOption func(*partOptions)

type partOptions struct {
	timeout time.Duration
}

// ConcatTimeout makes SaveSMSPart first settle, in its own transaction,
// the waiting parts of the new part's key that have reached the
// reassembly timeout, exactly as SweepSMSParts would at that moment: a
// part arriving after a sweep was missed or failed then never joins parts
// that have already timed out. Without it (or with d <= 0) only complete
// groups left by an earlier version are settled.
func ConcatTimeout(d time.Duration) PartOption {
	return func(o *partOptions) { o.timeout = d }
}

// SaveSMSPart durably stores one part in one transaction with the message
// it completes, following the model described at the top of this file.
// Before the part is handled, waiting parts of its key that already form a
// complete message, or (with ConcatTimeout) have timed out, are settled as
// SweepSMSParts would settle them (settleKey).
//
// hook (may be nil) runs inside the same transaction for every stored
// message, so the messages and their notification outbox rows commit
// together: a crash or error leaves both or neither, the parts stay
// waiting, and the caller acknowledges the part to the network only after
// this returns nil.
func (s *Store) SaveSMSPart(ctx context.Context, p SMSPart, now time.Time, hook OutboxHook, opts ...PartOption) (PartResult, error) {
	var res PartResult
	var cfg partOptions
	for _, opt := range opts {
		opt(&cfg)
	}
	if p.MessageID == "" {
		return res, ErrEmptyMessageID
	}
	if p.Total < 1 || p.Total > 255 || p.Seq < 1 || p.Seq > p.Total || p.Ref < 0 || p.Ref > 65535 {
		return res, ErrInvalidPart
	}
	k := p.key()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	keyWhere := `sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=?`
	waiting, err := loadParts(ctx, tx, keyWhere+` AND assembled_id=''`, k.sim, k.senderKey, k.refBits, k.ref, k.n)
	if err != nil {
		return res, err
	}
	settled, _, err := settleKey(ctx, tx, k, waiting, now, cfg.timeout)
	if err != nil {
		return res, err
	}
	if err := settled.expire(ctx, tx); err != nil {
		return res, err
	}
	res.Messages, res.Expired = settled.messages, settled.expired

	me := storedPart{seq: p.Seq, messageID: p.MessageID, sender: p.Sender, content: p.Content, at: p.At, alphabet: p.Alphabet, payload: p.Payload, lock: langOrNone(p, true), shift: langOrNone(p, false), receivedAt: now.UnixMilli(), key: k}
	switch id, dup, err := partStorageID(ctx, tx, k, p, me); {
	case err != nil:
		return res, err
	case dup:
		// Retransmission under the core's id.
		return res.commit(ctx, tx, hook)
	default:
		p.MessageID, me.messageID = id, id
	}

	all, err := loadParts(ctx, tx, keyWhere, k.sim, k.senderKey, k.refBits, k.ref, k.n)
	if err != nil {
		return res, err
	}
	// Exact match, waiting or delivered: a duplicate.
	for _, o := range all {
		if o.seq == me.seq && compatibleParts(o, me) && o.content == me.content && sameTime(o, me) {
			return res.commit(ctx, tx, hook)
		}
	}
	// Same key and sequence still waiting: replaced by this part, unless
	// that would guess (replaceable).
	var waitingNow []storedPart
	for _, o := range all {
		if o.assembledID == "" {
			waitingNow = append(waitingNow, o)
		}
	}
	var open []storedPart
	for _, o := range waitingNow {
		if replaceable(waitingNow, o, me) {
			// Android discards the earlier segment. The gateway never drops
			// text: the displaced segment is stored on its own as an
			// incomplete message, and the new one takes its place.
			m, err := assemble(ctx, tx, k, []storedPart{o})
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
	if me.rowID, err = insertPart(ctx, tx, k, p, now, me.ambiguous); err != nil {
		return res, err
	}
	res.Inserted = true
	if parts := completeSet(append(open, me), me, k.n); parts != nil {
		m, err := assemble(ctx, tx, k, parts)
		if err != nil {
			return res, err
		}
		res.Messages = append(res.Messages, *m)
	}
	return res.commit(ctx, tx, hook)
}

// commit queues res.Messages and commits; on failure nothing is stored.
func (res PartResult) commit(ctx context.Context, tx *sql.Tx, hook OutboxHook) (PartResult, error) {
	if err := commitWithHook(ctx, tx, hook, res.Messages); err != nil {
		return PartResult{}, err
	}
	return res, nil
}

func commitWithHook(ctx context.Context, tx *sql.Tx, hook OutboxHook, msgs []SMS) error {
	if err := runHook(ctx, tx, hook, msgs); err != nil {
		return err
	}
	return tx.Commit()
}

// newerPart reports whether a was received after b: by reception time,
// then by row id (insertion order) for parts received in the same
// millisecond.
func newerPart(a, b storedPart) bool {
	return a.receivedAt > b.receivedAt || a.receivedAt == b.receivedAt && a.rowID > b.rowID
}

// latestPerSeq is the one rule by which this model chooses between waiting
// parts with the same sequence number (which only an earlier version
// leaves behind; this one replaces the earlier part on arrival): the one
// received last wins, as if it had replaced the others. It returns one
// part per sequence number, sorted by sequence number. The receive path
// (completeSet), the settling of complete groups (completeGroups) and the
// timeout (splitExpired) all choose through it.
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

// replaceable reports whether the new part me replaces the waiting part o
// (Android: same key and sequence number, other content; exact duplicates
// were dropped before). Only when it does not guess:
//
//   - o must be of me's encoding, or either of them of unknown encoding;
//   - an ambiguous part (see storedPart.ambiguous) is never replaced: it
//     cannot be told which message it belongs to, so it waits for its own
//     deadline;
//   - a part of unknown encoding replaces only when the waiting parts at
//     its sequence number have at most one known encoding. Against two or
//     more it replaces none of them (it would have to pick one) and waits
//     beside them, marked ambiguous (markAmbiguous).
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

// markAmbiguous marks the parts of unknown encoding among open (the
// waiting parts of a key) and the new part me as ambiguous when, with me,
// parts of two or more known encodings are waiting, or when an
// unknown-encoding part already waiting is marked: a part joining that
// group shares its uncertainty. It returns the parts with their marks and
// the row ids of waiting parts newly marked (to be stored). A mark is never
// removed while the part waits: whatever expires, completes or restarts
// later, the part keeps its own deadline (expiryPartitions).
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

// toMarkAmbiguous returns the row ids of the unmarked unknown-encoding
// parts among the waiting parts of one key that markAmbiguous marks: all
// of them when parts of two or more known encodings are among parts, or
// one unknown-encoding part is already marked; none otherwise.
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

// selectFor picks the parts of a message of encoding f from parts: one per
// sequence number (latestPerSeq), sorted, out of the parts of encoding f
// and those of unknown encoding. An ambiguous part only fills a sequence
// number for which f has no part of its own: it did not replace that part
// on arrival (replaceable), so it does not displace it here. f == ""
// (no known encoding among parts) selects from all of them.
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

// completions lists, for every known encoding among parts (sorted; the
// unknown encoding alone when none is known), the message of n parts that
// encoding could complete now (selectFor).
func completions(parts []storedPart, n int) [][]storedPart {
	var out [][]storedPart
	for _, f := range knownEncodings(parts) {
		if sel := selectFor(parts, f); len(sel) == n {
			out = append(out, sel)
		}
	}
	return out
}

// usesUnknown reports whether a selection contains a part of unknown
// encoding (and so assigns it to an encoding).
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

// completeSet returns the message the new part me completes among the
// waiting parts open (me included), sorted by sequence number, or nil. A
// message made of parts of me's known encoding only completes. A message
// that assigns a part of unknown encoding to an encoding completes only
// when it is the one message the waiting parts can complete: with two or
// more possible completions none is chosen (no guessing), and the parts
// wait for their deadlines. Between parts with one sequence number,
// latestPerSeq decides (selectFor).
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

// completeGroups takes from the waiting parts of one key every message
// that is already complete, with the receive path's rule (completeSet)
// applied until none is left: a message of known-encoding parts only, or
// the single possible completion when it assigns unknown-encoding parts;
// two or more possible completions complete nothing. On a sweep it also
// leaves alone a completion that would assign an ambiguous part: such a
// part completes only on arrival of a part (completeSet), never because a
// competing message expired in between, so the result does not depend on
// when sweeps run. Only an earlier version leaves complete messages
// waiting (its hold before delivery); Android's SmsBroadcastUndelivered
// likewise delivers complete messages found in the raw table at startup.
// It returns the messages and the parts left waiting.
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

// knownEncodings lists the distinct known encodings of parts, sorted, or
// the unknown encoding alone when none is known.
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

// partStorageID returns the id p is stored under, or dup when a part with
// the same identity is already stored under it: a retransmission.
//
// The core's id covers the SIM, sender text, decoded text, timestamp,
// reference, total and sequence, and (in current cores) the reference
// width, type of number and encoding. Ids from earlier cores lack some of
// these, so the same id can belong to a different part. A stored part under
// the id is a retransmission only when its identity matches: same
// reference width (0 = not reported matches either), same sender key and a
// compatible encoding. Otherwise p moves to a derived id that includes its
// identity, checked the same way.
func partStorageID(ctx context.Context, tx *sql.Tx, k partKey, p SMSPart, me storedPart) (id string, dup bool, err error) {
	for _, id := range []string{p.MessageID, partIdentityID(k, p), partEncodingID(k, p)} {
		stored, found, err := partByID(ctx, tx, p.SIM, id)
		if err != nil || !found {
			return id, false, err
		}
		if stored.sameIdentity(k, me) {
			return "", true, nil
		}
	}
	// Every derived id is held by a part of another identity: only if the
	// derived ids collide. Treat it as stored.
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

func partByID(ctx context.Context, tx *sql.Tx, sim, id string) (identityRow, bool, error) {
	var r identityRow
	err := tx.QueryRowContext(ctx, `SELECT ref_bits, sender_key, alphabet, lang_lock, lang_shift FROM sms_parts WHERE sim=? AND message_id=? LIMIT 1`, sim, id).
		Scan(&r.refBits, &r.senderKey, &r.part.alphabet, &r.part.lock, &r.part.shift)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

// partIdentityID is the storage id of a part whose own id collides with a
// stored part of another identity. It is stable, so a retransmission of
// the part maps to it again.
func partIdentityID(k partKey, p SMSPart) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%d\x00%d\x00%d", p.MessageID, k.senderKey, k.refBits, k.ref, k.n, p.Seq)))
	return p.MessageID + "#" + hex.EncodeToString(digest[:8])
}

// partEncodingID extends partIdentityID (kept as it was, so parts stored
// under it are still found) with the encoding.
func partEncodingID(k partKey, p SMSPart) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%d", partIdentityID(k, p), p.Alphabet, langOrNone(p, true), langOrNone(p, false))))
	return p.MessageID + "#" + hex.EncodeToString(digest[:8])
}

// compatibleParts reports whether a and b may be parts of one message as
// far as their encoding goes: the same alphabet and GSM-7 language tables,
// unless either part's alphabet is unknown.
func compatibleParts(a, b storedPart) bool {
	ea, eb := a.encoding(), b.encoding()
	return ea == "" || eb == "" || ea == eb
}

// sameTime compares service-centre timestamps. Without a usable one on
// either side, the texts of the timestamps must be equal and the parts
// received within maxReceiveSpread of each other.
func sameTime(a, b storedPart) bool {
	ta, oka := sctsOf(a.at)
	tb, okb := sctsOf(b.at)
	if oka && okb {
		return ta.Equal(tb)
	}
	d := time.Duration(a.receivedAt-b.receivedAt) * time.Millisecond
	return !oka && !okb && a.at == b.at && d <= maxReceiveSpread && d >= -maxReceiveSpread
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

// insertPart stores p as a waiting part and returns its row id.
func insertPart(ctx context.Context, tx *sql.Tx, k partKey, p SMSPart, now time.Time, ambiguous bool) (int64, error) {
	r, err := tx.ExecContext(ctx, `INSERT INTO sms_parts (sim, sender, sender_key, ref_bits, ref, total, seq, message_id, content, at, received_at, alphabet, payload, lang_lock, lang_shift, ambiguous) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.SIM, p.Sender, k.senderKey, p.RefBits, p.Ref, p.Total, p.Seq, p.MessageID, p.Content, p.At, now.UnixMilli(), p.Alphabet, p.Payload, langOrNone(p, true), langOrNone(p, false), ambiguous)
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
	// ambiguous is set (persistently, column sms_parts.ambiguous) on a
	// waiting part of unknown encoding once parts of two or more known
	// encodings waited under its key at the same time as it, or once it
	// joined unknown-encoding parts already so marked (see markAmbiguous).
	// It is never cleared while the part waits.
	ambiguous bool
}

// encoding is the part's alphabet with its GSM-7 language tables, "" when
// unknown.
func (p storedPart) encoding() string {
	if p.alphabet == "" {
		return ""
	}
	return fmt.Sprintf("%s/%d/%d", p.alphabet, p.lock, p.shift)
}

func loadParts(ctx context.Context, tx *sql.Tx, where string, args ...any) ([]storedPart, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, sim, sender_key, ref_bits, ref, total, seq, message_id, sender, content, at, alphabet, payload, lang_lock, lang_shift, received_at, assembled_id, ambiguous FROM sms_parts WHERE `+where+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var parts []storedPart
	for rows.Next() {
		var p storedPart
		if err := rows.Scan(&p.rowID, &p.key.sim, &p.key.senderKey, &p.key.refBits, &p.key.ref, &p.key.n, &p.seq, &p.messageID, &p.sender, &p.content, &p.at, &p.alphabet, &p.payload, &p.lock, &p.shift, &p.receivedAt, &p.assembledID, &p.ambiguous); err != nil {
			return nil, err
		}
		parts = append(parts, p)
	}
	return parts, rows.Err()
}

// sctsOf parses a service-centre timestamp. The zero time and anything
// before the SCTS range (1990) are "unknown", like an empty or unparseable
// value.
func sctsOf(at string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil || t.Year() < 1990 {
		return time.Time{}, false
	}
	return t, true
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

// assemble joins parts (sorted by seq, at most one per seq) of a message of
// k.n parts into a new SMS row and closes them. Missing sequence numbers
// make it incomplete. An existing SMS row is never changed.
func assemble(ctx context.Context, tx *sql.Tx, k partKey, parts []storedPart) (*SMS, error) {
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
	at, earliest := "", time.Time{}
	firstReceived := parts[0].receivedAt
	for _, part := range parts {
		if t, ok := sctsOf(part.at); ok && (earliest.IsZero() || t.Before(earliest)) {
			earliest, at = t, part.at
		}
		if part.receivedAt < firstReceived {
			firstReceived = part.receivedAt
		}
	}
	if at == "" {
		// No usable service-centre timestamp: show when it was received.
		at = time.UnixMilli(firstReceived).UTC().Format(time.RFC3339)
	}
	ids := make([]string, 0, len(parts))
	for _, part := range parts {
		ids = append(ids, part.messageID)
	}
	sort.Strings(ids)
	base := strings.Join(ids, ",")
	m := &SMS{SIM: k.sim, Direction: "in", Peer: parts[0].sender, Content: body.String(), At: at}
	// The id is derived from the part ids. An existing row (a message made
	// of the same parts before they were purged) is another message and is
	// never taken over: this one gets the next free derived id.
	for n := 0; ; n++ {
		seed := base
		if n > 0 {
			seed = fmt.Sprintf("%s\x00%d", base, n)
		}
		digest := sha256.Sum256([]byte(seed))
		m.MessageID = "concat-" + hex.EncodeToString(digest[:16])
		r, err := tx.ExecContext(ctx, `INSERT INTO sms (sim, message_id, direction, peer, content, at, state, incomplete) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (sim, direction, message_id) DO NOTHING`,
			m.SIM, m.MessageID, m.Direction, m.Peer, m.Content, m.At, "", incomplete)
		if err != nil {
			return nil, err
		}
		if added, err := r.RowsAffected(); err != nil {
			return nil, err
		} else if added == 1 {
			m.ID, _ = r.LastInsertId()
			break
		}
		if n >= 1000 {
			return nil, fmt.Errorf("store: no free id for reassembled SMS %s", base)
		}
	}
	// Close exactly these parts, by row id. A part already closed is a bug:
	// fail rather than deliver one part in two messages.
	for _, part := range parts {
		r, err := tx.ExecContext(ctx, `UPDATE sms_parts SET assembled_id=? WHERE id=? AND sim=? AND assembled_id=''`, m.MessageID, part.rowID, k.sim)
		if err != nil {
			return nil, err
		}
		if n, err := r.RowsAffected(); err != nil {
			return nil, err
		} else if n != 1 {
			return nil, fmt.Errorf("store: SMS part row %d is not open, cannot bind it to %s", part.rowID, m.MessageID)
		}
	}
	return m, nil
}

// ExpireSMSParts is SweepSMSParts without the next deadline.
func (s *Store) ExpireSMSParts(ctx context.Context, sim string, now time.Time, timeout time.Duration, hook OutboxHook) ([]SMS, error) {
	r, err := s.SweepSMSParts(ctx, sim, now, timeout, hook)
	return r.Messages, err
}

// SweepResult is the outcome of SweepSMSParts.
type SweepResult struct {
	// Messages are the messages stored: complete messages found waiting
	// (left by an earlier version) and incomplete ones at the timeout.
	Messages []SMS
	// Expired lists the MessageIDs of the Messages stored incomplete at the
	// timeout.
	Expired []string
	// Next is the earliest time a later sweep may store something without
	// a new part arriving: the earliest deadline among the expiry
	// partitions still waiting (see expiryPartitions). Zero when no part
	// is waiting.
	Next time.Time
}

// SweepSMSParts settles the waiting parts of every reassembly key of sim
// (settleKey) in one transaction and returns the stored messages for
// notification; hook runs in the same transaction for each (see
// SaveSMSPart):
//
//  1. waiting parts that already form a complete message (an earlier
//     version held complete messages before delivering them) are stored as
//     that message, chosen with the receive path's rule (latestPerSeq);
//  2. every expiry partition of what is left (parts of one compatible
//     encoding; see expiryPartitions) whose oldest part was received at or
//     before now-timeout is stored as messages marked IncompleteMarker
//     (gaps shown as MissingPartMarker; see splitExpired).
//
// It also drops the parts of delivered messages whose last part was
// received before the duplicate-detection window, whole messages at a
// time. Next tells a caller (also after a restart, with parts already on
// disk) when to sweep again. Run at startup, it delivers what an earlier
// version left complete without waiting for a timeout.
func (s *Store) SweepSMSParts(ctx context.Context, sim string, now time.Time, timeout time.Duration, hook OutboxHook) (SweepResult, error) {
	var res SweepResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()
	open, err := loadParts(ctx, tx, `sim=? AND assembled_id=''`, sim)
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
		settled, n, err := settleKey(ctx, tx, k, byKey[k], now, timeout)
		if err != nil {
			return res, err
		}
		all.messages = append(all.messages, settled.messages...)
		all.due = append(all.due, settled.due...)
		next = earliest(next, n)
	}
	// Deadlines that passed since the last sweep are handled in deadline
	// order, across keys, as on-time sweeps would have handled them.
	if err := all.expire(ctx, tx); err != nil {
		return res, err
	}
	res.Messages, res.Expired = all.messages, all.expired
	if _, err := tx.ExecContext(ctx, `DELETE FROM sms_parts WHERE sim=? AND assembled_id IN (SELECT assembled_id FROM sms_parts WHERE sim=? AND assembled_id<>'' GROUP BY assembled_id HAVING MAX(received_at) < ?)`, sim, sim, now.Add(-assembledPartRetention).UnixMilli()); err != nil {
		return res, err
	}
	if err := commitWithHook(ctx, tx, hook, res.Messages); err != nil {
		return SweepResult{}, err
	}
	res.Next = next
	return res, nil
}

type settledKey struct {
	messages []SMS
	expired  []string
	// due are the expiry partitions whose deadline has passed, not yet
	// stored (expire).
	due []dueParts
}

type dueParts struct {
	deadline int64
	key      partKey
	parts    []storedPart
}

// expire stores the due partitions as incomplete messages in deadline
// order (ties keep their order: key, then partition), appending them to
// messages and expired.
func (s *settledKey) expire(ctx context.Context, tx *sql.Tx) error {
	sort.SliceStable(s.due, func(i, j int) bool { return s.due[i].deadline < s.due[j].deadline })
	for _, d := range s.due {
		for _, msg := range splitExpired(d.parts) {
			m, err := assemble(ctx, tx, d.key, msg)
			if err != nil {
				return err
			}
			s.messages = append(s.messages, *m)
			s.expired = append(s.expired, m.MessageID)
		}
	}
	s.due = nil
	return nil
}

// settleKey stores what the waiting parts of key k (all of them, as
// loaded in tx) make at now: first the complete messages among them
// (completeGroups); then, when timeout > 0, it returns in due the expiry
// partitions whose oldest part was received at or before now-timeout, for
// the caller to store in deadline order (settledKey.expire). It returns
// the earliest deadline of the partitions left waiting (zero when none, or
// when timeout <= 0). Both SweepSMSParts and SaveSMSPart settle through
// it, so a key is settled the same way whichever runs first.
//
// The partitions do not change when one of them expires (ambiguous parts
// keep their own, see expiryPartitions), so one late sweep stores the same
// messages, and leaves the same deadline, as sweeps run at every deadline.
func settleKey(ctx context.Context, tx *sql.Tx, k partKey, parts []storedPart, now time.Time, timeout time.Duration) (settledKey, time.Time, error) {
	var out settledKey
	groups, rest := completeGroups(parts, k.n)
	for _, g := range groups {
		m, err := assemble(ctx, tx, k, g)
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

// expiryPartitions divides the waiting parts of one key into the groups
// that time out together. Each group has its own deadline (its oldest
// part's reception plus the timeout), so parts that can never be one
// message never share one:
//
//   - every known encoding (alphabet and GSM-7 language tables) is its own
//     partition;
//   - parts of unknown encoding join the partition of the only known
//     encoding when there is exactly one and none of them is ambiguous
//     (they could be part of that message, and before this rule they were
//     stored with it). Otherwise they form a partition of their own, with
//     their own deadline: they cannot be assigned to one of several
//     encodings without guessing. Once ambiguous (markAmbiguous) they stay
//     on their own even after the other encodings expire, complete or the
//     gateway restarts, so the result does not depend on when sweeps run.
//     An unknown-encoding part can still complete a message before its
//     deadline when that is the only possible completion (completeSet).
//
// Partitions are returned in a fixed order: known encodings sorted, then
// the unknown-encoding partition.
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

// splitExpired turns one timed-out expiry partition into the messages
// stored at the timeout, each sorted by sequence number. Normally that is
// one message. Two parts with one sequence number (left by an earlier
// version) are never put in one message: latestPerSeq picks the first
// message, as on the receive path, and the parts it displaced form the
// next.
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

// OpenSMSParts counts parts waiting for the rest of their message.
func (s *Store) OpenSMSParts(ctx context.Context, sim string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sms_parts WHERE (?='' OR sim=?) AND assembled_id=''`, sim, sim).Scan(&n)
	return n, err
}
