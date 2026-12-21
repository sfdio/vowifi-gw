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

// DefaultSCTSWindow bounds how far apart the service-centre timestamps
// (SCTS) of parts of one message can be. The originator submits all parts of
// a message back to back, so their SCTS differ by seconds; a part minutes
// away from a group with the same reference is a different message that
// reused the reference. A wider window joins two such messages (A1 with B2)
// whenever only one of them has a group open when the part arrives.
const DefaultSCTSWindow = 5 * time.Minute

// MaxSCTSWindow is the widest window SetSCTSWindow accepts.
const MaxSCTSWindow = time.Hour

// maxReceiveSpread bounds how far apart two parts of one message may have
// been received when either service-centre timestamp is unknown. Reception
// is weaker evidence (a stored backlog is delivered in one burst), so the
// window stays wide: it only keeps a part from joining a group that is days
// old.
const maxReceiveSpread = time.Hour

// SetSCTSWindow sets how far apart the service-centre timestamps of two
// parts of one message may be (sms.concat_scts_window). Zero restores
// DefaultSCTSWindow; values are clamped to [1s, MaxSCTSWindow].
func (s *Store) SetSCTSWindow(d time.Duration) {
	switch {
	case d <= 0:
		d = 0
	case d < time.Second:
		d = time.Second
	case d > MaxSCTSWindow:
		d = MaxSCTSWindow
	}
	s.sctsWindow.Store(int64(d))
}

func (s *Store) partWindow() time.Duration {
	if d := time.Duration(s.sctsWindow.Load()); d > 0 {
		return d
	}
	return DefaultSCTSWindow
}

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
  group_id TEXT NOT NULL DEFAULT '',
  standalone INTEGER NOT NULL DEFAULT 0,
  complete INTEGER NOT NULL DEFAULT 0,
  UNIQUE (sim, message_id)
);
CREATE INDEX IF NOT EXISTS sms_parts_received ON sms_parts(received_at);
CREATE INDEX IF NOT EXISTS sms_parts_assembled ON sms_parts(sim, assembled_id);
`

// migrateConcat brings an sms_parts table from an earlier version up to
// date: the raw-payload columns, the reassembly key on the normalized
// sender, and explicit groups (several messages with one key can be open at
// once).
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
		{"group_id", `ALTER TABLE sms_parts ADD COLUMN group_id TEXT NOT NULL DEFAULT ''`},
		{"standalone", `ALTER TABLE sms_parts ADD COLUMN standalone INTEGER NOT NULL DEFAULT 0`},
		{"complete", `ALTER TABLE sms_parts ADD COLUMN complete INTEGER NOT NULL DEFAULT 0`},
	} {
		if !have[col.name] {
			if _, err := db.ExecContext(ctx, col.ddl); err != nil {
				return err
			}
		}
	}
	if _, err := db.ExecContext(ctx, `DROP INDEX IF EXISTS sms_parts_open; DROP INDEX IF EXISTS sms_parts_open_key;`); err != nil {
		return err
	}
	if !have["group_id"] {
		// Rows from before groups existed: recompute the sender key with
		// the current (stricter) normalization and put every row in a
		// group. Finished rows form the group of their message; open rows
		// of one key share a group unless a sequence number repeats, in
		// which case the repeat starts another group.
		if err := regroupLegacyParts(ctx, db); err != nil {
			return err
		}
	}
	if !have["complete"] {
		// Before the flag existed, a finished group was complete when its
		// message was stored without the incomplete marker. Earlier
		// versions also dropped finished parts one by one, so the parts
		// alone cannot tell.
		if _, err := db.ExecContext(ctx, `UPDATE sms_parts SET complete=1 WHERE assembled_id<>'' AND EXISTS (SELECT 1 FROM sms WHERE sms.sim=sms_parts.sim AND sms.direction='in' AND sms.message_id=sms_parts.assembled_id AND substr(sms.content, 1, ?)<>?)`, len([]rune(IncompleteMarker)), IncompleteMarker); err != nil {
			return err
		}
	}
	if err := migrateSMSIncomplete(ctx, db); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS sms_parts_open_group ON sms_parts(sim, group_id, seq) WHERE assembled_id='';
CREATE INDEX IF NOT EXISTS sms_parts_key ON sms_parts(sim, sender_key, ref_bits, ref, total);`)
	return err
}

// migrateSMSIncomplete adds sms.incomplete: 1 on a reassembled message
// stored with parts missing, which a late part may still complete in place;
// 0 on everything else, which is never rewritten. The flag lives on the
// message itself, so it survives the purge of the message's parts. Earlier
// versions only kept this in sms_parts.complete: a row is marked incomplete
// when it carries the marker and an unfinished group still points at it
// (a row whose parts are gone could not be completed before either).
func migrateSMSIncomplete(ctx context.Context, db *sql.DB) error {
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('sms') WHERE name='incomplete'`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE sms ADD COLUMN incomplete INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `UPDATE sms SET incomplete=1 WHERE direction='in' AND substr(content, 1, ?)=? AND EXISTS (SELECT 1 FROM sms_parts WHERE sms_parts.sim=sms.sim AND sms_parts.assembled_id=sms.message_id AND sms_parts.complete=0)`, len([]rune(IncompleteMarker)), IncompleteMarker)
	return err
}

func regroupLegacyParts(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `SELECT id, sim, sender, ref_bits, ref, total, seq, message_id, assembled_id FROM sms_parts ORDER BY id`)
	if err != nil {
		return err
	}
	type row struct {
		id                         int64
		sim, sender, mid, assembly string
		bits, ref, total, seq      int
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.sim, &r.sender, &r.bits, &r.ref, &r.total, &r.seq, &r.mid, &r.assembly); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	type openGroup struct {
		id   string
		seqs map[int]bool
	}
	groups := map[partKey][]*openGroup{}
	for _, r := range all {
		key := NormalizeSender(r.sender)
		group := r.assembly
		if group == "" {
			k := partKey{r.sim, key, r.bits, r.ref, r.total}
			var g *openGroup
			for _, cand := range groups[k] {
				if !cand.seqs[r.seq] {
					g = cand
					break
				}
			}
			if g == nil {
				g = &openGroup{id: r.mid, seqs: map[int]bool{}}
				groups[k] = append(groups[k], g)
			}
			g.seqs[r.seq] = true
			group = g.id
		}
		if _, err := db.ExecContext(ctx, `UPDATE sms_parts SET sender_key=?, group_id=? WHERE id=?`, key, group, r.id); err != nil {
			return err
		}
	}
	return nil
}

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
	// At is the service-centre timestamp of this part (RFC 3339). Empty,
	// unparseable or zero means unknown: it then never proves two parts
	// belong together.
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
	// Inserted is false for a retransmission of a part already stored.
	Inserted bool
	// Messages lists every SMS row this part created or rewrote, to be
	// notified: the completed message; the part on its own when it could
	// belong to more than one message (stored incomplete); or a message
	// stored incomplete after the timeout that a late part completed or
	// extended (Revision > 0).
	Messages []SMS
	// SettleAt, when set, is when a message held back (its parts' SCTS
	// spread exceeds the part spread, see SetConcatSettle) may be completed
	// if no competing part arrives first: ExpireSMSParts at or after this
	// time completes it.
	SettleAt time.Time
}

// SaveSMSPart durably stores one part in one transaction with any message
// it completes.
//
// Parts are matched to a message conservatively. Parts can only belong
// together with the same SIM, normalized sender (SenderKey), reference
// bits, reference and total, different sequence numbers, a compatible
// encoding, and service-centre timestamps within the SCTS window
// (DefaultSCTSWindow, SetSCTSWindow) of each other, or, when either
// timestamp is unknown, reception within maxReceiveSpread.
//
// A part that fits a message stored incomplete after the timeout completes
// it in place when that is its only fit; when it also fits another group it
// is stored on its own, incomplete. Otherwise the part waits with the other
// open parts of its key, and settleKey decides which of them form a message:
// at once for a message whose parts are within the part spread and that
// nothing competes with (the usual case), after the hold for a wider one
// (SetConcatSettle), by the narrowest way to use every competing part when
// two messages reused the reference, and never by guessing between two
// equally good ways (those wait for the timeout and are stored incomplete).
//
// A retransmission (same message_id, or same sequence number with identical
// text and timestamp and a compatible encoding) is ignored.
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
	k := p.key()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	me := storedPart{seq: p.Seq, messageID: p.MessageID, sender: p.Sender, content: p.Content, at: p.At, alphabet: p.Alphabet, payload: p.Payload, lock: langOrNone(p, true), shift: langOrNone(p, false), receivedAt: now.UnixMilli()}
	switch id, dup, err := partStorageID(ctx, tx, k, p, me); {
	case err != nil:
		return res, err
	case dup:
		return res, tx.Commit() // retransmission
	default:
		p.MessageID, me.messageID = id, id
	}

	all, err := loadParts(ctx, tx, `sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=?`, k.sim, k.senderKey, k.refBits, k.ref, k.n)
	if err != nil {
		return res, err
	}
	window := s.partWindow()
	groups := groupParts(all)
	if err := markFinishedMessages(ctx, tx, k.sim, groups); err != nil {
		return res, err
	}
	var candidates []*partGroup
	for _, g := range groups {
		if have, ok := g.bySeq[p.Seq]; ok {
			// The same part under another id (an id from an earlier
			// version): same sequence, text and timestamp, and (the
			// sender key being equal already) a compatible encoding.
			// The encoding is checked first: the same text in UCS-2 and
			// in GSM-7 is two parts.
			if have.content == me.content && sameTime(have, me) && compatibleParts(have, me) {
				return res, tx.Commit()
			}
			continue
		}
		if g.complete {
			// A message stored complete is never rewritten. Its parts
			// are kept and dropped as a whole, but a database from an
			// earlier version can hold a complete message with some
			// parts already dropped: a part that fits the gap is a
			// retransmission of a part that was delivered.
			if g.compatible(me) && g.together(me, window) {
				return res, tx.Commit()
			}
			continue
		}
		if g.standalone || len(g.parts) >= k.n || !g.compatible(me) || !g.together(me, window) {
			continue
		}
		candidates = append(candidates, g)
	}

	late := false
	for _, g := range candidates {
		late = late || g.assembledID != ""
	}
	// A message stored incomplete that is linked from parts of more than
	// one group (a database written by an earlier version that split an
	// ambiguous group) is never completed in place: that could rewrite
	// another message's text. The part is stored on its own instead.
	shared := late && !soleOwners(groups, candidates)
	var target *partGroup
	switch {
	case !late:
		// Only open groups fit: the part joins one of them provisionally
		// (or opens its own), and settle decides which open parts form a
		// message, looking at all of them together.
		target = s.provisionalGroup(candidates, me)
	case !shared && len(candidates) == 1:
		target = candidates[0]
	case !shared && equivalent(candidates):
		// Copies of the same message (resubmitted with a new timestamp):
		// whichever is completed, the text is the same. Fill the oldest.
		target = candidates[0]
	default:
		// The part fits a message stored incomplete after the timeout
		// and another group (or that message is shared, above): store it
		// on its own rather than guess.
		if me.rowID, err = insertPart(ctx, tx, k, p, now, p.MessageID, "", true); err != nil {
			return res, err
		}
		m, err := s.assemble(ctx, tx, k, []storedPart{me}, p.MessageID, "")
		if err != nil {
			return res, err
		}
		res.Inserted = true
		res.Messages = append(res.Messages, *m)
		if err := runHook(ctx, tx, hook, res.Messages); err != nil {
			return PartResult{}, err
		}
		return res, tx.Commit()
	}

	res.Inserted = true
	switch {
	case target == nil:
		if me.rowID, err = insertPart(ctx, tx, k, p, now, p.MessageID, "", false); err != nil {
			return res, err
		}
		if k.n == 1 {
			m, err := s.assemble(ctx, tx, k, []storedPart{me}, p.MessageID, "")
			if err != nil {
				return res, err
			}
			res.Messages = append(res.Messages, *m)
		}
	case target.assembledID != "":
		// A part that arrives after its message was stored incomplete
		// (timeout sweep) completes or extends that message in place.
		if me.rowID, err = insertPart(ctx, tx, k, p, now, target.id, target.assembledID, false); err != nil {
			return res, err
		}
		parts := sortedWith(target.parts, me)
		m, err := s.assemble(ctx, tx, k, parts, target.id, target.assembledID)
		if err != nil {
			return res, err
		}
		if m != nil {
			m.Revision = len(parts)
			res.Messages = append(res.Messages, *m)
		}
	default:
		if _, err := insertPart(ctx, tx, k, p, now, target.id, "", false); err != nil {
			return res, err
		}
	}
	if k.n > 1 {
		settled, err := s.settleKey(ctx, tx, k, now)
		if err != nil {
			return res, err
		}
		res.Messages = append(res.Messages, settled.messages...)
		res.SettleAt = settled.settleAt
	}
	if err := runHook(ctx, tx, hook, res.Messages); err != nil {
		return PartResult{}, err
	}
	return res, tx.Commit()
}

// markFinishedMessages marks complete every group whose message is stored
// as finished on the sms row itself (sms.incomplete=0) or is gone. The parts
// of a group can say "not complete" while the message says otherwise (a
// database from an earlier version); the message decides, and such a group
// is never rewritten.
func markFinishedMessages(ctx context.Context, tx *sql.Tx, sim string, groups []*partGroup) error {
	for _, g := range groups {
		if g.complete || g.assembledID == "" {
			continue
		}
		var incomplete bool
		err := tx.QueryRowContext(ctx, `SELECT incomplete FROM sms WHERE sim=? AND direction='in' AND message_id=?`, sim, g.assembledID).Scan(&incomplete)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			g.complete = true
		case err != nil:
			return err
		case !incomplete:
			g.complete = true
		}
	}
	return nil
}

// partStorageID returns the id p is stored under, or dup when a part with
// the same identity is already stored under it: a retransmission.
//
// The core's id covers the SIM, sender text, decoded text, timestamp,
// reference, total and sequence, and (since this version) the reference
// width, type of number and encoding. Ids from earlier cores lack some of
// these, so the same id can belong to a different part: a part with the
// other reference width, a numeric short code versus an alphanumeric sender
// with the same digits, or the same text in another encoding. A stored part
// under the id is a retransmission only when its identity matches: same
// reference width (0 = not reported matches either), same sender key (which
// carries the type of number) and a compatible encoding (equal, or unknown
// on either side). Otherwise p moves to a derived id that includes its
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
	// Every derived id is held by a part of another identity: cannot
	// happen unless the derived ids collide; keep the earlier behavior and
	// treat it as stored.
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

// partGroup is the stored parts of one (possibly finished) message.
type partGroup struct {
	id, assembledID string
	standalone      bool
	complete        bool // stored as a complete message: never rewritten
	parts           []storedPart
	bySeq           map[int]storedPart
	firstRow        int64
}

// groupParts splits the parts of one key into their groups, oldest first.
func groupParts(all []storedPart) []*partGroup {
	byID := map[string]*partGroup{}
	var out []*partGroup
	for _, p := range all {
		g := byID[p.groupID]
		if g == nil {
			g = &partGroup{id: p.groupID, assembledID: p.assembledID, bySeq: map[int]storedPart{}, firstRow: p.rowID}
			byID[p.groupID] = g
			out = append(out, g)
		}
		g.standalone = g.standalone || p.standalone
		g.complete = g.complete || p.complete
		if p.rowID < g.firstRow {
			g.firstRow = p.rowID
		}
		g.parts = append(g.parts, p)
		g.bySeq[p.seq] = p
	}
	sort.Slice(out, func(i, j int) bool { return out[i].firstRow < out[j].firstRow })
	for _, g := range out {
		sort.Slice(g.parts, func(i, j int) bool { return g.parts[i].seq < g.parts[j].seq })
	}
	return out
}

// compatible reports whether p could be another part of g's message: the
// same alphabet (and GSM-7 language tables) wherever both are known.
func (g *partGroup) compatible(p storedPart) bool {
	for _, o := range g.parts {
		if !compatibleParts(o, p) {
			return false
		}
	}
	return true
}

// compatibleParts is the encoding criterion shared by duplicate detection
// and grouping: the same alphabet and GSM-7 language tables, unless either
// part's alphabet is unknown.
func compatibleParts(a, b storedPart) bool {
	if a.alphabet == "" || b.alphabet == "" {
		return true
	}
	return a.alphabet == b.alphabet && a.lock == b.lock && a.shift == b.shift
}

// together reports whether p was submitted together with every part of g.
func (g *partGroup) together(p storedPart, window time.Duration) bool {
	for _, o := range g.parts {
		if !closeInTime(o, p, window) {
			return false
		}
	}
	return true
}

// closeInTime compares service-centre timestamps (within window) when both
// are known and reception times (within maxReceiveSpread) otherwise.
func closeInTime(a, b storedPart, window time.Duration) bool {
	ta, oka := sctsOf(a.at)
	tb, okb := sctsOf(b.at)
	d, limit := time.Duration(a.receivedAt-b.receivedAt)*time.Millisecond, maxReceiveSpread
	if oka && okb {
		d, limit = ta.Sub(tb), window
	}
	return d <= limit && d >= -limit
}

func sameTime(a, b storedPart) bool {
	ta, oka := sctsOf(a.at)
	tb, okb := sctsOf(b.at)
	if oka && okb {
		return ta.Equal(tb)
	}
	return !oka && !okb && a.at == b.at && closeInTime(a, b, maxReceiveSpread)
}

// equivalent reports whether the groups hold the same text for every
// sequence number any of them has: copies of one message.
func equivalent(groups []*partGroup) bool {
	for _, g := range groups[1:] {
		for seq, p := range g.bySeq {
			if o, ok := groups[0].bySeq[seq]; !ok || o.content != p.content {
				return false
			}
		}
		for seq := range groups[0].bySeq {
			if _, ok := g.bySeq[seq]; !ok {
				return false
			}
		}
	}
	return true
}

// soleOwners reports whether every late candidate (a message stored
// incomplete) is the only group of the key whose parts link to its message.
func soleOwners(groups, candidates []*partGroup) bool {
	owners := map[string]int{}
	for _, g := range groups {
		if g.assembledID != "" {
			owners[g.assembledID]++
		}
	}
	for _, g := range candidates {
		if g.assembledID != "" && owners[g.assembledID] != 1 {
			return false
		}
	}
	return true
}

func sortedWith(parts []storedPart, p storedPart) []storedPart {
	out := append(append([]storedPart(nil), parts...), p)
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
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

// insertPart stores p and returns its row id.
func insertPart(ctx context.Context, tx *sql.Tx, k partKey, p SMSPart, now time.Time, groupID, assembledID string, standalone bool) (int64, error) {
	r, err := tx.ExecContext(ctx, `INSERT INTO sms_parts (sim, sender, sender_key, ref_bits, ref, total, seq, message_id, content, at, received_at, assembled_id, alphabet, payload, lang_lock, lang_shift, group_id, standalone) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.SIM, p.Sender, k.senderKey, p.RefBits, p.Ref, p.Total, p.Seq, p.MessageID, p.Content, p.At, now.UnixMilli(), assembledID, p.Alphabet, p.Payload, langOrNone(p, true), langOrNone(p, false), groupID, standalone)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

type storedPart struct {
	rowID                 int64
	seq                   int
	messageID, sender     string
	content, at, alphabet string
	payload               []byte
	lock, shift           int
	receivedAt            int64
	groupID, assembledID  string
	standalone, complete  bool
}

func loadParts(ctx context.Context, tx *sql.Tx, where string, args ...any) ([]storedPart, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, seq, message_id, sender, content, at, alphabet, payload, lang_lock, lang_shift, received_at, group_id, assembled_id, standalone, complete FROM sms_parts WHERE `+where+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var parts []storedPart
	for rows.Next() {
		var p storedPart
		if err := rows.Scan(&p.rowID, &p.seq, &p.messageID, &p.sender, &p.content, &p.at, &p.alphabet, &p.payload, &p.lock, &p.shift, &p.receivedAt, &p.groupID, &p.assembledID, &p.standalone, &p.complete); err != nil {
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

// assemble joins parts (sorted by seq) of group groupID into one SMS row
// and closes the group. Missing sequence numbers make it incomplete. With
// assembledID set it rewrites that existing message instead of creating one.
func (s *Store) assemble(ctx context.Context, tx *sql.Tx, k partKey, parts []storedPart, groupID, assembledID string) (*SMS, error) {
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
	if assembledID == "" {
		ids := make([]string, 0, len(parts))
		for _, part := range parts {
			ids = append(ids, part.messageID)
		}
		sort.Strings(ids)
		base := strings.Join(ids, ",")
		m := &SMS{SIM: k.sim, Direction: "in", Peer: parts[0].sender, Content: body.String(), At: at}
		// The id is derived from the part ids, so a later group made of the
		// same parts (a retransmission after the earlier parts were purged)
		// derives the same id. An existing row is another message and is
		// never taken over: such a group gets the next free derived id.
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
		// Bind exactly these parts, by row id, to the new message. A part
		// already bound to another message is a bug: fail rather than link
		// one part from two messages.
		for _, part := range parts {
			r, err := tx.ExecContext(ctx, `UPDATE sms_parts SET group_id=?, assembled_id=?, complete=? WHERE id=? AND sim=? AND assembled_id=''`, groupID, m.MessageID, !incomplete, part.rowID, k.sim)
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
	// Rewrite in place only a message still stored incomplete. Callers
	// check the row first (markFinishedMessages); the condition keeps a
	// finished message unchanged whatever the parts say.
	m := &SMS{SIM: k.sim, MessageID: assembledID, Direction: "in", Peer: parts[0].sender, Content: body.String(), At: at}
	r, err := tx.ExecContext(ctx, `UPDATE sms SET content=?, at=?, peer=?, incomplete=? WHERE sim=? AND direction='in' AND message_id=? AND incomplete=1`, m.Content, m.At, m.Peer, incomplete, m.SIM, m.MessageID)
	if err != nil {
		return nil, err
	}
	changed, err := r.RowsAffected()
	if err != nil {
		return nil, err
	}
	if changed != 1 {
		// Finished meanwhile (or gone): the part is kept as a part of that
		// message and nothing is rewritten or notified.
		_, err := tx.ExecContext(ctx, `UPDATE sms_parts SET complete=1 WHERE sim=? AND group_id=?`, k.sim, groupID)
		return nil, err
	}
	if !incomplete {
		if _, err := tx.ExecContext(ctx, `UPDATE sms_parts SET complete=1 WHERE sim=? AND group_id=?`, k.sim, groupID); err != nil {
			return nil, err
		}
	}
	// The rewritten text is built from parts; exactly those parts must be
	// linked to the message.
	var linked int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sms_parts WHERE sim=? AND assembled_id=?`, k.sim, assembledID).Scan(&linked); err != nil {
		return nil, err
	}
	if linked != len(parts) {
		return nil, fmt.Errorf("store: SMS %s is linked from %d parts, rewritten from %d", assembledID, linked, len(parts))
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM sms WHERE sim=? AND direction='in' AND message_id=?`, m.SIM, m.MessageID).Scan(&m.ID); err != nil {
		return nil, err
	}
	return m, nil
}

// ExpireSMSParts first completes the messages held back for competing parts
// whose hold has passed (see SetConcatSettle). It then stores every open message of sim whose first part arrived
// before now-timeout as an SMS marked IncompleteMarker (gaps shown as
// MissingPartMarker) and returns those rows for notification. It also drops
// the parts of finished messages whose last part was received before the
// duplicate-detection window (whole messages, never single parts).
// hook runs in the same transaction for each of them (see SaveSMSPart).
func (s *Store) ExpireSMSParts(ctx context.Context, sim string, now time.Time, timeout time.Duration, hook OutboxHook) ([]SMS, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	// First complete what the open parts determine by now (held messages
	// whose hold has passed).
	out, pending, err := s.settleSIM(ctx, tx, sim, now)
	if err != nil {
		return nil, err
	}
	cutoff := now.Add(-timeout).UnixMilli()
	rows, err := tx.QueryContext(ctx, `SELECT group_id, sender_key, ref_bits, ref, total FROM sms_parts WHERE sim=? AND assembled_id='' GROUP BY group_id HAVING MIN(received_at) <= ? ORDER BY MIN(id)`, sim, cutoff)
	if err != nil {
		return nil, err
	}
	type expiring struct {
		group string
		k     partKey
	}
	var groups []expiring
	for rows.Next() {
		e := expiring{k: partKey{sim: sim}}
		if err := rows.Scan(&e.group, &e.k.senderKey, &e.k.refBits, &e.k.ref, &e.k.n); err != nil {
			rows.Close()
			return nil, err
		}
		groups = append(groups, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, e := range groups {
		parts, err := loadParts(ctx, tx, `sim=? AND group_id=? AND assembled_id=''`, sim, e.group)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 {
			continue
		}
		waiting := false
		for _, p := range parts {
			waiting = waiting || pending[p.rowID]
		}
		if waiting {
			continue // completed once its hold has passed
		}
		sort.Slice(parts, func(i, j int) bool { return parts[i].seq < parts[j].seq })
		if len(parts) == e.k.n {
			// Every sequence number is here, yet settle did not complete
			// them as one message: they compete with other parts and
			// nothing decides between them. Never store a guess as a
			// complete message: each part is stored on its own.
			for i, p := range parts {
				group := e.group
				if i > 0 {
					group = splitGroupID(p)
				}
				m, err := s.assemble(ctx, tx, e.k, []storedPart{p}, group, "")
				if err != nil {
					return nil, fmt.Errorf("store: expire SMS parts: %w", err)
				}
				out = append(out, *m)
			}
			continue
		}
		m, err := s.assemble(ctx, tx, e.k, parts, e.group, "")
		if err != nil {
			return nil, fmt.Errorf("store: expire SMS parts: %w", err)
		}
		out = append(out, *m)
	}
	// Finished groups are dropped whole, once their last part is older than
	// the duplicate-detection window. Dropping part by part would leave a
	// stored message looking like it has gaps, which a retransmission
	// could then "fill".
	if _, err := tx.ExecContext(ctx, `DELETE FROM sms_parts WHERE sim=? AND assembled_id<>'' AND group_id IN (SELECT group_id FROM sms_parts WHERE sim=? AND assembled_id<>'' GROUP BY group_id HAVING MAX(received_at) < ?)`, sim, sim, now.Add(-assembledPartRetention).UnixMilli()); err != nil {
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
