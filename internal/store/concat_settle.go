package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// DefaultPartSpread is how far apart the service-centre timestamps (SCTS) of
// the parts of one message may be for the message to be completed as soon
// as its last part arrives. Parts of one message are submitted back to back
// and carry SCTS seconds apart; a group whose parts are further apart (but
// still within the SCTS window) may be two messages that reused the
// reference, and is completed only after DefaultSettleHold without a
// competing part.
const DefaultPartSpread = time.Minute

// DefaultSettleHold is how long a group whose parts are further apart than
// the part spread waits for competing parts (counted from the last part
// received with the same sender, reference and total).
const DefaultSettleHold = 30 * time.Second

// MaxSettleHold is the longest hold SetConcatSettle accepts.
const MaxSettleHold = 10 * time.Minute

// settle search limits: beyond them nothing is guessed (the parts wait for
// the timeout and are stored incomplete).
const (
	maxSettleCandidates = 512
	maxSettleSteps      = 20000
)

// SetConcatSettle sets the part spread (sms.concat_part_spread) and the
// hold (sms.concat_hold). A negative spread or a zero hold restores the
// default. A spread of 0 completes no message at once: every multipart
// message waits for the hold, which also keeps apart two messages that
// reused a reference within seconds of each other, at the cost of
// delivering every multipart SMS hold later. The spread is clamped to the
// SCTS window, the hold to [1s, MaxSettleHold].
func (s *Store) SetConcatSettle(spread, hold time.Duration) {
	if spread < 0 {
		s.partSpreadSet.Store(0)
	} else {
		s.partSpreadSet.Store(int64(spread) + 1)
	}
	switch {
	case hold <= 0:
		hold = 0
	case hold < time.Second:
		hold = time.Second
	case hold > MaxSettleHold:
		hold = MaxSettleHold
	}
	s.settleHold.Store(int64(hold))
}

func (s *Store) partSpread() time.Duration {
	d := DefaultPartSpread
	if v := s.partSpreadSet.Load(); v > 0 {
		d = time.Duration(v - 1)
	}
	if w := s.partWindow(); d > w {
		d = w
	}
	return d
}

func (s *Store) holdTime() time.Duration {
	if d := time.Duration(s.settleHold.Load()); d > 0 {
		return d
	}
	return DefaultSettleHold
}

// spreadOf is how far apart the known service-centre timestamps of parts
// are (0 when fewer than two are known: reception time then decides, as in
// closeInTime).
func spreadOf(parts []storedPart) time.Duration {
	var lo, hi time.Time
	n := 0
	for _, p := range parts {
		t, ok := sctsOf(p.at)
		if !ok {
			continue
		}
		if n == 0 || t.Before(lo) {
			lo = t
		}
		if n == 0 || t.After(hi) {
			hi = t
		}
		n++
	}
	if n < 2 {
		return 0
	}
	return hi.Sub(lo)
}

// provisionalGroup picks the open group a new part joins for now (nil: a
// group of its own). It only decides what an expired, never completed
// group is stored as; settleKey decides which open parts form a message.
func (s *Store) provisionalGroup(candidates []*partGroup, me storedPart) *partGroup {
	if len(candidates) == 0 {
		return nil
	}
	spread := s.partSpread()
	var tight []*partGroup
	for _, g := range candidates {
		if spreadOf(append(append([]storedPart(nil), g.parts...), me)) < spread {
			tight = append(tight, g)
		}
	}
	switch {
	case len(tight) == 1:
		return tight[0]
	case len(tight) > 1 && equivalent(tight):
		return tight[0]
	case len(tight) > 1:
		return nil
	case len(candidates) == 1:
		return candidates[0]
	case equivalent(candidates):
		return candidates[0]
	}
	return nil
}

// candidate is one way to complete a message from open parts: one part per
// sequence number, all compatible and within the SCTS window of each other.
type candidate struct {
	parts  []storedPart // by seq
	rows   map[int64]bool
	spread time.Duration
	tight  bool // spread below the part spread
	first  int64
}

type settleResult struct {
	messages []SMS
	settleAt time.Time
	pending  map[int64]bool // parts of messages waiting for the hold
}

// settleKey completes the messages the open parts of one key determine.
//
// Every way to complete a message from the open parts is a candidate.
// Candidates that share a part compete. A candidate is completed when:
//
//   - nothing competes with it and its parts are within the part spread
//     (the usual case: at once when the last part arrives), or the hold
//     has passed since the last part of the key was received;
//   - it belongs to the one way of using every competing part whose widest
//     message is strictly narrower than that of every other way (two
//     messages that reused a reference, all parts present: A1A2 + B1B2
//     beats A1B2 + B1A2), under the same spread / hold rule;
//   - not every competing part can be used yet, it is within the part
//     spread, and everything competing with it is not;
//   - the competitors are copies of one message (same text), the
//     narrowest one.
//
// Anything else waits for more parts or for the timeout (stored incomplete:
// never a guess between two messages).
func (s *Store) settleKey(ctx context.Context, tx *sql.Tx, k partKey, now time.Time) (settleResult, error) {
	res := settleResult{pending: map[int64]bool{}}
	window, spread, hold := s.partWindow(), s.partSpread(), s.holdTime()
	for {
		pool, err := loadParts(ctx, tx, `sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=? AND assembled_id='' AND standalone=0`, k.sim, k.senderKey, k.refBits, k.ref, k.n)
		if err != nil {
			return res, err
		}
		if len(pool) == 0 {
			return res, nil
		}
		var last int64
		for _, p := range pool {
			if p.receivedAt > last {
				last = p.receivedAt
			}
		}
		quiet := now.Sub(time.UnixMilli(last)) >= hold
		chosen, pending := decideSettle(candidatesOf(pool, k.n, window, spread), quiet)
		res.pending = pending
		if len(pending) > 0 && !quiet {
			res.settleAt = time.UnixMilli(last).Add(hold)
		} else {
			res.settleAt = time.Time{}
		}
		if len(chosen) == 0 {
			return res, nil
		}
		for _, c := range chosen {
			m, err := s.completeCandidate(ctx, tx, k, pool, c)
			if err != nil {
				return res, err
			}
			res.messages = append(res.messages, *m)
		}
	}
}

// candidatesOf enumerates the candidates of a pool of open parts.
func candidatesOf(pool []storedPart, n int, window, spread time.Duration) []*candidate {
	bySeq := map[int][]storedPart{}
	for _, p := range pool {
		bySeq[p.seq] = append(bySeq[p.seq], p)
	}
	for seq := 1; seq <= n; seq++ {
		if len(bySeq[seq]) == 0 {
			return nil
		}
	}
	var out []*candidate
	steps := 0
	chosen := make([]storedPart, 0, n)
	var walk func(seq int) bool
	walk = func(seq int) bool {
		if steps++; steps > maxSettleSteps || len(out) > maxSettleCandidates {
			return false
		}
		if seq > n {
			c := &candidate{parts: append([]storedPart(nil), chosen...), rows: map[int64]bool{}, first: chosen[0].rowID}
			for _, p := range c.parts {
				c.rows[p.rowID] = true
				if p.rowID < c.first {
					c.first = p.rowID
				}
			}
			c.spread = spreadOf(c.parts)
			c.tight = c.spread < spread
			out = append(out, c)
			return true
		}
		for _, p := range bySeq[seq] {
			ok := true
			for _, o := range chosen {
				if !compatibleParts(o, p) || !closeInTime(o, p, window) {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			chosen = append(chosen, p)
			more := walk(seq + 1)
			chosen = chosen[:len(chosen)-1]
			if !more {
				return false
			}
		}
		return true
	}
	if !walk(1) {
		return nil // too many ways: guess nothing
	}
	return out
}

func (c *candidate) overlaps(o *candidate) bool {
	for r := range c.rows {
		if o.rows[r] {
			return true
		}
	}
	return false
}

// decideSettle picks the candidates to complete now, and the parts of
// candidates that wait only for the hold.
func decideSettle(cands []*candidate, quiet bool) ([]*candidate, map[int64]bool) {
	pending := map[int64]bool{}
	// Components of competing candidates.
	comp := make([]int, len(cands))
	for i := range comp {
		comp[i] = -1
	}
	var comps [][]*candidate
	for i := range cands {
		if comp[i] >= 0 {
			continue
		}
		id := len(comps)
		comp[i] = id
		queue, members := []int{i}, []*candidate{}
		for len(queue) > 0 {
			j := queue[0]
			queue = queue[1:]
			members = append(members, cands[j])
			for l := range cands {
				if comp[l] < 0 && cands[j].overlaps(cands[l]) {
					comp[l] = id
					queue = append(queue, l)
				}
			}
		}
		comps = append(comps, members)
	}
	var chosen []*candidate
	ready := func(cs []*candidate) bool {
		for _, c := range cs {
			if !c.tight && !quiet {
				for r := range c.rows {
					pending[r] = true
				}
				return false
			}
		}
		return true
	}
	for _, k := range comps {
		if len(k) == 1 {
			if ready(k) {
				chosen = append(chosen, k[0])
			}
			continue
		}
		if sel, ok := bestCover(k); ok {
			if sel != nil && ready(sel) {
				chosen = append(chosen, sel...)
			}
			continue
		}
		if copies(k) {
			best := k[0]
			for _, c := range k[1:] {
				if c.spread < best.spread || (c.spread == best.spread && c.first < best.first) {
					best = c
				}
			}
			if ready([]*candidate{best}) {
				chosen = append(chosen, best)
			}
			continue
		}
		for _, c := range k {
			if !c.tight {
				continue
			}
			alone := true
			for _, o := range k {
				if o != c && o.tight && o.overlaps(c) {
					alone = false
					break
				}
			}
			if alone {
				chosen = append(chosen, c)
			}
		}
	}
	return chosen, pending
}

// bestCover looks for ways to use every part of the competing candidates k
// exactly once. ok is false when there is none (or the search is too
// large); sel is nil when the narrowest way is not unique.
func bestCover(k []*candidate) (sel []*candidate, ok bool) {
	all := map[int64]bool{}
	for _, c := range k {
		for r := range c.rows {
			all[r] = true
		}
	}
	rows := make([]int64, 0, len(all))
	for r := range all {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i] < rows[j] })
	var best []*candidate
	bestWidth, ties, steps := time.Duration(-1), 0, 0
	used := map[int64]bool{}
	var cur []*candidate
	var walk func() bool
	walk = func() bool {
		if steps++; steps > maxSettleSteps {
			return false
		}
		var next int64 = -1
		for _, r := range rows {
			if !used[r] {
				next = r
				break
			}
		}
		if next < 0 {
			width := time.Duration(0)
			for _, c := range cur {
				if c.spread > width {
					width = c.spread
				}
			}
			switch {
			case bestWidth < 0 || width < bestWidth:
				best, bestWidth, ties = append([]*candidate(nil), cur...), width, 1
			case width == bestWidth:
				ties++
			}
			return true
		}
		for _, c := range k {
			if !c.rows[next] {
				continue
			}
			free := true
			for r := range c.rows {
				if used[r] {
					free = false
					break
				}
			}
			if !free {
				continue
			}
			for r := range c.rows {
				used[r] = true
			}
			cur = append(cur, c)
			more := walk()
			cur = cur[:len(cur)-1]
			for r := range c.rows {
				delete(used, r)
			}
			if !more {
				return false
			}
		}
		return true
	}
	if !walk() {
		return nil, true // too large: decide nothing
	}
	if bestWidth < 0 {
		return nil, false
	}
	if ties > 1 {
		return nil, true
	}
	return best, true
}

// copies reports whether the competing candidates hold the same text for
// every sequence number: copies of one message.
func copies(k []*candidate) bool {
	for _, c := range k[1:] {
		for i, p := range c.parts {
			if p.content != k[0].parts[i].content {
				return false
			}
		}
	}
	return true
}

// completeCandidate stores the message of c: its parts become one group
// (keeping the group id when they already are exactly one open group).
func (s *Store) completeCandidate(ctx context.Context, tx *sql.Tx, k partKey, pool []storedPart, c *candidate) (*SMS, error) {
	group := c.parts[0].groupID
	same := true
	for _, p := range c.parts {
		same = same && p.groupID == group
	}
	for _, p := range pool {
		if same && p.groupID == group && !c.rows[p.rowID] {
			same = false
		}
	}
	if !same {
		ids := make([]string, 0, len(c.parts))
		for _, p := range c.parts {
			ids = append(ids, p.messageID)
		}
		sort.Strings(ids)
		base := strings.Join(ids, ",")
		for n := 0; ; n++ {
			digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", base, n)))
			group = "settled-" + hex.EncodeToString(digest[:12])
			var taken int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sms_parts WHERE sim=? AND group_id=?`, k.sim, group).Scan(&taken); err != nil {
				return nil, err
			}
			if taken == 0 {
				break
			}
		}
		for _, p := range c.parts {
			if _, err := tx.ExecContext(ctx, `UPDATE sms_parts SET group_id=? WHERE id=?`, group, p.rowID); err != nil {
				return nil, err
			}
		}
	}
	return s.assemble(ctx, tx, k, c.parts, group, "")
}

// settleSIM runs settleKey for every key of sim with open parts.
func (s *Store) settleSIM(ctx context.Context, tx *sql.Tx, sim string, now time.Time) ([]SMS, map[int64]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT sender_key, ref_bits, ref, total FROM sms_parts WHERE sim=? AND assembled_id='' AND standalone=0 AND total>1`, sim)
	if err != nil {
		return nil, nil, err
	}
	var keys []partKey
	for rows.Next() {
		k := partKey{sim: sim}
		if err := rows.Scan(&k.senderKey, &k.refBits, &k.ref, &k.n); err != nil {
			rows.Close()
			return nil, nil, err
		}
		keys = append(keys, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var out []SMS
	pending := map[int64]bool{}
	for _, k := range keys {
		r, err := s.settleKey(ctx, tx, k, now)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, r.messages...)
		for row := range r.pending {
			pending[row] = true
		}
	}
	return out, pending, nil
}

// splitGroupID is the group of a part split off an unresolved group.
func splitGroupID(p storedPart) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("split\x00%s\x00%d", p.messageID, p.rowID)))
	return "split-" + hex.EncodeToString(digest[:12])
}
