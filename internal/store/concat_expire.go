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

// Expiry of open parts.
//
// The group a part joined when it arrived (provisionalGroup) depends on the
// arrival order, so it never decides what is stored at the timeout. Instead
// all open parts of one key are taken together. Two parts are linked when
// they could be parts of one message: different sequence numbers, a
// compatible encoding and timestamps within the SCTS window. Each connected
// set of linked parts (a component) times out as a whole, once its first
// part was received before the cutoff and none of its parts waits for a
// hold. Its parts are then stored as incomplete messages:
//
//   - a component in which every part fits with every other is one message
//     (nothing competes);
//   - otherwise every maximal set of parts that fit together competes. A set
//     whose parts are within the part spread is one message when nothing
//     that competes with it is (the rule settle applies to complete
//     candidates), and so is the narrowest of sets holding the same text
//     (copies of one message). The rest is looked at again;
//   - whatever is left undecided is stored part by part: never a guess
//     between two messages.
//
// Each output is written by the row ids of its parts.

// linked reports whether a and b could be parts of one message.
func linked(a, b storedPart, window time.Duration) bool {
	return a.seq != b.seq && compatibleParts(a, b) && closeInTime(a, b, window)
}

// components splits parts into connected sets of linked parts, each sorted
// by row id, ordered by their first row.
func components(parts []storedPart, window time.Duration) [][]storedPart {
	seen := make([]bool, len(parts))
	var out [][]storedPart
	for i := range parts {
		if seen[i] {
			continue
		}
		seen[i] = true
		queue, comp := []int{i}, []storedPart{}
		for len(queue) > 0 {
			j := queue[0]
			queue = queue[1:]
			comp = append(comp, parts[j])
			for l := range parts {
				if !seen[l] && linked(parts[j], parts[l], window) {
					seen[l] = true
					queue = append(queue, l)
				}
			}
		}
		sort.Slice(comp, func(a, b int) bool { return comp[a].rowID < comp[b].rowID })
		out = append(out, comp)
	}
	sort.Slice(out, func(a, b int) bool { return out[a][0].rowID < out[b][0].rowID })
	return out
}

// oneMessage reports whether every part fits with every other.
func oneMessage(parts []storedPart, window time.Duration) bool {
	for i := range parts {
		for j := i + 1; j < len(parts); j++ {
			if !linked(parts[i], parts[j], window) {
				return false
			}
		}
	}
	return true
}

// maximalSets lists the maximal sets of mutually linked parts
// (Bron–Kerbosch with pivoting). ok is false when the search is too large.
func maximalSets(parts []storedPart, window time.Duration) (sets [][]int, ok bool) {
	n := len(parts)
	adj := make([][]bool, n)
	for i := range adj {
		adj[i] = make([]bool, n)
		for j := range adj[i] {
			adj[i][j] = i != j && linked(parts[i], parts[j], window)
		}
	}
	steps := 0
	var bk func(r, p, x []int) bool
	bk = func(r, p, x []int) bool {
		if steps++; steps > maxSettleSteps || len(sets) > maxSettleCandidates {
			return false
		}
		if len(p) == 0 && len(x) == 0 {
			sets = append(sets, append([]int(nil), r...))
			return true
		}
		pivot := -1
		for _, u := range append(append([]int(nil), p...), x...) {
			if pivot < 0 {
				pivot = u
			}
		}
		for _, v := range append([]int(nil), p...) {
			if adj[pivot][v] {
				continue
			}
			var np, nx []int
			for _, w := range p {
				if adj[v][w] {
					np = append(np, w)
				}
			}
			for _, w := range x {
				if adj[v][w] {
					nx = append(nx, w)
				}
			}
			if !bk(append(append([]int(nil), r...), v), np, nx) {
				return false
			}
			for i, w := range p {
				if w == v {
					p = append(p[:i:i], p[i+1:]...)
					break
				}
			}
			x = append(x, v)
		}
		return true
	}
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	if !bk(nil, all, nil) {
		return nil, false
	}
	return sets, true
}

// resolveExpired splits one component of expiring parts into the messages
// stored for it (see the comment at the top of this file).
func resolveExpired(comp []storedPart, window, spread time.Duration) [][]storedPart {
	var out [][]storedPart
	work := [][]storedPart{comp}
	for len(work) > 0 {
		c := work[0]
		work = work[1:]
		if oneMessage(c, window) {
			out = append(out, c)
			continue
		}
		sets, ok := maximalSets(c, window)
		if !ok {
			for _, p := range c {
				out = append(out, []storedPart{p})
			}
			continue
		}
		type set struct {
			idx    []int
			rows   map[int]bool
			spread time.Duration
			first  int64
		}
		all := make([]*set, 0, len(sets))
		for _, idx := range sets {
			st := &set{idx: idx, rows: map[int]bool{}, first: c[idx[0]].rowID}
			parts := make([]storedPart, 0, len(idx))
			for _, i := range idx {
				st.rows[i] = true
				parts = append(parts, c[i])
				if c[i].rowID < st.first {
					st.first = c[i].rowID
				}
			}
			st.spread = spreadOf(parts)
			all = append(all, st)
		}
		overlaps := func(a, b *set) bool {
			for r := range a.rows {
				if b.rows[r] {
					return true
				}
			}
			return false
		}
		sameText := func(a, b *set) bool {
			for _, i := range a.idx {
				for _, j := range b.idx {
					if c[i].seq == c[j].seq && c[i].content != c[j].content {
						return false
					}
				}
			}
			return true
		}
		var picks []*set
		for _, st := range all {
			tightAlone, narrowestCopy := st.spread < spread, true
			for _, o := range all {
				if o == st || !overlaps(st, o) {
					continue
				}
				if o.spread < spread {
					tightAlone = false
				}
				if !sameText(st, o) || o.spread < st.spread || (o.spread == st.spread && o.first < st.first) {
					narrowestCopy = false
				}
			}
			if tightAlone || narrowestCopy {
				picks = append(picks, st)
			}
		}
		sort.Slice(picks, func(i, j int) bool { return picks[i].first < picks[j].first })
		used := map[int]bool{}
		for _, st := range picks {
			free := true
			for r := range st.rows {
				free = free && !used[r]
			}
			if !free {
				continue
			}
			var parts []storedPart
			for r := range st.rows {
				used[r] = true
			}
			for i := range c {
				if st.rows[i] {
					parts = append(parts, c[i])
				}
			}
			out = append(out, parts)
		}
		if len(used) == 0 {
			for _, p := range c {
				out = append(out, []storedPart{p})
			}
			continue
		}
		var rest []storedPart
		for i, p := range c {
			if !used[i] {
				rest = append(rest, p)
			}
		}
		work = append(work, components(rest, window)...)
	}
	return out
}

// expireOpenParts stores the open parts of sim whose time is up (first part
// of their component received at or before cutoff) as incomplete messages.
// It leaves alone every component with a part in pending, and every key
// that received a part within the hold before now (a part not itself due):
// with the hold still running, a competing part can still arrive and
// decide between the parts, so their timeout waits for the hold to pass
// (at most the hold later). next is the earliest end of such a hold.
func (s *Store) expireOpenParts(ctx context.Context, tx *sql.Tx, sim string, now time.Time, cutoff int64, pending map[int64]bool) (msgs []SMS, next time.Time, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT sender_key, ref_bits, ref, total FROM sms_parts WHERE sim=? AND assembled_id='' AND received_at<=?`, sim, cutoff)
	if err != nil {
		return nil, next, err
	}
	var keys []partKey
	for rows.Next() {
		k := partKey{sim: sim}
		if err := rows.Scan(&k.senderKey, &k.refBits, &k.ref, &k.n); err != nil {
			rows.Close()
			return nil, next, err
		}
		keys = append(keys, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, next, err
	}
	type output struct {
		k     partKey
		parts []storedPart
		group string
	}
	var outs []output
	window, spread, hold := s.partWindow(), s.partSpread(), s.holdTime()
	for _, k := range keys {
		pool, err := loadParts(ctx, tx, `sim=? AND sender_key=? AND ref_bits=? AND ref=? AND total=? AND assembled_id=''`, k.sim, k.senderKey, k.refBits, k.ref, k.n)
		if err != nil {
			return nil, next, err
		}
		if k.n > 1 {
			var recent int64
			for _, p := range pool {
				if p.receivedAt > cutoff {
					recent = max(recent, p.receivedAt)
				}
			}
			if recent > 0 && now.Sub(time.UnixMilli(recent)) < hold {
				next = earliest(next, time.UnixMilli(recent).Add(hold))
				continue
			}
		}
		groupSize := map[string]int{}
		for _, p := range pool {
			groupSize[p.groupID]++
		}
		for _, comp := range components(pool, window) {
			due, waiting := false, false
			for _, p := range comp {
				due = due || p.receivedAt <= cutoff
				waiting = waiting || pending[p.rowID]
			}
			if !due || waiting {
				continue
			}
			for _, parts := range resolveExpired(comp, window, spread) {
				if len(parts) == k.n && len(parts) > 1 {
					// Every sequence number, yet settle did not complete
					// them: never store a guess as a complete message.
					for _, p := range parts {
						outs = append(outs, output{k: k, parts: []storedPart{p}})
					}
					continue
				}
				outs = append(outs, output{k: k, parts: parts})
			}
		}
		// Keep a provisional group id when the output is exactly that group.
		for i := range outs {
			o := &outs[i]
			if o.k != k || o.group != "" {
				continue
			}
			g := o.parts[0].groupID
			for _, p := range o.parts {
				if p.groupID != g {
					g = ""
					break
				}
			}
			if g != "" && groupSize[g] == len(o.parts) {
				o.group = g
			}
		}
	}
	sort.SliceStable(outs, func(i, j int) bool { return outs[i].parts[0].rowID < outs[j].parts[0].rowID })
	for _, o := range outs {
		sort.Slice(o.parts, func(i, j int) bool { return o.parts[i].seq < o.parts[j].seq })
		group := o.group
		if group == "" {
			if group, err = freeGroupID(ctx, tx, sim, "expired", o.parts); err != nil {
				return nil, next, err
			}
		}
		m, err := s.assemble(ctx, tx, o.k, o.parts, group, "")
		if err != nil {
			return nil, next, fmt.Errorf("store: expire SMS parts: %w", err)
		}
		msgs = append(msgs, *m)
	}
	return msgs, next, nil
}

// freeGroupID derives an unused group id from the part ids.
func freeGroupID(ctx context.Context, tx *sql.Tx, sim, prefix string, parts []storedPart) (string, error) {
	ids := make([]string, 0, len(parts))
	for _, p := range parts {
		ids = append(ids, p.messageID)
	}
	sort.Strings(ids)
	base := strings.Join(ids, ",")
	for n := 0; n < 1000; n++ {
		digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", base, n)))
		group := prefix + "-" + hex.EncodeToString(digest[:12])
		var taken int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sms_parts WHERE sim=? AND group_id=?`, sim, group).Scan(&taken); err != nil {
			return "", err
		}
		if taken == 0 {
			return group, nil
		}
	}
	return "", fmt.Errorf("store: no free group id for SMS parts %s", base)
}
