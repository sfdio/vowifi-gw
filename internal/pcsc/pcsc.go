package pcsc

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	USIMAIDPrefix = "A0000000871002"
	ISIMAIDPrefix = "A0000000871004"
)

var (
	ErrUnavailable     = errors.New("pcsc: service unavailable")
	ErrReaderNotFound  = errors.New("pcsc: reader not found")
	ErrNoCard          = errors.New("pcsc: no card in reader")
	ErrCardChanged     = errors.New("pcsc: card ICCID mismatch")
	ErrICCIDUnreadable = errors.New("pcsc: failed to read card ICCID")
	ErrInvalidSelector = errors.New("pcsc: empty reader selector")
	ErrAmbiguousReader = errors.New("pcsc: reader selector matches multiple readers")
	ErrReaderChanged   = errors.New("pcsc: target reader identity changed while waiting")
)

type ReaderInfo struct {
	Name              string `json:"name"`
	Index             int    `json:"index"`
	USBPath           string `json:"usb_path"`
	SerialNo          string `json:"serial_no,omitempty"`
	SlotNo            int    `json:"slot_no"`
	ReaderKey         string `json:"reader_key,omitempty"`
	IdentityAmbiguous bool   `json:"identity_ambiguous,omitempty"`
	CardPresent       bool   `json:"card_present"`
	EventCounter      uint16 `json:"event_counter,omitempty"`
	ATRHex            string `json:"atr_hex,omitempty"`
	ICCID             string `json:"iccid,omitempty"`
	IMSI              string `json:"imsi,omitempty"`
	MCC               string `json:"mcc,omitempty"`
	MNC               string `json:"mnc,omitempty"`
	MSISDN            string `json:"msisdn,omitempty"`
	SMSC              string `json:"smsc,omitempty"`
	SPN               string `json:"spn,omitempty"`
	GID1              string `json:"gid1,omitempty"`
	GID2              string `json:"gid2,omitempty"`
	HasISIM           bool   `json:"has_isim"`
	ISIMDomain        string `json:"isim_domain,omitempty"`
	ISIMIMPI          string `json:"isim_impi,omitempty"`
	ISIMIMPU          string `json:"isim_impu,omitempty"`
	PINEnabled        *bool  `json:"pin_enabled,omitempty"`
	PINTries          *int   `json:"pin_tries,omitempty"`
	Error             string `json:"error,omitempty"`
}

type Selector struct {
	USBPath  string
	SerialNo string
	SlotNo   *int
	Name     string
	Index    *int
}

type Card interface {
	BeginTransaction() error
	EndTransaction() error
	Transmit(cmd []byte) ([]byte, error)
	Close() error
}

type RawReader struct {
	SharedSlotSerial        bool // snapshot evidence only; never use a repeated serial to promote a reader
	Name                    string
	Index                   int
	USBPath                 string
	SerialNo                string
	SlotNo                  int
	SlotKnown               bool
	ReaderKey               string
	IdentityAmbiguous       bool
	CardPresent             bool
	EventCounter            uint16
	EventCounterUnsupported bool
	ATR                     []byte
}

type WatchEventType string

const (
	WatchReaderAdded WatchEventType = "reader_added"
	// A previously absent observation is available again. The consumer
	// compares it with the last non-empty value for this occupancy.
	WatchReaderEvidence WatchEventType = "reader_evidence"
	// Persist conflict evidence without offering a usable slot or probing a card.
	WatchSerialConflict WatchEventType = "serial_conflict"
	WatchReaderRemoved  WatchEventType = "reader_removed"
	WatchCardInserted   WatchEventType = "card_inserted"
	WatchCardRemoved    WatchEventType = "card_removed"
	WatchCardSwapped    WatchEventType = "card_swapped"
)

type WatchEvent struct {
	Type   WatchEventType
	Reader RawReader
	Prev   *RawReader
}

type Backend interface {
	Available() bool
	ListReaders(ctx context.Context) ([]RawReader, error)
	Open(ctx context.Context, name string) (Card, error)
}

// WatchBackend is optionally implemented by PC/SC backends that support
// blocking GetStatusChange notifications.
type WatchBackend interface {
	WatchOnce(ctx context.Context, prev []RawReader) ([]RawReader, error)
}

// CacheInvalidator is optionally implemented by backends that cache USB/serial metadata.
type CacheInvalidator interface {
	InvalidateCache()
}

type slotLease struct {
	// Two independently confirmed USB slots may share this serial. Preserve
	// the alias so a later, less complete snapshot still conflicts with us.
	sharedAliases map[string]struct{}
	strongKeys    map[string]struct{}
	weakNames     map[string]struct{}
	global        bool
}

type leaseExpandResult int

const (
	leaseAlreadyCovered leaseExpandResult = iota
	leaseExpandedInPlace
	leaseReleasedOnConflict
)

type Service struct {
	backend      Backend
	metaMu       sync.Mutex
	slotCond     *sync.Cond
	activeLeases map[*slotLease]struct{}
	legacyMu     sync.Mutex
}

func New() *Service {
	s := &Service{
		backend:      newNativeBackend(),
		activeLeases: make(map[*slotLease]struct{}),
	}
	s.slotCond = sync.NewCond(&s.metaMu)
	return s
}

func NewWithBackend(backend Backend) *Service {
	s := &Service{
		backend:      backend,
		activeLeases: make(map[*slotLease]struct{}),
	}
	s.slotCond = sync.NewCond(&s.metaMu)
	return s
}

func (s *Service) Available() bool {
	return s != nil && s.backend != nil && s.backend.Available()
}

func (s *Service) InvalidateCache() {
	if s == nil || s.backend == nil {
		return
	}
	if inv, ok := s.backend.(CacheInvalidator); ok {
		inv.InvalidateCache()
	}
}

func (s *Service) ensureSlotCondLocked() *sync.Cond {
	if s.slotCond == nil {
		s.slotCond = sync.NewCond(&s.metaMu)
	}
	if s.activeLeases == nil {
		s.activeLeases = make(map[*slotLease]struct{})
	}
	return s.slotCond
}

func makeSlotLeaseSpec(strong []string, weakNames []string) *slotLease {
	spec := &slotLease{
		sharedAliases: make(map[string]struct{}),
		strongKeys:    make(map[string]struct{}),
		weakNames:     make(map[string]struct{}),
	}
	for _, k := range strong {
		nk := strings.ToLower(strings.TrimSpace(k))
		if nk == "" {
			continue
		}
		if strings.HasPrefix(nk, "name:") {
			if wn := strings.TrimSpace(strings.TrimPrefix(nk, "name:")); wn != "" {
				spec.weakNames[wn] = struct{}{}
			}
			continue
		}
		spec.strongKeys[nk] = struct{}{}
	}
	for _, n := range weakNames {
		if wn := strings.ToLower(strings.TrimSpace(n)); wn != "" {
			spec.weakNames[wn] = struct{}{}
		}
	}
	if len(spec.strongKeys) == 0 && len(spec.weakNames) == 0 {
		spec.global = true
	}
	return spec
}

func cloneSlotLease(src *slotLease) *slotLease {
	cp := &slotLease{
		sharedAliases: make(map[string]struct{}, len(src.sharedAliases)),
		strongKeys:    make(map[string]struct{}, len(src.strongKeys)),
		weakNames:     make(map[string]struct{}, len(src.weakNames)),
		global:        src.global,
	}
	for k := range src.sharedAliases {
		cp.sharedAliases[k] = struct{}{}
	}
	for k := range src.strongKeys {
		cp.strongKeys[k] = struct{}{}
	}
	for n := range src.weakNames {
		cp.weakNames[n] = struct{}{}
	}
	return cp
}

func unionSlotLease(a, b *slotLease) *slotLease {
	out := cloneSlotLease(a)
	out.global = a.global || b.global
	for k := range b.sharedAliases {
		out.sharedAliases[k] = struct{}{}
	}
	for k := range b.strongKeys {
		out.strongKeys[k] = struct{}{}
	}
	for n := range b.weakNames {
		out.weakNames[n] = struct{}{}
	}
	return out
}

func (l *slotLease) covers(want *slotLease) bool {
	if l.global {
		return true
	}
	if want.global {
		return false
	}
	for k := range want.sharedAliases {
		if _, ok := l.sharedAliases[k]; !ok {
			return false
		}
	}
	for k := range want.strongKeys {
		if _, ok := l.strongKeys[k]; !ok {
			return false
		}
	}
	for n := range want.weakNames {
		if _, ok := l.weakNames[n]; !ok {
			return false
		}
	}
	return true
}

func setsOverlap(a, b map[string]struct{}) bool {
	for k := range a {
		if _, ok := b[k]; ok {
			return true
		}
	}
	return false
}

func (l *slotLease) hasUSBSlot() bool {
	for k := range l.strongKeys {
		if strings.HasPrefix(k, "usb:") {
			return true
		}
	}
	return false
}

func leasesConflict(a, b *slotLease) bool {
	if a.global || b.global {
		return true
	}
	// Only alias vs alias can run in parallel, and any matching USB
	// slot still conflicts through strongKeys. Never drop a serial entirely.
	if setsOverlap(a.strongKeys, b.strongKeys) ||
		setsOverlap(a.sharedAliases, b.strongKeys) ||
		setsOverlap(b.sharedAliases, a.strongKeys) {
		return true
	}
	if !setsOverlap(a.weakNames, b.weakNames) {
		return false
	}
	// A serial on one side and a USB path on the other cannot prove
	// that the same PC/SC name refers to two different slots. Serialize
	// this pair until release. Distinct known USB slots can still run.
	return !a.hasUSBSlot() || !b.hasUSBSlot()
}

func (s *Service) hasOverlapLocked(want *slotLease, ignore *slotLease) bool {
	for l := range s.activeLeases {
		if l == ignore {
			continue
		}
		if leasesConflict(want, l) {
			return true
		}
	}
	return false
}

func (s *Service) acquireSlotLease(ctx context.Context, want *slotLease) (*slotLease, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	stop := context.AfterFunc(ctx, func() {
		s.metaMu.Lock()
		s.ensureSlotCondLocked().Broadcast()
		s.metaMu.Unlock()
	})
	defer stop()

	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	cond := s.ensureSlotCondLocked()
	for s.hasOverlapLocked(want, nil) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cond.Wait()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lease := cloneSlotLease(want)
	s.activeLeases[lease] = struct{}{}
	return lease, nil
}

// ensureLeaseCovers never holds existing keys while blocking on new ones:
// if expanding would conflict with another lease, it releases the current lease
// immediately and returns the merged spec for an atomic re-acquire.
func (s *Service) ensureLeaseCovers(lease *slotLease, needed *slotLease) (leaseExpandResult, *slotLease) {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	if lease.covers(needed) {
		return leaseAlreadyCovered, lease
	}
	merged := unionSlotLease(lease, needed)
	if !s.hasOverlapLocked(merged, lease) {
		lease.sharedAliases = merged.sharedAliases
		lease.strongKeys = merged.strongKeys
		lease.weakNames = merged.weakNames
		lease.global = merged.global
		return leaseExpandedInPlace, merged
	}
	delete(s.activeLeases, lease)
	s.ensureSlotCondLocked().Broadcast()
	return leaseReleasedOnConflict, merged
}

func (s *Service) releaseSlotLease(lease *slotLease) {
	if s == nil || lease == nil {
		return
	}
	s.metaMu.Lock()
	cond := s.ensureSlotCondLocked()
	delete(s.activeLeases, lease)
	cond.Broadcast()
	s.metaMu.Unlock()
}

// WithReaderKeysLock executes fn while exclusively holding all supplied slot
// identity keys atomically so identity upgrades (e.g. serial -> USB+serial)
// never split mutual exclusion across two separate mutexes.
func (s *Service) WithReaderKeysLock(ctx context.Context, keys []string, fn func() error) error {
	if s == nil {
		return fn()
	}
	lease, err := s.acquireSlotLease(ctx, makeSlotLeaseSpec(keys, nil))
	if err != nil {
		return err
	}
	defer s.releaseSlotLease(lease)
	return fn()
}

// WithReaderLock executes fn while holding only the target reader's slot key so
// long-running operations (such as lpac downloads) on one reader never block others.
func (s *Service) WithReaderLock(readerKey string, fn func() error) error {
	return s.WithReaderKeysLock(context.Background(), []string{readerKey}, fn)
}

// WithLock preserves legacy serialization compatibility. Prefer WithReaderLock.
func (s *Service) WithLock(fn func() error) error {
	if s == nil {
		return fn()
	}
	s.legacyMu.Lock()
	defer s.legacyMu.Unlock()
	return fn()
}

func isTwoHexDigits(s string) bool {
	if len(s) != 2 {
		return false
	}
	_, err := strconv.ParseUint(s, 16, 16)
	return err == nil
}

// ParseReaderSlotStrict extracts the pcsc-lite 2.3.3 slot number from the final
// two-digit hex token of a standard reader name (readerfactory.c appends
// "<instance> <slot>", e.g. "Dual 00 01" -> 1, "Dual 01 00" -> 0, "Dual 00 0A" -> 10).
func ParseReaderSlotStrict(name string) (int, bool) {
	fields := strings.Fields(strings.TrimSpace(name))
	if len(fields) >= 3 && isTwoHexDigits(fields[len(fields)-2]) && isTwoHexDigits(fields[len(fields)-1]) {
		v, err := strconv.ParseUint(fields[len(fields)-1], 16, 16)
		if err == nil {
			return int(v), true
		}
	}
	return 0, false
}

// ParseReaderSlot extracts the pcsc-lite slot number, returning 0 if absent or unparseable.
func ParseReaderSlot(name string) int {
	slot, _ := ParseReaderSlotStrict(name)
	return slot
}

func populateReaderIdentity(r *RawReader) {
	if !r.SlotKnown && r.SlotNo == 0 {
		if slot, ok := ParseReaderSlotStrict(r.Name); ok {
			r.SlotNo = slot
			r.SlotKnown = true
		}
	}
	if port := strings.ToLower(strings.TrimSpace(r.USBPath)); port != "" {
		r.ReaderKey = fmt.Sprintf("usb:%s#%d", port, r.SlotNo)
		r.IdentityAmbiguous = false
		return
	}
	if sn := strings.TrimSpace(r.SerialNo); sn != "" {
		r.ReaderKey = fmt.Sprintf("serial:%s#%d", sn, r.SlotNo)
		r.IdentityAmbiguous = false
		return
	}
	r.ReaderKey = ""
	r.IdentityAmbiguous = true
}

func normalizeReaders(raw []RawReader) []RawReader {
	out := make([]RawReader, len(raw))
	keyCounts := make(map[string]int, len(raw))
	for i := range raw {
		out[i] = raw[i]
		populateReaderIdentity(&out[i])
		if out[i].ReaderKey != "" {
			keyCounts[out[i].ReaderKey]++
		}
	}
	for i := range out {
		if out[i].ReaderKey != "" && keyCounts[out[i].ReaderKey] > 1 {
			out[i].IdentityAmbiguous = true
		}
	}
	return out
}

// ReaderLockKeys returns all canonical physical slot identity keys for r so
// operations addressing the same device by serial or USB path share one lease.
func ReaderLockKeys(r RawReader) []string {
	if r.ReaderKey == "" && !r.IdentityAmbiguous {
		populateReaderIdentity(&r)
	}
	var keys []string
	seen := make(map[string]bool)
	add := func(k string) {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if !r.IdentityAmbiguous {
		if port := strings.ToLower(strings.TrimSpace(r.USBPath)); port != "" {
			add(fmt.Sprintf("usb:%s#%d", port, r.SlotNo))
		}
		if sn := strings.ToLower(strings.TrimSpace(r.SerialNo)); sn != "" {
			add(fmt.Sprintf("serial:%s#%d", sn, r.SlotNo))
		}
	}
	if len(keys) == 0 {
		add("name:" + strings.TrimSpace(r.Name))
	}
	return keys
}

func isKeyCollision(r RawReader) bool {
	return r.IdentityAmbiguous && r.ReaderKey != ""
}

// SamePhysicalSlot verifies continuity of a reader's physical slot across
// re-enumeration, allowing serial -> USB+serial identity upgrades (and the
// reverse) while rejecting port moves, serial changes, slot changes, or key collisions.
func SamePhysicalSlot(before, after RawReader) bool {
	if isKeyCollision(before) || isKeyCollision(after) {
		return false
	}
	if before.SlotNo != after.SlotNo {
		return false
	}
	bPort := strings.ToLower(strings.TrimSpace(before.USBPath))
	aPort := strings.ToLower(strings.TrimSpace(after.USBPath))
	bSN := strings.TrimSpace(before.SerialNo)
	aSN := strings.TrimSpace(after.SerialNo)
	if bPort != "" && aPort != "" && bPort != aPort {
		return false
	}
	if bSN != "" && aSN != "" && bSN != aSN {
		return false
	}
	if bPort != "" && aPort != "" && bPort == aPort {
		return true
	}
	if bSN != "" && aSN != "" && bSN == aSN {
		return true
	}
	if bPort == "" && aPort == "" && bSN == "" && aSN == "" {
		return strings.TrimSpace(before.Name) != "" && strings.TrimSpace(before.Name) == strings.TrimSpace(after.Name)
	}
	return false
}

// ReaderLockKey returns the canonical primary slot key shared by PC/SC and eSIM.
func ReaderLockKey(r RawReader) string {
	return readerLockKey(r)
}

func readerLockKey(r RawReader) string {
	if r.ReaderKey != "" {
		return r.ReaderKey
	}
	return "name:" + strings.TrimSpace(r.Name)
}

// ResolveUSBPort scans sysfs USB devices strictly read-only to map (bus, dev)
// to a stable physical port path like "1-9". Never writes to sysfs.
func ResolveUSBPort(sysRoot string, bus, dev int) string {
	if bus <= 0 || dev <= 0 {
		return ""
	}
	pattern := filepath.Join(filepath.Clean(sysRoot), "bus", "usb", "devices", "*")
	entries, err := filepath.Glob(pattern)
	if err != nil {
		return ""
	}
	for _, dir := range entries {
		bRaw, err := os.ReadFile(filepath.Join(dir, "busnum"))
		if err != nil {
			continue
		}
		dRaw, err := os.ReadFile(filepath.Join(dir, "devnum"))
		if err != nil {
			continue
		}
		b, err1 := strconv.Atoi(strings.TrimSpace(string(bRaw)))
		d, err2 := strconv.Atoi(strings.TrimSpace(string(dRaw)))
		if err1 == nil && err2 == nil && b == bus && d == dev {
			return filepath.Base(dir)
		}
	}
	return ""
}

// MatchReaderStrict enforces strict reader matching: when USBPath is specified,
// it never falls back to matching by reader name; ambiguous multi-slot or
// same-name matches fail explicitly with ErrAmbiguousReader.
func MatchReaderStrict(readers []RawReader, sel Selector) (RawReader, error) {
	port := strings.TrimSpace(sel.USBPath)
	sn := strings.TrimSpace(sel.SerialNo)
	name := strings.TrimSpace(sel.Name)
	if port == "" && sn == "" && name == "" && sel.Index == nil {
		return RawReader{}, ErrInvalidSelector
	}
	norm := normalizeReaders(readers)
	var matches []RawReader
	switch {
	case port != "":
		for _, r := range norm {
			if r.USBPath == "" || !strings.EqualFold(strings.TrimSpace(r.USBPath), port) {
				continue
			}
			if sel.SlotNo != nil && r.SlotNo != *sel.SlotNo {
				continue
			}
			matches = append(matches, r)
		}
	case sn != "":
		for _, r := range norm {
			if strings.TrimSpace(r.SerialNo) != sn {
				continue
			}
			if sel.SlotNo != nil && r.SlotNo != *sel.SlotNo {
				continue
			}
			matches = append(matches, r)
		}
	case name != "":
		for _, r := range norm {
			if strings.TrimSpace(r.Name) == name {
				matches = append(matches, r)
			}
		}
	case sel.Index != nil:
		for _, r := range norm {
			if r.Index == *sel.Index {
				matches = append(matches, r)
			}
		}
	}
	if len(matches) == 0 {
		return RawReader{}, ErrReaderNotFound
	}
	if len(matches) > 1 {
		return RawReader{}, fmt.Errorf("%w: %d readers matched selector", ErrAmbiguousReader, len(matches))
	}
	return matches[0], nil
}

func MatchReader(readers []RawReader, sel Selector) (RawReader, bool) {
	r, err := MatchReaderStrict(readers, sel)
	return r, err == nil
}

func readerInfoFromRaw(r RawReader) ReaderInfo {
	if r.ReaderKey == "" && !r.IdentityAmbiguous {
		populateReaderIdentity(&r)
	}
	return ReaderInfo{
		Name:              r.Name,
		Index:             r.Index,
		USBPath:           r.USBPath,
		SerialNo:          r.SerialNo,
		SlotNo:            r.SlotNo,
		ReaderKey:         r.ReaderKey,
		IdentityAmbiguous: r.IdentityAmbiguous,
		CardPresent:       r.CardPresent,
		EventCounter:      r.EventCounter,
		ATRHex:            strings.ToUpper(hex.EncodeToString(r.ATR)),
	}
}

func (s *Service) ListReaders(ctx context.Context) ([]ReaderInfo, error) {
	if s == nil || s.backend == nil {
		return nil, ErrUnavailable
	}
	raw, err := s.backend.ListReaders(ctx)
	if err != nil {
		return nil, err
	}
	norm := normalizeReaders(raw)
	out := make([]ReaderInfo, 0, len(norm))
	for _, r := range norm {
		out = append(out, readerInfoFromRaw(r))
	}
	return out, nil
}

// CardSwapDetected compares observations of an occupied slot. Counters may
// restart when a different reader is attached at the same USB location.
func CardSwapDetected(old, cur RawReader) bool {
	a, b := strings.TrimSpace(old.SerialNo), strings.TrimSpace(cur.SerialNo)
	changedDevice := a != "" && b != "" && !strings.EqualFold(a, b)
	changedCounter := !old.EventCounterUnsupported && !cur.EventCounterUnsupported && cur.EventCounter != old.EventCounter
	changedATR := len(cur.ATR) > 0 && len(old.ATR) > 0 && !bytes.Equal(old.ATR, cur.ATR)
	return changedDevice || changedCounter || changedATR
}

// ReaderObservations preserves the full snapshot's serial ambiguity when
// splitting it into single-reader events. Distinct USB slots remain usable.
func ReaderObservations(raw []RawReader) []RawReader {
	out := normalizeReaders(raw)
	for i, r := range out {
		shared := repeatedSlotSerial(out, slotIdentity{serialNo: strings.TrimSpace(r.SerialNo), slotNo: r.SlotNo})
		out[i].SharedSlotSerial = shared
		if raw[i].IdentityAmbiguous || (shared && strings.TrimSpace(r.USBPath) == "") {
			out[i].IdentityAmbiguous = true
		}
	}
	return out
}

// DiffReaderSnapshots compares consecutive PC/SC snapshots to emit hotplug and
// quick card-swap events (via EventCounter or ATR change) without issuing APDUs.
// Readers marked IdentityAmbiguous are skipped so colliding keys never overwrite
// each other or generate spurious cross-device events.
func DiffReaderSnapshots(prev, cur []RawReader) []WatchEvent {
	conflicts := make(map[string]bool)
	conflictKey := func(r RawReader) string {
		// A duplicate serial can first be learned while both slots are
		// empty. USB disambiguation does not make the serial unique.
		if !r.SharedSlotSerial || r.SerialNo == "" {
			return ""
		}
		return fmt.Sprintf("%s#%d", strings.ToLower(strings.TrimSpace(r.SerialNo)), r.SlotNo)
	}
	pMap := make(map[string]RawReader, len(prev))
	for _, r := range ReaderObservations(prev) {
		if k := conflictKey(r); k != "" {
			conflicts[k] = true
		}
		if r.IdentityAmbiguous || r.ReaderKey == "" {
			continue
		}
		pMap[readerLockKey(r)] = r
	}
	cMap := make(map[string]RawReader, len(cur))
	var events []WatchEvent
	for _, r := range ReaderObservations(cur) {
		if k := conflictKey(r); k != "" && !conflicts[k] {
			conflicts[k] = true
			events = append(events, WatchEvent{Type: WatchSerialConflict, Reader: r})
		}
		if r.IdentityAmbiguous || r.ReaderKey == "" {
			continue
		}
		k := readerLockKey(r)
		cMap[k] = r
		old, existed := pMap[k]
		if !existed {
			events = append(events, WatchEvent{Type: WatchReaderAdded, Reader: r})
			if r.CardPresent {
				events = append(events, WatchEvent{Type: WatchCardInserted, Reader: r})
			}
			continue
		}
		oldCopy := old
		switch {
		case !old.CardPresent && r.CardPresent:
			events = append(events, WatchEvent{Type: WatchCardInserted, Reader: r, Prev: &oldCopy})
		case old.CardPresent && !r.CardPresent:
			events = append(events, WatchEvent{Type: WatchCardRemoved, Reader: r, Prev: &oldCopy})
		case old.CardPresent && r.CardPresent:
			if CardSwapDetected(old, r) {
				events = append(events, WatchEvent{Type: WatchCardSwapped, Reader: r, Prev: &oldCopy})
			} else if (strings.TrimSpace(old.SerialNo) == "" && strings.TrimSpace(r.SerialNo) != "") ||
				(len(old.ATR) == 0 && len(r.ATR) > 0) ||
				(old.EventCounterUnsupported && !r.EventCounterUnsupported) {
				events = append(events, WatchEvent{Type: WatchReaderEvidence, Reader: r, Prev: &oldCopy})
			}
		}
	}
	for k, old := range pMap {
		if _, ok := cMap[k]; !ok {
			oldCopy := old
			events = append(events, WatchEvent{Type: WatchReaderRemoved, Reader: oldCopy, Prev: &oldCopy})
		}
	}
	return events
}

// Watch listens for reader hotplug and card insert/remove/swap events until ctx ends.
func (s *Service) Watch(ctx context.Context, onEvent func(WatchEvent)) error {
	if s == nil || s.backend == nil {
		return ErrUnavailable
	}
	var prev []RawReader
	for ctx.Err() == nil {
		var cur []RawReader
		var err error
		if wb, ok := s.backend.(WatchBackend); ok {
			cur, err = wb.WatchOnce(ctx, prev)
		} else {
			cur, err = s.backend.ListReaders(ctx)
			if err == nil {
				for _, ev := range DiffReaderSnapshots(prev, cur) {
					if onEvent != nil {
						onEvent(ev)
					}
				}
				prev = cur
				timer := time.NewTimer(time.Second)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
				continue
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.InvalidateCache()
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			continue
		}
		for _, ev := range DiffReaderSnapshots(prev, cur) {
			if onEvent != nil {
				onEvent(ev)
			}
		}
		prev = cur
	}
	return nil
}

// WatchSnapshots delivers ordered complete raw reader snapshots from a single
// serial watch loop on the service backend. When onSnapshot returns a positive
// recoveryDelay, the next iteration waits for that delay (interruptible by ctx)
// and requests a fresh complete snapshot from the same backend without
// fabricating RawReader values from ReaderInfo. Sampling errors never clear prev
// and never look like an empty snapshot list.
func (s *Service) WatchSnapshots(
	ctx context.Context,
	onSnapshot func(prev, cur []RawReader) (recoveryDelay time.Duration),
	onSampleError func(err error),
) error {
	if s == nil || s.backend == nil {
		return ErrUnavailable
	}
	var (
		prev            []RawReader
		recoveryDelay   time.Duration
		sampleFailCount int
	)
	waitTimer := func(d time.Duration) bool {
		if d <= 0 {
			return ctx.Err() == nil
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
	sampleBackoff := func(attempt int) time.Duration {
		switch {
		case attempt <= 1:
			return 200 * time.Millisecond
		case attempt == 2:
			return 500 * time.Millisecond
		case attempt == 3:
			return time.Second
		case attempt == 4:
			return 2 * time.Second
		default:
			return 5 * time.Second
		}
	}
	for ctx.Err() == nil {
		if recoveryDelay > 0 {
			if !waitTimer(recoveryDelay) {
				return nil
			}
		}
		var (
			cur []RawReader
			err error
		)
		if recoveryDelay > 0 {
			cur, err = s.backend.ListReaders(ctx)
		} else if wb, ok := s.backend.(WatchBackend); ok {
			cur, err = wb.WatchOnce(ctx, prev)
		} else {
			cur, err = s.backend.ListReaders(ctx)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			sampleFailCount++
			s.InvalidateCache()
			if onSampleError != nil {
				onSampleError(err)
			}
			if !waitTimer(sampleBackoff(sampleFailCount)) {
				return nil
			}
			continue
		}
		sampleFailCount = 0
		var nextDelay time.Duration
		if onSnapshot != nil {
			nextDelay = onSnapshot(prev, cur)
		}
		prev = cur
		recoveryDelay = nextDelay
		if _, isWatch := s.backend.(WatchBackend); !isWatch && recoveryDelay == 0 {
			if !waitTimer(time.Second) {
				return nil
			}
		}
	}
	return nil
}

// ProbeReader performs a non-destructive read of USIM + ISIM identity files on
// the selected reader and restores ADF.USIM selection before releasing the lock.
func (s *Service) ProbeReader(ctx context.Context, sel Selector, pin string) (ReaderInfo, error) {
	return s.ProbeBoundReader(ctx, sel, "", pin)
}

type slotIdentity struct {
	slotNo    int
	usbPath   string
	serialNo  string
	name      string
	hasStrong bool
}

func initialSlotIdentity(r RawReader) slotIdentity {
	port := strings.ToLower(strings.TrimSpace(r.USBPath))
	sn := strings.TrimSpace(r.SerialNo)
	return slotIdentity{
		slotNo:    r.SlotNo,
		usbPath:   port,
		serialNo:  sn,
		name:      strings.TrimSpace(r.Name),
		hasStrong: port != "" || sn != "",
	}
}

func (id slotIdentity) describe() string {
	if id.usbPath != "" {
		return fmt.Sprintf("usb:%s#%d", id.usbPath, id.slotNo)
	}
	if id.serialNo != "" {
		return fmt.Sprintf("serial:%s#%d", id.serialNo, id.slotNo)
	}
	return "name:" + id.name
}

func mergeSlotIdentity(prev slotIdentity, next RawReader) (slotIdentity, bool) {
	if isKeyCollision(next) || next.SlotNo != prev.slotNo {
		return slotIdentity{}, false
	}
	nPort := strings.ToLower(strings.TrimSpace(next.USBPath))
	nSN := strings.TrimSpace(next.SerialNo)
	nName := strings.TrimSpace(next.Name)
	if prev.usbPath != "" && nPort != "" && prev.usbPath != nPort {
		return slotIdentity{}, false
	}
	if prev.serialNo != "" && nSN != "" && prev.serialNo != nSN {
		return slotIdentity{}, false
	}
	usbMatch := prev.usbPath != "" && nPort != "" && prev.usbPath == nPort
	snMatch := prev.serialNo != "" && nSN != "" && prev.serialNo == nSN
	weakMatch := !prev.hasStrong && nPort == "" && nSN == "" && prev.name != "" && prev.name == nName
	if !usbMatch && !snMatch && !weakMatch {
		return slotIdentity{}, false
	}
	merged := prev
	if nPort != "" {
		merged.usbPath = nPort
		merged.hasStrong = true
	}
	if nSN != "" {
		merged.serialNo = nSN
		merged.hasStrong = true
	}
	if nName != "" {
		merged.name = nName
	}
	return merged, true
}

func sharedSerialsInSnapshot(norm []RawReader) map[string]bool {
	portsBySerial := make(map[string]map[string]struct{})
	for _, r := range norm {
		if r.IdentityAmbiguous {
			continue
		}
		port := strings.ToLower(strings.TrimSpace(r.USBPath))
		sn := strings.ToLower(strings.TrimSpace(r.SerialNo))
		if port == "" || sn == "" {
			continue
		}
		if portsBySerial[sn] == nil {
			portsBySerial[sn] = make(map[string]struct{})
		}
		portsBySerial[sn][port] = struct{}{}
	}
	var shared map[string]bool
	for sn, ports := range portsBySerial {
		if len(ports) >= 2 {
			if shared == nil {
				shared = make(map[string]bool)
			}
			shared[sn] = true
		}
	}
	return shared
}

// A repeated serial cannot prove continuity if either observation
// lacks a port. Count even the devices whose path was unreadable.
func repeatedSlotSerial(norm []RawReader, id slotIdentity) bool {
	if id.serialNo == "" {
		return false
	}
	seen := false
	for _, r := range norm {
		if r.SlotNo != id.slotNo || !strings.EqualFold(strings.TrimSpace(r.SerialNo), id.serialNo) {
			continue
		}
		if seen {
			return true
		}
		seen = true
	}
	return false
}

func leaseSpecForSlot(id slotIdentity, cur RawReader, serialShared bool) *slotLease {
	var strong []string
	if id.usbPath != "" {
		strong = append(strong, fmt.Sprintf("usb:%s#%d", id.usbPath, id.slotNo))
	}
	alias := ""
	if id.serialNo != "" {
		key := fmt.Sprintf("serial:%s#%d", strings.ToLower(id.serialNo), id.slotNo)
		if serialShared && id.usbPath != "" && strings.TrimSpace(cur.USBPath) != "" && strings.TrimSpace(cur.SerialNo) != "" {
			alias = key
		} else {
			strong = append(strong, key)
		}
	}
	lease := makeSlotLeaseSpec(strong, []string{cur.Name, id.name})
	if alias != "" {
		lease.sharedAliases[alias] = struct{}{}
	}
	return lease
}

// acquireLockedTarget locates sel, acquires a deadlock-free multi-key lease
// covering all confirmed strong slot identities plus weak reader names,
// invalidates cached metadata, and monotonically re-verifies every attribute
// across re-enumerations. Any contradiction with a previously confirmed identity
// fails explicitly with ErrReaderChanged.
func (s *Service) acquireLockedTarget(ctx context.Context, sel Selector) (RawReader, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RawReader{}, nil, err
	}
	raw, err := s.backend.ListReaders(ctx)
	if err != nil {
		return RawReader{}, nil, err
	}
	if err := ctx.Err(); err != nil {
		return RawReader{}, nil, err
	}
	target, err := MatchReaderStrict(raw, sel)
	if err != nil {
		return RawReader{}, nil, err
	}
	if isKeyCollision(target) {
		return RawReader{}, nil, fmt.Errorf("%w: target reader identity is ambiguous", ErrAmbiguousReader)
	}
	confirmed := initialSlotIdentity(target)
	if !confirmed.hasStrong && confirmed.name == "" {
		return RawReader{}, nil, fmt.Errorf("%w: target reader has no stable identity", ErrAmbiguousReader)
	}
	norm := normalizeReaders(raw)
	repeated := repeatedSlotSerial(norm, confirmed)
	shared := sharedSerialsInSnapshot(norm)
	want := leaseSpecForSlot(confirmed, target, shared[strings.ToLower(confirmed.serialNo)])
	var lease *slotLease

	const maxRounds = 8
	for round := 0; round < maxRounds; round++ {
		if lease == nil {
			lease, err = s.acquireSlotLease(ctx, want)
			if err != nil {
				return RawReader{}, nil, err
			}
		}
		s.InvalidateCache()
		curRaw, err := s.backend.ListReaders(ctx)
		if err != nil {
			s.releaseSlotLease(lease)
			return RawReader{}, nil, err
		}
		if err := ctx.Err(); err != nil {
			s.releaseSlotLease(lease)
			return RawReader{}, nil, err
		}
		curTarget, err := MatchReaderStrict(curRaw, sel)
		if err != nil {
			s.releaseSlotLease(lease)
			return RawReader{}, nil, err
		}
		nextConfirmed, ok := mergeSlotIdentity(confirmed, curTarget)
		if !ok {
			s.releaseSlotLease(lease)
			return RawReader{}, nil, fmt.Errorf("%w: %s -> %s", ErrReaderChanged, confirmed.describe(), readerLockKey(curTarget))
		}
		curNorm := normalizeReaders(curRaw)
		repeated = repeated || repeatedSlotSerial(curNorm, nextConfirmed)
		if repeated && (confirmed.usbPath == "" || strings.TrimSpace(curTarget.USBPath) == "") {
			s.releaseSlotLease(lease)
			return RawReader{}, nil, fmt.Errorf("%w: repeated serial without matching USB evidence", ErrAmbiguousReader)
		}
		confirmed = nextConfirmed
		curShared := sharedSerialsInSnapshot(curNorm)
		needed := leaseSpecForSlot(confirmed, curTarget, curShared[strings.ToLower(confirmed.serialNo)])
		status, nextSpec := s.ensureLeaseCovers(lease, needed)
		switch status {
		case leaseAlreadyCovered:
			if err := ctx.Err(); err != nil {
				s.releaseSlotLease(lease)
				return RawReader{}, nil, err
			}
			return curTarget, func() { s.releaseSlotLease(lease) }, nil
		case leaseExpandedInPlace:
			want = nextSpec
		case leaseReleasedOnConflict:
			lease = nil
			want = nextSpec
		}
	}
	if lease != nil {
		s.releaseSlotLease(lease)
	}
	return RawReader{}, nil, fmt.Errorf("%w: reader identity did not stabilize", ErrReaderChanged)
}

// WithTargetLock acquires the same multi-key slot lease and continuity guard
// used by direct PC/SC calls, invoking fn with the verified reader snapshot.
func (s *Service) WithTargetLock(ctx context.Context, sel Selector, fn func(RawReader) error) error {
	if s == nil || s.backend == nil {
		return ErrUnavailable
	}
	target, unlock, err := s.acquireLockedTarget(ctx, sel)
	if err != nil {
		return err
	}
	defer unlock()
	return fn(target)
}

// CheckTargetContinuity verifies, while the caller already holds WithTargetLock,
// that the physical reader identity, card presence, EventCounter, and ATR still
// match the baseline snapshot captured when the lock was acquired.
func (s *Service) CheckTargetContinuity(ctx context.Context, sel Selector, baseline RawReader) (RawReader, error) {
	if s == nil || s.backend == nil {
		return RawReader{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RawReader{}, err
	}
	curRaw, err := s.backend.ListReaders(ctx)
	if err != nil {
		return RawReader{}, err
	}
	if err := ctx.Err(); err != nil {
		return RawReader{}, err
	}
	curTarget, err := MatchReaderStrict(curRaw, sel)
	if err != nil {
		return RawReader{}, err
	}
	if _, ok := mergeSlotIdentity(initialSlotIdentity(baseline), curTarget); !ok {
		return RawReader{}, fmt.Errorf("%w: %s -> %s", ErrReaderChanged, initialSlotIdentity(baseline).describe(), readerLockKey(curTarget))
	}
	if !curTarget.CardPresent {
		return RawReader{}, ErrNoCard
	}
	evChanged := !baseline.EventCounterUnsupported && !curTarget.EventCounterUnsupported && curTarget.EventCounter != baseline.EventCounter
	atrChanged := len(curTarget.ATR) > 0 && len(baseline.ATR) > 0 && !bytes.Equal(baseline.ATR, curTarget.ATR)
	if evChanged || atrChanged {
		return RawReader{}, fmt.Errorf("%w: reader hardware state changed (counter %d -> %d)", ErrCardChanged, baseline.EventCounter, curTarget.EventCounter)
	}
	return curTarget, nil
}

// ProbeBoundReader verifies EF.ICCID read-only before sending any PIN or
// reading USIM/ISIM files when expectedICCID is non-empty.
func (s *Service) ProbeBoundReader(ctx context.Context, sel Selector, expectedICCID, pin string) (ReaderInfo, error) {
	return s.ProbeBoundReaderChecked(ctx, sel, expectedICCID, pin, nil)
}

// ProbeBoundReaderChecked lets the policy owner veto a PIN submission after
// the read-only status query. Never retry a refused submission.
func (s *Service) ProbeBoundReaderChecked(ctx context.Context, sel Selector, expectedICCID, pin string, beforePIN func() error) (ReaderInfo, error) {
	if s == nil || s.backend == nil {
		return ReaderInfo{}, ErrUnavailable
	}
	target, unlock, err := s.acquireLockedTarget(ctx, sel)
	if err != nil {
		return ReaderInfo{}, err
	}
	defer unlock()
	info := readerInfoFromRaw(target)
	if !target.CardPresent {
		return info, ErrNoCard
	}
	card, err := s.backend.Open(ctx, target.Name)
	if err != nil {
		info.Error = err.Error()
		return info, err
	}
	defer func() { _ = card.Close() }()
	if err := card.BeginTransaction(); err != nil {
		info.Error = err.Error()
		return info, fmt.Errorf("pcsc: begin transaction: %w", err)
	}
	defer func() { _ = card.EndTransaction() }()
	info.ICCID = readICCID(card)
	if expected := strings.TrimSpace(expectedICCID); expected != "" {
		if info.ICCID == "" {
			info.Error = ErrICCIDUnreadable.Error()
			return info, fmt.Errorf("%w: expected %s", ErrICCIDUnreadable, expected)
		}
		if !strings.EqualFold(info.ICCID, expected) {
			info.Error = fmt.Sprintf("%s: got %s expected %s", ErrCardChanged.Error(), info.ICCID, expected)
			return info, fmt.Errorf("%w: got %s expected %s", ErrCardChanged, info.ICCID, expected)
		}
	}
	err = probeCardIdentity(card, pin, &info, false, beforePIN)
	return info, err
}

// ReadICCID reads EF.ICCID read-only from the selected reader without sending PIN.
func (s *Service) ReadICCID(ctx context.Context, sel Selector) (string, error) {
	if s == nil || s.backend == nil {
		return "", ErrUnavailable
	}
	target, unlock, err := s.acquireLockedTarget(ctx, sel)
	if err != nil {
		return "", err
	}
	defer unlock()
	if !target.CardPresent {
		return "", ErrNoCard
	}
	card, err := s.backend.Open(ctx, target.Name)
	if err != nil {
		return "", err
	}
	defer func() { _ = card.Close() }()
	if err := card.BeginTransaction(); err != nil {
		return "", fmt.Errorf("pcsc: begin transaction: %w", err)
	}
	defer func() { _ = card.EndTransaction() }()
	actual := readICCID(card)
	if actual == "" {
		return "", ErrICCIDUnreadable
	}
	return actual, nil
}

// BatchExchange executes core.Host.ExchangeAPDUs JSON requests atomically inside
// a single per-reader PC/SC transaction, optionally verifying the bound ICCID first.
func (s *Service) BatchExchange(ctx context.Context, sel Selector, expectedICCID, requestJSON string) (string, error) {
	if s == nil || s.backend == nil {
		return "", ErrUnavailable
	}
	var req struct {
		Commands   []string `json:"commands"`
		Generation int64    `json:"generation"`
	}
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return "", fmt.Errorf("pcsc: invalid APDU request: %w", err)
	}
	cmds := make([][]byte, len(req.Commands))
	for i, c := range req.Commands {
		b, err := hex.DecodeString(strings.TrimSpace(c))
		if err != nil || len(b) < 4 {
			return "", fmt.Errorf("pcsc: invalid APDU hex at index %d", i)
		}
		cmds[i] = b
	}

	target, unlock, err := s.acquireLockedTarget(ctx, sel)
	if err != nil {
		return "", err
	}
	defer unlock()
	if !target.CardPresent {
		return "", ErrNoCard
	}
	card, err := s.backend.Open(ctx, target.Name)
	if err != nil {
		return "", err
	}
	defer func() { _ = card.Close() }()
	if err := card.BeginTransaction(); err != nil {
		return "", fmt.Errorf("pcsc: begin transaction: %w", err)
	}
	defer func() { _ = card.EndTransaction() }()

	if expected := strings.TrimSpace(expectedICCID); expected != "" {
		actual := readICCID(card)
		if actual == "" {
			return "", fmt.Errorf("%w: expected %s", ErrICCIDUnreadable, expected)
		}
		if !strings.EqualFold(actual, expected) {
			return "", fmt.Errorf("%w: got %s expected %s", ErrCardChanged, actual, expected)
		}
	}

	responses := make([]string, len(cmds))
	for i, cmd := range cmds {
		data, sw1, sw2, err := TransmitNormalized(card, cmd)
		if err != nil {
			return "", err
		}
		full := make([]byte, len(data)+2)
		copy(full, data)
		full[len(data)] = sw1
		full[len(data)+1] = sw2
		responses[i] = strings.ToUpper(hex.EncodeToString(full))
	}
	out, _ := json.Marshal(struct {
		Responses []string `json:"responses"`
	}{Responses: responses})
	return string(out), nil
}

// TransmitNormalized transmits one APDU and handles T=0 61xx/9Fxx GET RESPONSE
// and 6Cxx wrong-Le retries, preserving Case 3/4 Lc + data.
func TransmitNormalized(card Card, apdu []byte) ([]byte, byte, byte, error) {
	if len(apdu) < 4 {
		return nil, 0, 0, errors.New("pcsc: APDU shorter than 4 bytes")
	}
	cur := append([]byte(nil), apdu...)
	resp, err := card.Transmit(cur)
	if err != nil {
		return nil, 0, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, 0, errors.New("pcsc: truncated R-APDU")
	}
	data := append([]byte(nil), resp[:len(resp)-2]...)
	sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]
	accepted := false
	cla := apdu[0] & 0x03 // preserve logical channel bits

	for round := 0; round < 8; round++ {
		if sw1 == 0x61 || sw1 == 0x9F {
			accepted = true
			getResp := []byte{cla, 0xC0, 0x00, 0x00, sw2}
			more, err := card.Transmit(getResp)
			if err != nil {
				return data, 0x90, 0x00, nil
			}
			if len(more) < 2 {
				return data, 0x90, 0x00, nil
			}
			data = append(data, more[:len(more)-2]...)
			sw1, sw2 = more[len(more)-2], more[len(more)-1]
			continue
		}
		if sw1 == 0x6C && sw2 != 0 && !accepted {
			retry := apduWithLe(cur, sw2)
			next, err := card.Transmit(retry)
			if err != nil || len(next) < 2 {
				return nil, 0, 0, err
			}
			data = append([]byte(nil), next[:len(next)-2]...)
			sw1, sw2 = next[len(next)-2], next[len(next)-1]
			continue
		}
		break
	}
	if accepted && sw1 != 0x90 {
		return data, 0x90, 0x00, nil
	}
	return data, sw1, sw2, nil
}

func apduWithLe(apdu []byte, le byte) []byte {
	head := []byte{apdu[0], apdu[1], apdu[2], apdu[3]}
	if len(apdu) <= 5 {
		return append(head, le)
	}
	lc := int(apdu[4])
	if 5+lc > len(apdu) {
		return append(head, le)
	}
	out := make([]byte, 0, 6+lc)
	out = append(out, head...)
	out = append(out, apdu[4])
	out = append(out, apdu[5:5+lc]...)
	out = append(out, le)
	return out
}

func probeCardIdentity(card Card, pin string, info *ReaderInfo, readICCIDFirst bool, beforePIN func() error) error {
	if readICCIDFirst {
		info.ICCID = readICCID(card)
	}
	usimAID, isimAID := findAIDsInDir(card)
	if usimAID == "" {
		info.Error = "no USIM application in EF.DIR"
		return nil
	}
	defer func() {
		_, _, _, _ = TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00, 0x00})
		_ = selectAID(card, usimAID)
	}()

	fcp, ok := selectAIDWithFCP(card, usimAID)
	if !ok {
		info.Error = "failed to select ADF.USIM"
		return nil
	}
	pin1Disabled, pin1Known := parseFCPPIN1Disabled(fcp)

	// Check CHV1 status without burning a retry.
	_, sw1, sw2, err := TransmitNormalized(card, []byte{0x00, 0x20, 0x00, 0x01, 0x00})
	if err == nil {
		// An explicit blocked CHV1 is not an unknown or disabled PIN.
		// Do not permit an engine launch with stale cached subscriber data.
		if sw1 == 0x69 && sw2 == 0x83 {
			enabled, tries := true, 0
			info.PINEnabled, info.PINTries = &enabled, &tries
			info.Error = "pcsc: PIN verification blocked"
			return errors.New(info.Error)
		}
		if sw1 == 0x63 && (sw2&0xF0) == 0xC0 {
			tries := int(sw2 & 0x0F)
			info.PINTries = &tries
			if pin1Known && pin1Disabled {
				enabled := false
				info.PINEnabled = &enabled
			} else {
				enabled := true
				info.PINEnabled = &enabled
				if tries >= 2 && isValidPIN(pin) {
					body := make([]byte, 8)
					for i := range body {
						body[i] = 0xFF
					}
					copy(body, []byte(pin))
					cmd := append([]byte{0x00, 0x20, 0x00, 0x01, 0x08}, body...)
					if beforePIN != nil {
						if guardErr := beforePIN(); guardErr != nil {
							return guardErr
						}
					}
					_, v1, v2, _ := TransmitNormalized(card, cmd)
					if v1 == 0x90 && v2 == 0x00 {
						enabled = false
						info.PINEnabled = &enabled
					}
				}
			}
		} else if sw1 == 0x90 && sw2 == 0x00 {
			enabled := false
			info.PINEnabled = &enabled
		}
	}

	if imsiRaw := readTransparentEF(card, 0x6F07); len(imsiRaw) >= 2 {
		info.IMSI = decodeIMSI(imsiRaw)
	}
	if adRaw := readTransparentEF(card, 0x6FAD); len(adRaw) >= 4 && len(info.IMSI) >= 6 {
		mncLen := int(adRaw[3] & 0x0F)
		if (mncLen == 2 || mncLen == 3) && len(info.IMSI) >= 3+mncLen {
			info.MCC = info.IMSI[:3]
			info.MNC = info.IMSI[3 : 3+mncLen]
		}
	}
	if spnRaw := readTransparentEF(card, 0x6F46); len(spnRaw) > 1 {
		info.SPN = strings.Trim(string(trimPad(spnRaw[1:])), " \x00")
	}
	if gid1 := readTransparentEF(card, 0x6F3E); len(gid1) > 0 {
		info.GID1 = strings.ToUpper(hex.EncodeToString(gid1))
	}
	if gid2 := readTransparentEF(card, 0x6F3F); len(gid2) > 0 {
		info.GID2 = strings.ToUpper(hex.EncodeToString(gid2))
	}
	if msisdnRec := readRecordEF(card, 0x6F40, 1); len(msisdnRec) >= 14 {
		info.MSISDN = decodeAddress(msisdnRec[len(msisdnRec)-14:])
	}
	if smspRec := readRecordEF(card, 0x6F42, 1); len(smspRec) >= 28 {
		tail := smspRec[len(smspRec)-28:]
		if tail[0]&0x02 == 0 {
			info.SMSC = decodeAddress(tail[13:25])
		}
	}

	if isimAID != "" && selectAID(card, isimAID) {
		info.HasISIM = true
		info.ISIMIMPI = firstTextTLV(readTransparentEF(card, 0x6F02))
		info.ISIMDomain = firstTextTLV(readTransparentEF(card, 0x6F03))
		for rec := byte(1); rec <= 6; rec++ {
			data := readRecordEF(card, 0x6F04, rec)
			if len(data) == 0 {
				break
			}
			t := firstTextTLV(data)
			lower := strings.ToLower(t)
			if strings.HasPrefix(lower, "sip:") || strings.HasPrefix(lower, "sips:") {
				info.ISIMIMPU = t
				break
			}
		}
	}
	return nil
}

func isValidPIN(pin string) bool {
	if len(pin) < 4 || len(pin) > 8 {
		return false
	}
	for _, c := range pin {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func readICCID(card Card) string {
	_, _, _, _ = TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00, 0x00})
	_, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x2F, 0xE2, 0x00})
	if err != nil || sw1 != 0x90 {
		return ""
	}
	data, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xB0, 0x00, 0x00, 0x0A})
	if err != nil || sw1 != 0x90 || len(data) != 10 {
		return ""
	}
	s := bcdDigits(data)
	if len(s) < 15 {
		return ""
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return s
}

func selectAID(card Card, aidHex string) bool {
	_, ok := selectAIDWithFCP(card, aidHex)
	return ok
}

func selectAIDWithFCP(card Card, aidHex string) ([]byte, bool) {
	aid, err := hex.DecodeString(aidHex)
	if err != nil || len(aid) < 5 || len(aid) > 16 {
		return nil, false
	}
	cmd := make([]byte, 0, 6+len(aid))
	cmd = append(cmd, 0x00, 0xA4, 0x04, 0x04, byte(len(aid)))
	cmd = append(cmd, aid...)
	cmd = append(cmd, 0x00)
	fcp, sw1, _, err := TransmitNormalized(card, cmd)
	return fcp, err == nil && sw1 == 0x90
}

// parseFCPPIN1Disabled inspects the ETSI TS 102 221 §11.1.1.3.9 PIN Status
// Template DO (tag 0xC6) inside SELECT ADF.USIM FCP (tag 0x62).
// In PS_DO (tag 0x90), MSB (0x80) corresponds to the first key reference DO
// (tag 0x83); bit 0 means disabled and bit 1 means enabled.
func parseFCPPIN1Disabled(fcp []byte) (disabled bool, known bool) {
	if len(fcp) < 2 {
		return false, false
	}
	body := fcp
	if fcp[0] == 0x62 {
		inner := tlvValues(fcp, 0x62)
		if len(inner) == 0 {
			return false, false
		}
		body = inner[0]
	}
	c6Vals := tlvValues(body, 0xC6)
	if len(c6Vals) == 0 {
		return false, false
	}
	c6 := c6Vals[0]
	var ps []byte
	keyIdx := 0
	for i := 0; i+2 <= len(c6); {
		tag := c6[i]
		if tag == 0x00 || tag == 0xFF {
			break
		}
		i++
		length := int(c6[i])
		i++
		if length&0x80 != 0 {
			cnt := length & 0x7F
			if cnt < 1 || cnt > 2 || i+cnt > len(c6) {
				break
			}
			length = 0
			for k := 0; k < cnt; k++ {
				length = (length << 8) | int(c6[i])
				i++
			}
		}
		if i+length > len(c6) {
			break
		}
		val := c6[i : i+length]
		i += length
		switch tag {
		case 0x90:
			ps = val
		case 0x83:
			if len(val) == 1 && val[0] == 0x01 {
				if len(ps) == 0 {
					return false, false
				}
				psByte := keyIdx / 8
				if psByte >= len(ps) {
					return false, false
				}
				psBit := byte(0x80 >> (keyIdx % 8))
				return (ps[psByte] & psBit) == 0, true
			}
			keyIdx++
		}
	}
	return false, false
}

func findAIDsInDir(card Card) (usimAID, isimAID string) {
	_, _, _, _ = TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00, 0x00})
	fcp, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x2F, 0x00, 0x00})
	if err != nil || sw1 != 0x90 {
		return "", ""
	}
	recLen, _ := parseFCPRecord(fcp)
	le := byte(0)
	if recLen > 0 && recLen <= 255 {
		le = byte(recLen)
	}
	for rec := byte(1); rec <= 15; rec++ {
		data, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xB2, rec, 0x04, le})
		if err != nil || sw1 != 0x90 {
			break
		}
		allFF := len(data) > 0
		for _, b := range data {
			if b != 0xFF {
				allFF = false
				break
			}
		}
		if allFF {
			continue
		}
		for _, tpl := range tlvValues(data, 0x61) {
			for _, aid := range tlvValues(tpl, 0x4F) {
				h := strings.ToUpper(hex.EncodeToString(aid))
				if usimAID == "" && strings.HasPrefix(h, USIMAIDPrefix) {
					usimAID = h
				} else if isimAID == "" && strings.HasPrefix(h, ISIMAIDPrefix) {
					isimAID = h
				}
			}
		}
		if usimAID != "" && isimAID != "" {
			break
		}
	}
	return usimAID, isimAID
}

func readTransparentEF(card Card, fid uint16) []byte {
	fcp, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, byte(fid >> 8), byte(fid), 0x00})
	if err != nil || sw1 != 0x90 {
		return nil
	}
	size := parseFCPSize(fcp)
	le := byte(0)
	if size > 0 && size <= 255 {
		le = byte(size)
	}
	data, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xB0, 0x00, 0x00, le})
	if err != nil || sw1 != 0x90 {
		return nil
	}
	return data
}

func readRecordEF(card Card, fid uint16, rec byte) []byte {
	fcp, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, byte(fid >> 8), byte(fid), 0x00})
	if err != nil || sw1 != 0x90 {
		return nil
	}
	recLen, recCnt := parseFCPRecord(fcp)
	if recCnt > 0 && int(rec) > recCnt {
		return nil
	}
	le := byte(0)
	if recLen > 0 && recLen <= 255 {
		le = byte(recLen)
	}
	data, sw1, _, err := TransmitNormalized(card, []byte{0x00, 0xB2, rec, 0x04, le})
	if err != nil || sw1 != 0x90 {
		return nil
	}
	return data
}

func parseFCPSize(fcp []byte) int {
	body := fcp
	if len(fcp) >= 2 && fcp[0] == 0x62 {
		if inner := tlvValues(fcp, 0x62); len(inner) > 0 {
			body = inner[0]
		}
	}
	for _, tag := range []byte{0x80, 0x81} {
		if vals := tlvValues(body, tag); len(vals) > 0 && len(vals[0]) > 0 {
			v := vals[0]
			if len(v) > 2 {
				v = v[len(v)-2:]
			}
			n := 0
			for _, b := range v {
				n = (n << 8) | int(b)
			}
			return n
		}
	}
	return 0
}

func parseFCPRecord(fcp []byte) (recLen, recCnt int) {
	body := fcp
	if len(fcp) >= 2 && fcp[0] == 0x62 {
		if inner := tlvValues(fcp, 0x62); len(inner) > 0 {
			body = inner[0]
		}
	}
	if vals := tlvValues(body, 0x82); len(vals) > 0 && len(vals[0]) >= 4 {
		v := vals[0]
		recLen = (int(v[2]) << 8) | int(v[3])
		if len(v) >= 5 {
			recCnt = int(v[4])
		}
	}
	if recLen == 0 && len(fcp) >= 8 {
		recLen = int(fcp[7])
	}
	return recLen, recCnt
}

func tlvValues(data []byte, wanted byte) [][]byte {
	var out [][]byte
	for i := 0; i+2 <= len(data); {
		tag := data[i]
		if tag == 0x00 || tag == 0xFF {
			break
		}
		i++
		length := int(data[i])
		i++
		if length&0x80 != 0 {
			cnt := length & 0x7F
			if cnt < 1 || cnt > 2 || i+cnt > len(data) {
				break
			}
			length = 0
			for k := 0; k < cnt; k++ {
				length = (length << 8) | int(data[i])
				i++
			}
		}
		if i+length > len(data) {
			break
		}
		val := data[i : i+length]
		i += length
		if tag == wanted {
			out = append(out, val)
		}
	}
	return out
}

func firstTextTLV(data []byte) string {
	vals := tlvValues(data, 0x80)
	if len(vals) == 0 {
		return ""
	}
	return strings.TrimSpace(string(trimPad(vals[0])))
}

func trimPad(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == 0xFF || b[len(b)-1] == 0x00) {
		b = b[:len(b)-1]
	}
	return b
}

func bcdDigits(data []byte) string {
	var sb strings.Builder
	for _, b := range data {
		for _, d := range []byte{b & 0x0F, b >> 4} {
			if d == 0x0F {
				continue
			}
			if d <= 9 {
				sb.WriteByte('0' + d)
			} else {
				sb.WriteByte('a' + d - 10)
			}
		}
	}
	return sb.String()
}

func decodeIMSI(ef []byte) string {
	if len(ef) < 2 || ef[0] < 1 || int(ef[0])+1 > len(ef) {
		return ""
	}
	raw := bcdDigits(ef[1 : 1+int(ef[0])])
	if len(raw) < 6 {
		return ""
	}
	imsi := raw[1:]
	for _, c := range imsi {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return imsi
}

func decodeAddress(data []byte) string {
	if len(data) < 3 {
		return ""
	}
	sz := int(data[0])
	if sz < 2 || sz > 11 || sz >= len(data) {
		return ""
	}
	digits := bcdDigits(data[2 : sz+1])
	if digits == "" || strings.ContainsAny(digits, "abcdef") {
		return ""
	}
	if data[1]&0x70 == 0x10 {
		return "+" + digits
	}
	return digits
}
