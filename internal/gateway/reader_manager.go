package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
	"go.yaml.in/yaml/v3"
)

var (
	ErrTargetConflict     = errors.New("gateway: target identity or slot version conflict")
	ErrPreconditionFailed = errors.New("gateway: slot version precondition failed")
	ErrCallInProgress     = errors.New("gateway: call in progress on reader slot")
	ErrSlotBusyESIM       = errors.New("gateway: eSIM operation in progress on reader slot")
	ErrSlotBusy           = errors.New("gateway: reader slot is busy")
	ErrTeardownPending    = errors.New("gateway: hardware teardown still pending on reader slot")
	ErrCardNeedsReview    = errors.New("gateway: card has unresolved migration conflicts")
	ErrDuplicateICCID     = errors.New("gateway: ICCID already active on another reader slot")
	ErrReaderNotFound     = errors.New("gateway: reader slot not found")
	ErrNoActiveCard       = errors.New("gateway: no active SIM card in reader slot")
	ErrSessionEnded       = errors.New("gateway: call session has already ended")
)

type ReaderState string

const (
	StateDisconnected           ReaderState = "disconnected"
	StateEmpty                  ReaderState = "empty"
	StateProbing                ReaderState = "probing"
	StateEUICCNoProfile         ReaderState = "euicc_no_profile"
	StateCardIdentityUnknown    ReaderState = "card_identity_unknown"
	StateStandby                ReaderState = "standby"
	StateStarting               ReaderState = "starting"
	StateRegistering            ReaderState = "registering"
	StateReady                  ReaderState = "ready"
	StateESIMBusy               ReaderState = "esim_busy"
	StateWaitingProxy           ReaderState = "waiting_proxy"
	StateNeedsReview            ReaderState = "needs_review"
	StateDuplicateICCIDConflict ReaderState = "duplicate_iccid_conflict"
	StateTeardownPending        ReaderState = "teardown_pending"
	StateError                  ReaderState = "error"
)

type SlotLeaseKind string

const (
	LeaseNone     SlotLeaseKind = "none"
	LeaseCall     SlotLeaseKind = "call"
	LeaseESIM     SlotLeaseKind = "esim"
	LeaseReconfig SlotLeaseKind = "reconfig"
)

type teardownDoneWaiter interface {
	TeardownDone() <-chan struct{}
}

func isActiveReaderCallState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "outgoing", "early", "ringing", "incoming", "connecting", "active", "cancelling":
		return true
	default:
		return false
	}
}

func copyRawReader(r pcsc.RawReader) *pcsc.RawReader {
	cp := r
	if len(r.ATR) > 0 {
		cp.ATR = append([]byte(nil), r.ATR...)
	}
	return &cp
}

// Remember only evidence from the same continuously occupied slot.
// Do not inject these values into the live hardware selector.
func keepObservation(old *pcsc.RawReader, cur pcsc.RawReader) *pcsc.RawReader {
	cp := copyRawReader(cur)
	if old == nil || !old.CardPresent || !cur.CardPresent || rawSwapDetected(*old, cur) {
		return cp
	}
	if strings.TrimSpace(cp.SerialNo) == "" {
		cp.SerialNo = old.SerialNo
	}
	if len(cp.ATR) == 0 {
		cp.ATR = append([]byte(nil), old.ATR...)
	}
	if cp.EventCounterUnsupported && !old.EventCounterUnsupported {
		cp.EventCounterUnsupported = false
		cp.EventCounter = old.EventCounter
	}
	return cp
}

func rawSwapDetected(prev, cur pcsc.RawReader) bool {
	return pcsc.CardSwapDetected(prev, cur)
}

type VoWiFiEngine interface {
	sipbridge.PCMStream
	Start(configJSON string) error
	Stop() error
	Command(cmdJSON string) (string, error)
}

type EngineFactory func(host mobilecore.Host) VoWiFiEngine

type CardProxyResolver interface {
	ResolveForCard(card store.SimCard) (addr, proxyName, resolvedMode, reason string, err error)
}

type ESIMExecutor interface {
	VerifiedOverview(ctx context.Context, sel pcsc.Selector, isdrAID string) (esim.Overview, error)
	VerifiedDownload(ctx context.Context, vt esim.VerifiedTarget, req esim.DownloadRequest) (esim.ActionResult, error)
	VerifiedEnableProfile(ctx context.Context, vt esim.VerifiedTarget, id string, refresh bool) (esim.ActionResult, error)
	VerifiedDisableProfile(ctx context.Context, vt esim.VerifiedTarget, id string, refresh bool) (esim.ActionResult, error)
	VerifiedDeleteProfile(ctx context.Context, vt esim.VerifiedTarget, id, proxyID string, autoProcessNotification bool) (esim.ActionResult, error)
	VerifiedSetNickname(ctx context.Context, vt esim.VerifiedTarget, id, nickname string) (esim.ActionResult, error)
	VerifiedProcessNotifications(ctx context.Context, vt esim.VerifiedTarget, seq *uint64, all, remove bool, proxyID string) (esim.ActionResult, error)
	VerifiedRemoveNotifications(ctx context.Context, vt esim.VerifiedTarget, seq *uint64, all bool) (esim.ActionResult, error)
}

type IncomingSessionNotifier interface {
	NotifyIncomingSession(ctx context.Context, accountKeys []string, sessionID, callID, caller string, done <-chan struct{}) (matchedAccountKey string, sent bool, err error)
}

type ReaderManagerOptions struct {
	TeardownTimeout time.Duration
	ProbeTimeout    time.Duration
	EngineFactory   EngineFactory
	ESIM            ESIMExecutor
	Proxies         CardProxyResolver
	Notifier        IncomingSessionNotifier
	Logger          *slog.Logger
	Now             func() time.Time
}

type ReaderTargetGuard struct {
	ExpectedSlotVersion   string
	ExpectedICCID         string
	ExpectedEID           string
	ExpectedProfileID     string
	ExpectedPolicyVersion *int64
	UseIfMatch            bool
}

type EffectiveConfig struct {
	IMEI            string `json:"imei"`
	IMEISource      string `json:"imei_source"`
	UserAgent       string `json:"user_agent"`
	UserAgentSource string `json:"user_agent_source"`
	APN             string `json:"apn"`
	APNSource       string `json:"apn_source"`
}

type StopResult struct {
	SlotVersion   string `json:"slot_version"`
	TargetICCID   string `json:"target_iccid,omitempty"`
	Stopped       bool   `json:"stopped"`
	Persisted     bool   `json:"persisted"`
	PolicyVersion int64  `json:"policy_version,omitempty"`
}

type ReaderSnapshot struct {
	ReaderID          string        `json:"reader_id"`
	ReaderKey         string        `json:"reader_key"`
	USBPath           string        `json:"usb_path"`
	SerialNo          string        `json:"serial_no,omitempty"`
	SlotNo            int           `json:"slot_no"`
	ReaderName        string        `json:"reader_name"`
	DisplayName       string        `json:"display_name"`
	IdentityAmbiguous bool          `json:"identity_ambiguous,omitempty"`
	SlotVersion       string        `json:"slot_version"`
	OpGen             uint64        `json:"op_gen"`
	State             ReaderState   `json:"state"`
	Lease             SlotLeaseKind `json:"lease"`
	CardPresent       bool          `json:"card_present"`
	ICCID             string        `json:"iccid,omitempty"`
	EID               string        `json:"eid,omitempty"`
	PolicyVersion     int64         `json:"policy_version,omitempty"`
	AutoStart         bool          `json:"auto_start"`
	NeedsReview       bool          `json:"needs_review,omitempty"`
	PendingReconnect  bool          `json:"pending_reconnect,omitempty"`
	WaitingReason     string        `json:"waiting_reason,omitempty"`
	ProxyResolved     string        `json:"proxy_resolved,omitempty"`
	ProxyName         string        `json:"proxy_name,omitempty"`
	LastError         string        `json:"last_error,omitempty"`
	Registered        bool          `json:"registered"`
	MessagingReady    bool          `json:"messaging_ready"`
	CallReady         bool          `json:"call_ready"`
	Carrier           string        `json:"carrier,omitempty"`
	EPDG              string        `json:"epdg,omitempty"`
	MSISDN            string        `json:"msisdn,omitempty"`
	MCC               string        `json:"mcc,omitempty"`
	MNC               string        `json:"mnc,omitempty"`
	Call              CallStatus    `json:"call"`
	ActiveSessionID   string        `json:"active_session_id,omitempty"`
	UpdatedAt         time.Time     `json:"updated_at"`
}

// CallSessionHandle freezes the target runtime and card identity when a call is
// established so late SIP BYE/CANCEL/DTMF/callbacks never affect a newer call.
type CallSessionHandle struct {
	SessionID   string
	ExtensionID string
	ReaderID    string
	RuntimeGen  int64
	OpGen       uint64
	ICCID       string
	SIPCallID   string
	IMSCallID   string
	Direction   string
	Peer        string
	Runtime     *readerRuntime
}

type ReaderEvent struct {
	Type        string `json:"type"`
	ReaderID    string `json:"reader_id,omitempty"`
	CardICCID   string `json:"card_iccid,omitempty"`
	SlotVersion string `json:"slot_version,omitempty"`
	Payload     any    `json:"payload,omitempty"`
}

type ReaderManager struct {
	store           *store.V2Store
	pcsc            *pcsc.Service
	proxies         CardProxyResolver
	esim            ESIMExecutor
	engineFactory   EngineFactory
	logger          *slog.Logger
	now             func() time.Time
	bootNonce       string
	teardownTimeout time.Duration
	probeTimeout    time.Duration

	obsMu           sync.Mutex      // serializes observation persistence and slot transitions: obsMu -> mu -> stateMu -> rt.mu
	addedSample     *pcsc.RawReader // obsMu: pending second event of an ordered PC/SC pair
	obsEpoch        uint64          // protected by obsMu; strictly monotonic epoch for full scans and watch commits
	mu              sync.RWMutex
	notifier        IncomingSessionNotifier
	slots           map[string]*readerSlot // readerID -> slot
	slotByKey       map[string]string      // readerKey -> readerID
	activeCardOwner map[string]string      // iccid -> readerID
	sessions        map[string]*CallSessionHandle
	subs            map[chan ReaderEvent]struct{}
	genSeq          atomic.Int64
	proxyRevision   atomic.Uint64 // independent of the card policy version
	closed          bool
	stopSweep       chan struct{}
	closeCh         chan struct{}
	closeOnce       sync.Once
	bgWG            sync.WaitGroup
	failedObsHook   func(r pcsc.RawReader, ev pcsc.WatchEventType)

	// Serializes offline deletion with probe persistence through ownership
	// publication. Acquire before mu/stateMu. Hardware calls, engine stops,
	// and event callbacks stay outside.
	cardPresenceMu sync.RWMutex

	// Independent lock for outgoing SMS client_msg_id deduplication; never
	// held across obsMu/mu/stateMu/rt.mu or I/O calls.
	smsMu       sync.Mutex
	smsInflight map[string]*smsInflightCall
	smsRecent   map[string]smsCachedOutcome
	smsOrder    []string
}

type readerSlot struct {
	overviewCommitMu sync.Mutex
	mgr              *ReaderManager
	id               string
	stateMu          sync.Mutex
	reader           store.Reader
	selector         pcsc.Selector
	present          bool
	lastObs          *pcsc.RawReader
	lastSample       *pcsc.RawReader // immutable raw sample without evidence backfill
	syncSwap         *snapshotSwap
	syncRemove       *snapshotSwap // prior/cur endpoints of an unacknowledged full-scan card removal
	obsSeq           uint64
	lastEpoch        uint64 // highest obsEpoch committed to this slot; protected by obsMu -> stateMu

	opGen                 uint64
	opCancel              context.CancelFunc
	hwDone                chan struct{}
	deferredProbe         bool
	retryProbeGen         uint64 // consume only from a later full snapshot
	verifySentGen         uint64
	releaseOnIdle         bool // confirmed absence during a hardware operation
	manualHoldICCID       string
	lease                 SlotLeaseKind
	leaseOpGen            uint64
	leaseSessionID        string
	state                 ReaderState
	verifiedICCID         string
	verifiedPolicyVersion int64
	verifiedEID           string
	proxyAddr             string
	proxyResolved         string
	proxyName             string
	waitingReason         string
	lastError             string
	pendingReconnect      bool
	runtime               *readerRuntime
	updatedAt             time.Time
}

type readerRuntime struct {
	mgr            *ReaderManager
	slot           *readerSlot
	readerID       string
	cardICCID      string
	reader         store.Reader
	card           store.SimCard
	selector       pcsc.Selector
	generation     int64
	opGen          uint64
	proxyAddr      string
	engine         VoWiFiEngine
	stopOnce       sync.Once
	releaseForStop func() // set once at detach, consumed by its Stop caller
	stopErr        error

	mu                 sync.RWMutex
	stopped            bool
	registered         bool
	messagingReady     bool
	callReady          bool
	carrier            string
	epdg               string
	msisdn             string
	mcc                string
	mnc                string
	lastError          string
	call               CallStatus
	lastCallID         string
	lastCallState      string
	lastCallDir        string
	lastCallPeer       string
	lastCallCodec      string
	lastCallEarlyMedia bool
	callSub            *callEventSub
	activeSessionID    string
	activeCallID       string
	endedCallIDs       map[string]struct{}
	incomingDone       chan struct{}
	incomingCallID     string
	incomingSessionID  string
	dialPending        bool
}

func newBootNonce() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func NewReaderManager(st *store.V2Store, pcscSvc *pcsc.Service, opts ReaderManagerOptions) *ReaderManager {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	factory := opts.EngineFactory
	if factory == nil {
		factory = func(host mobilecore.Host) VoWiFiEngine {
			return mobilecore.NewEngine(host)
		}
	}
	td := opts.TeardownTimeout
	if td <= 0 {
		td = 15 * time.Second
	}
	pt := opts.ProbeTimeout
	if pt <= 0 {
		pt = 8 * time.Second
	}
	m := &ReaderManager{
		store:           st,
		pcsc:            pcscSvc,
		proxies:         opts.Proxies,
		esim:            opts.ESIM,
		engineFactory:   factory,
		logger:          logger,
		now:             nowFn,
		bootNonce:       newBootNonce(),
		teardownTimeout: td,
		probeTimeout:    pt,
		notifier:        opts.Notifier,
		slots:           make(map[string]*readerSlot),
		slotByKey:       make(map[string]string),
		activeCardOwner: make(map[string]string),
		sessions:        make(map[string]*CallSessionHandle),
		subs:            make(map[chan ReaderEvent]struct{}),
		stopSweep:       make(chan struct{}),
		closeCh:         make(chan struct{}),
		smsInflight:     make(map[string]*smsInflightCall),
		smsRecent:       make(map[string]smsCachedOutcome),
	}
	if st != nil {
		m.bgWG.Add(1)
		go m.sweepLoop()
	}
	return m
}

func (m *ReaderManager) BootNonce() string {
	return m.bootNonce
}

func (m *ReaderManager) SetIncomingSessionNotifier(n IncomingSessionNotifier) {
	m.mu.Lock()
	m.notifier = n
	m.mu.Unlock()
}

func (m *ReaderManager) Subscribe() (<-chan ReaderEvent, func()) {
	ch := make(chan ReaderEvent, 32)
	m.mu.Lock()
	m.subs[ch] = struct{}{}
	m.mu.Unlock()
	return ch, func() {
		m.mu.Lock()
		if _, ok := m.subs[ch]; ok {
			delete(m.subs, ch)
			close(ch)
		}
		m.mu.Unlock()
	}
}

func (m *ReaderManager) publish(ev ReaderEvent) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for ch := range m.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (m *ReaderManager) sweepLoop() {
	defer m.bgWG.Done()
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopSweep:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			msgs, err := m.store.SweepAllSMSParts(ctx, m.now(), concatSMSTimeout)
			cancel()
			if err != nil {
				continue
			}
			for _, msg := range msgs {
				m.publish(ReaderEvent{Type: "sms", CardICCID: msg.LineID, Payload: msg})
			}
		}
	}
}

func (s *readerSlot) slotVersionLocked() string {
	return fmt.Sprintf("%s:%d", s.mgr.bootNonce, s.opGen)
}

func (s *readerSlot) checkGuardLocked(guard ReaderTargetGuard) error {
	if expVer := strings.TrimSpace(guard.ExpectedSlotVersion); expVer != "" && expVer != s.slotVersionLocked() {
		if guard.UseIfMatch {
			return fmt.Errorf("%w: expected %s current %s", ErrPreconditionFailed, expVer, s.slotVersionLocked())
		}
		return fmt.Errorf("%w: expected slot_version %s current %s", ErrTargetConflict, expVer, s.slotVersionLocked())
	}
	if expICCID := strings.TrimSpace(guard.ExpectedICCID); expICCID != "" && !strings.EqualFold(expICCID, strings.TrimSpace(s.verifiedICCID)) {
		return fmt.Errorf("%w: expected iccid %s current %s", ErrTargetConflict, expICCID, s.verifiedICCID)
	}
	if expEID := strings.TrimSpace(guard.ExpectedEID); expEID != "" && !strings.EqualFold(expEID, strings.TrimSpace(s.verifiedEID)) {
		return fmt.Errorf("%w: expected eid %s current %s", ErrTargetConflict, expEID, s.verifiedEID)
	}
	return nil
}

func (s *readerSlot) isHWBusyLocked() bool {
	return s.hwDone != nil
}

// Caller holds stateMu and has checked hwDone == nil.
func (s *readerSlot) reserveHWLocked() func() {
	ch := make(chan struct{})
	s.hwDone = ch

	var once sync.Once
	return func() {
		once.Do(func() {
			var shouldReprobe bool
			var probeOpGen uint64
			var wasPending bool
			var releaseRemoved bool
			s.stateMu.Lock()
			if s.hwDone == ch {
				s.hwDone = nil
			}
			if s.state == StateTeardownPending {
				wasPending = true
				if s.present {
					s.state = StateStandby
				} else {
					s.state = StateEmpty
				}
				s.updatedAt = s.mgr.now()
			}
			releaseRemoved = s.releaseOnIdle
			s.releaseOnIdle = false
			if s.deferredProbe && s.present && s.lease == LeaseNone {
				s.deferredProbe = false
				shouldReprobe = true
				probeOpGen = s.opGen
			}
			s.stateMu.Unlock()
			close(ch)
			if releaseRemoved || wasPending || shouldReprobe {
				s.mgr.spawnBG(func() {
					if releaseRemoved {
						s.mgr.releaseRemovedSlot(s)
					}
					if wasPending {
						s.mgr.publishSnapshot(s)
					}
					if shouldReprobe {
						_ = s.mgr.probeSlot(context.Background(), s.id, probeOpGen)
					}
				})
			}
		})
	}
}

// A detached engine is still a hardware user until Stop completes.
// Reserve an idle barrier before dropping stateMu, even when cancellation,
// CDR persistence or policy updates come before the actual Stop call.
// An in-flight Start already owns the barrier and has its own rollback.
func (s *readerSlot) detachRuntimeLocked() *readerRuntime {
	rt := s.runtime
	s.runtime = nil
	if rt != nil && s.hwDone == nil {
		rt.releaseForStop = s.reserveHWLocked()
	}
	return rt
}

func (s *readerSlot) acquireHWBarrier(ctx context.Context, timeout time.Duration) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = s.mgr.teardownTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		s.stateMu.Lock()
		waitCh := s.hwDone
		if waitCh == nil {
			release := s.reserveHWLocked()
			s.stateMu.Unlock()
			return release, nil
		}
		s.stateMu.Unlock()

		rem := time.Until(deadline)
		if rem <= 0 {
			s.markTeardownPending()
			return nil, ErrTeardownPending
		}
		timer := time.NewTimer(rem)
		select {
		case <-waitCh:
			timer.Stop()
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
			s.markTeardownPending()
			return nil, ErrTeardownPending
		}
	}
}

func (s *readerSlot) markTeardownPending() {
	s.stateMu.Lock()
	if s.hwDone != nil {
		s.state = StateTeardownPending
		s.lastError = ErrTeardownPending.Error()
		s.updatedAt = s.mgr.now()
	}
	s.stateMu.Unlock()
	s.mgr.publishSnapshot(s)
}

func (s *readerSlot) waitHWIdle(ctx context.Context, timeout time.Duration) error {
	release, err := s.acquireHWBarrier(ctx, timeout)
	if err != nil {
		return err
	}
	release()
	return nil
}

func (s *readerSlot) snapshotLocked() ReaderSnapshot {
	snap := ReaderSnapshot{
		ReaderID:          s.id,
		ReaderKey:         s.reader.ReaderKey,
		USBPath:           s.reader.USBPath,
		SerialNo:          s.reader.SerialNo,
		SlotNo:            s.reader.SlotNo,
		ReaderName:        s.reader.ReaderName,
		DisplayName:       s.reader.DisplayName,
		IdentityAmbiguous: s.reader.IdentityAmbiguous,
		SlotVersion:       s.slotVersionLocked(),
		OpGen:             s.opGen,
		State:             s.state,
		Lease:             s.lease,
		CardPresent:       s.present,
		ICCID:             s.verifiedICCID,
		EID:               s.verifiedEID,
		PolicyVersion:     s.verifiedPolicyVersion,
		NeedsReview:       s.state == StateNeedsReview,
		PendingReconnect:  s.pendingReconnect,
		WaitingReason:     s.waitingReason,
		ProxyResolved:     s.proxyResolved,
		ProxyName:         s.proxyName,
		LastError:         s.lastError,
		UpdatedAt:         s.updatedAt,
	}
	if s.runtime != nil {
		rt := s.runtime
		rt.mu.RLock()
		snap.Registered = rt.registered
		snap.MessagingReady = rt.messagingReady
		snap.CallReady = rt.callReady
		snap.Carrier = rt.carrier
		snap.EPDG = rt.epdg
		snap.MSISDN = rt.msisdn
		snap.MCC = rt.mcc
		snap.MNC = rt.mnc
		if rt.lastError != "" {
			snap.LastError = rt.lastError
		}
		snap.Call = rt.call
		snap.ActiveSessionID = rt.activeSessionID
		rt.mu.RUnlock()
	}
	if snap.ActiveSessionID == "" && s.lease == LeaseCall {
		snap.ActiveSessionID = s.leaseSessionID
	}
	return snap
}

func (s *readerSlot) snapshot() ReaderSnapshot {
	s.stateMu.Lock()
	snap := s.snapshotLocked()
	s.stateMu.Unlock()
	if snap.ICCID != "" && s.mgr.store != nil {
		if card, err := s.mgr.store.GetSimCard(snap.ICCID); err == nil {
			snap.AutoStart = card.AutoStart
			snap.NeedsReview = card.NeedsReview
			snap.PolicyVersion = card.PolicyVersion
			if snap.MCC == "" {
				snap.MCC = card.MCC
			}
			if snap.MNC == "" {
				snap.MNC = card.MNC
			}
			if snap.MSISDN == "" {
				snap.MSISDN = card.MSISDN
			}
		}
	}
	return snap
}

func (m *ReaderManager) isClosed() bool {
	m.mu.RLock()
	c := m.closed
	m.mu.RUnlock()
	return c
}

func (m *ReaderManager) spawnBG(fn func()) bool {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return false
	}
	m.bgWG.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.bgWG.Done()
		fn()
	}()
	return true
}

func (rt *readerRuntime) stopEngineOnce() error {
	rt.stopOnce.Do(func() {
		rt.stopErr = rt.engine.Stop()
	})
	return rt.stopErr
}

func (m *ReaderManager) publishSnapshot(s *readerSlot) {
	if s == nil {
		return
	}
	snap := s.snapshot()
	m.publish(ReaderEvent{
		Type:        "reader_status",
		ReaderID:    snap.ReaderID,
		CardICCID:   snap.ICCID,
		SlotVersion: snap.SlotVersion,
		Payload:     snap,
	})
}

func (m *ReaderManager) getSlot(readerID string) (*readerSlot, error) {
	m.mu.RLock()
	s, ok := m.slots[strings.TrimSpace(readerID)]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrReaderNotFound
	}
	return s, nil
}

func (m *ReaderManager) Snapshots() []ReaderSnapshot {
	m.mu.RLock()
	slots := make([]*readerSlot, 0, len(m.slots))
	for _, s := range m.slots {
		slots = append(slots, s)
	}
	m.mu.RUnlock()
	out := make([]ReaderSnapshot, 0, len(slots))
	for _, s := range slots {
		out = append(out, s.snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ReaderKey < out[j].ReaderKey })
	return out
}

func (m *ReaderManager) Snapshot(readerID string) (ReaderSnapshot, error) {
	s, err := m.getSlot(readerID)
	if err != nil {
		return ReaderSnapshot{}, err
	}
	return s.snapshot(), nil
}

// ResolveActiveSlotForCard returns the currently verified, ready, non-ambiguous
// slot hosting iccid and freezes its current slot_version for a single operation.
func (m *ReaderManager) ResolveActiveSlotForCard(iccid string) (readerID, slotVersion string, ok bool) {
	target := strings.TrimSpace(iccid)
	if target == "" || strings.HasPrefix(target, "unassigned:") {
		return "", "", false
	}
	m.mu.RLock()
	ownerID := m.activeCardOwner[target]
	s := m.slots[ownerID]
	m.mu.RUnlock()
	if s == nil {
		return "", "", false
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if !s.present || s.reader.IdentityAmbiguous || s.state != StateReady || s.runtime == nil {
		return "", "", false
	}
	if !strings.EqualFold(strings.TrimSpace(s.verifiedICCID), target) {
		return "", "", false
	}
	return s.id, s.slotVersionLocked(), true
}

func selectorForRaw(r pcsc.RawReader) pcsc.Selector {
	sel := pcsc.Selector{
		USBPath:  strings.TrimSpace(r.USBPath),
		SerialNo: strings.TrimSpace(r.SerialNo),
		Name:     strings.TrimSpace(r.Name),
	}
	if sel.USBPath != "" || sel.SerialNo != "" {
		slot := r.SlotNo
		sel.SlotNo = &slot
	}
	return sel
}

func (m *ReaderManager) claimCardOwnership(readerID, iccid string) bool {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	if owner, exists := m.activeCardOwner[iccid]; exists && owner != readerID {
		return false
	}
	m.activeCardOwner[iccid] = readerID
	return true
}

// Removal is conclusive even when a rescan already cleared verifiedICCID.
// Keep ownership until the current hardware user is gone. A reinserted
// slot reconciles against the fresh ICCID instead of a stale cleanup.
func (m *ReaderManager) releaseRemovedSlot(s *readerSlot) {
	var released []string
	m.mu.Lock()
	s.stateMu.Lock()
	if !m.closed && !s.present {
		if s.hwDone != nil {
			s.releaseOnIdle = true
		} else {
			for id, owner := range m.activeCardOwner {
				if owner == s.id {
					delete(m.activeCardOwner, id)
					released = append(released, id)
				}
			}
		}
	}
	s.stateMu.Unlock()
	m.mu.Unlock()
	m.notifyConflictedCardWaiters(released)
}

// A pending Stop or a change counter invalidates the runtime, but neither
// establishes that a different ICCID now occupies this slot.
func (m *ReaderManager) reprobeAfterStop(s *readerSlot, gen uint64) {
	s.stateMu.Lock()
	if !s.present || s.lease != LeaseNone || (gen != 0 && s.opGen != gen) {
		s.stateMu.Unlock()
		return
	}
	if s.hwDone != nil {
		s.deferredProbe = true
		s.stateMu.Unlock()
		return
	}
	gen = s.opGen
	s.stateMu.Unlock()
	m.spawnBG(func() { _ = m.probeSlot(context.Background(), s.id, gen) })
}

func (m *ReaderManager) releaseAllOwnedBy(readerID string) []string {
	var released []string
	m.mu.Lock()
	for iccid, owner := range m.activeCardOwner {
		if owner == readerID {
			delete(m.activeCardOwner, iccid)
			released = append(released, iccid)
		}
	}
	m.mu.Unlock()
	return released
}

// A rescan does not release the incumbent. Wake duplicate slots only
// after this generation has confirmed a different identity or removal.
func (m *ReaderManager) reconcileProbeOwnership(s *readerSlot, gen uint64, current string) {
	var released []string
	m.mu.Lock()
	s.stateMu.Lock()
	if !m.closed && s.opGen == gen {
		for iccid, owner := range m.activeCardOwner {
			if owner == s.id && iccid != current {
				delete(m.activeCardOwner, iccid)
				released = append(released, iccid)
			}
		}
	}
	s.stateMu.Unlock()
	m.mu.Unlock()
	m.notifyConflictedCardWaiters(released)
}

func (m *ReaderManager) notifyConflictedCardWaiters(releasedICCIDs []string) {
	if len(releasedICCIDs) == 0 {
		return
	}
	wanted := make(map[string]bool, len(releasedICCIDs))
	for _, id := range releasedICCIDs {
		wanted[id] = true
	}
	m.mu.RLock()
	var waiters []queuedProbe
	for _, s := range m.slots {
		s.stateMu.Lock()
		if s.state == StateDuplicateICCIDConflict && wanted[s.verifiedICCID] && s.present {
			waiters = append(waiters, queuedProbe{id: s.id, gen: s.opGen})
		}
		s.stateMu.Unlock()
	}
	m.mu.RUnlock()
	for _, w := range waiters {
		_ = m.probeSlotChecked(context.Background(), w.id, w.gen, true)
	}
}

func (m *ReaderManager) upsertSlotForRaw(raw pcsc.RawReader) (*readerSlot, bool, error) {
	if raw.IdentityAmbiguous && raw.SharedSlotSerial {
		if err := m.store.MarkSerialConflict(raw.SerialNo, raw.SlotNo); err != nil {
			return nil, false, err
		}
	}
	if raw.IdentityAmbiguous || strings.TrimSpace(raw.ReaderKey) == "" {
		return nil, false, pcsc.ErrAmbiguousReader
	}
	now := m.now()
	if m.isClosed() {
		return nil, false, context.Canceled
	}
	dbReader, err := m.store.UpsertReaderObservation(store.Reader{
		ReaderKey:         raw.ReaderKey,
		USBPath:           strings.TrimSpace(raw.USBPath),
		SerialNo:          strings.TrimSpace(raw.SerialNo),
		SlotNo:            raw.SlotNo,
		ReaderName:        strings.TrimSpace(raw.Name),
		IdentityAmbiguous: raw.IdentityAmbiguous,
		LastSeenAt:        &now,
	}, raw.SharedSlotSerial)
	if errors.Is(err, store.ErrAmbiguousReader) {
		return nil, false, pcsc.ErrAmbiguousReader
	}
	if err != nil {
		return nil, false, err
	}
	if _, err := m.store.EnsureReaderDefaultSIPExtension(dbReader.ID); err != nil {
		m.logger.Warn("ensure default reader SIP extension failed", "reader_id", dbReader.ID, "error", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// Close snapshots the slot map under this same lock.
	if m.closed {
		return nil, false, context.Canceled
	}
	if existing, ok := m.slots[dbReader.ID]; ok {
		existing.stateMu.Lock()
		oldKey := existing.reader.ReaderKey
		existing.reader = dbReader
		existing.selector = selectorForRaw(raw)
		existing.updatedAt = now
		existing.stateMu.Unlock()
		if oldKey != "" && oldKey != dbReader.ReaderKey {
			delete(m.slotByKey, oldKey)
		}
		m.slotByKey[dbReader.ReaderKey] = dbReader.ID
		return existing, false, nil
	}
	s := &readerSlot{
		mgr:       m,
		id:        dbReader.ID,
		reader:    dbReader,
		selector:  selectorForRaw(raw),
		present:   raw.CardPresent,
		lease:     LeaseNone,
		state:     StateEmpty,
		updatedAt: now,
	}
	if raw.CardPresent {
		s.state = StateProbing
	}
	m.slots[dbReader.ID] = s
	m.slotByKey[dbReader.ReaderKey] = dbReader.ID
	return s, true, nil
}

func (m *ReaderManager) peekSlotForObservation(r pcsc.RawReader) (string, uint64, uint64) {
	if r.ReaderKey == "" || r.IdentityAmbiguous {
		return "", 0, 0
	}
	m.mu.RLock()
	s := m.slots[m.slotByKey[r.ReaderKey]]
	m.mu.RUnlock()
	if s == nil {
		return "", 0, 0
	}
	s.stateMu.Lock()
	var id string
	var gen, obsSeq uint64
	if s.reader.ReaderKey == r.ReaderKey {
		id = s.id
		gen = s.opGen
		obsSeq = s.obsSeq
	}
	s.stateMu.Unlock()
	return id, gen, obsSeq
}

// A failed metadata write is not an unplug. Conversely, it cannot veto
// physical invalidation. Only use a known, exact key; check key, generation,
// observation epoch/sequence, and detach inside one critical section so a
// delayed failed event cannot disturb a newer observation or generation.
func (m *ReaderManager) failedObservation(ctx context.Context, r pcsc.RawReader, event pcsc.WatchEventType, cause error, preID string, preGen, preObsSeq, scanEpoch uint64) string {
	if r.ReaderKey == "" || r.IdentityAmbiguous || errors.Is(cause, pcsc.ErrAmbiguousReader) {
		return ""
	}
	m.mu.RLock()
	hook := m.failedObsHook
	m.mu.RUnlock()
	if hook != nil {
		hook(r, event)
	}
	m.mu.RLock()
	s := m.slots[m.slotByKey[r.ReaderKey]]
	m.mu.RUnlock()
	if s == nil {
		return ""
	}

	const (
		actNone = iota
		actRemoved
		actSwapped
	)
	action := actNone
	var reason string
	var rt *readerRuntime
	var cancel context.CancelFunc
	var cdr *store.V2CallRecord

	// The failure hook and all cleanup stay outside obsMu.
	m.obsMu.Lock()
	s.stateMu.Lock()
	if (scanEpoch != 0 && s.lastEpoch >= scanEpoch) || s.reader.ReaderKey != r.ReaderKey {
		s.stateMu.Unlock()
		m.obsMu.Unlock()
		return ""
	}
	freshObs := preID != "" && s.id == preID && s.opGen == preGen && (scanEpoch != 0 || s.obsSeq == preObsSeq)
	if freshObs {
		oldPresent := s.present
		swap := event == pcsc.WatchCardSwapped || (s.lastObs != nil && rawSwapDetected(*s.lastObs, r))
		dedupInsert := event == pcsc.WatchCardInserted && s.lastObs != nil && s.lastObs.CardPresent && !swap && s.state != StateEmpty && s.state != StateDisconnected
		stampEpoch := func() {
			if scanEpoch != 0 {
				s.lastEpoch = scanEpoch
			} else {
				m.obsEpoch++
				s.lastEpoch = m.obsEpoch
			}
		}
		if !r.CardPresent || event == pcsc.WatchCardRemoved {
			if oldPresent {
				s.syncRemove = nil
				reason = "card removed"
				rt, cancel, cdr = s.invalidateAndDetachUnderLock(false, StateEmpty, reason)
				s.lastObs = copyRawReader(r)
				s.lastSample = s.lastObs
				s.obsSeq++
				stampEpoch()
				action = actRemoved
			}
		} else if oldPresent && (swap || (event == pcsc.WatchCardInserted && !dedupInsert)) {
			cur := copyRawReader(r)
			s.syncSwap = nil
			s.syncRemove = nil
			// A failed full scan still accepted this change. A retry can
			// complete before its matching watch event arrives.
			if scanEpoch != 0 && swap {
				s.syncSwap = &snapshotSwap{prev: s.lastSample, cur: cur, mergedPrev: s.lastObs}
			}
			reason = "card changed during reader persistence error"
			rt, cancel, cdr = s.invalidateAndDetachUnderLock(false, StateCardIdentityUnknown, reason)
			s.lastObs = cur
			s.lastSample = cur
			s.obsSeq++
			stampEpoch()
			s.retryProbeGen = s.opGen
			action = actSwapped
		} else if oldPresent && r.CardPresent {
			// Even a failed metadata update can supply the first reliable
			// serial, ATR or event counter for a later comparison.
			s.syncRemove = nil
			s.lastObs = keepObservation(s.lastObs, r)
			s.lastSample = copyRawReader(r)
			s.obsSeq++
			stampEpoch()
		}
	}
	slotID := s.id
	s.stateMu.Unlock()
	m.obsMu.Unlock()

	if action != actNone {
		if rt != nil {
			m.terminateRuntimeSessions(rt, reason)
		}
		if cancel != nil {
			cancel()
		}
		m.finalizeDetachedCall(cdr)
		_ = m.stopRuntimeWithBarrier(ctx, s, rt)
		if action == actRemoved {
			m.releaseRemovedSlot(s)
		}
		m.publishSnapshot(s)
	}
	return slotID
}

type queuedProbe struct {
	id  string
	gen uint64
}

func (m *ReaderManager) isSyncRowStale(r pcsc.RawReader, scanEpoch uint64, initialByKey map[string]*readerSlot) (string, bool) {
	if r.IdentityAmbiguous || strings.TrimSpace(r.ReaderKey) == "" {
		return "", false
	}
	m.mu.RLock()
	known := m.slots[m.slotByKey[r.ReaderKey]]
	var serialCand *readerSlot
	serialKey := ""
	if known == nil && strings.TrimSpace(r.USBPath) != "" && strings.TrimSpace(r.SerialNo) != "" && !r.SharedSlotSerial {
		serialKey = fmt.Sprintf("serial:%s#%d", strings.TrimSpace(r.SerialNo), r.SlotNo)
		serialCand = m.slots[m.slotByKey[serialKey]]
	}
	m.mu.RUnlock()
	fromInitialKey := false
	if known == nil {
		known = initialByKey[r.ReaderKey]
		fromInitialKey = known != nil
	}
	if known != nil {
		known.stateMu.Lock()
		stale := known.lastEpoch >= scanEpoch
		promoted := fromInitialKey && known.reader.ReaderKey != r.ReaderKey
		known.stateMu.Unlock()
		if stale {
			return known.id, true
		}
		// An older scan promoted this slot. Do not recreate the weak key,
		// or mark the USB slot seen without a matching USB observation.
		// Its absence is decided by the final per-slot epoch check.
		if promoted {
			return "", true
		}
		return "", false
	}
	if serialCand != nil {
		serialCand.stateMu.Lock()
		stale := serialCand.reader.ReaderKey == serialKey && serialCand.lastEpoch >= scanEpoch
		serialCand.stateMu.Unlock()
		if stale {
			return serialCand.id, true
		}
	}
	return "", false
}

// SyncSnapshot reconciles a full PC/SC snapshot (merging serial->USB in-place,
// detecting quick swaps via EventCounter/ATR, probing inserted/swapped cards,
// and disconnecting removed readers).
func (m *ReaderManager) SyncSnapshot(ctx context.Context, raw []pcsc.RawReader) error {
	if m.isClosed() {
		return context.Canceled
	}
	// Only disconnect readers that existed when the scan started and
	// have not since been committed by a newer epoch.
	m.obsMu.Lock()
	m.obsEpoch++
	scanEpoch := m.obsEpoch
	m.mu.RLock()
	initial := make(map[*readerSlot]scanEntry, len(m.slots))
	initialByKey := make(map[string]*readerSlot, len(m.slots))
	for _, slot := range m.slots {
		slot.stateMu.Lock()
		entry := scanEntry{scanEpoch: scanEpoch, key: slot.reader.ReaderKey}
		initial[slot] = entry
		if entry.key != "" {
			initialByKey[entry.key] = slot
		}
		slot.stateMu.Unlock()
	}
	m.mu.RUnlock()
	m.obsMu.Unlock()
	seen := make(map[string]bool, len(raw))
	// Every scheduled probe belongs to the generation that consumed the
	// insertion or swap, including generation zero for a brand new slot.
	var toProbe []queuedProbe
	retries := make(map[string]uint64)
	var firstErr error
	for _, r := range pcsc.ReaderObservations(raw) {
		if r.ReaderKey == "" && !r.IdentityAmbiguous {
			if k, amb := store.BuildReaderKey(r.USBPath, r.SerialNo, r.SlotNo); !amb {
				r.ReaderKey = k
			} else {
				r.IdentityAmbiguous = true
			}
		}
		m.obsMu.Lock()
		// Per-slot epoch ordering prevents an older scan from overwriting a
		// newer one while still letting untouched slots make forward progress.
		if staleID, stale := m.isSyncRowStale(r, scanEpoch, initialByKey); stale {
			m.obsMu.Unlock()
			if staleID != "" {
				seen[staleID] = true
			}
			continue
		}
		preID, preGen, preObsSeq := m.peekSlotForObservation(r)
		s, isNew, err := m.upsertSlotForRaw(r)
		if err != nil {
			m.obsMu.Unlock()
			if id := m.failedObservation(ctx, r, "", err, preID, preGen, preObsSeq, scanEpoch); id != "" {
				seen[id] = true
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		seen[s.id] = true
		s.stateMu.Lock()
		if s.lastEpoch >= scanEpoch {
			s.stateMu.Unlock()
			m.obsMu.Unlock()
			continue
		}
		prevPresent := s.present
		prevSample := s.lastSample
		prevObs := s.lastObs
		s.lastObs = keepObservation(prevObs, r)
		s.lastSample = copyRawReader(r)
		s.obsSeq++
		s.lastEpoch = scanEpoch
		s.present = r.CardPresent
		teardown := s.state == StateTeardownPending
		swapped := !isNew && prevPresent && r.CardPresent && prevObs != nil && prevObs.CardPresent && rawSwapDetected(*prevObs, r)
		if swapped {
			s.syncSwap = &snapshotSwap{prev: prevSample, cur: s.lastSample, mergedPrev: prevObs}
			s.syncRemove = nil
		} else if !prevPresent || !r.CardPresent {
			s.syncSwap = nil
			if prevPresent && !r.CardPresent {
				s.syncRemove = &snapshotSwap{prev: prevSample, cur: s.lastSample, mergedPrev: prevObs}
			} else if r.CardPresent {
				s.syncRemove = nil
			}
		} else {
			s.syncRemove = nil
		}
		if !swapped && s.retryProbeGen != 0 && s.retryProbeGen == s.opGen && r.CardPresent && s.lease == LeaseNone {
			retries[s.id] = s.opGen
		}
		if teardown && r.CardPresent && !swapped {
			s.deferredProbe = true
		}
		if !r.CardPresent || swapped {
			reason, next := "card removed", StateEmpty
			if swapped {
				reason, next = "card swapped", StateProbing
			}
			rt, cancel, cdr := s.invalidateAndDetachUnderLock(false, next, reason)
			gen := s.opGen
			s.stateMu.Unlock()
			m.obsMu.Unlock()
			if !r.CardPresent {
				m.finishCardRemoved(ctx, s, rt, cancel, cdr)
				continue
			}
			probeNow, stopErr := m.finishCardSwap(ctx, s, gen, rt, cancel, cdr)
			if stopErr != nil {
				if firstErr == nil {
					firstErr = stopErr
				}
				continue
			}
			if probeNow {
				toProbe = append(toProbe, queuedProbe{id: s.id, gen: gen})
			}
			continue
		}
		if (isNew || !prevPresent) && !teardown {
			toProbe = append(toProbe, queuedProbe{id: s.id, gen: s.opGen})
		}
		s.stateMu.Unlock()
		m.obsMu.Unlock()
	}

	for slot, entry := range initial {
		if !seen[slot.id] {
			m.removeIfUnchanged(ctx, slot, entry.key, &entry)
		}
	}
	for id, gen := range retries {
		if err := m.probeSlot(ctx, id, gen); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, q := range toProbe {
		if err := m.probeSlotChecked(ctx, q.id, q.gen, true); err != nil && firstErr == nil && !errors.Is(err, context.Canceled) {
			firstErr = err
		}
	}
	if firstErr == nil && ctx != nil {
		return ctx.Err()
	}
	return firstErr
}

func (m *ReaderManager) isCardOwner(readerID, iccid string) bool {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" {
		return false
	}
	m.mu.RLock()
	owner := m.activeCardOwner[iccid]
	m.mu.RUnlock()
	return owner == readerID
}

func (m *ReaderManager) finishCardSwap(ctx context.Context, s *readerSlot, gen uint64, rt *readerRuntime, cancel context.CancelFunc, cdr *store.V2CallRecord) (bool, error) {
	if rt != nil {
		m.terminateRuntimeSessions(rt, "card swapped")
	}
	if cancel != nil {
		cancel()
	}
	m.finalizeDetachedCall(cdr)
	if rt == nil {
		s.stateMu.Lock()
		pending := s.opGen == gen && s.state == StateTeardownPending && s.hwDone != nil
		if pending {
			s.deferredProbe = true
		}
		s.stateMu.Unlock()
		if pending {
			return false, ErrTeardownPending
		}
	}
	if stopErr := m.stopRuntimeWithBarrier(ctx, s, rt); stopErr != nil {
		m.reprobeAfterStop(s, gen)
		return false, stopErr
	}
	return true, nil
}

// Values are immutable copies. Evidence retained for detecting a future
// change must not overwrite either endpoint of an already observed swap.
type snapshotSwap struct {
	prev, cur  *pcsc.RawReader
	mergedPrev *pcsc.RawReader
}

func normalizedSwapReaderKey(r *pcsc.RawReader) string {
	if r == nil || r.IdentityAmbiguous {
		return ""
	}
	if k := strings.TrimSpace(r.ReaderKey); k != "" {
		return k
	}
	if k, amb := store.BuildReaderKey(r.USBPath, r.SerialNo, r.SlotNo); !amb {
		return k
	}
	return ""
}

// Match both observed endpoints, including the source's old card.
// Never suppress a forced swap, a new counter, or an event with no Prev.
func sameSwapEndpoint(a, b *pcsc.RawReader) bool {
	if a == nil || b == nil || !a.CardPresent || !b.CardPresent ||
		a.IdentityAmbiguous || b.IdentityAmbiguous {
		return false
	}
	ka, kb := normalizedSwapReaderKey(a), normalizedSwapReaderKey(b)
	if ka == "" || ka != kb {
		return false
	}
	return strings.TrimSpace(a.Name) == strings.TrimSpace(b.Name) &&
		strings.TrimSpace(a.SerialNo) == strings.TrimSpace(b.SerialNo) &&
		strings.TrimSpace(a.USBPath) == strings.TrimSpace(b.USBPath) &&
		a.SlotNo == b.SlotNo &&
		a.EventCounterUnsupported == b.EventCounterUnsupported &&
		(a.EventCounterUnsupported || a.EventCounter == b.EventCounter) &&
		bytes.Equal(a.ATR, b.ATR)
}

func sameRawSample(a, b *pcsc.RawReader) bool {
	if a == nil || b == nil || a.CardPresent != b.CardPresent ||
		a.IdentityAmbiguous || b.IdentityAmbiguous ||
		a.SharedSlotSerial != b.SharedSlotSerial {
		return false
	}
	ka, kb := normalizedSwapReaderKey(a), normalizedSwapReaderKey(b)
	if ka == "" || ka != kb {
		return false
	}
	return strings.TrimSpace(a.Name) == strings.TrimSpace(b.Name) &&
		strings.TrimSpace(a.SerialNo) == strings.TrimSpace(b.SerialNo) &&
		strings.TrimSpace(a.USBPath) == strings.TrimSpace(b.USBPath) &&
		a.SlotNo == b.SlotNo &&
		a.EventCounterUnsupported == b.EventCounterUnsupported &&
		(a.EventCounterUnsupported || a.EventCounter == b.EventCounter) &&
		bytes.Equal(a.ATR, b.ATR)
}

// Called under obsMu. Consume the match once and leave the current
// generation, active call, and any already submitted PIN untouched.
func (m *ReaderManager) consumeSnapshotSwap(prev *pcsc.RawReader, r pcsc.RawReader) *pcsc.RawReader {
	if r.IdentityAmbiguous || strings.TrimSpace(r.ReaderKey) == "" {
		return nil
	}
	m.mu.RLock()
	s := m.slots[m.slotByKey[r.ReaderKey]]
	m.mu.RUnlock()
	if s == nil {
		return nil
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	edge := s.syncSwap
	s.syncSwap = nil
	if !s.present || edge == nil || prev == nil || !rawSwapDetected(*prev, r) {
		return nil
	}
	rawMatch := sameSwapEndpoint(edge.prev, prev) && sameSwapEndpoint(edge.cur, &r)
	mergedMatch := sameSwapEndpoint(edge.mergedPrev, prev) && sameSwapEndpoint(s.lastObs, &r)
	// A watch event can be the first opportunity to recover. Do not
	// suppress the only probe when the retry has not started yet.
	if s.retryProbeGen != 0 && s.retryProbeGen == s.opGen {
		return nil
	}
	if rawMatch || mergedMatch {
		if s.lastSample != nil {
			return copyRawReader(*s.lastSample)
		}
		return copyRawReader(r)
	}
	return nil
}

// Called under obsMu. Consume an unacknowledged full-scan card removal once.
func (m *ReaderManager) consumeSnapshotRemove(prev *pcsc.RawReader, r pcsc.RawReader) *pcsc.RawReader {
	if r.IdentityAmbiguous || strings.TrimSpace(r.ReaderKey) == "" || r.CardPresent {
		return nil
	}
	m.mu.RLock()
	s := m.slots[m.slotByKey[r.ReaderKey]]
	m.mu.RUnlock()
	if s == nil {
		return nil
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	edge := s.syncRemove
	s.syncRemove = nil
	if edge == nil || prev == nil || !prev.CardPresent ||
		s.present || s.state != StateEmpty || s.runtime != nil || s.opCancel != nil {
		return nil
	}
	rawMatch := sameRawSample(edge.prev, prev) && sameRawSample(edge.cur, &r)
	mergedMatch := sameRawSample(edge.mergedPrev, prev) && sameRawSample(s.lastObs, &r)
	if rawMatch || mergedMatch {
		if s.lastSample != nil {
			return copyRawReader(*s.lastSample)
		}
		return copyRawReader(r)
	}
	return nil
}

// Called under obsMu. A repeated present sample is not a new epoch.
func (m *ReaderManager) duplicatePresentSample(r pcsc.RawReader) *pcsc.RawReader {
	if r.IdentityAmbiguous || strings.TrimSpace(r.ReaderKey) == "" || !r.CardPresent {
		return nil
	}
	m.mu.RLock()
	s := m.slots[m.slotByKey[r.ReaderKey]]
	m.mu.RUnlock()
	if s == nil {
		return nil
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if !s.present || s.state == StateEmpty || s.state == StateDisconnected {
		return nil
	}
	if s.lastObs != nil && s.lastObs.CardPresent && rawSwapDetected(*s.lastObs, r) {
		return nil
	}
	if sameSwapEndpoint(s.lastSample, &r) && s.lastSample.SharedSlotSerial == r.SharedSlotSerial {
		return copyRawReader(*s.lastSample)
	}
	return nil
}

// Called under obsMu. A repeated empty reader_added sample is not a new epoch.
func (m *ReaderManager) duplicateEmptyReaderAdded(r pcsc.RawReader) *pcsc.RawReader {
	if r.IdentityAmbiguous || strings.TrimSpace(r.ReaderKey) == "" || r.CardPresent {
		return nil
	}
	m.mu.RLock()
	s := m.slots[m.slotByKey[r.ReaderKey]]
	m.mu.RUnlock()
	if s == nil {
		return nil
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.present || s.state != StateEmpty || s.runtime != nil || s.opCancel != nil {
		return nil
	}
	if sameRawSample(s.lastSample, &r) {
		return copyRawReader(*s.lastSample)
	}
	return nil
}

// HandleWatchEvent processes one incremental PC/SC hotplug or card-swap event.
func (m *ReaderManager) HandleWatchEvent(ctx context.Context, ev pcsc.WatchEvent) error {
	if m.isClosed() {
		return context.Canceled
	}
	r := ev.Reader
	if r.ReaderKey == "" && !r.IdentityAmbiguous {
		if k, amb := store.BuildReaderKey(r.USBPath, r.SerialNo, r.SlotNo); !amb {
			r.ReaderKey = k
		} else {
			r.IdentityAmbiguous = true
		}
	}
	switch ev.Type {
	case pcsc.WatchSerialConflict:
		m.obsMu.Lock()
		m.addedSample = nil
		err := m.store.MarkSerialConflict(r.SerialNo, r.SlotNo)
		m.obsMu.Unlock()
		return err
	case pcsc.WatchReaderAdded, pcsc.WatchReaderEvidence:
		m.obsMu.Lock()
		m.addedSample = nil
		latest := m.duplicatePresentSample(r)
		if latest == nil && ev.Type == pcsc.WatchReaderAdded && !r.CardPresent {
			latest = m.duplicateEmptyReaderAdded(r)
		}
		if latest != nil {
			_, _, err := m.upsertSlotForRaw(*latest)
			if err == nil && ev.Type == pcsc.WatchReaderAdded && r.CardPresent {
				m.addedSample = copyRawReader(r)
			}
			m.obsMu.Unlock()
			return err
		}
		preID, preGen, preObsSeq := m.peekSlotForObservation(r)
		s, isNew, err := m.upsertSlotForRaw(r)
		if err != nil {
			m.obsMu.Unlock()
			m.failedObservation(ctx, r, ev.Type, err, preID, preGen, preObsSeq, 0)
			return err
		}
		if ev.Type == pcsc.WatchReaderAdded && r.CardPresent {
			m.addedSample = copyRawReader(r)
		}
		s.stateMu.Lock()
		prevObs := s.lastObs
		lostCard := !isNew && s.present && !r.CardPresent
		s.lastObs = keepObservation(prevObs, r)
		s.lastSample = copyRawReader(r)
		s.obsSeq++
		m.obsEpoch++
		s.lastEpoch = m.obsEpoch
		s.present = r.CardPresent
		teardown := s.state == StateTeardownPending
		swapped := !isNew && r.CardPresent && prevObs != nil && prevObs.CardPresent && rawSwapDetected(*prevObs, r)
		if r.CardPresent || swapped || lostCard {
			s.syncRemove = nil
		}
		shouldProbe := r.CardPresent && (isNew || prevObs == nil || !prevObs.CardPresent || swapped)
		if teardown && shouldProbe && !swapped {
			s.deferredProbe = true
		}
		if swapped || lostCard {
			reason, next := "card removed", StateEmpty
			if swapped {
				s.syncSwap = nil
				reason, next = "card swapped", StateProbing
			}
			rt, cancel, cdr := s.invalidateAndDetachUnderLock(false, next, reason)
			gen := s.opGen
			s.stateMu.Unlock()
			m.obsMu.Unlock()
			if swapped {
				probeNow, stopErr := m.finishCardSwap(ctx, s, gen, rt, cancel, cdr)
				if stopErr != nil {
					return stopErr
				}
				if probeNow {
					return m.probeSlotChecked(ctx, s.id, gen, true)
				}
				return nil
			}
			// Serial -> USB promotion may have removed the previous key. In
			// that case WatchReaderRemoved for the old key cannot clean up.
			m.finishCardRemoved(ctx, s, rt, cancel, cdr)
			return nil
		}
		gen := s.opGen
		s.stateMu.Unlock()
		m.obsMu.Unlock()
		if shouldProbe && !teardown {
			return m.probeSlotChecked(ctx, s.id, gen, true)
		}
		return nil
	case pcsc.WatchReaderRemoved:
		m.obsMu.Lock()
		m.addedSample = nil
		m.obsMu.Unlock()
		m.mu.RLock()
		id := m.slotByKey[r.ReaderKey]
		s := m.slots[id]
		m.mu.RUnlock()
		if s != nil {
			m.removeIfUnchanged(ctx, s, r.ReaderKey, nil)
		}
		return nil
	case pcsc.WatchCardInserted:
		// Service.Watch delivers a single ordered event stream. A full
		// scan can commit a different card between reader_added and its
		// companion card_inserted. Never treat the companion as a new edge.
		m.obsMu.Lock()
		paired := ev.Prev == nil &&
			sameSwapEndpoint(m.addedSample, &r) && m.addedSample.SharedSlotSerial == r.SharedSlotSerial
		m.addedSample = nil
		if latest := m.duplicatePresentSample(r); latest != nil {
			_, _, err := m.upsertSlotForRaw(*latest)
			m.obsMu.Unlock()
			return err
		}
		if paired {
			m.obsMu.Unlock()
			return nil
		}
		preID, preGen, preObsSeq := m.peekSlotForObservation(r)
		s, isNew, err := m.upsertSlotForRaw(r)
		if err != nil {
			m.obsMu.Unlock()
			m.failedObservation(ctx, r, ev.Type, err, preID, preGen, preObsSeq, 0)
			return err
		}
		s.stateMu.Lock()
		prevObs := s.lastObs
		prevState := s.state
		s.syncRemove = nil
		s.lastObs = keepObservation(prevObs, r)
		s.lastSample = copyRawReader(r)
		s.obsSeq++
		m.obsEpoch++
		s.lastEpoch = m.obsEpoch
		s.present = true
		alreadyPresent := !isNew && prevObs != nil && prevObs.CardPresent
		swapped := alreadyPresent && rawSwapDetected(*prevObs, r)
		if alreadyPresent && !swapped && prevState != StateEmpty && prevState != StateDisconnected {
			// Deduplicate the reader_added + card_inserted pair from DiffReaderSnapshots.
			s.stateMu.Unlock()
			m.obsMu.Unlock()
			return nil
		}
		if swapped {
			s.syncSwap = nil
			rt, cancel, cdr := s.invalidateAndDetachUnderLock(false, StateProbing, "card swapped")
			gen := s.opGen
			s.stateMu.Unlock()
			m.obsMu.Unlock()
			probeNow, stopErr := m.finishCardSwap(ctx, s, gen, rt, cancel, cdr)
			if stopErr != nil {
				return stopErr
			}
			if probeNow {
				return m.probeSlotChecked(ctx, s.id, gen, true)
			}
			return nil
		}
		s.manualHoldICCID = ""
		gen := s.opGen
		s.stateMu.Unlock()
		m.obsMu.Unlock()
		return m.probeSlotChecked(ctx, s.id, gen, true)
	case pcsc.WatchCardSwapped:
		m.obsMu.Lock()
		m.addedSample = nil
		if latest := m.consumeSnapshotSwap(ev.Prev, r); latest != nil {
			// Acknowledging an earlier swap is not a new observation.
			// Persist current metadata, but preserve lastObs, obsSeq and
			// lastEpoch so this cannot fence a pending removal or swap.
			_, _, err := m.upsertSlotForRaw(*latest)
			m.obsMu.Unlock()
			return err
		}
		preID, preGen, preObsSeq := m.peekSlotForObservation(r)
		s, _, err := m.upsertSlotForRaw(r)
		if err != nil {
			m.obsMu.Unlock()
			m.failedObservation(ctx, r, ev.Type, err, preID, preGen, preObsSeq, 0)
			return err
		}
		s.stateMu.Lock()
		s.syncRemove = nil
		s.lastObs = copyRawReader(r)
		s.lastSample = s.lastObs
		s.obsSeq++
		m.obsEpoch++
		s.lastEpoch = m.obsEpoch
		s.present = true
		rt, cancel, cdr := s.invalidateAndDetachUnderLock(false, StateProbing, "card swapped")
		gen := s.opGen
		s.stateMu.Unlock()
		m.obsMu.Unlock()
		probeNow, stopErr := m.finishCardSwap(ctx, s, gen, rt, cancel, cdr)
		if stopErr != nil {
			return stopErr
		}
		if probeNow {
			return m.probeSlotChecked(ctx, s.id, gen, true)
		}
		return nil
	case pcsc.WatchCardRemoved:
		m.obsMu.Lock()
		m.addedSample = nil
		if latest := m.consumeSnapshotRemove(ev.Prev, r); latest != nil {
			_, _, err := m.upsertSlotForRaw(*latest)
			m.obsMu.Unlock()
			return err
		}
		preID, preGen, preObsSeq := m.peekSlotForObservation(r)
		s, _, err := m.upsertSlotForRaw(r)
		if err != nil {
			m.obsMu.Unlock()
			m.failedObservation(ctx, r, ev.Type, err, preID, preGen, preObsSeq, 0)
			return err
		}
		s.stateMu.Lock()
		s.syncRemove = nil
		s.lastObs = copyRawReader(r)
		s.lastSample = s.lastObs
		s.obsSeq++
		m.obsEpoch++
		s.lastEpoch = m.obsEpoch
		rt, cancel, cdr := s.invalidateAndDetachUnderLock(false, StateEmpty, "card removed")
		s.stateMu.Unlock()
		m.obsMu.Unlock()
		m.finishCardRemoved(ctx, s, rt, cancel, cdr)
		return nil
	default:
		m.obsMu.Lock()
		m.addedSample = nil
		m.obsMu.Unlock()
		return nil
	}
}

type scanEntry struct {
	scanEpoch uint64
	key       string
}

func (m *ReaderManager) removeIfUnchanged(ctx context.Context, s *readerSlot, key string, entry *scanEntry) {
	m.obsMu.Lock()
	s.stateMu.Lock()
	// A watch removal is key-specific. A full scan instead owns an
	// initial slot pointer, whose key can change in an older scan.
	if (entry == nil && s.reader.ReaderKey != key) || (entry != nil && s.lastEpoch >= entry.scanEpoch) {
		s.stateMu.Unlock()
		m.obsMu.Unlock()
		return
	}
	if entry == nil && s.state == StateDisconnected && !s.present && s.runtime == nil && s.opCancel == nil && s.hwDone == nil {
		s.stateMu.Unlock()
		m.obsMu.Unlock()
		return
	}
	if entry != nil {
		s.lastEpoch = entry.scanEpoch
	} else {
		m.obsEpoch++
		s.lastEpoch = m.obsEpoch
	}
	rt, cancel, cdr := s.invalidateAndDetachUnderLock(false, StateDisconnected, "reader removed")
	s.stateMu.Unlock()
	m.obsMu.Unlock()
	if rt != nil {
		m.terminateRuntimeSessions(rt, "reader removed")
	}
	if cancel != nil {
		cancel()
	}
	m.finalizeDetachedCall(cdr)
	_ = m.stopRuntimeWithBarrier(ctx, s, rt)
	m.releaseRemovedSlot(s)
	m.publishSnapshot(s)
}

func (m *ReaderManager) finishCardRemoved(ctx context.Context, s *readerSlot, rt *readerRuntime, cancel context.CancelFunc, cdr *store.V2CallRecord) {
	if rt != nil {
		m.terminateRuntimeSessions(rt, "card removed")
	}
	if cancel != nil {
		cancel()
	}
	m.finalizeDetachedCall(cdr)
	_ = m.stopRuntimeWithBarrier(ctx, s, rt)
	m.releaseRemovedSlot(s)
	m.publishSnapshot(s)
}

// invalidateAndDetachUnderLock mutates slot state and detaches the active
// runtime while the caller already holds s.stateMu. Callers must perform
// terminateRuntimeSessions, cancel, finalizeDetachedCall, stopRuntimeWithBarrier,
// ownership release, and publishSnapshot after releasing s.stateMu.
func (s *readerSlot) invalidateAndDetachUnderLock(keepCardIdentity bool, nextState ReaderState, reason string) (*readerRuntime, context.CancelFunc, *store.V2CallRecord) {
	s.opGen++
	cancel := s.opCancel
	s.opCancel = nil
	s.retryProbeGen = 0
	rt := s.detachRuntimeLocked()
	s.lease = LeaseNone
	s.leaseOpGen = 0
	s.leaseSessionID = ""
	s.pendingReconnect = false
	s.proxyAddr = ""
	s.proxyResolved = ""
	s.proxyName = ""
	s.waitingReason = ""
	if !keepCardIdentity {
		s.verifiedICCID = ""
		s.verifiedPolicyVersion = 0
		s.verifiedEID = ""
		s.present = nextState != StateDisconnected && nextState != StateEmpty
		if !s.present {
			s.syncSwap = nil
		}
		if nextState == StateDisconnected || nextState == StateEmpty {
			if nextState == StateDisconnected {
				s.syncRemove = nil
				s.lastObs = nil
				s.lastSample = nil
				s.obsSeq++
			}
			s.deferredProbe = false
		}
		s.manualHoldICCID = ""
	}
	if s.state != StateTeardownPending {
		s.state = nextState
	}
	var cdr *store.V2CallRecord
	if rt != nil {
		cdr = rt.markStopping(reason)
	}
	s.updatedAt = s.mgr.now()
	return rt, cancel, cdr
}

func (s *readerSlot) invalidateAndDetachLocked(keepCardIdentity bool, nextState ReaderState, reason string) (*readerRuntime, context.CancelFunc, *store.V2CallRecord) {
	s.stateMu.Lock()
	rt, cancel, cdr := s.invalidateAndDetachUnderLock(keepCardIdentity, nextState, reason)
	s.stateMu.Unlock()
	if rt != nil {
		s.mgr.terminateRuntimeSessions(rt, reason)
	}
	return rt, cancel, cdr
}

func (m *ReaderManager) stopRuntimeWithBarrier(ctx context.Context, s *readerSlot, rt *readerRuntime) error {
	if rt == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if rt.releaseForStop != nil {
		release := rt.releaseForStop
		rt.releaseForStop = nil
		return m.finishStopWithHeldBarrier(ctx, s, rt, release)
	}
	release, err := s.acquireHWBarrier(ctx, m.teardownTimeout)
	if err != nil {
		return err
	}
	return m.finishStopWithHeldBarrier(ctx, s, rt, release)
}

func (m *ReaderManager) finishStopWithHeldBarrier(ctx context.Context, s *readerSlot, rt *readerRuntime, release func()) error {
	if rt == nil {
		release()
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan error, 1)
	go func() {
		err := rt.stopEngineOnce()
		if err == nil {
			release()
			done <- nil
			return
		}
		// Teardown is not confirmed yet: keep hwDone open in teardown_pending
		// until TeardownDone closes or the manager shuts down.
		s.markTeardownPending()
		done <- fmt.Errorf("%w: %v", ErrTeardownPending, err)
		if w, ok := rt.engine.(teardownDoneWaiter); ok {
			select {
			case <-w.TeardownDone():
			case <-m.closeCh:
			}
		} else {
			<-m.closeCh
		}
		release()
	}()
	timer := time.NewTimer(m.teardownTimeout)
	defer timer.Stop()
	select {
	case stopErr := <-done:
		return stopErr
	case <-ctx.Done():
		// Keep hwDone open until engine.Stop() returns, marking slot pending if still running.
		select {
		case stopErr := <-done:
			return stopErr
		default:
			s.markTeardownPending()
			return ErrTeardownPending
		}
	case <-timer.C:
		s.markTeardownPending()
		return ErrTeardownPending
	}
}

func (m *ReaderManager) Rescan(ctx context.Context, readerID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s, err := m.getSlot(readerID)
	if err != nil {
		return err
	}
	if m.pcsc != nil {
		m.pcsc.InvalidateCache()
	}
	return m.ProbeSlot(ctx, s.id)
}

// ProbeSlot invalidates any prior operation on the slot, acquires the hwDone
// barrier, identifies EF.ICCID read-only (never sending PIN before identity is
// verified), distinguishes blank eUICC from card_identity_unknown, enforces
// duplicate ICCID arbitration, and starts VoWiFi only if auto_start=true and
// Strategy A resolves cleanly.
func (m *ReaderManager) ProbeSlot(ctx context.Context, readerID string) error {
	return m.probeSlot(ctx, readerID, 0)
}

// Do not retry PIN submission or a superseded operation. A fresh
// authoritative snapshot may recover an interrupted read-only probe.
func (m *ReaderManager) recoverCanceledProbe(s *readerSlot, opCtx context.Context, opGen uint64) {
	if opCtx.Err() == nil {
		return
	}
	s.stateMu.Lock()
	sameOp := s.opGen == opGen && s.state == StateProbing && s.present && s.runtime == nil && s.lease == LeaseNone
	abandoned := sameOp && s.hwDone == nil
	if sameOp && s.verifySentGen != opGen {
		s.retryProbeGen = opGen
	}
	if abandoned {
		s.state = StateCardIdentityUnknown
		s.lastError = opCtx.Err().Error()
		s.updatedAt = m.now()
	}
	s.stateMu.Unlock()
	if abandoned {
		m.publishSnapshot(s)
	}
}

func (m *ReaderManager) probeSlot(ctx context.Context, readerID string, expectedOpGen uint64) error {
	return m.probeSlotChecked(ctx, readerID, expectedOpGen, false)
}

func (m *ReaderManager) probeSlotChecked(ctx context.Context, readerID string, expectedOpGen uint64, queued bool) error {
	if m.isClosed() {
		return context.Canceled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s, err := m.getSlot(readerID)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	if (queued || expectedOpGen != 0) && (s.opGen != expectedOpGen || !s.present) {
		s.stateMu.Unlock()
		return nil
	}
	if err := ctx.Err(); err != nil {
		// The observation may already have consumed the insertion edge before
		// the first operation could start. Never disturb an active operation.
		orphan := (queued || expectedOpGen == 0) && s.present && s.runtime == nil &&
			s.opCancel == nil && s.lease == LeaseNone &&
			(s.state == StateProbing || s.state == StateEmpty || s.state == StateDisconnected || s.state == StateTeardownPending)
		if orphan {
			s.opGen++
			s.retryProbeGen = s.opGen
			if s.state != StateTeardownPending {
				s.state = StateCardIdentityUnknown
			}
			s.lastError = err.Error()
			s.updatedAt = m.now()
		}
		s.stateMu.Unlock()
		if orphan {
			m.publishSnapshot(s)
		}
		return err
	}
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.deferredProbe = true
		s.stateMu.Unlock()
		return ErrTeardownPending
	}
	if s.lease == LeaseESIM {
		s.stateMu.Unlock()
		return ErrSlotBusyESIM
	}
	if s.lease == LeaseCall {
		s.stateMu.Unlock()
		return ErrCallInProgress
	}
	if s.lease == LeaseReconfig {
		s.stateMu.Unlock()
		return ErrSlotBusy
	}
	s.opGen++
	opGen := s.opGen
	oldCancel := s.opCancel
	opCtx, opCancel := context.WithCancel(ctx)
	s.opCancel = opCancel
	s.retryProbeGen = 0
	rt := s.detachRuntimeLocked()
	s.lease = LeaseNone
	s.leaseSessionID = ""
	s.state = StateProbing
	s.lastError = ""
	s.waitingReason = ""
	s.verifiedICCID = ""
	s.verifiedPolicyVersion = 0
	s.verifiedEID = ""
	sel := s.selector
	s.updatedAt = m.now()
	var cdr *store.V2CallRecord
	if rt != nil {
		cdr = rt.markStopping("re-probing slot")
	}
	s.stateMu.Unlock()

	defer m.recoverCanceledProbe(s, opCtx, opGen)
	if oldCancel != nil {
		oldCancel()
	}
	m.finalizeDetachedCall(cdr)
	if rt != nil {
		m.terminateRuntimeSessions(rt, "re-probing slot")
		if err := m.stopRuntimeWithBarrier(opCtx, s, rt); err != nil {
			if errors.Is(err, ErrTeardownPending) {
				m.reprobeAfterStop(s, opGen)
			}
			return err
		}
	}

	if opCtx.Err() != nil {
		return opCtx.Err()
	}
	if m.pcsc == nil || !m.pcsc.Available() {
		s.setStateIfOpGen(opGen, StateCardIdentityUnknown, pcsc.ErrUnavailable.Error())
		return pcsc.ErrUnavailable
	}

	releaseHW, err := s.acquireHWBarrier(opCtx, m.teardownTimeout)
	if err != nil {
		// The insertion edge was consumed, but even the read-only part
		// never ran. Only a fresh snapshot can consume this retry.
		s.stateMu.Lock()
		if s.opGen == opGen && s.runtime == nil && s.present && s.lease == LeaseNone && s.verifySentGen != opGen {
			s.retryProbeGen = opGen
		}
		s.stateMu.Unlock()
		return err
	}
	pCtx, pCancel := context.WithTimeout(opCtx, m.probeTimeout)
	iccid, readErr := m.pcsc.ReadICCID(pCtx, sel)
	pCancel()
	if opCtx.Err() != nil {
		releaseHW()
		return opCtx.Err()
	}

	if errors.Is(readErr, pcsc.ErrNoCard) {
		releaseHW()
		s.stateMu.Lock()
		if s.opGen == opGen {
			s.present = false
			s.syncSwap = nil
			s.syncRemove = nil
			s.state = StateEmpty
			s.updatedAt = m.now()
		}
		s.stateMu.Unlock()
		m.reconcileProbeOwnership(s, opGen, "")
		m.publishSnapshot(s)
		return nil
	}

	if readErr != nil || strings.TrimSpace(iccid) == "" {
		// Never classify unreadable ICCID as blank without verified ISD-R profile list.
		if m.esim != nil {
			ovCtx, ovCancel := context.WithTimeout(opCtx, m.probeTimeout)
			ov, ovErr := m.esim.VerifiedOverview(ovCtx, sel, "")
			ovCancel()
			releaseHW()
			if opCtx.Err() != nil {
				return opCtx.Err()
			}
			if ovErr == nil {
				if saveErr := m.persistEUICCOverview(s, opGen, ov); saveErr != nil {
					s.stateMu.Lock()
					if s.opGen == opGen {
						s.state = StateCardIdentityUnknown
						s.lastError = saveErr.Error()
						s.updatedAt = m.now()
					}
					s.stateMu.Unlock()
					m.publishSnapshot(s)
					return saveErr
				}
				s.stateMu.Lock()
				if s.opGen == opGen {
					s.verifiedEID = ov.Chip.EID
					if ov.BlankConfirmed {
						s.state = StateEUICCNoProfile
						s.lastError = ""
					} else {
						s.state = StateCardIdentityUnknown
						s.lastError = "EF.ICCID unreadable while profile list is unavailable or has enabled profile(s)"
					}
					s.updatedAt = m.now()
				}
				s.stateMu.Unlock()
				if ov.BlankConfirmed {
					m.reconcileProbeOwnership(s, opGen, "")
				}
				m.publishSnapshot(s)
				return nil
			}
		} else {
			releaseHW()
		}
		errMsg := "EF.ICCID unreadable"
		if readErr != nil {
			errMsg = readErr.Error()
		}
		s.setStateIfOpGen(opGen, StateCardIdentityUnknown, errMsg)
		return nil
	}
	releaseHW()

	iccid = strings.TrimSpace(iccid)
	m.reconcileProbeOwnership(s, opGen, iccid)
	card, claimed, err := m.recordAndClaim(s, opGen, iccid)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			s.setStateIfOpGen(opGen, StateError, err.Error())
		}
		return err
	}
	if !claimed {
		s.setStateIfOpGen(opGen, StateDuplicateICCIDConflict, ErrDuplicateICCID.Error())
		return nil
	}
	if card.NeedsReview {
		s.setStateIfOpGen(opGen, StateNeedsReview, ErrCardNeedsReview.Error())
		return nil
	}
	if !card.AutoStart || s.isManualHoldFor(card.ICCID) {
		s.setStateIfOpGen(opGen, StateStandby, "")
		return nil
	}
	return m.startVerifiedCard(opCtx, s, opGen, card, sel)
}

func (m *ReaderManager) recordAndClaim(s *readerSlot, opGen uint64, iccid string) (store.SimCard, bool, error) {
	m.cardPresenceMu.RLock()
	defer m.cardPresenceMu.RUnlock()
	now := m.now()
	card, err := m.store.UpsertSimCard(store.SimCard{
		ICCID:        iccid,
		LastReaderID: s.id,
		LastSeenAt:   &now,
		AutoStart:    false, // new unknown cards always default to standby
	})
	if err != nil {
		return store.SimCard{}, false, err
	}
	if strings.TrimSpace(card.EID) == "" {
		if eid, lErr := m.store.LookupEIDByICCID(card.ICCID); lErr == nil && eid != "" {
			_ = m.store.LinkCardEID(card.ICCID, eid)
			card.EID = eid
		}
	}

	s.stateMu.Lock()
	if s.opGen != opGen {
		s.stateMu.Unlock()
		return store.SimCard{}, false, context.Canceled
	}
	s.verifiedICCID = card.ICCID
	s.verifiedPolicyVersion = card.PolicyVersion
	s.verifiedEID = card.EID
	s.reader.LastICCID = card.ICCID
	if s.manualHoldICCID != "" && !strings.EqualFold(s.manualHoldICCID, card.ICCID) {
		s.manualHoldICCID = ""
	}
	s.updatedAt = m.now()
	s.stateMu.Unlock()

	return card, m.claimCardOwnership(s.id, card.ICCID), nil
}

// DeleteOfflineCard checks authoritative ownership, including teardown and
// unverified replacement windows, serialized against probe persistence via
// cardPresenceMu. Never hold mu/stateMu during SQLite I/O.
func (m *ReaderManager) DeleteOfflineCard(iccid string) error {
	iccid = strings.TrimSpace(iccid)
	if iccid == "" || strings.HasPrefix(strings.ToLower(iccid), "unassigned:") {
		return store.ErrInvalidTarget
	}
	if m.store == nil {
		return errors.New("gateway: store unavailable")
	}
	m.cardPresenceMu.Lock()
	defer m.cardPresenceMu.Unlock()
	m.mu.RLock()
	_, owned := m.activeCardOwner[iccid]
	if !owned {
		for _, slot := range m.slots {
			slot.stateMu.Lock()
			owned = slot.present && slot.verifiedICCID == iccid
			slot.stateMu.Unlock()
			if owned {
				break
			}
		}
	}
	closed := m.closed
	m.mu.RUnlock()
	if closed || owned {
		return ErrTargetConflict
	}
	return m.store.DeleteOfflineCard(iccid, false)
}

func (s *readerSlot) isManualHoldForLocked(iccid string) bool {
	return s.manualHoldICCID != "" && strings.EqualFold(s.manualHoldICCID, strings.TrimSpace(iccid))
}

func (s *readerSlot) isManualHoldFor(iccid string) bool {
	s.stateMu.Lock()
	h := s.isManualHoldForLocked(iccid)
	s.stateMu.Unlock()
	return h
}

func (s *readerSlot) setStateIfOpGen(opGen uint64, st ReaderState, errMsg string) {
	s.stateMu.Lock()
	if s.opGen == opGen && s.state != StateTeardownPending {
		s.state = st
		s.lastError = errMsg
		if st != StateWaitingProxy {
			s.waitingReason = ""
		}
		s.updatedAt = s.mgr.now()
	}
	s.stateMu.Unlock()
	s.mgr.publishSnapshot(s)
}

func (m *ReaderManager) persistEUICCOverview(s *readerSlot, gen uint64, ov esim.Overview) error {
	readerID := s.id
	if m.store == nil || strings.TrimSpace(ov.Chip.EID) == "" {
		return errors.New("gateway: missing store or EID for eUICC overview")
	}
	now := m.now()
	euicc := store.EUICC{
		EID:             ov.Chip.EID,
		LastReaderID:    readerID,
		DefaultSMDP:     ov.Chip.DefaultSMDP,
		RootSMDS:        ov.Chip.RootSMDS,
		ProfileVersion:  ov.Chip.ProfileVersion,
		FirmwareVersion: ov.Chip.FirmwareVersion,
		FreeNVMem:       ov.Chip.FreeNonVolatile,
		FreeVolMem:      ov.Chip.FreeVolatile,
		LastSyncedAt:    &now,
	}
	replaceProfiles := ov.ProfileListOK && !ov.HasUnknownProfileState
	var profs []store.ESIMProfile
	if replaceProfiles {
		profs = make([]store.ESIMProfile, 0, len(ov.Profiles))
		for _, p := range ov.Profiles {
			profs = append(profs, store.ESIMProfile{
				EID:          ov.Chip.EID,
				ICCID:        p.ICCID,
				ISDPAID:      p.ISDPAID,
				State:        p.State,
				Nickname:     p.Nickname,
				Provider:     p.ServiceProvider,
				ProfileName:  p.ProfileName,
				ProfileClass: p.ProfileClass,
			})
		}
	}
	// Serialize same-slot commits without holding stateMu during database I/O.
	s.overviewCommitMu.Lock()
	defer s.overviewCommitMu.Unlock()
	s.stateMu.Lock()
	current := s.opGen == gen && s.present
	s.stateMu.Unlock()
	if !current {
		return ErrTargetConflict
	}
	return m.store.SaveEUICCOverview(euicc, replaceProfiles, profs)
}

// A display name or incoming SIP fallback edit changes policy_version
// without changing the running engine configuration. Preserve CAS for edits.
func sameStartPolicy(a, b store.SimCard) bool {
	return a.ICCID == b.ICCID && a.PIN == b.PIN &&
		a.IMEI == b.IMEI && a.UserAgent == b.UserAgent &&
		a.EPDGOverride == b.EPDGOverride && a.APNOverride == b.APNOverride &&
		a.EPDGSkipCertVerify == b.EPDGSkipCertVerify &&
		a.CarrierOverridesYAML == b.CarrierOverridesYAML &&
		a.ProxyMode == b.ProxyMode && a.ProxyID == b.ProxyID &&
		a.AutoStart == b.AutoStart && a.NeedsReview == b.NeedsReview &&
		a.ArchivedUnassigned == b.ArchivedUnassigned
}

func (m *ReaderManager) startVerifiedCard(opCtx context.Context, s *readerSlot, opGen uint64, card store.SimCard, sel pcsc.Selector) error {
	if m.isClosed() {
		return context.Canceled
	}
	if m.proxies == nil {
		s.setWaitingProxy(opGen, "", "", "proxy resolver unavailable")
		return nil
	}
	// Only short-circuit to waiting_proxy before probing when MCC is already
	// known or an explicit proxy node was selected; otherwise read MCC first.
	for strings.TrimSpace(card.MCC) != "" || strings.EqualFold(card.ProxyMode, "proxy") {
		if err := opCtx.Err(); err != nil {
			return err
		}
		rev := m.proxyRevision.Load()
		_, proxyName, resolvedMode, reason, pErr := m.proxies.ResolveForCard(card)
		s.stateMu.Lock()
		if s.opGen != opGen || !s.present || s.verifiedICCID != card.ICCID || s.isManualHoldForLocked(card.ICCID) || opCtx.Err() != nil {
			s.stateMu.Unlock()
			return context.Canceled
		}
		if m.proxyRevision.Load() != rev {
			s.stateMu.Unlock()
			continue
		}
		if s.verifiedPolicyVersion > card.PolicyVersion {
			s.stateMu.Unlock()
			latest, getErr := m.store.GetSimCard(card.ICCID)
			if getErr != nil {
				s.setStateIfOpGen(opGen, StateError, getErr.Error())
				return getErr
			}
			if latest.PolicyVersion <= card.PolicyVersion {
				return context.Canceled
			}
			card = latest
			if card.NeedsReview {
				s.setStateIfOpGen(opGen, StateNeedsReview, ErrCardNeedsReview.Error())
				return nil
			}
			if !card.AutoStart {
				s.setStateIfOpGen(opGen, StateStandby, "")
				return nil
			}
			continue
		}
		if pErr == nil {
			s.stateMu.Unlock()
			break
		}
		// The cached country can be obsolete even for a fixed ICCID.
		// With no PIN configured, a bound SIM read is safe here. The
		// second resolver below still has to approve the live country.
		if strings.EqualFold(card.ProxyMode, "auto") && card.PIN == "" && card.IMSI != "" {
			s.stateMu.Unlock()
			break
		}
		s.state = StateWaitingProxy
		s.proxyName, s.proxyResolved, s.waitingReason = proxyName, resolvedMode, reason
		s.proxyAddr, s.lastError = "", ""
		s.updatedAt = m.now()
		s.stateMu.Unlock()
		m.publishSnapshot(s)
		return nil
	}

	releaseHW, err := s.acquireHWBarrier(opCtx, m.teardownTimeout)
	if err != nil {
		s.stateMu.Lock()
		if s.opGen == opGen && s.runtime == nil && s.present && s.lease == LeaseNone && s.verifySentGen != opGen {
			s.retryProbeGen = opGen
		}
		s.stateMu.Unlock()
		return err
	}
	transferredBarrier := false
	defer func() {
		if !transferredBarrier {
			releaseHW()
		}
	}()

	if opCtx.Err() != nil {
		return opCtx.Err()
	}
	pCtx, pCancel := context.WithTimeout(opCtx, m.probeTimeout)
	beforePIN := func() error {
		if err := pCtx.Err(); err != nil {
			return err
		}
		latest, err := m.store.GetSimCard(card.ICCID)
		if err != nil {
			return err
		}
		if latest.NeedsReview || latest.ArchivedUnassigned || !latest.AutoStart || latest.PIN != card.PIN || !m.isCardOwner(s.id, card.ICCID) || m.isClosed() {
			return ErrTargetConflict
		}
		s.stateMu.Lock()
		defer s.stateMu.Unlock()
		if s.opGen != opGen || !s.present || s.verifiedICCID != card.ICCID || s.isManualHoldForLocked(card.ICCID) || s.verifiedPolicyVersion > latest.PolicyVersion {
			return ErrTargetConflict
		}
		if err := pCtx.Err(); err != nil {
			return err
		}
		s.verifySentGen = opGen
		return nil
	}
	probed, probeErr := m.pcsc.ProbeBoundReaderChecked(pCtx, sel, card.ICCID, card.PIN, beforePIN)
	if probeErr == nil && strings.TrimSpace(probed.Error) != "" {
		probeErr = errors.New(probed.Error)
	}
	if probeErr == nil && probed.PINEnabled != nil && *probed.PINEnabled {
		probeErr = errors.New("gateway: SIM still requires PIN verification")
	}
	if probeErr == nil && strings.TrimSpace(probed.IMSI) == "" {
		probeErr = errors.New("gateway: missing live USIM identity")
	}
	// EF.AD may be unavailable. Never carry forward a cached network
	// code contradicted by the current IMSI, even for the same ICCID.
	if probeErr == nil && (probed.MCC == "" || probed.MNC == "") {
		cachedPLMN := strings.TrimSpace(card.MCC) + strings.TrimSpace(card.MNC)
		if cachedPLMN != "" && !strings.HasPrefix(probed.IMSI, cachedPLMN) {
			probeErr = errors.New("gateway: live IMSI conflicts with cached network code and EF.AD is unavailable")
		}
	}
	pCancel()
	if opCtx.Err() != nil {
		return opCtx.Err()
	}
	if probeErr != nil {
		if errors.Is(probeErr, ErrTargetConflict) {
			if latest, e := m.store.GetSimCard(card.ICCID); e == nil {
				if latest.NeedsReview {
					s.setStateIfOpGen(opGen, StateNeedsReview, ErrCardNeedsReview.Error())
					return nil
				}
				if !latest.AutoStart {
					s.setStateIfOpGen(opGen, StateStandby, "")
					return nil
				}
			}
		}
		s.setStateIfOpGen(opGen, StateError, probeErr.Error())
		return probeErr
	}

	now := m.now()
	card, err = m.store.UpsertSimCard(store.SimCard{
		ICCID:        card.ICCID,
		IMSI:         probed.IMSI,
		MCC:          probed.MCC,
		MNC:          probed.MNC,
		MSISDN:       probed.MSISDN,
		SMSC:         probed.SMSC,
		SPN:          probed.SPN,
		GID1:         probed.GID1,
		GID2:         probed.GID2,
		LastReaderID: s.id,
		LastSeenAt:   &now,
	})
	if err != nil {
		s.setStateIfOpGen(opGen, StateError, err.Error())
		return err
	}
	if card.NeedsReview {
		s.setStateIfOpGen(opGen, StateNeedsReview, ErrCardNeedsReview.Error())
		return nil
	}
	if !card.AutoStart {
		s.setStateIfOpGen(opGen, StateStandby, "")
		return nil
	}

	// Resolve again when a newer policy supersedes a slow lookup. Keep
	// this operation's hardware barrier, and never repeat the PIN probe.
	var proxyAddr, proxyName, resolvedMode, reason string
	var pErr error
	for {
		if err := opCtx.Err(); err != nil {
			return err
		}
		rev := m.proxyRevision.Load()
		proxyAddr, proxyName, resolvedMode, reason, pErr = m.proxies.ResolveForCard(card)
		if !m.isCardOwner(s.id, card.ICCID) {
			s.setStateIfOpGen(opGen, StateDuplicateICCIDConflict, ErrDuplicateICCID.Error())
			return ErrDuplicateICCID
		}
		s.stateMu.Lock()
		if s.opGen != opGen || !s.present || s.verifiedICCID != card.ICCID || s.isManualHoldForLocked(card.ICCID) || opCtx.Err() != nil {
			s.stateMu.Unlock()
			return context.Canceled
		}
		if m.proxyRevision.Load() != rev {
			s.stateMu.Unlock()
			continue
		}
		if s.verifiedPolicyVersion > card.PolicyVersion {
			s.stateMu.Unlock()
			latest, getErr := m.store.GetSimCard(card.ICCID)
			if getErr != nil {
				s.setStateIfOpGen(opGen, StateError, getErr.Error())
				return getErr
			}
			if latest.PolicyVersion <= card.PolicyVersion {
				return context.Canceled
			}
			card = latest
			if card.NeedsReview {
				s.setStateIfOpGen(opGen, StateNeedsReview, ErrCardNeedsReview.Error())
				return nil
			}
			if !card.AutoStart {
				s.setStateIfOpGen(opGen, StateStandby, "")
				return nil
			}
			continue
		}
		if s.verifiedPolicyVersion < card.PolicyVersion {
			s.verifiedPolicyVersion = card.PolicyVersion
		}
		if pErr != nil {
			s.state = StateWaitingProxy
			s.proxyName = proxyName
			s.proxyResolved = resolvedMode
			s.waitingReason = reason
			s.proxyAddr = ""
			s.lastError = ""
			s.updatedAt = m.now()
			s.stateMu.Unlock()
			m.publishSnapshot(s)
			return nil
		}
		break // retain stateMu through runtime publication
	}
	readerCopy := s.reader
	s.state = StateStarting
	s.proxyAddr = proxyAddr
	s.proxyName = proxyName
	s.proxyResolved = resolvedMode
	s.waitingReason = ""
	s.lastError = ""
	s.updatedAt = m.now()
	gen := m.genSeq.Add(1)
	rt := &readerRuntime{
		mgr:        m,
		slot:       s,
		readerID:   s.id,
		cardICCID:  card.ICCID,
		reader:     readerCopy,
		card:       card,
		selector:   sel,
		generation: gen,
		opGen:      opGen,
		proxyAddr:  proxyAddr,
		mcc:        card.MCC,
		mnc:        card.MNC,
		msisdn:     card.MSISDN,
	}
	rt.engine = m.engineFactory(rt)
	s.runtime = rt
	s.stateMu.Unlock()
	m.publishSnapshot(s)

	overridesYAML := BuildISIMAutoOverrides(
		card.CarrierOverridesYAML,
		card.MCC, card.MNC,
		probed.HasISIM, probed.ISIMIMPI, probed.ISIMIMPU,
	)
	cfg := map[string]any{
		"generation":             gen,
		"imsi":                   card.IMSI,
		"mcc":                    card.MCC,
		"mnc":                    card.MNC,
		"iccid":                  card.ICCID,
		"msisdn":                 card.MSISDN,
		"smsc":                   card.SMSC,
		"private_identity":       probed.ISIMIMPI,
		"public_identity":        probed.ISIMIMPU,
		"home_domain":            probed.ISIMDomain,
		"gid1":                   probed.GID1,
		"gid2":                   probed.GID2,
		"spn":                    probed.SPN,
		"apn":                    card.APNOverride,
		"imei":                   readerCopy.DefaultIMEI,
		"card_imei":              card.IMEI,
		"user_agent":             readerCopy.DefaultUserAgent,
		"card_user_agent":        card.UserAgent,
		"epdg":                   card.EPDGOverride,
		"proxy":                  proxyAddr,
		"carrier_overrides_yaml": overridesYAML,
	}
	if card.EPDGSkipCertVerify {
		cfg["validate_remote_certificate"] = false
	}
	rawCfg, _ := json.Marshal(cfg)
	startErr := rt.engine.Start(string(rawCfg))

	// Post-Start re-verification: if opGen/policyVersion changed or ManualStop ran
	// during Engine.Start(), stop immediately before releasing hwDone.
	latestCard, gErr := m.store.GetSimCard(card.ICCID)
	stillWanted := gErr == nil && latestCard.AutoStart && !latestCard.NeedsReview && (latestCard.PolicyVersion == card.PolicyVersion || sameStartPolicy(card, latestCard))
	s.stateMu.Lock()
	valid := startErr == nil && s.opGen == opGen && s.runtime == rt && !s.isManualHoldForLocked(card.ICCID) && opCtx.Err() == nil && stillWanted
	var cdr *store.V2CallRecord
	if !valid {
		// Cancellation may become observable only after Start returns.
		// Roll back first. A later full sync can retry this generation,
		// unless PIN verification is already committed or uncertain.
		if startErr == nil && stillWanted && opCtx.Err() != nil &&
			s.runtime == rt && s.opGen == opGen && s.present && s.verifySentGen != opGen &&
			!s.isManualHoldForLocked(card.ICCID) {
			s.retryProbeGen = opGen
		}
		if s.runtime == rt {
			s.runtime = nil
		}
		cdr = rt.markStopping("start cancelled or invalidated")
		if startErr != nil && s.opGen == opGen {
			s.state = StateError
			s.lastError = startErr.Error()
			s.updatedAt = m.now()
		} else if startErr == nil && (s.state == StateReady || s.state == StateStarting || s.state == StateRegistering) {
			if s.present {
				s.state = StateStandby
			} else {
				s.state = StateEmpty
			}
			s.updatedAt = m.now()
		}
	} else if s.state == StateStarting {
		s.state = StateRegistering
		s.updatedAt = m.now()
	}
	s.stateMu.Unlock()
	m.finalizeDetachedCall(cdr)

	if startErr != nil {
		// Prevent a racing ManualStop from calling Stop() on an engine whose Start() failed.
		rt.stopOnce.Do(func() {})
		m.publishSnapshot(s)
		return startErr
	}
	if !valid {
		transferredBarrier = true
		stopErr := m.finishStopWithHeldBarrier(context.Background(), s, rt, releaseHW)
		m.publishSnapshot(s)
		if stopErr != nil {
			return fmt.Errorf("%w: %v", context.Canceled, stopErr)
		}
		return context.Canceled
	}
	m.publishSnapshot(s)
	return nil
}

func (s *readerSlot) setWaitingProxy(opGen uint64, proxyName, resolvedMode, reason string) {
	s.stateMu.Lock()
	if s.opGen == opGen && s.state != StateTeardownPending {
		s.state = StateWaitingProxy
		s.proxyName = proxyName
		s.proxyResolved = resolvedMode
		s.waitingReason = reason
		s.lastError = ""
		s.proxyAddr = ""
		s.updatedAt = s.mgr.now()
	}
	s.stateMu.Unlock()
	s.mgr.publishSnapshot(s)
}

// ManualStop persists auto_start=false independently of whether runtime exists,
// cancels any in-flight start/probe immediately, stops any runtime behind hwDone,
// and never swallows DB write errors.
func (m *ReaderManager) ManualStop(ctx context.Context, readerID string, guard ReaderTargetGuard) (StopResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s, err := m.getSlot(readerID)
	if err != nil {
		return StopResult{}, err
	}
	s.stateMu.Lock()
	peekState := s.state
	peekICCID := s.verifiedICCID
	s.stateMu.Unlock()
	if peekState == StateDuplicateICCIDConflict {
		return StopResult{}, ErrDuplicateICCID
	}
	if peekICCID != "" && !strings.HasPrefix(peekICCID, "unassigned:") && !m.isCardOwner(s.id, peekICCID) {
		return StopResult{}, ErrDuplicateICCID
	}

	s.stateMu.Lock()
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.stateMu.Unlock()
		return StopResult{}, ErrTeardownPending
	}
	if err := s.checkGuardLocked(guard); err != nil {
		s.stateMu.Unlock()
		return StopResult{}, err
	}
	if s.state == StateDuplicateICCIDConflict {
		s.stateMu.Unlock()
		return StopResult{}, ErrDuplicateICCID
	}
	if s.lease == LeaseESIM {
		s.stateMu.Unlock()
		return StopResult{}, ErrSlotBusyESIM
	}
	if s.lease == LeaseReconfig {
		s.stateMu.Unlock()
		return StopResult{}, ErrSlotBusy
	}
	targetICCID := s.verifiedICCID
	targetPolicyVer := s.verifiedPolicyVersion
	s.opGen++
	opGen := s.opGen
	ver := s.slotVersionLocked()
	cancel := s.opCancel
	s.opCancel = nil
	rt := s.detachRuntimeLocked()
	s.lease = LeaseReconfig
	s.leaseOpGen = opGen
	s.leaseSessionID = ""
	s.pendingReconnect = false
	s.manualHoldICCID = targetICCID
	s.waitingReason = ""
	if s.state != StateTeardownPending {
		s.state = StateStandby
	}
	s.updatedAt = m.now()
	var cdr *store.V2CallRecord
	if rt != nil {
		cdr = rt.markStopping("manual stop")
	}
	s.stateMu.Unlock()

	defer func() {
		m.reconcileSlotAfterReconfig(s, opGen)
	}()

	if cancel != nil {
		cancel()
	}
	m.finalizeDetachedCall(cdr)
	if rt != nil {
		m.terminateRuntimeSessions(rt, "manual stop")
	}

	var persistErr error
	var newPolicyVer int64
	persisted := false
	if targetICCID != "" && !strings.HasPrefix(targetICCID, "unassigned:") {
		if !m.isCardOwner(s.id, targetICCID) {
			persistErr = ErrDuplicateICCID
		} else {
			expectedVer := targetPolicyVer
			if guard.ExpectedPolicyVersion != nil {
				expectedVer = *guard.ExpectedPolicyVersion
			}
			if expectedVer <= 0 {
				if cur, gErr := m.store.GetSimCard(targetICCID); gErr == nil {
					expectedVer = cur.PolicyVersion
				} else {
					persistErr = gErr
				}
			}
			if persistErr == nil {
				nv, sErr := m.store.SetCardAutoStartChecked(targetICCID, false, expectedVer)
				if sErr != nil {
					persistErr = sErr
				} else {
					persisted = true
					newPolicyVer = nv
					s.stateMu.Lock()
					if s.verifiedICCID == targetICCID {
						s.verifiedPolicyVersion = nv
					}
					s.stateMu.Unlock()
				}
			}
		}
	}

	stopErr := m.stopRuntimeWithBarrier(ctx, s, rt)
	if rt == nil {
		if wErr := s.waitHWIdle(ctx, m.teardownTimeout); wErr != nil && stopErr == nil {
			stopErr = wErr
		}
	}

	res := StopResult{
		SlotVersion:   ver,
		TargetICCID:   targetICCID,
		Stopped:       stopErr == nil,
		Persisted:     persisted,
		PolicyVersion: newPolicyVer,
	}
	if persistErr != nil {
		if stopErr != nil {
			return res, fmt.Errorf("manual stop: persist auto_start=false failed (%w); teardown error: %v", persistErr, stopErr)
		}
		return res, fmt.Errorf("manual stop: stopped slot, but failed to persist auto_start=false: %w", persistErr)
	}
	return res, stopErr
}

// ManualStart verifies target identity/version, persists auto_start=true on the
// verified card, and starts VoWiFi under Strategy A.
func (m *ReaderManager) ManualStart(ctx context.Context, readerID string, guard ReaderTargetGuard) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s, err := m.getSlot(readerID)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.stateMu.Unlock()
		return ErrTeardownPending
	}
	if err := s.checkGuardLocked(guard); err != nil {
		s.stateMu.Unlock()
		return err
	}
	switch s.state {
	case StateESIMBusy:
		s.stateMu.Unlock()
		return ErrSlotBusyESIM
	case StateNeedsReview:
		s.stateMu.Unlock()
		return ErrCardNeedsReview
	case StateDuplicateICCIDConflict:
		s.stateMu.Unlock()
		return ErrDuplicateICCID
	case StateEmpty, StateDisconnected, StateEUICCNoProfile, StateCardIdentityUnknown:
		s.stateMu.Unlock()
		return ErrNoActiveCard
	}
	if s.lease == LeaseCall {
		s.stateMu.Unlock()
		return ErrCallInProgress
	}
	if s.lease == LeaseReconfig {
		s.stateMu.Unlock()
		return ErrSlotBusy
	}
	if s.lease != LeaseNone {
		s.stateMu.Unlock()
		return ErrSlotBusy
	}
	iccid := s.verifiedICCID
	if iccid == "" || strings.HasPrefix(iccid, "unassigned:") {
		s.stateMu.Unlock()
		return ErrNoActiveCard
	}
	expectedVer := s.verifiedPolicyVersion
	if guard.ExpectedPolicyVersion != nil {
		expectedVer = *guard.ExpectedPolicyVersion
	}
	entryOpGen := s.opGen
	entryManualHold := s.isManualHoldForLocked(iccid)
	sel := s.selector
	s.stateMu.Unlock()

	if !m.isCardOwner(s.id, iccid) {
		return ErrDuplicateICCID
	}
	if expectedVer <= 0 {
		cur, gErr := m.store.GetSimCard(iccid)
		if gErr != nil {
			return gErr
		}
		expectedVer = cur.PolicyVersion
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	newVer, err := m.store.SetCardAutoStartChecked(iccid, true, expectedVer)
	if err != nil {
		return err
	}
	card, err := m.store.GetSimCard(iccid)
	if err != nil {
		return err
	}

	s.stateMu.Lock()
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.stateMu.Unlock()
		return ErrTeardownPending
	}
	if s.lease == LeaseESIM || s.state == StateESIMBusy {
		s.stateMu.Unlock()
		return ErrSlotBusyESIM
	}
	if s.lease == LeaseCall {
		s.stateMu.Unlock()
		return ErrCallInProgress
	}
	if s.lease == LeaseReconfig {
		s.stateMu.Unlock()
		return ErrSlotBusy
	}
	if s.lease != LeaseNone {
		s.stateMu.Unlock()
		return ErrSlotBusy
	}
	if s.state == StateNeedsReview {
		s.stateMu.Unlock()
		return ErrCardNeedsReview
	}
	if s.state == StateDuplicateICCIDConflict {
		s.stateMu.Unlock()
		return ErrDuplicateICCID
	}
	if s.opGen != entryOpGen || s.verifiedICCID != iccid || (s.isManualHoldForLocked(iccid) && !entryManualHold) {
		s.stateMu.Unlock()
		return ErrTargetConflict
	}
	if newVer > s.verifiedPolicyVersion {
		s.verifiedPolicyVersion = newVer
	}
	s.manualHoldICCID = ""
	s.opGen++
	opGen := s.opGen
	oldCancel := s.opCancel
	opCtx, opCancel := context.WithCancel(ctx)
	s.opCancel = opCancel
	s.retryProbeGen = 0
	s.state = StateProbing
	defer m.recoverCanceledProbe(s, opCtx, opGen)
	rt := s.detachRuntimeLocked()
	var cdr *store.V2CallRecord
	if rt != nil {
		cdr = rt.markStopping("manual restart")
	}
	s.stateMu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	m.finalizeDetachedCall(cdr)
	if rt != nil {
		m.terminateRuntimeSessions(rt, "manual restart")
		if err := m.stopRuntimeWithBarrier(opCtx, s, rt); err != nil {
			if errors.Is(err, ErrTeardownPending) {
				m.reprobeAfterStop(s, opGen)
			}
			return err
		}
	}
	return m.startVerifiedCard(opCtx, s, opGen, card, sel)
}

func (m *ReaderManager) stopSlotWithoutPersist(ctx context.Context, s *readerSlot, nextState ReaderState, setManualHold bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.stateMu.Lock()
	if s.lease == LeaseESIM {
		s.stateMu.Unlock()
		return ErrSlotBusyESIM
	}
	if s.lease == LeaseReconfig {
		s.stateMu.Unlock()
		return ErrSlotBusy
	}
	s.opGen++
	opGen := s.opGen
	oldCancel := s.opCancel
	s.opCancel = nil
	rt := s.detachRuntimeLocked()
	s.lease = LeaseReconfig
	s.leaseOpGen = opGen
	s.leaseSessionID = ""
	s.pendingReconnect = false
	s.waitingReason = ""
	if setManualHold {
		s.manualHoldICCID = s.verifiedICCID
	} else {
		s.manualHoldICCID = ""
	}
	if s.state != StateTeardownPending {
		s.state = nextState
		if nextState == StateNeedsReview {
			s.lastError = ErrCardNeedsReview.Error()
		}
	}
	s.updatedAt = m.now()
	var cdr *store.V2CallRecord
	if rt != nil {
		cdr = rt.markStopping("policy stop")
	}
	s.stateMu.Unlock()

	defer func() {
		m.reconcileSlotAfterReconfig(s, opGen)
	}()

	if oldCancel != nil {
		oldCancel()
	}
	m.finalizeDetachedCall(cdr)
	if rt != nil {
		m.terminateRuntimeSessions(rt, "policy stop")
	}
	stopErr := m.stopRuntimeWithBarrier(ctx, s, rt)
	if rt == nil {
		if wErr := s.waitHWIdle(ctx, m.teardownTimeout); wErr != nil && stopErr == nil {
			stopErr = wErr
		}
	}
	return stopErr
}

func (m *ReaderManager) reconcileSlotAfterReconfig(s *readerSlot, opGen uint64) {
	for {
		s.stateMu.Lock()
		iccid := s.verifiedICCID
		present := s.present
		st := s.state
		curOpGen := s.opGen
		s.stateMu.Unlock()

		var latest store.SimCard
		var hasLatest bool
		if m.store != nil && iccid != "" && present && curOpGen == opGen && (st == StateNeedsReview || st == StateStandby) {
			if c, err := m.store.GetSimCard(iccid); err == nil {
				latest = c
				hasLatest = true
			}
		}

		var cardToWake *store.SimCard
		s.stateMu.Lock()
		if hasLatest && s.opGen == opGen && s.verifiedICCID == iccid && s.present && s.verifiedPolicyVersion > latest.PolicyVersion {
			s.stateMu.Unlock()
			continue
		}
		if s.lease == LeaseReconfig && s.leaseOpGen == opGen {
			s.lease = LeaseNone
			s.leaseOpGen = 0
		}
		if hasLatest && s.opGen == opGen && s.verifiedICCID == iccid && s.present && s.lease == LeaseNone {
			if latest.PolicyVersion > s.verifiedPolicyVersion {
				s.verifiedPolicyVersion = latest.PolicyVersion
			}
			if latest.NeedsReview && s.state == StateStandby {
				s.state = StateNeedsReview
				s.lastError = ErrCardNeedsReview.Error()
				s.updatedAt = m.now()
			} else if !latest.NeedsReview && s.state == StateNeedsReview {
				s.state = StateStandby
				s.lastError = ""
				s.updatedAt = m.now()
				if latest.AutoStart && !s.isManualHoldForLocked(iccid) {
					cp := latest
					cardToWake = &cp
				}
			}
		}
		s.stateMu.Unlock()

		m.publishSnapshot(s)
		if cardToWake != nil {
			m.spawnBG(func() {
				m.triggerCardStartAsync(context.Background(), s, *cardToWake)
			})
		}
		return
	}
}

// UpdateCardPolicy applies a CAS-checked policy patch. If the card is currently
// in a call and connection parameters change, pending_reconnect is marked and
// applied automatically once the call ends.
func (m *ReaderManager) UpdateCardPolicy(ctx context.Context, iccid string, expectedPolicyVersion int64, patch store.SimCardPolicyPatch) (store.SimCard, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return store.SimCard{}, err
	}
	updated, err := m.store.UpdateSimCardPolicy(iccid, expectedPolicyVersion, patch)
	if err != nil {
		return updated, err
	}
	m.mu.RLock()
	ownerID := m.activeCardOwner[updated.ICCID]
	s := m.slots[ownerID]
	m.mu.RUnlock()
	if s == nil {
		return updated, nil
	}
	connChanged := patch.PIN != nil || patch.IMEI != nil || patch.UserAgent != nil ||
		patch.EPDGOverride != nil || patch.APNOverride != nil || patch.EPDGSkipCertVerify != nil ||
		patch.CarrierOverridesYAML != nil || patch.ProxyMode != nil || patch.ProxyID != nil

	s.stateMu.Lock()
	if s.verifiedICCID != updated.ICCID {
		s.stateMu.Unlock()
		return updated, nil
	}
	if updated.PolicyVersion < s.verifiedPolicyVersion {
		s.stateMu.Unlock()
		return updated, nil
	}
	s.verifiedPolicyVersion = updated.PolicyVersion
	state := s.state
	lease := s.lease
	clearedReview := false
	if !updated.NeedsReview && s.state == StateNeedsReview && s.lease == LeaseNone && s.present {
		s.state = StateStandby
		s.lastError = ""
		s.updatedAt = m.now()
		state = StateStandby
		clearedReview = true
	}
	if updated.NeedsReview {
		s.stateMu.Unlock()
		_ = m.stopSlotWithoutPersist(ctx, s, StateNeedsReview, false)
		return updated, nil
	}
	if !updated.AutoStart && (state == StateStarting || state == StateRegistering || state == StateReady || state == StateWaitingProxy) {
		s.stateMu.Unlock()
		_ = m.stopSlotWithoutPersist(ctx, s, StateStandby, true)
		return updated, nil
	}
	if connChanged && lease == LeaseCall {
		s.pendingReconnect = true
		s.updatedAt = m.now()
		s.stateMu.Unlock()
		m.publishSnapshot(s)
		return updated, nil
	}
	needWake := updated.AutoStart && !s.isManualHoldForLocked(updated.ICCID) &&
		(clearedReview || state == StateWaitingProxy || (connChanged && (state == StateReady || state == StateRegistering || state == StateStarting)))
	s.stateMu.Unlock()
	if clearedReview {
		m.publishSnapshot(s)
	}
	if needWake {
		m.triggerCardStartAsync(ctx, s, updated)
	}
	return updated, nil
}

// OnProxyConfigChanged scans ALL slots (including waiting_proxy slots without
// any runtime) to wake newly resolvable cards and transition active cards whose
// egress disappeared or changed under Strategy A.
func (m *ReaderManager) OnProxyConfigChanged(ctx context.Context) []string {
	// Invalidate lookups in StateProbing too, even if there is no runtime.
	changeRev := m.proxyRevision.Add(1)
	if m.proxies == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.RLock()
	slots := make([]*readerSlot, 0, len(m.slots))
	for _, s := range m.slots {
		slots = append(slots, s)
	}
	m.mu.RUnlock()

	var touched []string
	for _, s := range slots {
		s.stateMu.Lock()
		st := s.state
		iccid := s.verifiedICCID
		oldAddr := s.proxyAddr
		oldMode := s.proxyResolved
		observedGen := s.opGen
		manualHold := s.isManualHoldForLocked(iccid)
		s.stateMu.Unlock()

		if iccid == "" || manualHold || st == StateTeardownPending || st == StateESIMBusy || st == StateNeedsReview || st == StateDuplicateICCIDConflict {
			continue
		}
		card, err := m.store.GetSimCard(iccid)
		if err != nil || !card.AutoStart || card.NeedsReview {
			continue
		}
		newAddr, newName, newMode, reason, pErr := m.proxies.ResolveForCard(card)

		if st == StateWaitingProxy {
			if pErr == nil {
				touched = append(touched, s.id)
				m.restartIfCurrent(ctx, s, card, observedGen, changeRev)
			} else {
				s.stateMu.Lock()
				if s.state == StateWaitingProxy && s.verifiedICCID == iccid && s.opGen == observedGen && changeRev == m.proxyRevision.Load() {
					s.waitingReason = reason
					s.proxyName = newName
					s.proxyResolved = newMode
					s.updatedAt = m.now()
				}
				s.stateMu.Unlock()
				m.publishSnapshot(s)
			}
			continue
		}
		if st == StateReady || st == StateRegistering || st == StateStarting {
			if pErr == nil && newAddr == oldAddr && newMode == oldMode {
				continue
			}
			touched = append(touched, s.id)
			m.restartIfCurrent(ctx, s, card, observedGen, changeRev)
		}
	}
	return touched
}

func (m *ReaderManager) triggerCardStartAsync(ctx context.Context, s *readerSlot, card store.SimCard) {
	m.restartIfCurrent(ctx, s, card, 0, 0)
}

func (m *ReaderManager) restartIfCurrent(ctx context.Context, s *readerSlot, card store.SimCard, observedGen, changeRev uint64) {
	s.stateMu.Lock()
	if changeRev != 0 && (s.opGen != observedGen || changeRev != m.proxyRevision.Load()) {
		s.stateMu.Unlock()
		return
	}
	// Acquire the current lease in the same critical section as restart.
	if s.lease == LeaseCall && s.verifiedICCID == card.ICCID && !s.isManualHoldForLocked(card.ICCID) {
		s.pendingReconnect = true
		s.updatedAt = m.now()
		s.stateMu.Unlock()
		m.publishSnapshot(s)
		return
	}
	if s.verifiedICCID != card.ICCID || s.isManualHoldForLocked(card.ICCID) || s.state == StateTeardownPending || s.lease != LeaseNone {
		s.stateMu.Unlock()
		return
	}
	s.opGen++
	opGen := s.opGen
	oldCancel := s.opCancel
	opCtx, opCancel := context.WithCancel(ctx)
	s.opCancel = opCancel
	s.retryProbeGen = 0
	s.state = StateProbing
	defer m.recoverCanceledProbe(s, opCtx, opGen)
	rt := s.detachRuntimeLocked()
	s.pendingReconnect = false
	sel := s.selector
	var cdr *store.V2CallRecord
	if rt != nil {
		cdr = rt.markStopping("reconnecting card")
	}
	s.stateMu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	m.finalizeDetachedCall(cdr)
	if rt != nil {
		m.terminateRuntimeSessions(rt, "reconnecting card")
		if err := m.stopRuntimeWithBarrier(opCtx, s, rt); err != nil {
			if errors.Is(err, ErrTeardownPending) {
				m.reprobeAfterStop(s, opGen)
			}
			return
		}
	}
	_ = m.startVerifiedCard(opCtx, s, opGen, card, sel)
}

func (m *ReaderManager) EffectiveConfigForSlot(readerID string) (EffectiveConfig, error) {
	s, err := m.getSlot(readerID)
	if err != nil {
		return EffectiveConfig{}, err
	}
	s.stateMu.Lock()
	rdr := s.reader
	iccid := s.verifiedICCID
	s.stateMu.Unlock()

	cfg := EffectiveConfig{
		IMEI:            rdr.DefaultIMEI,
		IMEISource:      "reader-default",
		UserAgent:       rdr.DefaultUserAgent,
		UserAgentSource: "reader-default",
		APN:             "ims",
		APNSource:       "carrier-preset",
	}
	if cfg.UserAgent == "" {
		cfg.UserAgentSource = "default"
	}
	if iccid == "" {
		return cfg, nil
	}
	card, err := m.store.GetSimCard(iccid)
	if err != nil {
		return cfg, nil
	}
	if strings.TrimSpace(card.CarrierOverridesYAML) != "" {
		var doc struct {
			CarrierOverrides map[string]struct {
				APN                *string `yaml:"apn"`
				DeviceIdentityIMEI *string `yaml:"device_identity_imei"`
				IMSUserAgent       *string `yaml:"ims_user_agent"`
			} `yaml:"carrier_overrides"`
		}
		if yaml.Unmarshal([]byte(card.CarrierOverridesYAML), &doc) == nil {
			key := strings.TrimSpace(card.MCC) + "/" + strings.TrimSpace(card.MNC)
			if ov, ok := doc.CarrierOverrides[key]; ok {
				if ov.APN != nil && strings.TrimSpace(*ov.APN) != "" {
					cfg.APN = strings.TrimSpace(*ov.APN)
					cfg.APNSource = "carrier-override"
				}
				if ov.DeviceIdentityIMEI != nil && strings.TrimSpace(*ov.DeviceIdentityIMEI) != "" {
					cfg.IMEI = strings.TrimSpace(*ov.DeviceIdentityIMEI)
					cfg.IMEISource = "carrier-override"
				}
				if ov.IMSUserAgent != nil && strings.TrimSpace(*ov.IMSUserAgent) != "" {
					cfg.UserAgent = strings.TrimSpace(*ov.IMSUserAgent)
					cfg.UserAgentSource = "carrier-override"
				}
			}
		}
	}
	if apn := strings.TrimSpace(card.APNOverride); apn != "" {
		cfg.APN = apn
		cfg.APNSource = "card"
	}
	if imei := strings.TrimSpace(card.IMEI); imei != "" {
		cfg.IMEI = imei
		cfg.IMEISource = "card"
	}
	if ua := strings.TrimSpace(card.UserAgent); ua != "" {
		cfg.UserAgent = ua
		cfg.UserAgentSource = "card"
	}
	return cfg, nil
}

func (m *ReaderManager) Close() error {
	m.mu.Lock()
	m.closed = true
	slots := make([]*readerSlot, 0, len(m.slots))
	for _, s := range m.slots {
		slots = append(slots, s)
	}
	m.mu.Unlock()
	m.closeOnce.Do(func() {
		if m.stopSweep != nil {
			close(m.stopSweep)
		}
		if m.closeCh != nil {
			close(m.closeCh)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), m.teardownTimeout)
	defer cancel()
	for _, s := range slots {
		rt, c, cdr := s.invalidateAndDetachLocked(false, StateDisconnected, "manager closed")
		if c != nil {
			c()
		}
		m.finalizeDetachedCall(cdr)
		_ = m.stopRuntimeWithBarrier(ctx, s, rt)
		m.releaseAllOwnedBy(s.id)
	}
	m.bgWG.Wait()
	return nil
}

// core.Host implementation on *readerRuntime with strict ownership gating.

func (m *ReaderManager) finalizeDetachedCall(cdr *store.V2CallRecord) {
	if cdr == nil || m.store == nil {
		return
	}
	if _, err := m.store.UpsertCall(*cdr); err != nil {
		m.logger.Warn("finalize detached call record failed", "card_iccid", cdr.CardICCID, "call_id", cdr.CallID, "error", err)
	}
}

func (rt *readerRuntime) recordEndedCallIDLocked(callID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	if rt.endedCallIDs == nil {
		rt.endedCallIDs = make(map[string]struct{})
	} else if len(rt.endedCallIDs) > 128 {
		clear(rt.endedCallIDs)
	}
	rt.endedCallIDs[callID] = struct{}{}
}

func (rt *readerRuntime) markStopping(reason string) *store.V2CallRecord {
	rt.mu.Lock()
	var cdr *store.V2CallRecord
	cid := strings.TrimSpace(rt.activeCallID)
	if cid == "" {
		cid = strings.TrimSpace(rt.lastCallID)
	}
	if cid != "" && isActiveReaderCallState(rt.lastCallState) {
		if _, done := rt.endedCallIDs[cid]; !done {
			rt.recordEndedCallIDLocked(cid)
			now := rt.mgr.now()
			dir := rt.lastCallDir
			if dir == "" {
				dir = "out"
			}
			cdr = &store.V2CallRecord{
				CardICCID: rt.cardICCID,
				ReaderID:  rt.readerID,
				CallID:    cid,
				Direction: dir,
				Peer:      rt.lastCallPeer,
				State:     "ended",
				Codec:     rt.lastCallCodec,
				Reason:    reason,
				StartedAt: now,
				EndedAt:   &now,
			}
		}
		rt.lastCallState = "ended"
	}
	rt.stopped = true
	sub := rt.callSub
	rt.callSub = nil
	rt.activeSessionID = ""
	rt.activeCallID = ""
	rt.closeIncomingDoneLocked()
	rt.mu.Unlock()
	if sub != nil {
		sub.emit(sipbridge.CallEvent{State: "ended", Reason: reason})
		sub.close()
	}
	return cdr
}

func (rt *readerRuntime) closeIncomingDoneLocked() {
	if rt.incomingDone != nil {
		close(rt.incomingDone)
		rt.incomingDone = nil
		rt.incomingCallID = ""
		rt.incomingSessionID = ""
	}
}

func (rt *readerRuntime) isCurrentOwner() bool {
	rt.mgr.mu.RLock()
	owner := rt.mgr.activeCardOwner[rt.cardICCID]
	rt.mgr.mu.RUnlock()
	if owner != rt.readerID {
		return false
	}
	rt.slot.stateMu.Lock()
	slotMatches := rt.slot.runtime == rt && rt.slot.opGen == rt.opGen
	rt.slot.stateMu.Unlock()
	if !slotMatches {
		return false
	}
	rt.mu.RLock()
	stopped := rt.stopped
	rt.mu.RUnlock()
	return !stopped
}

func (rt *readerRuntime) ExchangeAPDUs(requestJSON string) (string, error) {
	if !rt.isCurrentOwner() {
		return "", errors.New("gateway: stale runtime cannot access PC/SC reader")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return rt.mgr.pcsc.BatchExchange(ctx, rt.selector, rt.cardICCID, requestJSON)
}

func (rt *readerRuntime) StoreSMS(eventJSON string) error {
	if !rt.isCurrentOwner() {
		return errors.New("gateway: stale runtime cannot persist SMS")
	}
	var ev struct {
		MessageID       string `json:"message_id"`
		SIMID           string `json:"sim_id"`
		Sender          string `json:"sender"`
		SenderKind      string `json:"sender_kind"`
		Content         string `json:"content"`
		At              string `json:"at"`
		ConcatReference int    `json:"concat_reference"`
		ConcatRefBits   int    `json:"concat_ref_bits"`
		ConcatTotal     int    `json:"concat_total"`
		ConcatSequence  int    `json:"concat_sequence"`
		ConcatAlphabet  string `json:"concat_alphabet"`
		ConcatPayload   string `json:"concat_payload"`
		ConcatLock      *int   `json:"concat_lock"`
		ConcatShift     *int   `json:"concat_shift"`
	}
	if err := json.Unmarshal([]byte(eventJSON), &ev); err != nil {
		return err
	}
	if ev.ConcatTotal > 1 {
		var payload []byte
		if strings.TrimSpace(ev.ConcatPayload) != "" {
			decoded, err := hex.DecodeString(strings.TrimSpace(ev.ConcatPayload))
			if err != nil {
				return fmt.Errorf("invalid concat_payload hex: %w", err)
			}
			payload = decoded
		}
		lockShift, singleShift := -1, -1
		if ev.ConcatLock != nil {
			lockShift = *ev.ConcatLock
		}
		if ev.ConcatShift != nil {
			singleShift = *ev.ConcatShift
		}
		part := store.SMSPart{
			CardICCID:    rt.cardICCID,
			ReaderID:     rt.readerID,
			SIM:          strings.TrimSpace(ev.SIMID),
			MessageID:    ev.MessageID,
			Sender:       ev.Sender,
			SenderKind:   ev.SenderKind,
			Content:      ev.Content,
			At:           ev.At,
			RefBits:      ev.ConcatRefBits,
			Ref:          ev.ConcatReference,
			Total:        ev.ConcatTotal,
			Seq:          ev.ConcatSequence,
			Alphabet:     ev.ConcatAlphabet,
			Payload:      payload,
			LockingShift: lockShift,
			SingleShift:  singleShift,
		}
		res, err := rt.mgr.store.SaveSMSPart(context.Background(), part, rt.mgr.now(), nil, store.ConcatTimeout(concatSMSTimeout))
		if err != nil {
			return err
		}
		for _, msg := range res.Messages {
			rt.mgr.publish(ReaderEvent{Type: "sms", ReaderID: rt.readerID, CardICCID: rt.cardICCID, Payload: msg})
		}
		return nil
	}
	ts := rt.mgr.now()
	if parsed, err := time.Parse(time.RFC3339Nano, ev.At); err == nil {
		ts = parsed.UTC()
	}
	msg, inserted, err := rt.mgr.store.SaveMessage(store.V2Message{
		CardICCID: rt.cardICCID,
		ReaderID:  rt.readerID,
		Direction: "in",
		Peer:      ev.Sender,
		Body:      ev.Content,
		Status:    "received",
		DedupKey:  ev.MessageID,
		Read:      false,
		CreatedAt: ts,
	})
	if err != nil {
		return err
	}
	if inserted {
		rt.mgr.publish(ReaderEvent{Type: "sms", ReaderID: rt.readerID, CardICCID: rt.cardICCID, Payload: msg})
	}
	return nil
}

func (rt *readerRuntime) OnEvent(eventJSON string) {
	if !rt.isCurrentOwner() {
		return
	}
	var raw struct {
		Type           string     `json:"type"`
		Phase          string     `json:"phase"`
		Registered     bool       `json:"registered"`
		MessagingReady bool       `json:"messaging_ready"`
		CallReady      bool       `json:"call_ready"`
		Carrier        string     `json:"carrier"`
		EPDG           string     `json:"epdg"`
		MSISDN         string     `json:"msisdn"`
		MCC            string     `json:"mcc"`
		MNC            string     `json:"mnc"`
		Error          string     `json:"error"`
		Call           CallStatus `json:"call"`
	}
	if err := json.Unmarshal([]byte(eventJSON), &raw); err != nil || raw.Type != "status" {
		return
	}

	var (
		notifyIncoming      *CallSessionHandle
		incomingDone        chan struct{}
		callEvent           *sipbridge.CallEvent
		targetSub           *callEventSub
		termSub             *callEventSub
		endedSessionID      string
		supersededSessionID string
		supersededSub       *callEventSub
		supersededCDR       *store.V2CallRecord
		persistRec          *store.V2CallRecord
		terminal            bool
		newSlotState        ReaderState
		updateSlot          bool
	)

	rt.slot.stateMu.Lock()
	if rt.slot.runtime != rt || rt.slot.opGen != rt.opGen {
		rt.slot.stateMu.Unlock()
		return
	}
	rt.mu.Lock()
	if rt.stopped {
		rt.mu.Unlock()
		rt.slot.stateMu.Unlock()
		return
	}
	rt.registered = raw.Registered
	rt.messagingReady = raw.MessagingReady
	rt.callReady = raw.CallReady
	rt.carrier = raw.Carrier
	rt.epdg = raw.EPDG
	if raw.MSISDN != "" {
		rt.msisdn = raw.MSISDN
	}
	if raw.MCC != "" {
		rt.mcc = raw.MCC
	}
	if raw.MNC != "" {
		rt.mnc = raw.MNC
	}
	rt.lastError = raw.Error

	phaseLower := strings.ToLower(strings.TrimSpace(raw.Phase))
	switch {
	case raw.Registered || phaseLower == "ready" || phaseLower == "registered":
		newSlotState = StateReady
		updateSlot = rt.slot.state != StateESIMBusy && rt.slot.state != StateTeardownPending
	case phaseLower == "failed":
		newSlotState = StateError
		updateSlot = rt.slot.state != StateESIMBusy && rt.slot.state != StateTeardownPending
	case phaseLower != "":
		if rt.slot.state == StateStarting || rt.slot.state == StateRegistering {
			newSlotState = StateRegistering
			updateSlot = true
		}
	}
	if updateSlot {
		rt.slot.state = newSlotState
		rt.slot.lastError = raw.Error
		rt.slot.updatedAt = rt.mgr.now()
	}

	call := raw.Call
	prevCallID := rt.lastCallID
	prevCallState := rt.lastCallState
	prevCallDir := rt.lastCallDir
	prevCallPeer := rt.lastCallPeer
	prevCallCodec := rt.lastCallCodec
	normState := strings.ToLower(strings.TrimSpace(call.State))
	callID := strings.TrimSpace(call.CallID)
	staleCallEvent := false
	if callID != "" {
		_, alreadyEnded := rt.endedCallIDs[callID]
		isTermOrIdle := normState == "ended" || normState == "failed" || normState == "idle" || normState == ""
		if alreadyEnded || (rt.activeCallID != "" && callID != rt.activeCallID && isTermOrIdle) {
			staleCallEvent = true
		}
	}
	if !staleCallEvent {
		implicitDisconnect := isActiveReaderCallState(prevCallState) &&
			(phaseLower == "failed" || phaseLower == "stopped" || normState == "" || normState == "idle")
		if implicitDisconnect {
			termState := "ended"
			if phaseLower == "failed" || raw.Error != "" {
				termState = "failed"
			}
			if call.CallID == "" {
				call.CallID = prevCallID
			}
			if call.Direction == "" {
				call.Direction = prevCallDir
			}
			if call.Peer == "" {
				call.Peer = prevCallPeer
			}
			if call.Codec == "" {
				call.Codec = prevCallCodec
			}
			if call.LastError == "" {
				call.LastError = raw.Error
			}
			call.State = termState
			normState = termState
			callID = strings.TrimSpace(call.CallID)
		}
		if isActiveReaderCallState(normState) && callID != "" && rt.activeCallID != "" && callID != rt.activeCallID {
			// Missed terminal event between two calls on the same runtime: revoke
			// the previous session and finalize its CDR before binding the new call.
			prevActiveID := rt.activeCallID
			supersededSessionID = rt.activeSessionID
			supersededSub = rt.callSub
			rt.callSub = nil
			rt.activeSessionID = ""
			rt.activeCallID = ""
			rt.closeIncomingDoneLocked()
			rt.recordEndedCallIDLocked(prevActiveID)
			now := rt.mgr.now()
			dir := prevCallDir
			if dir == "" {
				dir = "out"
			}
			supersededCDR = &store.V2CallRecord{
				CardICCID: rt.cardICCID,
				ReaderID:  rt.readerID,
				CallID:    prevActiveID,
				Direction: dir,
				Peer:      prevCallPeer,
				State:     "ended",
				Codec:     prevCallCodec,
				Reason:    "superseded by new call",
				StartedAt: now,
				EndedAt:   &now,
			}
			if rt.slot.lease == LeaseCall && (supersededSessionID == "" || rt.slot.leaseSessionID == supersededSessionID) {
				rt.slot.lease = LeaseNone
				rt.slot.leaseSessionID = ""
			}
		}
		if isActiveReaderCallState(normState) && callID != "" && rt.activeSessionID != "" && rt.activeCallID == "" {
			rt.activeCallID = callID
		}
		rt.call = call
		earlyChanged := normState == "early" && call.EarlyMedia != rt.lastCallEarlyMedia
		stateChanged := call.CallID != rt.lastCallID || normState != rt.lastCallState || earlyChanged
		if stateChanged {
			rt.lastCallID = call.CallID
			rt.lastCallState = normState
			rt.lastCallEarlyMedia = call.EarlyMedia
			if call.Direction != "" {
				rt.lastCallDir = call.Direction
			}
			if call.Peer != "" {
				rt.lastCallPeer = call.Peer
			}
			if call.Codec != "" {
				rt.lastCallCodec = call.Codec
			}
			switch normState {
			case "early":
				if rt.callSub != nil {
					targetSub = rt.callSub
					callEvent = &sipbridge.CallEvent{State: "early", EarlyMedia: call.EarlyMedia}
				}
			case "active":
				if rt.callSub != nil {
					targetSub = rt.callSub
					callEvent = &sipbridge.CallEvent{State: "active"}
				}
			case "ended", "idle":
				if isActiveReaderCallState(prevCallState) || normState == "ended" {
					terminal = true
					termSub = rt.callSub
					rt.callSub = nil
					targetSub = termSub
					endedSessionID = rt.activeSessionID
					rt.recordEndedCallIDLocked(callID)
					rt.recordEndedCallIDLocked(rt.activeCallID)
					rt.activeCallID = ""
					rt.activeSessionID = ""
					if termSub != nil {
						callEvent = &sipbridge.CallEvent{State: "ended", Reason: call.LastError}
					}
				}
			case "failed":
				terminal = true
				termSub = rt.callSub
				rt.callSub = nil
				targetSub = termSub
				endedSessionID = rt.activeSessionID
				rt.recordEndedCallIDLocked(callID)
				rt.recordEndedCallIDLocked(rt.activeCallID)
				rt.activeCallID = ""
				rt.activeSessionID = ""
				if termSub != nil {
					callEvent = &sipbridge.CallEvent{State: "failed", Reason: call.LastError}
				}
			}
			if call.Direction == "incoming" && normState == "incoming" && callID != "" && callID != rt.incomingCallID {
				_, wasEnded := rt.endedCallIDs[callID]
				// Atomically claim LeaseCall for incoming calls unless eSIM owns the slot.
				if !wasEnded && rt.slot.lease == LeaseNone {
					incomingDone = make(chan struct{})
					handle := &CallSessionHandle{
						SessionID:  newSessionID(),
						ReaderID:   rt.readerID,
						RuntimeGen: rt.generation,
						OpGen:      rt.opGen,
						ICCID:      rt.cardICCID,
						IMSCallID:  callID,
						Direction:  "in",
						Peer:       call.Peer,
						Runtime:    rt,
					}
					rt.slot.lease = LeaseCall
					rt.slot.leaseSessionID = handle.SessionID
					rt.incomingCallID = callID
					rt.incomingDone = incomingDone
					rt.activeCallID = callID
					rt.activeSessionID = handle.SessionID
					rt.incomingSessionID = handle.SessionID
					notifyIncoming = handle
				}
			}
			if normState == "" || normState == "idle" || normState == "ended" || normState == "failed" {
				if endedSessionID == "" {
					endedSessionID = rt.incomingSessionID
				}
				rt.closeIncomingDoneLocked()
			}
			if callID != "" {
				now := rt.mgr.now()
				rec := store.V2CallRecord{
					CardICCID: rt.cardICCID,
					ReaderID:  rt.readerID,
					CallID:    callID,
					Direction: call.Direction,
					Peer:      call.Peer,
					State:     call.State,
					Codec:     call.Codec,
					Reason:    call.LastError,
					StartedAt: now,
				}
				if normState == "active" {
					rec.AnsweredAt = &now
				}
				if normState == "ended" || normState == "failed" {
					rec.EndedAt = &now
				}
				persistRec = &rec
			}
		}
	}
	var triggerPendingReconnect bool
	if terminal && rt.slot.lease == LeaseCall && (endedSessionID == "" || rt.slot.leaseSessionID == endedSessionID) {
		rt.slot.lease = LeaseNone
		rt.slot.leaseSessionID = ""
		if rt.slot.pendingReconnect {
			rt.slot.pendingReconnect = false
			triggerPendingReconnect = true
		}
	}
	rt.mu.Unlock()
	rt.slot.stateMu.Unlock()

	if supersededSessionID != "" {
		rt.mgr.deleteSession(supersededSessionID)
	}
	if supersededCDR != nil {
		rt.mgr.finalizeDetachedCall(supersededCDR)
	}
	if supersededSub != nil {
		supersededSub.emit(sipbridge.CallEvent{State: "ended", Reason: "superseded by new call"})
		supersededSub.close()
	}
	if notifyIncoming != nil {
		rt.mgr.registerSession(notifyIncoming)
	}
	if terminal && endedSessionID != "" {
		rt.mgr.deleteSession(endedSessionID)
	}
	if persistRec != nil {
		_, _ = rt.mgr.store.UpsertCall(*persistRec)
		rt.mgr.publish(ReaderEvent{Type: "call", ReaderID: rt.readerID, CardICCID: rt.cardICCID, Payload: call})
	}
	if callEvent != nil && targetSub != nil {
		targetSub.emit(*callEvent)
	}
	if terminal && termSub != nil {
		termSub.close()
	}
	if notifyIncoming != nil {
		extIDs := rt.mgr.eligibleIncomingExtensions(rt.readerID, rt.cardICCID)
		rt.mgr.mu.RLock()
		notifier := rt.mgr.notifier
		rt.mgr.mu.RUnlock()
		if notifier != nil && len(extIDs) > 0 {
			hCopy := notifyIncoming
			doneCh := incomingDone
			rt.mgr.spawnBG(func() {
				_, _, err := notifier.NotifyIncomingSession(context.Background(), extIDs, hCopy.SessionID, hCopy.IMSCallID, hCopy.Peer, doneCh)
				if err != nil {
					rt.mgr.logger.Warn("incoming SIP delivery failed", "reader_id", hCopy.ReaderID, "iccid", hCopy.ICCID, "error", err)
				}
			})
		}
	}
	if triggerPendingReconnect {
		if card, err := rt.mgr.store.GetSimCard(rt.cardICCID); err == nil && card.AutoStart && !card.NeedsReview {
			rt.mgr.spawnBG(func() {
				rt.mgr.triggerCardStartAsync(context.Background(), rt.slot, card)
			})
		}
	}
	rt.mgr.publishSnapshot(rt.slot)
}
