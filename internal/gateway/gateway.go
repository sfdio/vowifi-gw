// Package gateway runs one core engine per configured SIM and implements the
// core Host ABI (ExchangeAPDUs, StoreSMS, OnEvent) on Linux.
package gateway

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/apdu"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/egress"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// Engine is the subset of *mobilecore.Engine the gateway uses.
type Engine interface {
	Start(configJSON string) error
	Stop() error
	Status() string
	Command(requestJSON string) (string, error)
	WriteCallPCM(epoch int64, pcm []byte) error
	ReadCallPCM(epoch int64) ([]byte, error)
}

// EngineFactory builds an engine bound to host.
type EngineFactory func(host mobilecore.Host) Engine

// DefaultEngineFactory uses the in-process core.
func DefaultEngineFactory(host mobilecore.Host) Engine { return mobilecore.NewEngine(host) }

// Egress is the subset of *egress.Egress a session uses (faked in tests).
type Egress interface {
	Ensure(ctx context.Context) (string, error)
	Check(ctx context.Context) egress.CheckResult
	Status() egress.Status
	Changed() <-chan struct{}
	Interval() time.Duration
	FailThreshold() int
	Release()
	Close()
}

// ensureTimeout bounds node selection (auto may try several nodes).
const ensureTimeout = 3 * time.Minute

// Session is one SIM: its APDU bridge, engine and host callbacks.
type Session struct {
	ID     string
	cfg    config.SIM
	bridge *apdu.Bridge
	engine Engine
	egress Egress // nil: legacy cfg.Proxy or direct
	store  *store.Store
	notify *notify.Notifier
	log    *slog.Logger

	generation atomic.Int64
	audioBusy  atomic.Bool

	// op serializes Start/Stop and egress reconciliation; mu guards the
	// fields below and is never held across slow egress work.
	op       sync.Mutex
	mu       sync.Mutex
	running  bool
	want     bool   // the user wants the SIM running
	blocked  bool   // engine held stopped because the egress is unhealthy
	fails    int    // consecutive failed periodic egress checks
	lastCall string // call_id|state last written to the call log
	calls    chan callJob
	done     chan struct{}

	// Close drains accepted writes before the owner closes the shared DB.
	storeTasks sync.WaitGroup

	concatTimeout time.Duration
	clock         func() time.Time

	// unattended recovery (supervisor.go)
	recovery       config.Recovery
	superviseEvery time.Duration
	deviceCheck    func(config.Transport) error
	kick           chan struct{}
	rec            recoveryState
	startErr       error // last synchronous Engine.Start error
	startErrKind   string
	closeOnce      sync.Once

	health *healthMonitor // health.go
}

// Deps are shared by all sessions.
type Deps struct {
	Store   *store.Store
	Notify  *notify.Notifier
	Log     *slog.Logger
	Factory EngineFactory
	// OpenTransport overrides transport creation (tests).
	OpenTransport func(config.Transport) (apdu.Transport, error)
	// Egress returns the managed egress for a SIM, or nil.
	Egress func(config.SIM) Egress
	// ConcatTimeout is how long parts of a multipart SMS wait for the rest
	// before the message is stored marked incomplete (default 24h).
	ConcatTimeout time.Duration
	// Clock overrides time.Now (tests).
	Clock func() time.Time
	// Recovery configures unattended restarts (zero value: defaults).
	Recovery config.Recovery
	// SuperviseEvery is the supervisor's check interval (default 1s).
	SuperviseEvery time.Duration
	// DeviceCheck overrides DeviceAvailable (tests).
	DeviceCheck func(config.Transport) error
	// Health configures monitoring and alerts (zero value: defaults).
	Health config.Health
}

// NewSession wires a SIM. The engine is created but not started.
func NewSession(cfg config.SIM, deps Deps) *Session {
	if deps.Factory == nil {
		deps.Factory = DefaultEngineFactory
	}
	if deps.OpenTransport == nil {
		deps.OpenTransport = OpenTransport
	}
	if deps.Log == nil {
		deps.Log = slog.Default()
	}
	s := &Session{ID: cfg.ID, cfg: cfg, store: deps.Store, notify: deps.Notify, log: deps.Log.With("sim", cfg.ID), calls: make(chan callJob, 64), done: make(chan struct{})}
	s.generation.Store(1)
	s.concatTimeout, s.clock = deps.ConcatTimeout, deps.Clock
	s.recovery = deps.Recovery
	s.recovery.ApplyDefaults()
	s.superviseEvery = deps.SuperviseEvery
	if s.superviseEvery <= 0 {
		s.superviseEvery = time.Second
	}
	s.deviceCheck = deps.DeviceCheck
	if s.deviceCheck == nil {
		openTransport := deps.OpenTransport
		s.deviceCheck = func(t config.Transport) error { return DeviceAvailable(t, openTransport) }
	}
	s.kick = make(chan struct{}, 1)
	store.SetConcatDecoder(mobilecore.DecodeConcatUserData)
	if s.concatTimeout <= 0 {
		s.concatTimeout = config.DefaultConcatTimeout
	}
	open := deps.OpenTransport
	s.bridge = apdu.NewBridge(func() (apdu.Transport, error) { return open(cfg.Transport) }, 1)
	s.engine = deps.Factory(s)
	if deps.Egress != nil {
		s.egress = deps.Egress(cfg)
	}
	s.health = newHealthMonitor(deps.Health)
	s.seedActivity()
	s.restoreHealthEpisode()
	go s.callWorker()
	s.storeTasks.Go(s.healthLoop)
	if !s.recovery.Disabled {
		go s.supervise()
	}
	if s.store != nil {
		s.storeTasks.Go(s.concatSweeper)
	}
	if s.egress != nil {
		go s.egressMonitor()
	}
	return s
}

// OpenTransport creates the configured APDU transport.
func OpenTransport(t config.Transport) (apdu.Transport, error) {
	var transport apdu.Transport
	switch t.Type {
	case "at":
		port, err := apdu.OpenSerial(t.Device, t.Baud)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		at, err := apdu.NewATTransport(ctx, port, t.Timeout)
		if err != nil {
			return nil, err
		}
		at.StripLe = t.StripLe
		transport = at
	case "pcsc":
		p, err := apdu.OpenPCSC(t.Reader)
		if err != nil {
			return nil, err
		}
		transport = p
	default:
		return nil, fmt.Errorf("unknown transport %q", t.Type)
	}
	if t.LogicalChannel {
		transport = &apdu.ChannelTransport{Inner: transport}
	}
	return transport, nil
}

// ---- core Host ABI ----

// ExchangeAPDUs executes one serialized batch on the card.
func (s *Session) ExchangeAPDUs(requestJSON string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := s.bridge.ExchangeJSON(ctx, requestJSON)
	if err != nil {
		// apdu errors never contain payloads.
		s.log.Warn("APDU batch failed", "error", err)
	}
	return out, err
}

type smsEvent struct {
	Type       string `json:"type"`
	MessageID  string `json:"message_id"`
	Sender     string `json:"sender"`
	Content    string `json:"content"`
	At         string `json:"at"`
	Generation int64  `json:"generation"`
	// Concatenated SMS (UDH IEI 0x00 / 0x08): the core delivers and
	// acknowledges every part on its own; reassembly happens here.
	// SenderKind is the TP-OA type of number (alphanumeric, international,
	// …), used to keep distinct originators apart when reassembling.
	SenderKind      string `json:"sender_kind"`
	ConcatReference int    `json:"concat_reference"`
	ConcatTotal     int    `json:"concat_total"`
	ConcatSequence  int    `json:"concat_sequence"`
	ConcatRefBits   int    `json:"concat_ref_bits"`
	// The part's undecoded user data (hex), joined before decoding.
	ConcatAlphabet string `json:"concat_alphabet"`
	ConcatPayload  string `json:"concat_payload"`
	ConcatLock     *int   `json:"concat_lock"`
	ConcatShift    *int   `json:"concat_shift"`
}

func langOrNone(v *int) int {
	if v == nil {
		return -1
	}
	return *v
}

// StoreSMS durably and idempotently stores an inbound SMS before returning.
func (s *Session) StoreSMS(eventJSON string) error {
	var event smsEvent
	if err := json.Unmarshal([]byte(eventJSON), &event); err != nil {
		return fmt.Errorf("invalid sms event: %w", err)
	}
	if s.store == nil {
		return errors.New("no SMS store configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if event.ConcatTotal > 1 {
		// Store the part durably (the core RP-ACKs it once we return) and
		// notify only the reassembled message.
		part := store.SMSPart{SIM: s.ID, MessageID: event.MessageID, Sender: event.Sender, SenderKind: event.SenderKind, Content: event.Content, At: event.At, RefBits: event.ConcatRefBits, Ref: event.ConcatReference, Total: event.ConcatTotal, Seq: event.ConcatSequence,
			LockingShift: langOrNone(event.ConcatLock), SingleShift: langOrNone(event.ConcatShift)}
		if event.ConcatAlphabet != "" {
			if raw, err := hex.DecodeString(event.ConcatPayload); err == nil {
				part.Alphabet, part.Payload = event.ConcatAlphabet, raw
			}
		}
		// The store first settles parts of this key that reached the
		// timeout, so a part never joins parts a missed or failed sweep
		// should already have stored as incomplete.
		res, err := s.store.SaveSMSPart(ctx, part, s.now(), s.outboxHook, store.ConcatTimeout(s.concatTimeout))
		switch {
		case errors.Is(err, store.ErrInvalidPart):
			// Never withhold the acknowledgement for a malformed header:
			// the network would retransmit the part forever. Keep its text
			// as a standalone message.
			s.log.Warn("SMS part with invalid concatenation header stored as a standalone message", "message_id", event.MessageID)
		case err != nil:
			return err
		default:
			if res.Inserted {
				s.log.Info("SMS part stored", "message_id", event.MessageID, "seq", event.ConcatSequence, "total", event.ConcatTotal)
				s.health.noteSMSIn(s.now())
			}
			for _, id := range res.Replaced {
				// Same sender, reference and sequence number with other
				// text: the waiting part is replaced (as on Android) and
				// stored on its own as an incomplete message.
				s.log.Warn("SMS part displaced by a part with the same reference and sequence number; stored on its own as incomplete", "replaced", id, "message_id", event.MessageID, "seq", event.ConcatSequence, "total", event.ConcatTotal)
			}
			logStored(s.log, res.Messages, res.Expired)
			s.notify.Kick()
			return nil
		}
	}
	// The SMS row and its outbox rows commit in one transaction; the core
	// sends the RP-ACK only after this returns nil, so a crash before the
	// commit means a network retransmission, never a stored-but-unnotified
	// message. A retransmission re-runs the idempotent outbox insert.
	inserted, err := s.store.SaveInboundSMS(ctx, store.SMS{SIM: s.ID, MessageID: event.MessageID, Peer: event.Sender, Content: event.Content, At: event.At}, s.outboxHook)
	if err != nil {
		return err
	}
	if inserted {
		s.log.Info("SMS stored", "message_id", event.MessageID)
		s.health.noteSMSIn(s.now())
	}
	s.notify.Kick()
	return nil
}

// logStored logs reassembled messages; those in expired were stored
// incomplete after the reassembly timeout.
func logStored(log *slog.Logger, msgs []store.SMS, expired []string) {
	late := map[string]bool{}
	for _, id := range expired {
		late[id] = true
	}
	for _, m := range msgs {
		if late[m.MessageID] {
			log.Warn("multipart SMS stored incomplete after timeout", "message_id", m.MessageID)
		} else {
			log.Info("SMS stored", "message_id", m.MessageID)
		}
	}
}

// outboxHook queues the notification of m in the transaction storing m.
func (s *Session) outboxHook(ctx context.Context, tx *sql.Tx, m store.SMS) error {
	return s.notify.EnqueueTx(ctx, tx, s.smsNotification(m))
}

// BodySource resolves the text of an SMS notification whose stored body was
// purged from the outbox (notify.Notifier.SetBodySource), from the SMS table.
func BodySource(st *store.Store) func(context.Context, notify.Event) (string, bool) {
	return func(ctx context.Context, e notify.Event) (string, bool) {
		rest, ok := strings.CutPrefix(e.Key, "sms:"+e.SIM+":")
		if !ok || st == nil {
			return "", false
		}
		// Notifications queued by earlier versions for a message a late
		// part rewrote carry a revision suffix.
		if i := strings.LastIndex(rest, ":r"); i > 0 {
			rest = rest[:i]
		}
		return st.InboundSMSContent(ctx, e.SIM, rest)
	}
}

func (s *Session) smsNotification(m store.SMS) notify.Event {
	key := "sms:" + s.ID + ":" + m.MessageID
	return notify.Event{Key: key, Type: "sms", SIM: s.ID, Peer: m.Peer, Content: m.Content, At: m.At}
}

func (s *Session) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// concatSweeper stores multipart messages whose missing parts never came
// (after concatTimeout) with store.IncompleteMarker. It runs once at start
// so parts left over from before a restart are handled too (complete
// messages an earlier version left waiting are delivered right away), and
// after every sweep it sets a timer for the earliest deadline the store
// reports (per expiry partition of compatible encoding), so parts already
// on disk at a restart are stored on time and not only at the next tick or
// new part.
func (s *Session) concatSweeper() {
	interval := s.concatTimeout / 4
	if interval > time.Minute {
		interval = time.Minute
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	wake := time.NewTimer(time.Hour)
	wake.Stop()
	defer wake.Stop()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		swept, err := s.store.SweepSMSParts(ctx, s.ID, s.now(), s.concatTimeout, s.outboxHook)
		cancel()
		switch {
		case err != nil:
			s.log.Warn("expiring SMS parts failed", "error", err)
		case swept.Next.IsZero():
			wake.Stop()
		default:
			wait := swept.Next.Sub(s.now())
			if wait < 0 {
				wait = 0
			}
			wake.Reset(wait + 50*time.Millisecond)
		}
		logStored(s.log, swept.Messages, swept.Expired)
		if len(swept.Messages) > 0 {
			s.notify.Kick()
		}
		select {
		case <-s.done:
			return
		case <-ticker.C:
		case <-wake.C:
		}
	}
}

type statusEvent struct {
	Type  string          `json:"type"`
	Phase string          `json:"phase"`
	Call  *callStatusView `json:"call"`
}

type callStatusView struct {
	State     string `json:"state"`
	Direction string `json:"direction"`
	Peer      string `json:"peer"`
	CallID    string `json:"call_id"`
	StartedAt string `json:"started_at"`
	LastError string `json:"last_error"`
}

// OnEvent must not block: call-log writes go to a worker.
func (s *Session) OnEvent(eventJSON string) {
	var event statusEvent
	if err := json.Unmarshal([]byte(eventJSON), &event); err != nil || event.Type != "status" {
		return
	}
	s.observeCall(event.Call)
	if event.Phase == "failed" || event.Phase == "stopped" {
		s.kickSupervisor()
	}
}

func (s *Session) observeCall(call *callStatusView) {
	if call == nil || call.CallID == "" || call.State == "" || call.State == "idle" {
		return
	}
	key := call.CallID + "|" + call.State
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return
	default:
	}
	if s.lastCall == key {
		s.mu.Unlock()
		return
	}
	newCall := len(s.lastCall) < len(call.CallID) || s.lastCall[:len(call.CallID)] != call.CallID
	newIncoming := call.State == "incoming" && newCall
	s.lastCall = key
	// Register while holding mu so shutdown cannot race a late callback.
	// This also covers writes dispatched outside the queue when it is full.
	s.storeTasks.Add(1)
	s.mu.Unlock()
	if newCall {
		s.health.noteCall(s.now())
	}
	row := store.Call{SIM: s.ID, CallID: call.CallID, Direction: call.Direction, Peer: call.Peer, State: call.State, Error: call.LastError}
	now := time.Now().UTC().Format(time.RFC3339)
	switch call.State {
	case "active":
		row.AnsweredAt = call.StartedAt
		if row.AnsweredAt == "" {
			row.AnsweredAt = now
		}
	case "ended", "failed":
		row.EndedAt = now
	}
	job := callJob{row: row, notify: newIncoming}
	select {
	case s.calls <- job:
	default:
		// Never block the core callback, never lose the row.
		s.log.Warn("call log queue full; writing asynchronously")
		go s.handleCall(job)
	}
}

// callJob is one call-log write, plus the incoming-call notification.
type callJob struct {
	row    store.Call
	notify bool
}

func (s *Session) handleCall(job callJob) {
	defer s.storeTasks.Done()
	if s.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := s.store.UpsertCall(ctx, job.row); err != nil {
			s.log.Warn("call log write failed", "error", err)
		}
		cancel()
	}
	if job.notify {
		if err := s.notify.Send(notify.Event{Key: "call:" + s.ID + ":" + job.row.CallID, Type: "call", SIM: s.ID, Peer: job.row.Peer, State: job.row.State}); err != nil {
			s.log.Error("call notification not queued", "error", err)
		}
	}
}

func (s *Session) callWorker() {
	for job := range s.calls {
		s.handleCall(job)
	}
}

// ---- control ----

// StartConfig renders the core Start JSON for this SIM with its static
// proxy setting (managed egress addresses are filled in by Start).
func (s *Session) StartConfig() (string, error) { return s.startConfig(s.cfg.Proxy) }

func (s *Session) startConfig(proxy string) (string, error) {
	cfg := map[string]any{"generation": s.generation.Load()}
	for key, value := range s.cfg.Card {
		cfg[key] = value
	}
	if proxy != "" {
		cfg["proxy"] = proxy
	}
	if s.cfg.EPDG != "" {
		cfg["epdg"] = s.cfg.EPDG
	}
	if s.cfg.EPDGPort != 0 {
		cfg["epdg_port"] = s.cfg.EPDGPort
	}
	if s.cfg.IMEI != "" {
		cfg["imei"] = s.cfg.IMEI
	}
	if s.cfg.CarrierOverrides != "" {
		cfg["carrier_overrides_yaml"] = s.cfg.CarrierOverrides
	}
	raw, err := json.Marshal(cfg)
	return string(raw), err
}

// Start begins (or restarts) the VoWiFi session with a new reader generation.
// With a managed egress the egress is made healthy first; if it cannot be,
// the engine is not started (fail closed) and the error says why.
func (s *Session) Start() error {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	if s.running && s.engineActiveLocked() {
		s.mu.Unlock()
		return errAlreadyRunning
	}
	s.want = true
	// A manual start clears a give-up or config-error hold.
	s.rec = recoveryState{restarts: s.rec.restarts}
	s.mu.Unlock()
	return s.startOp()
}

var errAlreadyRunning = errors.New("session already running")

// startOp starts the engine. Caller holds op.
func (s *Session) startOp() error {
	s.mu.Lock()
	if s.running {
		if s.engineActiveLocked() {
			s.mu.Unlock()
			return errAlreadyRunning
		}
		// The previous run ended on its own (terminal failure); release it.
		_ = s.engine.Stop()
		_ = s.bridge.Close()
		s.running = false
	}
	s.mu.Unlock()
	proxy := s.cfg.Proxy
	if s.egress != nil {
		ctx, cancel := context.WithTimeout(context.Background(), ensureTimeout)
		addr, err := s.egress.Ensure(ctx)
		cancel()
		if err != nil {
			s.mu.Lock()
			s.blocked = true
			s.mu.Unlock()
			s.log.Warn("egress unavailable; SIM held stopped (fail closed)", "error", err)
			return fmt.Errorf("egress unavailable, not starting (fail closed): %w", err)
		}
		proxy = addr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	gen := s.generation.Add(1)
	s.bridge.SetGeneration(gen)
	cfg, err := s.startConfig(proxy)
	if err != nil {
		return err
	}
	if err := s.engine.Start(cfg); err != nil {
		s.startErr, s.startErrKind = err, classifyStartErr(err)
		return err
	}
	s.startErr, s.startErrKind = nil, ""
	s.running, s.blocked, s.fails = true, false, 0
	return nil
}

// stopEngineLocked stops the engine and releases the reader. Caller holds mu.
func (s *Session) stopEngineLocked() error {
	err := s.engine.Stop()
	s.running = false
	_ = s.bridge.Close()
	return err
}

// egressMonitor re-checks the egress periodically and whenever a proxy core
// exits or comes back.
func (s *Session) egressMonitor() {
	ticker := time.NewTicker(s.egress.Interval())
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			s.reconcileEgress(false)
		case <-s.egress.Changed():
			s.reconcileEgress(true)
		}
	}
}

// reconcileEgress enforces fail-closed: an unhealthy egress stops the engine
// (after FailThreshold consecutive periodic failures, or at once when the
// proxy core died), and a recovered egress restarts a SIM that was stopped
// for that reason.
func (s *Session) reconcileEgress(immediate bool) {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	want, running, blocked := s.want, s.running && s.engineActiveLocked(), s.blocked
	s.mu.Unlock()
	if !want {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	res := s.egress.Check(ctx)
	cancel()
	if res.OK {
		s.mu.Lock()
		s.fails = 0
		s.mu.Unlock()
		if blocked && !running {
			s.log.Info("egress healthy again; restarting SIM")
			if err := s.startOp(); err != nil {
				s.log.Warn("restart after egress recovery failed", "error", err)
			}
		}
		return
	}
	s.mu.Lock()
	s.fails++
	tolerate := !immediate && s.fails < s.egress.FailThreshold() && running
	s.mu.Unlock()
	if tolerate {
		s.log.Warn("egress check failed", "error", res.Error)
		return
	}
	if running {
		s.log.Warn("egress unhealthy; stopping SIM (fail closed)", "error", res.Error)
		s.mu.Lock()
		_ = s.stopEngineLocked()
		s.blocked = true
		s.mu.Unlock()
	}
	s.mu.Lock()
	blocked = s.blocked
	s.mu.Unlock()
	if !blocked {
		return // engine stopped for its own reasons; leave it to the user
	}
	// Try to get a healthy node again (auto re-selects); startOp keeps the
	// engine stopped when that fails.
	if err := s.startOp(); err != nil {
		s.log.Warn("SIM still held stopped", "error", err)
	}
}

// TestEgress never replaces a running session's SOCKS endpoint. Only the
// supervisor may tear down a live route after the configured failures.
func (s *Session) TestEgress(ctx context.Context) (json.RawMessage, error) {
	if s.egress == nil {
		if s.cfg.Proxy == "" {
			return nil, errors.New("this SIM has no proxy or egress configured")
		}
		res := egress.CheckUDP(ctx, s.cfg.Proxy, egress.CheckOptions{DNSTargets: egress.DefaultDNSTargets, STUNTargets: egress.DefaultSTUNTargets})
		raw, _ := json.Marshal(map[string]any{"proxy": s.cfg.Proxy, "state": map[bool]string{true: egress.StateUp, false: egress.StateDown}[res.OK], "last_check": res})
		return raw, nil
	}
	s.op.Lock()
	defer s.op.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-s.done:
		return nil, errors.New("session closed")
	default:
	}
	s.mu.Lock()
	running, blocked := s.running, s.want && s.blocked
	s.mu.Unlock()
	if running {
		result := s.egress.Check(ctx)
		status := s.egress.Status()
		status.LastCheck = &result
		raw, err := json.Marshal(status)
		return raw, err
	}
	ensureCtx, cancel := context.WithTimeout(ctx, ensureTimeout)
	defer cancel()
	_, err := s.egress.Ensure(ensureCtx)
	status := s.egress.Status()
	if err != nil {
		// An old successful probe is not evidence for this failed selection.
		status.State, status.Error = egress.StateError, err.Error()
		if status.LastCheck != nil && status.LastCheck.OK {
			status.LastCheck = nil
		}
	} else if blocked {
		go s.reconcileEgress(true)
	}
	raw, _ := json.Marshal(status)
	return raw, nil
}

// engineActiveLocked reports whether the engine still owns a run.
func (s *Session) engineActiveLocked() bool {
	var status struct {
		Phase    string `json:"phase"`
		Terminal bool   `json:"terminal"`
	}
	if err := json.Unmarshal([]byte(s.engine.Status()), &status); err != nil {
		return true
	}
	switch status.Phase {
	case "idle", "stopped":
		return false
	case "failed":
		return !status.Terminal
	}
	return true
}

// Stop ends the session and releases the reader (and the egress cores).
// It is the user's explicit stop: an open unhealthy spell ends here, at
// once and durably, without a recovery notice (the user's own action
// answers an alert). Waiting for the next health evaluation instead would
// let a Start before it carry the old spell into the new run and send its
// stale recovery notice. If that cannot be saved (after a few retries),
// Stop still stops the SIM but returns the error; the ended spell is saved
// later, at the latest by Close.
func (s *Session) Stop() error {
	err := s.stop()
	if saveErr := s.endHealthSpellByUser(); saveErr != nil {
		err = errors.Join(err, fmt.Errorf("SIM stopped, but the end of its unhealthy spell was not saved: %w", saveErr))
	}
	return err
}

func (s *Session) stop() error {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	s.want, s.blocked, s.fails = false, false, 0
	s.rec = recoveryState{restarts: s.rec.restarts}
	err := s.stopEngineLocked()
	s.mu.Unlock()
	if s.egress != nil {
		s.egress.Release()
	}
	return err
}

// Close stops everything permanently: the process is shutting down. This is
// not a user's stop, so an open spell (and its owed recovery notice) is kept
// for the next start of the daemon.
//
// A health state whose save failed (such as a user's stop whose end of the
// spell was not saved) is saved once more here, as it is in memory, so a
// restart neither brings back a spell the user ended nor forgets one that
// is still open.
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		close(s.done)
		s.mu.Unlock()
		// Wait without mu. The health loop may need it to finish a tick.
		// Keep the call worker alive until all admitted jobs have run.
		s.storeTasks.Wait()
		close(s.calls)
	})
	err := s.stop()
	if s.egress != nil {
		s.egress.Close()
	}
	if saveErr := s.flushHealthEpisode(); saveErr != nil {
		err = errors.Join(err, fmt.Errorf("health alert state not saved at shutdown: %w", saveErr))
	}
	return err
}

// Status returns the engine status JSON with the SIM id added.
func (s *Session) Status() json.RawMessage {
	var status map[string]any
	if err := json.Unmarshal([]byte(s.engine.Status()), &status); err != nil {
		status = map[string]any{"phase": "unknown"}
	}
	status["sim"] = s.ID
	s.mu.Lock()
	status["running"] = s.running && s.engineActiveLocked()
	status["recovery"] = s.recoveryViewLocked()
	blocked := s.blocked
	s.mu.Unlock()
	status["health"] = s.healthView()
	if s.egress != nil {
		status["egress"] = s.egress.Status()
		status["egress_blocked"] = blocked
	} else if s.cfg.Proxy != "" {
		status["egress"] = map[string]any{"proxy": "legacy", "kind": "socks5", "mode": "direct", "socks_addr": s.cfg.Proxy, "state": "unchecked"}
	}
	raw, _ := json.Marshal(status)
	return raw
}

// CallAction runs dial/answer/reject/hangup/dtmf.
func (s *Session) CallAction(action, peer, digit string) (json.RawMessage, error) {
	switch action {
	case "dial", "answer", "reject", "hangup", "dtmf":
	default:
		return nil, fmt.Errorf("unknown call action %q", action)
	}
	request, _ := json.Marshal(map[string]string{"action": action, "peer": peer, "digit": digit})
	out, err := s.engine.Command(string(request))
	if err != nil {
		return nil, err
	}
	s.OnEvent(out)
	return json.RawMessage(out), nil
}

// SendSMS submits an SMS and records it in the outbox.
func (s *Session) SendSMS(ctx context.Context, to, text string) (json.RawMessage, error) {
	request, _ := json.Marshal(map[string]string{"action": "sms", "recipient": to, "text": text})
	out, err := s.engine.Command(string(request))
	if err != nil {
		return nil, err
	}
	var result struct {
		MessageID string `json:"message_id"`
		State     string `json:"state"`
	}
	_ = json.Unmarshal([]byte(out), &result)
	if result.MessageID == "" {
		result.MessageID = fmt.Sprintf("out-%d", time.Now().UnixNano())
	}
	s.health.noteSMSOut(s.now())
	if s.store != nil {
		if _, err := s.store.SaveSMS(ctx, store.SMS{SIM: s.ID, MessageID: result.MessageID, Direction: "out", Peer: to, Content: text, State: result.State}); err != nil {
			s.log.Warn("outgoing SMS not recorded", "error", err)
		}
	}
	return json.RawMessage(out), nil
}

// AcquireAudio grants exclusive use of the PCM bridge to one client.
func (s *Session) AcquireAudio() (release func(), ok bool) {
	if !s.audioBusy.CompareAndSwap(false, true) {
		return nil, false
	}
	return func() { s.audioBusy.Store(false) }, true
}

func (s *Session) ReadCallPCM(epoch int64) ([]byte, error) {
	return s.engine.ReadCallPCM(epoch)
}

func (s *Session) WriteCallPCM(epoch int64, pcm []byte) error {
	return s.engine.WriteCallPCM(epoch, pcm)
}

// AutoStart reports whether the SIM starts at daemon boot.
func (s *Session) AutoStart() bool { return s.cfg.AutoStartEnabled() }
