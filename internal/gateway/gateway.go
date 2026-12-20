// Package gateway runs one core engine per configured SIM and implements the
// core Host ABI (ExchangeAPDUs, StoreSMS, OnEvent) on Linux.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/apdu"
	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// Engine is the subset of *mobilecore.Engine the gateway uses.
type Engine interface {
	Start(configJSON string) error
	Stop() error
	Status() string
	Command(requestJSON string) (string, error)
	WritePCM(pcm []byte) error
	ReadPCM() []byte
}

// EngineFactory builds an engine bound to host.
type EngineFactory func(host mobilecore.Host) Engine

// DefaultEngineFactory uses the in-process core.
func DefaultEngineFactory(host mobilecore.Host) Engine { return mobilecore.NewEngine(host) }

// Session is one SIM: its APDU bridge, engine and host callbacks.
type Session struct {
	ID     string
	cfg    config.SIM
	bridge *apdu.Bridge
	engine Engine
	store  *store.Store
	notify *notify.Notifier
	log    *slog.Logger

	generation atomic.Int64
	audioBusy  atomic.Bool

	mu       sync.Mutex
	running  bool
	lastCall string // call_id|state last written to the call log
	calls    chan store.Call
	done     chan struct{}
}

// Deps are shared by all sessions.
type Deps struct {
	Store   *store.Store
	Notify  *notify.Notifier
	Log     *slog.Logger
	Factory EngineFactory
	// OpenTransport overrides transport creation (tests).
	OpenTransport func(config.Transport) (apdu.Transport, error)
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
	s := &Session{ID: cfg.ID, cfg: cfg, store: deps.Store, notify: deps.Notify, log: deps.Log.With("sim", cfg.ID), calls: make(chan store.Call, 64), done: make(chan struct{})}
	s.generation.Store(1)
	open := deps.OpenTransport
	s.bridge = apdu.NewBridge(func() (apdu.Transport, error) { return open(cfg.Transport) }, 1)
	s.engine = deps.Factory(s)
	go s.callWorker()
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
	inserted, err := s.store.SaveSMS(ctx, store.SMS{SIM: s.ID, MessageID: event.MessageID, Direction: "in", Peer: event.Sender, Content: event.Content, At: event.At})
	if err != nil {
		return err
	}
	if inserted {
		s.log.Info("SMS stored", "message_id", event.MessageID)
		s.notify.Send(notify.Event{Type: "sms", SIM: s.ID, Peer: event.Sender, Content: event.Content, At: event.At})
	}
	return nil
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
}

func (s *Session) observeCall(call *callStatusView) {
	if call == nil || call.CallID == "" || call.State == "" || call.State == "idle" {
		return
	}
	key := call.CallID + "|" + call.State
	s.mu.Lock()
	if s.lastCall == key {
		s.mu.Unlock()
		return
	}
	newIncoming := call.State == "incoming" && (len(s.lastCall) < len(call.CallID) || s.lastCall[:len(call.CallID)] != call.CallID)
	s.lastCall = key
	s.mu.Unlock()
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
	select {
	case s.calls <- row:
	default:
		s.log.Warn("call log queue full")
	}
	if newIncoming {
		s.notify.Send(notify.Event{Type: "call", SIM: s.ID, Peer: call.Peer, State: call.State})
	}
}

func (s *Session) callWorker() {
	for {
		select {
		case <-s.done:
			return
		case row := <-s.calls:
			if s.store == nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := s.store.UpsertCall(ctx, row); err != nil {
				s.log.Warn("call log write failed", "error", err)
			}
			cancel()
		}
	}
}

// ---- control ----

// StartConfig renders the core Start JSON for this SIM.
func (s *Session) StartConfig() (string, error) {
	cfg := map[string]any{"generation": s.generation.Load()}
	for key, value := range s.cfg.Card {
		cfg[key] = value
	}
	if s.cfg.Proxy != "" {
		cfg["proxy"] = s.cfg.Proxy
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
func (s *Session) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		if s.engineActiveLocked() {
			return errors.New("session already running")
		}
		// The previous run ended on its own (terminal failure); release it.
		_ = s.engine.Stop()
		_ = s.bridge.Close()
		s.running = false
	}
	gen := s.generation.Add(1)
	s.bridge.SetGeneration(gen)
	cfg, err := s.StartConfig()
	if err != nil {
		return err
	}
	if err := s.engine.Start(cfg); err != nil {
		return err
	}
	s.running = true
	return nil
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

// Stop ends the session and releases the reader.
func (s *Session) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.engine.Stop()
	s.running = false
	_ = s.bridge.Close()
	return err
}

// Close stops everything permanently.
func (s *Session) Close() error {
	err := s.Stop()
	close(s.done)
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
	s.mu.Unlock()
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

func (s *Session) ReadPCM() []byte           { return s.engine.ReadPCM() }
func (s *Session) WritePCM(pcm []byte) error { return s.engine.WritePCM(pcm) }

// AutoStart reports whether the SIM starts at daemon boot.
func (s *Session) AutoStart() bool { return s.cfg.AutoStartEnabled() }
