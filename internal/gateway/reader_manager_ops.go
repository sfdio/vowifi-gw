package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/uuid"
	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
)

func newSessionID() string {
	return "sess-" + uuid.NewString()
}

func (m *ReaderManager) registerSession(h *CallSessionHandle) {
	m.mu.Lock()
	m.sessions[h.SessionID] = h
	m.mu.Unlock()
}

func (m *ReaderManager) deleteSession(sessionID string) {
	if sessionID == "" {
		return
	}
	m.mu.Lock()
	delete(m.sessions, sessionID)
	m.mu.Unlock()
}

func (m *ReaderManager) terminateRuntimeSessions(rt *readerRuntime, reason string) {
	if rt == nil {
		return
	}
	m.mu.Lock()
	var ids []string
	for sid, h := range m.sessions {
		if h.Runtime == rt {
			ids = append(ids, sid)
			delete(m.sessions, sid)
		}
	}
	m.mu.Unlock()
	_ = reason
	_ = ids
}

func (m *ReaderManager) lookupActiveSession(sessionID string) (*CallSessionHandle, error) {
	h, _, err := m.lookupActiveSessionWithCallID(sessionID)
	return h, err
}

func (m *ReaderManager) lookupActiveSessionWithCallID(sessionID string) (*CallSessionHandle, string, error) {
	m.mu.RLock()
	h, ok := m.sessions[strings.TrimSpace(sessionID)]
	m.mu.RUnlock()
	if !ok || h == nil || h.Runtime == nil || !h.Runtime.isCurrentOwner() {
		return nil, "", ErrSessionEnded
	}
	h.Runtime.mu.RLock()
	stillActive := h.Runtime.activeSessionID == h.SessionID
	expectedCallID := strings.TrimSpace(h.Runtime.activeCallID)
	if expectedCallID == "" {
		expectedCallID = strings.TrimSpace(h.IMSCallID)
	}
	h.Runtime.mu.RUnlock()
	if !stillActive {
		return nil, "", ErrSessionEnded
	}
	return h, expectedCallID, nil
}

// eligibleIncomingExtensions implements dual-mode incoming routing:
//   - Card-bound enabled extensions ring first in priority ASC order.
//   - If card-bound extensions exist, reader default extension is appended ONLY
//     when card.FallbackToReaderExt == true.
//   - If no card-bound enabled extensions exist, reader default extension rings.
func (m *ReaderManager) eligibleIncomingExtensions(readerID, cardICCID string) []string {
	var ids []string
	if exts, err := m.store.ListSIPExtensionsForCard(cardICCID); err == nil {
		for _, e := range exts {
			if e.Enabled && !strings.HasPrefix(e.CardICCID, "unassigned:") {
				ids = append(ids, e.ID)
			}
		}
	}
	hasCardBound := len(ids) > 0
	fallback := true
	if hasCardBound {
		if card, err := m.store.GetSimCard(cardICCID); err == nil {
			fallback = card.FallbackToReaderExt
		} else {
			fallback = false
		}
	}
	if !hasCardBound || fallback {
		if def, err := m.store.GetReaderDefaultSIPExtension(readerID); err == nil && def.Enabled {
			ids = append(ids, def.ID)
		}
	}
	return ids
}

// sipbridge.LineController + sipbridge.SessionController implementation

func (m *ReaderManager) LookupSIPAccount(username string) (string, string, bool) {
	ext, err := m.store.GetSIPExtensionByUsername(username)
	if err != nil || !ext.Enabled || strings.HasPrefix(ext.CardICCID, "unassigned:") {
		return "", "", false
	}
	return ext.ID, ext.Password, true
}

func (m *ReaderManager) resolveSlotForExtension(extID string) (*readerSlot, error) {
	ext, err := m.store.GetSIPExtension(extID)
	if err != nil || !ext.Enabled || strings.HasPrefix(ext.CardICCID, "unassigned:") {
		return nil, ErrNoActiveCard
	}
	switch ext.BindType {
	case "card":
		m.mu.RLock()
		ownerID := m.activeCardOwner[ext.CardICCID]
		s := m.slots[ownerID]
		m.mu.RUnlock()
		if s == nil {
			return nil, ErrNoActiveCard
		}
		return s, nil
	case "reader":
		return m.getSlot(ext.ReaderID)
	default:
		return nil, ErrNoActiveCard
	}
}

func (m *ReaderManager) Dial(ctx context.Context, extID, destination string) (sipbridge.PCMStream, <-chan sipbridge.CallEvent, error) {
	res, err := m.DialSession(ctx, extID, "", destination)
	if err != nil {
		return nil, nil, err
	}
	return res.Stream, res.Events, nil
}

func (m *ReaderManager) DialSession(ctx context.Context, extID, sipCallID, destination string) (sipbridge.DialResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return sipbridge.DialResult{}, err
	}
	s, err := m.resolveSlotForExtension(extID)
	if err != nil {
		return sipbridge.DialResult{}, err
	}
	return m.dialOnSlot(s, extID, sipCallID, destination, ReaderTargetGuard{}, ctx)
}

func (m *ReaderManager) ManualDial(ctx context.Context, readerID string, guard ReaderTargetGuard, destination string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s, err := m.getSlot(readerID)
	if err != nil {
		return "", err
	}
	res, err := m.dialOnSlot(s, "", "", destination, guard, ctx)
	if err != nil {
		return "", err
	}
	return res.SessionID, nil
}

func (m *ReaderManager) dialOnSlot(s *readerSlot, extID, sipCallID, destination string, guard ReaderTargetGuard, callers ...context.Context) (sipbridge.DialResult, error) {
	ctx := context.Background()
	if len(callers) > 0 && callers[0] != nil {
		ctx = callers[0]
	}
	// A slot can now host a different card than it did during SIP lookup.
	// Resolve the expected binding before taking the slot mutex, with no SQL
	// inside the critical section. Reader extensions intentionally follow the slot.
	if extID != "" {
		ext, err := m.store.GetSIPExtension(extID)
		if err != nil || !ext.Enabled {
			return sipbridge.DialResult{}, ErrNoActiveCard
		}
		switch ext.BindType {
		case "card":
			if ext.CardICCID == "" || strings.HasPrefix(ext.CardICCID, "unassigned:") ||
				(guard.ExpectedICCID != "" && guard.ExpectedICCID != ext.CardICCID) {
				return sipbridge.DialResult{}, ErrTargetConflict
			}
			guard.ExpectedICCID = ext.CardICCID
		case "reader":
			if ext.ReaderID != s.id {
				return sipbridge.DialResult{}, ErrTargetConflict
			}
		default:
			return sipbridge.DialResult{}, ErrNoActiveCard
		}
	}
	// Atomically verify target/state/lease, claim LeaseCall, mount CallSessionHandle
	// and callEventSub BEFORE releasing locks and invoking engine.Command("dial").
	s.stateMu.Lock()
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, ErrTeardownPending
	}
	if err := s.checkGuardLocked(guard); err != nil {
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, err
	}
	switch s.lease {
	case LeaseESIM:
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, ErrSlotBusyESIM
	case LeaseCall:
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, ErrCallInProgress
	case LeaseReconfig:
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, ErrSlotBusy
	}
	rt := s.runtime
	if !s.present || s.state != StateReady || rt == nil {
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, ErrNoActiveCard
	}
	if rt.cardICCID != s.verifiedICCID {
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, ErrTargetConflict
	}
	rt.mu.Lock()
	if rt.stopped || rt.callSub != nil || rt.dialPending || isActiveReaderCallState(rt.lastCallState) || rt.incomingDone != nil {
		rt.mu.Unlock()
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, ErrCallInProgress
	}
	sub := newCallEventSub()
	handle := &CallSessionHandle{
		SessionID:   newSessionID(),
		ExtensionID: extID,
		ReaderID:    s.id,
		RuntimeGen:  rt.generation,
		OpGen:       rt.opGen,
		ICCID:       rt.cardICCID,
		SIPCallID:   sipCallID,
		Direction:   "out",
		Peer:        strings.TrimSpace(destination),
		Runtime:     rt,
	}
	rt.callSub = sub
	rt.dialPending = true
	rt.activeCallID = ""
	rt.activeSessionID = handle.SessionID
	s.lease = LeaseCall
	s.leaseSessionID = handle.SessionID
	eng := rt.engine
	rt.mu.Unlock()
	s.stateMu.Unlock()

	m.registerSession(handle)
	req, _ := json.Marshal(map[string]any{"action": "dial", "peer": strings.TrimSpace(destination)})
	err := ctx.Err()
	if err == nil {
		_, err = eng.Command(string(req))
	}
	if err != nil {
		m.deleteSession(handle.SessionID)
		var triggerReconnect bool
		s.stateMu.Lock()
		rt.mu.Lock()
		rt.dialPending = false
		if rt.callSub == sub {
			rt.callSub = nil
		}
		if rt.activeSessionID == handle.SessionID {
			rt.activeSessionID = ""
		}
		rt.mu.Unlock()
		if s.lease == LeaseCall && s.leaseSessionID == handle.SessionID {
			s.lease = LeaseNone
			s.leaseSessionID = ""
			if s.pendingReconnect {
				s.pendingReconnect = false
				triggerReconnect = true
			}
		}
		s.stateMu.Unlock()
		sub.close()
		if triggerReconnect {
			if card, gErr := m.store.GetSimCard(handle.ICCID); gErr == nil && card.AutoStart && !card.NeedsReview {
				m.spawnBG(func() {
					m.triggerCardStartAsync(context.Background(), s, card)
				})
			}
		}
		return sipbridge.DialResult{}, err
	}
	rt.mu.Lock()
	rt.dialPending = false
	rt.mu.Unlock()
	return sipbridge.DialResult{
		SessionID: handle.SessionID,
		Stream:    eng,
		Events:    sub.ch,
	}, nil
}

func (m *ReaderManager) Answer(ctx context.Context, extID string) (sipbridge.PCMStream, error) {
	s, err := m.resolveSlotForExtension(extID)
	if err != nil {
		return nil, err
	}
	s.stateMu.Lock()
	sid := s.leaseSessionID
	s.stateMu.Unlock()
	return m.AnswerSession(ctx, sid)
}

func (m *ReaderManager) AnswerSession(_ context.Context, sessionID string) (sipbridge.PCMStream, error) {
	h, expectedCallID, err := m.lookupActiveSessionWithCallID(sessionID)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{"action": "answer"}
	if expectedCallID != "" {
		payload["call_id"] = expectedCallID
	}
	req, _ := json.Marshal(payload)
	if _, err := h.Runtime.engine.Command(string(req)); err != nil {
		return nil, err
	}
	return h.Runtime.engine, nil
}

func (m *ReaderManager) Reject(extID string) error {
	s, err := m.resolveSlotForExtension(extID)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	sid := s.leaseSessionID
	s.stateMu.Unlock()
	return m.RejectSession(sid)
}

func extractCallStateFromResp(resp string) string {
	var parsed struct {
		Call struct {
			State string `json:"state"`
		} `json:"call"`
	}
	if json.Unmarshal([]byte(resp), &parsed) != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(parsed.Call.State))
}

func (m *ReaderManager) RejectSession(sessionID string) error {
	h, expectedCallID, err := m.lookupActiveSessionWithCallID(sessionID)
	if err != nil {
		return err
	}
	payload := map[string]any{"action": "reject"}
	if expectedCallID != "" {
		payload["call_id"] = expectedCallID
	}
	req, _ := json.Marshal(payload)
	resp, cmdErr := h.Runtime.engine.Command(string(req))
	if cmdErr != nil {
		return cmdErr
	}
	respState := extractCallStateFromResp(resp)
	h.Runtime.mu.RLock()
	curState := h.Runtime.lastCallState
	h.Runtime.mu.RUnlock()
	if isActiveReaderCallState(respState) || isActiveReaderCallState(curState) {
		return nil
	}
	m.releaseSessionIfStillCurrent(h)
	return nil
}

func (m *ReaderManager) Hangup(_ context.Context, extID string) error {
	s, err := m.resolveSlotForExtension(extID)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	sid := s.leaseSessionID
	s.stateMu.Unlock()
	return m.HangupSession(sid)
}

func (m *ReaderManager) HangupSession(sessionID string) error {
	h, expectedCallID, err := m.lookupActiveSessionWithCallID(sessionID)
	if err != nil {
		return err
	}
	payload := map[string]any{"action": "hangup"}
	if expectedCallID != "" {
		payload["call_id"] = expectedCallID
	}
	req, _ := json.Marshal(payload)
	resp, cmdErr := h.Runtime.engine.Command(string(req))
	if cmdErr != nil {
		return cmdErr
	}
	respState := extractCallStateFromResp(resp)
	h.Runtime.mu.RLock()
	curState := h.Runtime.lastCallState
	h.Runtime.mu.RUnlock()
	if isActiveReaderCallState(respState) || isActiveReaderCallState(curState) {
		return nil
	}
	m.releaseSessionIfStillCurrent(h)
	return nil
}

func (m *ReaderManager) releaseSessionIfStillCurrent(h *CallSessionHandle) {
	m.deleteSession(h.SessionID)
	var triggerReconnect bool
	var termSub *callEventSub
	s := h.Runtime.slot
	s.stateMu.Lock()
	rt := h.Runtime
	rt.mu.Lock()
	if rt.activeSessionID == h.SessionID {
		rt.recordEndedCallIDLocked(rt.activeCallID)
		rt.activeCallID = ""
		rt.activeSessionID = ""
		termSub = rt.callSub
		rt.callSub = nil
		rt.lastCallState = "ended"
		rt.closeIncomingDoneLocked()
	}
	rt.mu.Unlock()
	if s.lease == LeaseCall && s.leaseSessionID == h.SessionID {
		s.lease = LeaseNone
		s.leaseSessionID = ""
		if s.pendingReconnect {
			s.pendingReconnect = false
			triggerReconnect = true
		}
	}
	s.stateMu.Unlock()
	if termSub != nil {
		termSub.emit(sipbridge.CallEvent{State: "ended", Reason: "hangup"})
		termSub.close()
	}
	if triggerReconnect {
		if card, err := m.store.GetSimCard(h.ICCID); err == nil && card.AutoStart && !card.NeedsReview {
			m.spawnBG(func() {
				m.triggerCardStartAsync(context.Background(), s, card)
			})
		}
	}
}

func (m *ReaderManager) SendDTMF(_ context.Context, extID, digit string) error {
	s, err := m.resolveSlotForExtension(extID)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	sid := s.leaseSessionID
	s.stateMu.Unlock()
	return m.SendDTMFSession(sid, digit)
}

func (m *ReaderManager) SendDTMFSession(sessionID, digit string) error {
	h, expectedCallID, err := m.lookupActiveSessionWithCallID(sessionID)
	if err != nil {
		return err
	}
	payload := map[string]any{"action": "dtmf", "digit": digit}
	if expectedCallID != "" {
		payload["call_id"] = expectedCallID
	}
	req, _ := json.Marshal(payload)
	_, err = h.Runtime.engine.Command(string(req))
	return err
}

// ErrSMSHistory is a local storage error. A returned status of "sent" or
// "accepted"/"delivered" means the command already succeeded and must not be retried.
var ErrSMSHistory = errors.New("gateway: outgoing SMS history write failed")

// ErrSMSOutcomeUnknown indicates the engine call timed out, disconnected, or
// reported an uncertain outcome; callers must NOT auto-retry.
var ErrSMSOutcomeUnknown = errors.New("gateway: outgoing SMS outcome unknown (do not replay)")

// ErrSMSIDConflict is distinct from slot drift: reusing client_msg_id on the
// same card with a different recipient or body is rejected without disclosing
// the prior cached or persisted message.
var ErrSMSIDConflict = errors.New("gateway: client_msg_id already bound to a different SMS")

func sameSMSIntent(iccidA, toA, bodyA, iccidB, toB, bodyB string) bool {
	return iccidA == iccidB && toA == toB && bodyA == bodyB
}

func sameSMSRequest(msg store.V2Message, iccid, recipient, body string) bool {
	return msg.Direction == "out" && sameSMSIntent(msg.CardICCID, msg.Peer, msg.Body, iccid, recipient, body)
}

type SMSRequest struct {
	Recipient   string
	Text        string
	ClientMsgID string
}

type SMSSendResult struct {
	Message          store.V2Message `json:"message"`
	DeliveryState    string          `json:"delivery_state"` // accepted | delivered | failed | unknown | history_save_failed
	EngineExecuted   bool            `json:"engine_executed"`
	HistoryPersisted bool            `json:"history_persisted"`
	Duplicate        bool            `json:"duplicate,omitempty"`
}

type smsInflightCall struct {
	done      chan struct{}
	cardICCID string
	recipient string
	text      string
	res       SMSSendResult
	err       error
}

type smsCachedOutcome struct {
	cardICCID string
	recipient string
	text      string
	res       SMSSendResult
	err       error
}

const maxSMSRecentEntries = 512

func isUncertainSMSError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, ErrSMSOutcomeUnknown) ||
		errors.Is(err, esim.ErrUncertainOutcome) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "deadline") ||
		strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "unknown") ||
		strings.Contains(lower, "eof")
}

func deliveryStateForStoredStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "delivered":
		return "delivered"
	case "unknown":
		return "unknown"
	case "failed":
		return "failed"
	default:
		return "accepted"
	}
}

func (m *ReaderManager) beginSMSDedup(ctx context.Context, dedupKey, cardICCID, recipient, text string) (cached *smsCachedOutcome, finish func(SMSSendResult, error), err error) {
	if dedupKey == "" {
		return nil, func(SMSSendResult, error) {}, nil
	}
	m.smsMu.Lock()
	if m.smsInflight == nil {
		m.smsInflight = make(map[string]*smsInflightCall)
	}
	if m.smsRecent == nil {
		m.smsRecent = make(map[string]smsCachedOutcome)
	}
	if inf, ok := m.smsInflight[dedupKey]; ok {
		if !sameSMSIntent(inf.cardICCID, inf.recipient, inf.text, cardICCID, recipient, text) {
			m.smsMu.Unlock()
			return nil, nil, ErrSMSIDConflict
		}
		m.smsMu.Unlock()
		select {
		case <-inf.done:
			if inf.res.Message.CardICCID != "" && !sameSMSRequest(inf.res.Message, cardICCID, recipient, text) {
				return nil, nil, ErrSMSIDConflict
			}
			res := inf.res
			res.Duplicate = true
			res.EngineExecuted = false
			return &smsCachedOutcome{cardICCID: inf.cardICCID, recipient: inf.recipient, text: inf.text, res: res, err: inf.err}, nil, nil
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	if rec, ok := m.smsRecent[dedupKey]; ok {
		if !sameSMSIntent(rec.cardICCID, rec.recipient, rec.text, cardICCID, recipient, text) ||
			(rec.res.Message.CardICCID != "" && !sameSMSRequest(rec.res.Message, cardICCID, recipient, text)) {
			m.smsMu.Unlock()
			return nil, nil, ErrSMSIDConflict
		}
		res := rec.res
		res.Duplicate = true
		res.EngineExecuted = false
		m.smsMu.Unlock()
		return &smsCachedOutcome{cardICCID: rec.cardICCID, recipient: rec.recipient, text: rec.text, res: res, err: rec.err}, nil, nil
	}
	entry := &smsInflightCall{
		done:      make(chan struct{}),
		cardICCID: cardICCID,
		recipient: recipient,
		text:      text,
	}
	m.smsInflight[dedupKey] = entry
	m.smsMu.Unlock()

	return nil, func(res SMSSendResult, callErr error) {
		m.smsMu.Lock()
		entry.res = res
		entry.err = callErr
		delete(m.smsInflight, dedupKey)
		if res.EngineExecuted || res.Duplicate {
			if _, exists := m.smsRecent[dedupKey]; !exists {
				m.smsOrder = append(m.smsOrder, dedupKey)
			}
			m.smsRecent[dedupKey] = smsCachedOutcome{
				cardICCID: cardICCID,
				recipient: recipient,
				text:      text,
				res:       res,
				err:       callErr,
			}
			for len(m.smsOrder) > maxSMSRecentEntries {
				oldest := m.smsOrder[0]
				m.smsOrder = m.smsOrder[1:]
				delete(m.smsRecent, oldest)
			}
		}
		close(entry.done)
		m.smsMu.Unlock()
	}, nil
}

// SendSMS checks expected ICCID and slot_version both on entry and right before
// invoking engine.Command("sms") so stale pages never send from a new card.
func (m *ReaderManager) SendSMS(ctx context.Context, readerID string, guard ReaderTargetGuard, recipient, text string) (store.V2Message, error) {
	res, err := m.sendSMSCore(ctx, readerID, guard, SMSRequest{
		Recipient: recipient,
		Text:      text,
	}, true)
	return res.Message, err
}

// SendSMSEx is the shared Stage 3B SMS entry point for both WebUI and future
// SIP MESSAGE adapters. It enforces slot_version/ICCID guards, optional
// client_msg_id idempotency, honest status separation, and history persistence.
func (m *ReaderManager) SendSMSEx(ctx context.Context, readerID string, guard ReaderTargetGuard, req SMSRequest) (SMSSendResult, error) {
	return m.sendSMSCore(ctx, readerID, guard, req, false)
}

func (m *ReaderManager) sendSMSCore(ctx context.Context, readerID string, guard ReaderTargetGuard, req SMSRequest, legacySentStatus bool) (SMSSendResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SMSSendResult{}, err
	}
	recipient := strings.TrimSpace(req.Recipient)
	if recipient == "" {
		return SMSSendResult{}, errors.New("gateway: SMS recipient is required")
	}
	if req.Text == "" {
		return SMSSendResult{}, errors.New("gateway: SMS text is required")
	}
	s, err := m.getSlot(readerID)
	if err != nil {
		return SMSSendResult{}, err
	}
	s.stateMu.Lock()
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.stateMu.Unlock()
		return SMSSendResult{}, ErrTeardownPending
	}
	if err := s.checkGuardLocked(guard); err != nil {
		s.stateMu.Unlock()
		return SMSSendResult{}, err
	}
	if s.lease == LeaseESIM {
		s.stateMu.Unlock()
		return SMSSendResult{}, ErrSlotBusyESIM
	}
	rt := s.runtime
	if !s.present || s.state != StateReady || rt == nil {
		s.stateMu.Unlock()
		return SMSSendResult{}, ErrNoActiveCard
	}
	if rt.cardICCID != s.verifiedICCID {
		s.stateMu.Unlock()
		return SMSSendResult{}, ErrTargetConflict
	}
	cardICCID := rt.cardICCID
	eng := rt.engine
	s.stateMu.Unlock()

	if !rt.isCurrentOwner() {
		return SMSSendResult{}, ErrTargetConflict
	}

	var dedupKey string
	if clientID := strings.TrimSpace(req.ClientMsgID); clientID != "" {
		dedupKey = "out:" + cardICCID + ":" + clientID
	}
	cached, finish, dErr := m.beginSMSDedup(ctx, dedupKey, cardICCID, recipient, req.Text)
	if dErr != nil {
		return SMSSendResult{}, dErr
	}
	if cached != nil {
		if cached.res.Message.CardICCID != "" && !sameSMSRequest(cached.res.Message, cardICCID, recipient, req.Text) {
			return SMSSendResult{}, ErrSMSIDConflict
		}
		return cached.res, cached.err
	}
	finished := false
	defer func() {
		if !finished {
			finish(SMSSendResult{}, errors.New("gateway: SMS submission aborted"))
		}
	}()

	if dedupKey != "" && m.store != nil {
		existing, gErr := m.store.GetMessageByDedupKey(dedupKey)
		if gErr == nil {
			if !sameSMSRequest(existing, cardICCID, recipient, req.Text) {
				finished = true
				finish(SMSSendResult{}, ErrSMSIDConflict)
				return SMSSendResult{}, ErrSMSIDConflict
			}
			res := SMSSendResult{
				Message:          existing,
				DeliveryState:    deliveryStateForStoredStatus(existing.Status),
				EngineExecuted:   false,
				HistoryPersisted: true,
				Duplicate:        true,
			}
			finished = true
			finish(res, nil)
			return res, nil
		}
		if !errors.Is(gErr, store.ErrNotFound) {
			finished = true
			finish(SMSSendResult{}, gErr)
			return SMSSendResult{}, gErr
		}
	}

	if err := ctx.Err(); err != nil {
		finished = true
		finish(SMSSendResult{}, err)
		return SMSSendResult{}, err
	}
	if !rt.isCurrentOwner() {
		finished = true
		finish(SMSSendResult{}, ErrTargetConflict)
		return SMSSendResult{}, ErrTargetConflict
	}
	payload, _ := json.Marshal(map[string]any{
		"action":    "sms",
		"recipient": recipient,
		"text":      req.Text,
	})
	respJSON, sendErr := eng.Command(string(payload))

	var parsed struct {
		Status         string `json:"status"`
		DeliveryState  string `json:"delivery_state"`
		Delivered      bool   `json:"delivered"`
		DeliveryReport bool   `json:"delivery_report"`
	}
	if strings.TrimSpace(respJSON) != "" {
		_ = json.Unmarshal([]byte(respJSON), &parsed)
	}

	var status, deliveryState string
	if sendErr != nil {
		if isUncertainSMSError(sendErr) {
			status = "unknown"
			deliveryState = "unknown"
			sendErr = fmt.Errorf("%w: %v", ErrSMSOutcomeUnknown, sendErr)
		} else {
			status = "failed"
			deliveryState = "failed"
		}
	} else if strings.EqualFold(parsed.Status, "unknown") || strings.EqualFold(parsed.DeliveryState, "unknown") {
		status = "unknown"
		deliveryState = "unknown"
		sendErr = ErrSMSOutcomeUnknown
	} else if parsed.Delivered || parsed.DeliveryReport || strings.EqualFold(parsed.Status, "delivered") || strings.EqualFold(parsed.DeliveryState, "delivered") {
		status = "delivered"
		deliveryState = "delivered"
	} else {
		deliveryState = "accepted"
		if legacySentStatus {
			status = "sent"
		} else {
			status = "accepted"
		}
	}

	out := store.V2Message{
		CardICCID: cardICCID,
		ReaderID:  readerID,
		Direction: "out",
		Peer:      recipient,
		Body:      req.Text,
		Status:    status,
		DedupKey:  dedupKey,
		Read:      true,
		CreatedAt: m.now(),
	}
	msg, _, saveErr := m.store.SaveMessage(out)
	if saveErr != nil {
		historyErr := fmt.Errorf("%w (send status=%s, do not replay): %w", ErrSMSHistory, status, saveErr)
		res := SMSSendResult{
			Message:          out,
			DeliveryState:    "history_save_failed",
			EngineExecuted:   true,
			HistoryPersisted: false,
		}
		finalErr := errors.Join(sendErr, historyErr)
		finished = true
		finish(res, finalErr)
		return res, finalErr
	}
	res := SMSSendResult{
		Message:          msg,
		DeliveryState:    deliveryState,
		EngineExecuted:   true,
		HistoryPersisted: true,
	}
	finished = true
	finish(res, sendErr)
	m.publish(ReaderEvent{Type: "sms", ReaderID: readerID, CardICCID: cardICCID, Payload: msg})
	return res, sendErr
}

// Exclusive verified eSIM orchestration (atomic LeaseESIM + hwDone + re-probe).

func (m *ReaderManager) acquireESIMLease(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID string, requireProfileID string, requireVerifiedEID bool) (*readerSlot, context.Context, uint64, esim.VerifiedTarget, func() (bool, bool), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, 0, esim.VerifiedTarget{}, nil, err
	}
	if m.esim == nil {
		return nil, nil, 0, esim.VerifiedTarget{}, nil, errors.New("gateway: eSIM manager unavailable")
	}
	s, err := m.getSlot(readerID)
	if err != nil {
		return nil, nil, 0, esim.VerifiedTarget{}, nil, err
	}
	opCtx, opCancel := context.WithCancel(ctx)
	s.stateMu.Lock()
	if err := ctx.Err(); err != nil {
		s.stateMu.Unlock()
		opCancel()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, err
	}
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.stateMu.Unlock()
		opCancel()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, ErrTeardownPending
	}
	esimGuard := guard
	if strings.TrimSpace(s.verifiedEID) == "" {
		// When the slot has no cached EID yet, let esim.Verified* verify the
		// live chip EID under the hardware lock instead of failing against "".
		esimGuard.ExpectedEID = ""
	}
	if err := s.checkGuardLocked(esimGuard); err != nil {
		s.stateMu.Unlock()
		opCancel()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, err
	}
	switch s.lease {
	case LeaseCall:
		s.stateMu.Unlock()
		opCancel()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, ErrCallInProgress
	case LeaseESIM:
		s.stateMu.Unlock()
		opCancel()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, ErrSlotBusyESIM
	case LeaseReconfig:
		s.stateMu.Unlock()
		opCancel()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, ErrSlotBusy
	}
	if !s.present {
		s.stateMu.Unlock()
		opCancel()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, pcsc.ErrNoCard
	}
	boundEID := strings.TrimSpace(guard.ExpectedEID)
	if boundEID == "" {
		boundEID = strings.TrimSpace(s.verifiedEID)
	}
	if requireVerifiedEID && boundEID == "" {
		s.stateMu.Unlock()
		opCancel()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, fmt.Errorf("%w: eSIM write requires verified chip EID (run overview first)", ErrTargetConflict)
	}
	s.opGen++
	opGen := s.opGen
	oldCancel := s.opCancel
	s.opCancel = opCancel
	rt := s.detachRuntimeLocked()
	s.lease = LeaseESIM
	s.leaseOpGen = opGen
	s.state = StateESIMBusy
	s.updatedAt = m.now()
	sel := s.selector
	var cdr *store.V2CallRecord
	if rt != nil {
		cdr = rt.markStopping("eSIM exclusive operation")
	}
	s.stateMu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	m.finalizeDetachedCall(cdr)
	rollbackLease := func() {
		closed := m.isClosed()
		var shouldReprobeNow bool
		s.stateMu.Lock()
		slotStillOwned := s.opGen == opGen && s.lease == LeaseESIM && s.leaseOpGen == opGen && s.present && !closed
		if s.lease == LeaseESIM && s.leaseOpGen == opGen {
			s.lease = LeaseNone
			s.leaseOpGen = 0
			s.opCancel = nil
		}
		if s.state == StateESIMBusy && s.opGen == opGen {
			if s.present {
				s.state = StateStandby
			} else {
				s.state = StateEmpty
			}
			s.updatedAt = m.now()
		}
		if slotStillOwned {
			if s.hwDone != nil {
				s.deferredProbe = true
			} else {
				shouldReprobeNow = true
			}
		}
		s.stateMu.Unlock()
		opCancel()
		m.publishSnapshot(s)
		if shouldReprobeNow {
			m.spawnBG(func() {
				m.reprobeAfterESIM(s, opGen)
			})
		}
	}
	if rt != nil {
		m.terminateRuntimeSessions(rt, "eSIM exclusive operation")
		if stopErr := m.stopRuntimeWithBarrier(opCtx, s, rt); stopErr != nil {
			rollbackLease()
			return nil, nil, 0, esim.VerifiedTarget{}, nil, stopErr
		}
	}
	releaseHW, err := s.acquireHWBarrier(opCtx, m.teardownTimeout)
	if err != nil {
		rollbackLease()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, err
	}
	if opCtx.Err() != nil {
		releaseHW()
		rollbackLease()
		return nil, nil, 0, esim.VerifiedTarget{}, nil, opCtx.Err()
	}
	vt := esim.VerifiedTarget{
		Selector:          sel,
		ExpectedEID:       boundEID,
		ExpectedProfileID: strings.TrimSpace(requireProfileID),
		ISDRAID:           strings.TrimSpace(isdrAID),
		ValidateBeforeMutate: func() error {
			if opCtx.Err() != nil {
				return opCtx.Err()
			}
			s.stateMu.Lock()
			ok := s.opGen == opGen && s.lease == LeaseESIM && s.leaseOpGen == opGen && s.present && s.state == StateESIMBusy
			s.stateMu.Unlock()
			if !ok {
				return ErrTargetConflict
			}
			return nil
		},
	}
	m.publishSnapshot(s)
	cleanup := func() (bool, bool) {
		closed := m.isClosed()
		s.stateMu.Lock()
		slotStillOwned := s.opGen == opGen && s.lease == LeaseESIM && s.leaseOpGen == opGen && s.present && !closed
		canCommitResult := opCtx.Err() == nil && slotStillOwned
		shouldRecoverSlot := slotStillOwned
		if s.lease == LeaseESIM && s.leaseOpGen == opGen {
			s.lease = LeaseNone
			s.leaseOpGen = 0
			s.opCancel = nil
		}
		if s.state == StateESIMBusy && s.opGen == opGen {
			if s.present {
				s.state = StateStandby
			} else {
				s.state = StateEmpty
			}
			s.updatedAt = m.now()
		}
		s.stateMu.Unlock()
		opCancel()
		releaseHW()
		m.publishSnapshot(s)
		return canCommitResult, shouldRecoverSlot
	}
	return s, opCtx, opGen, vt, cleanup, nil
}

func (m *ReaderManager) reprobeAfterESIM(s *readerSlot, opGen uint64) {
	if m.isClosed() {
		return
	}
	s.stateMu.Lock()
	present := s.present && s.state != StateDisconnected
	s.stateMu.Unlock()
	if present {
		_ = m.probeSlot(context.Background(), s.id, opGen)
	}
}

func (m *ReaderManager) ESIMOverview(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID string) (esim.Overview, error) {
	s, opCtx, opGen, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, "", false)
	if err != nil {
		return esim.Overview{}, err
	}
	ov, opErr := m.esim.VerifiedOverview(opCtx, vt.Selector, vt.ISDRAID)
	canCommit, shouldRecover := cleanup()
	if !canCommit {
		if opErr == nil {
			opErr = opCtx.Err()
			if opErr == nil {
				opErr = ErrTargetConflict
			}
		}
		if shouldRecover {
			m.reprobeAfterESIM(s, opGen)
		}
		return esim.Overview{}, opErr
	}
	if opErr == nil {
		if exp := strings.TrimSpace(guard.ExpectedEID); exp != "" && !strings.EqualFold(strings.TrimSpace(ov.Chip.EID), exp) {
			opErr = fmt.Errorf("%w: expected eid %s got %s", esim.ErrEIDMismatch, exp, ov.Chip.EID)
		}
	}
	if opErr == nil {
		opErr = m.persistEUICCOverview(s, opGen, ov)
	}
	if opErr == nil {
		s.stateMu.Lock()
		if s.opGen == opGen && s.present {
			s.verifiedEID = ov.Chip.EID
			s.updatedAt = m.now()
		}
		s.stateMu.Unlock()
	}
	if shouldRecover {
		m.reprobeAfterESIM(s, opGen)
	}
	if opErr != nil {
		return esim.Overview{}, opErr
	}
	return ov, nil
}

func (m *ReaderManager) ESIMDownload(ctx context.Context, readerID string, guard ReaderTargetGuard, req esim.DownloadRequest) (esim.ActionResult, error) {
	s, opCtx, opGen, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, req.ISDRAID, "", true)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedDownload(opCtx, vt, req)
	canCommit, shouldRecover := cleanup()
	if !canCommit {
		if opErr == nil {
			opErr = opCtx.Err()
			if opErr == nil {
				opErr = ErrTargetConflict
			}
		}
		if shouldRecover {
			m.reprobeAfterESIM(s, opGen)
		}
		return res, opErr
	}
	if opErr == nil && res.EID != "" {
		s.stateMu.Lock()
		if s.opGen == opGen && s.present {
			s.verifiedEID = res.EID
		}
		s.stateMu.Unlock()
	}
	if shouldRecover {
		m.reprobeAfterESIM(s, opGen)
	}
	return res, opErr
}

func (m *ReaderManager) ESIMEnableProfile(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID, profileID string, refresh bool) (esim.ActionResult, error) {
	if exp := strings.TrimSpace(guard.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, strings.TrimSpace(profileID)) {
		return esim.ActionResult{}, fmt.Errorf("%w: expected profile %s got %s", ErrTargetConflict, exp, profileID)
	}
	s, opCtx, opGen, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, profileID, true)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedEnableProfile(opCtx, vt, profileID, refresh)
	canCommit, shouldRecover := cleanup()
	if !canCommit && opErr == nil {
		opErr = opCtx.Err()
		if opErr == nil {
			opErr = ErrTargetConflict
		}
	}
	if shouldRecover {
		m.reprobeAfterESIM(s, opGen)
	}
	return res, opErr
}

func (m *ReaderManager) ESIMDisableProfile(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID, profileID string, refresh bool) (esim.ActionResult, error) {
	if exp := strings.TrimSpace(guard.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, strings.TrimSpace(profileID)) {
		return esim.ActionResult{}, fmt.Errorf("%w: expected profile %s got %s", ErrTargetConflict, exp, profileID)
	}
	s, opCtx, opGen, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, profileID, true)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedDisableProfile(opCtx, vt, profileID, refresh)
	canCommit, shouldRecover := cleanup()
	if !canCommit && opErr == nil {
		opErr = opCtx.Err()
		if opErr == nil {
			opErr = ErrTargetConflict
		}
	}
	if shouldRecover {
		m.reprobeAfterESIM(s, opGen)
	}
	return res, opErr
}

func (m *ReaderManager) ESIMDeleteProfile(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID, profileID, proxyID string, autoProcessNotification bool) (esim.ActionResult, error) {
	if exp := strings.TrimSpace(guard.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, strings.TrimSpace(profileID)) {
		return esim.ActionResult{}, fmt.Errorf("%w: expected profile %s got %s", ErrTargetConflict, exp, profileID)
	}
	s, opCtx, opGen, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, profileID, true)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedDeleteProfile(opCtx, vt, profileID, proxyID, autoProcessNotification)
	canCommit, shouldRecover := cleanup()
	if !canCommit && opErr == nil {
		opErr = opCtx.Err()
		if opErr == nil {
			opErr = ErrTargetConflict
		}
	}
	if shouldRecover {
		m.reprobeAfterESIM(s, opGen)
	}
	return res, opErr
}

func (m *ReaderManager) ESIMSetNickname(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID, profileID, nickname string) (esim.ActionResult, error) {
	if exp := strings.TrimSpace(guard.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, strings.TrimSpace(profileID)) {
		return esim.ActionResult{}, fmt.Errorf("%w: expected profile %s got %s", ErrTargetConflict, exp, profileID)
	}
	s, opCtx, opGen, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, profileID, true)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedSetNickname(opCtx, vt, profileID, nickname)
	canCommit, shouldRecover := cleanup()
	if !canCommit && opErr == nil {
		opErr = opCtx.Err()
		if opErr == nil {
			opErr = ErrTargetConflict
		}
	}
	if shouldRecover {
		m.reprobeAfterESIM(s, opGen)
	}
	return res, opErr
}

func (m *ReaderManager) ESIMProcessNotifications(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID string, seq *uint64, all, remove bool, proxyID string) (esim.ActionResult, error) {
	s, opCtx, opGen, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, "", true)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedProcessNotifications(opCtx, vt, seq, all, remove, proxyID)
	canCommit, shouldRecover := cleanup()
	if !canCommit && opErr == nil {
		opErr = opCtx.Err()
		if opErr == nil {
			opErr = ErrTargetConflict
		}
	}
	if shouldRecover {
		m.reprobeAfterESIM(s, opGen)
	}
	return res, opErr
}

func (m *ReaderManager) ESIMRemoveNotifications(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID string, seq *uint64, all bool) (esim.ActionResult, error) {
	s, opCtx, opGen, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, "", true)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedRemoveNotifications(opCtx, vt, seq, all)
	canCommit, shouldRecover := cleanup()
	if !canCommit && opErr == nil {
		opErr = opCtx.Err()
		if opErr == nil {
			opErr = ErrTargetConflict
		}
	}
	if shouldRecover {
		m.reprobeAfterESIM(s, opGen)
	}
	return res, opErr
}
