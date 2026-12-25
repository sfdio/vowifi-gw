package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	m.mu.RLock()
	h, ok := m.sessions[strings.TrimSpace(sessionID)]
	m.mu.RUnlock()
	if !ok || h == nil || h.Runtime == nil || !h.Runtime.isCurrentOwner() {
		return nil, ErrSessionEnded
	}
	return h, nil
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

func (m *ReaderManager) DialSession(_ context.Context, extID, sipCallID, destination string) (sipbridge.DialResult, error) {
	s, err := m.resolveSlotForExtension(extID)
	if err != nil {
		return sipbridge.DialResult{}, err
	}
	return m.dialOnSlot(s, extID, sipCallID, destination, ReaderTargetGuard{})
}

func (m *ReaderManager) ManualDial(_ context.Context, readerID string, guard ReaderTargetGuard, destination string) (string, error) {
	s, err := m.getSlot(readerID)
	if err != nil {
		return "", err
	}
	res, err := m.dialOnSlot(s, "", "", destination, guard)
	if err != nil {
		return "", err
	}
	return res.SessionID, nil
}

func (m *ReaderManager) dialOnSlot(s *readerSlot, extID, sipCallID, destination string, guard ReaderTargetGuard) (sipbridge.DialResult, error) {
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
	if s.state != StateReady || rt == nil {
		s.stateMu.Unlock()
		return sipbridge.DialResult{}, ErrNoActiveCard
	}
	rt.mu.Lock()
	if rt.stopped || rt.callSub != nil || rt.dialPending || isActiveCallState(rt.lastCallState) || rt.incomingDone != nil {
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
	rt.activeSessionID = handle.SessionID
	s.lease = LeaseCall
	s.leaseSessionID = handle.SessionID
	eng := rt.engine
	rt.mu.Unlock()
	s.stateMu.Unlock()

	m.registerSession(handle)
	req, _ := json.Marshal(map[string]any{"action": "dial", "peer": strings.TrimSpace(destination)})
	if _, err := eng.Command(string(req)); err != nil {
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
	h, err := m.lookupActiveSession(sessionID)
	if err != nil {
		return nil, err
	}
	req, _ := json.Marshal(map[string]any{"action": "answer"})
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

func (m *ReaderManager) RejectSession(sessionID string) error {
	h, err := m.lookupActiveSession(sessionID)
	if err != nil {
		return err
	}
	req, _ := json.Marshal(map[string]any{"action": "reject"})
	_, err = h.Runtime.engine.Command(string(req))
	m.releaseSessionIfStillCurrent(h)
	return err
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
	h, err := m.lookupActiveSession(sessionID)
	if err != nil {
		return err
	}
	req, _ := json.Marshal(map[string]any{"action": "hangup"})
	_, cmdErr := h.Runtime.engine.Command(string(req))
	m.releaseSessionIfStillCurrent(h)
	return cmdErr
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
	h, err := m.lookupActiveSession(sessionID)
	if err != nil {
		return err
	}
	req, _ := json.Marshal(map[string]any{"action": "dtmf", "digit": digit})
	_, err = h.Runtime.engine.Command(string(req))
	return err
}

// SendSMS checks expected ICCID and slot_version both on entry and right before
// invoking engine.Command("sms") so stale pages never send from a new card.
func (m *ReaderManager) SendSMS(_ context.Context, readerID string, guard ReaderTargetGuard, recipient, text string) (store.V2Message, error) {
	s, err := m.getSlot(readerID)
	if err != nil {
		return store.V2Message{}, err
	}
	s.stateMu.Lock()
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.stateMu.Unlock()
		return store.V2Message{}, ErrTeardownPending
	}
	if err := s.checkGuardLocked(guard); err != nil {
		s.stateMu.Unlock()
		return store.V2Message{}, err
	}
	if s.lease == LeaseESIM {
		s.stateMu.Unlock()
		return store.V2Message{}, ErrSlotBusyESIM
	}
	rt := s.runtime
	if s.state != StateReady || rt == nil {
		s.stateMu.Unlock()
		return store.V2Message{}, ErrNoActiveCard
	}
	cardICCID := rt.cardICCID
	eng := rt.engine
	s.stateMu.Unlock()

	if !rt.isCurrentOwner() {
		return store.V2Message{}, ErrTargetConflict
	}
	req, _ := json.Marshal(map[string]any{
		"action":    "sms",
		"recipient": strings.TrimSpace(recipient),
		"text":      text,
	})
	_, sendErr := eng.Command(string(req))
	status := "sent"
	if sendErr != nil {
		status = "failed"
	}
	msg, _, _ := m.store.SaveMessage(store.V2Message{
		CardICCID: cardICCID,
		ReaderID:  readerID,
		Direction: "out",
		Peer:      strings.TrimSpace(recipient),
		Body:      text,
		Status:    status,
		Read:      true,
		CreatedAt: m.now(),
	})
	m.publish(ReaderEvent{Type: "sms", ReaderID: readerID, CardICCID: cardICCID, Payload: msg})
	return msg, sendErr
}

// Exclusive verified eSIM orchestration (atomic LeaseESIM + hwDone + re-probe).

func (m *ReaderManager) acquireESIMLease(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID string, requireProfileID string) (*readerSlot, esim.VerifiedTarget, func(), error) {
	if m.esim == nil {
		return nil, esim.VerifiedTarget{}, nil, errors.New("gateway: eSIM manager unavailable")
	}
	s, err := m.getSlot(readerID)
	if err != nil {
		return nil, esim.VerifiedTarget{}, nil, err
	}
	s.stateMu.Lock()
	if s.state == StateTeardownPending && s.hwDone != nil {
		s.stateMu.Unlock()
		return nil, esim.VerifiedTarget{}, nil, ErrTeardownPending
	}
	esimGuard := guard
	if strings.TrimSpace(s.verifiedEID) == "" {
		// When the slot has no cached EID yet, let esim.Verified* verify the
		// live chip EID under the hardware lock instead of failing against "".
		esimGuard.ExpectedEID = ""
	}
	if err := s.checkGuardLocked(esimGuard); err != nil {
		s.stateMu.Unlock()
		return nil, esim.VerifiedTarget{}, nil, err
	}
	switch s.lease {
	case LeaseCall:
		s.stateMu.Unlock()
		return nil, esim.VerifiedTarget{}, nil, ErrCallInProgress
	case LeaseESIM:
		s.stateMu.Unlock()
		return nil, esim.VerifiedTarget{}, nil, ErrSlotBusyESIM
	case LeaseReconfig:
		s.stateMu.Unlock()
		return nil, esim.VerifiedTarget{}, nil, ErrSlotBusy
	}
	if !s.present {
		s.stateMu.Unlock()
		return nil, esim.VerifiedTarget{}, nil, pcsc.ErrNoCard
	}
	s.opGen++
	cancel := s.opCancel
	s.opCancel = nil
	rt := s.runtime
	s.runtime = nil
	s.lease = LeaseESIM
	s.state = StateESIMBusy
	s.updatedAt = m.now()
	sel := s.selector
	if rt != nil {
		rt.markStopping()
	}
	s.stateMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if rt != nil {
		m.terminateRuntimeSessions(rt, "eSIM exclusive operation")
		if stopErr := m.stopRuntimeWithBarrier(ctx, s, rt); stopErr != nil {
			s.stateMu.Lock()
			s.lease = LeaseNone
			if s.state == StateESIMBusy {
				s.state = StateStandby
			}
			s.stateMu.Unlock()
			return nil, esim.VerifiedTarget{}, nil, stopErr
		}
	}
	releaseHW, err := s.acquireHWBarrier(ctx, m.teardownTimeout)
	if err != nil {
		s.stateMu.Lock()
		s.lease = LeaseNone
		if s.state == StateESIMBusy {
			s.state = StateStandby
		}
		s.stateMu.Unlock()
		return nil, esim.VerifiedTarget{}, nil, err
	}
	vt := esim.VerifiedTarget{
		Selector:          sel,
		ExpectedEID:       strings.TrimSpace(guard.ExpectedEID),
		ExpectedProfileID: strings.TrimSpace(requireProfileID),
		ISDRAID:           strings.TrimSpace(isdrAID),
	}
	m.publishSnapshot(s)
	cleanup := func() {
		s.stateMu.Lock()
		if s.lease == LeaseESIM {
			s.lease = LeaseNone
		}
		if s.state == StateESIMBusy {
			if s.present {
				s.state = StateStandby
			} else {
				s.state = StateEmpty
			}
		}
		s.updatedAt = m.now()
		s.stateMu.Unlock()
		releaseHW()
		m.publishSnapshot(s)
	}
	return s, vt, cleanup, nil
}

func (m *ReaderManager) reprobeAfterESIM(s *readerSlot) {
	if m.isClosed() {
		return
	}
	s.stateMu.Lock()
	present := s.present && s.state != StateDisconnected
	s.stateMu.Unlock()
	if present {
		_ = m.ProbeSlot(context.Background(), s.id)
	}
}

func (m *ReaderManager) ESIMOverview(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID string) (esim.Overview, error) {
	s, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, "")
	if err != nil {
		return esim.Overview{}, err
	}
	ov, opErr := m.esim.VerifiedOverview(ctx, vt.Selector, vt.ISDRAID)
	cleanup()
	if opErr == nil {
		m.persistEUICCOverview(s.id, ov)
		s.stateMu.Lock()
		s.verifiedEID = ov.Chip.EID
		s.updatedAt = m.now()
		s.stateMu.Unlock()
	}
	m.reprobeAfterESIM(s)
	return ov, opErr
}

func (m *ReaderManager) ESIMDownload(ctx context.Context, readerID string, guard ReaderTargetGuard, req esim.DownloadRequest) (esim.ActionResult, error) {
	s, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, req.ISDRAID, "")
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedDownload(ctx, vt, req)
	cleanup()
	if opErr == nil && res.EID != "" {
		s.stateMu.Lock()
		s.verifiedEID = res.EID
		s.stateMu.Unlock()
	}
	m.reprobeAfterESIM(s)
	return res, opErr
}

func (m *ReaderManager) ESIMEnableProfile(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID, profileID string, refresh bool) (esim.ActionResult, error) {
	if exp := strings.TrimSpace(guard.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, strings.TrimSpace(profileID)) {
		return esim.ActionResult{}, fmt.Errorf("%w: expected profile %s got %s", ErrTargetConflict, exp, profileID)
	}
	s, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, profileID)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedEnableProfile(ctx, vt, profileID, refresh)
	cleanup()
	m.reprobeAfterESIM(s)
	return res, opErr
}

func (m *ReaderManager) ESIMDisableProfile(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID, profileID string, refresh bool) (esim.ActionResult, error) {
	if exp := strings.TrimSpace(guard.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, strings.TrimSpace(profileID)) {
		return esim.ActionResult{}, fmt.Errorf("%w: expected profile %s got %s", ErrTargetConflict, exp, profileID)
	}
	s, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, profileID)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedDisableProfile(ctx, vt, profileID, refresh)
	cleanup()
	m.reprobeAfterESIM(s)
	return res, opErr
}

func (m *ReaderManager) ESIMDeleteProfile(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID, profileID, proxyID string, autoProcessNotification bool) (esim.ActionResult, error) {
	if exp := strings.TrimSpace(guard.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, strings.TrimSpace(profileID)) {
		return esim.ActionResult{}, fmt.Errorf("%w: expected profile %s got %s", ErrTargetConflict, exp, profileID)
	}
	s, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, profileID)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedDeleteProfile(ctx, vt, profileID, proxyID, autoProcessNotification)
	cleanup()
	m.reprobeAfterESIM(s)
	return res, opErr
}

func (m *ReaderManager) ESIMSetNickname(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID, profileID, nickname string) (esim.ActionResult, error) {
	if exp := strings.TrimSpace(guard.ExpectedProfileID); exp != "" && !strings.EqualFold(exp, strings.TrimSpace(profileID)) {
		return esim.ActionResult{}, fmt.Errorf("%w: expected profile %s got %s", ErrTargetConflict, exp, profileID)
	}
	s, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, profileID)
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedSetNickname(ctx, vt, profileID, nickname)
	cleanup()
	m.reprobeAfterESIM(s)
	return res, opErr
}

func (m *ReaderManager) ESIMProcessNotifications(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID string, seq *uint64, all, remove bool, proxyID string) (esim.ActionResult, error) {
	s, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, "")
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedProcessNotifications(ctx, vt, seq, all, remove, proxyID)
	cleanup()
	m.reprobeAfterESIM(s)
	return res, opErr
}

func (m *ReaderManager) ESIMRemoveNotifications(ctx context.Context, readerID string, guard ReaderTargetGuard, isdrAID string, seq *uint64, all bool) (esim.ActionResult, error) {
	s, vt, cleanup, err := m.acquireESIMLease(ctx, readerID, guard, isdrAID, "")
	if err != nil {
		return esim.ActionResult{}, err
	}
	res, opErr := m.esim.VerifiedRemoveNotifications(ctx, vt, seq, all)
	cleanup()
	m.reprobeAfterESIM(s)
	return res, opErr
}
