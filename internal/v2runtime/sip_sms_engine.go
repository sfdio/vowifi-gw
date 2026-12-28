package v2runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// SIPMessageTransport abstracts outbound RFC 3428 SIP MESSAGE delivery to
// registered extensions (implemented by *sipbridge.Server).
type SIPMessageTransport interface {
	SendSIPMessage(ctx context.Context, extID, expectedUsername, sender, body, msgID string) (sipbridge.SIPMessageSendResult, error)
	HasActiveRegistration(extID string) bool
	RegisteredUsernames() []string
	ListenAddr() string
}

type SIPSMSEngineOptions struct {
	Logger               *slog.Logger
	PollInterval         time.Duration
	BaseBackoff          time.Duration
	MaxBackoff           time.Duration
	OfflineRetryInterval time.Duration
	OTPLiveWindow        time.Duration
	Now                  func() time.Time
	OnStateChange        func(kind string)
}

// SIPSMSDeliverySummary is a privacy-safe delivery status row exposed to WebUI
// and status endpoints. It never carries message body, OTP code, or credentials.
type SIPSMSDeliverySummary struct {
	MessageIDTail       string `json:"message_id_tail"`
	Extension           string `json:"extension"`
	CardTail            string `json:"card_tail"`
	SensitiveOTP        bool   `json:"sensitive_otp"`
	State               string `json:"state"`
	DisplayState        string `json:"display_state"`
	NeedsReconciliation bool   `json:"needs_reconciliation"`
	Attempts            int    `json:"attempts"`
	MaxAttempts         int    `json:"max_attempts"`
	LastSIPStatus       int    `json:"last_sip_status,omitempty"`
	LastError           string `json:"last_error,omitempty"`
	UpdatedAt           string `json:"updated_at"`
}

// BuildSIPSMSDeliverySummaries converts store records into privacy-safe UI rows
// that clearly distinguish outcome_unknown (manual reconciliation) from failed.
func BuildSIPSMSDeliverySummaries(recent []store.SIPDeliveryRecord) []SIPSMSDeliverySummary {
	out := make([]SIPSMSDeliverySummary, 0, len(recent))
	for _, r := range recent {
		disp := r.State
		needsRec := false
		if r.State == "failed" && r.LastError == "outcome_unknown" {
			disp = "outcome_unknown"
			needsRec = true
		}
		out = append(out, SIPSMSDeliverySummary{
			MessageIDTail:       maskTail(r.MessageID),
			Extension:           r.ExtensionUsername,
			CardTail:            maskTail(r.CardICCID),
			SensitiveOTP:        r.SensitiveOTP,
			State:               r.State,
			DisplayState:        disp,
			NeedsReconciliation: needsRec,
			Attempts:            r.Attempts,
			MaxAttempts:         r.MaxAttempts,
			LastSIPStatus:       r.LastSIPStatus,
			LastError:           r.LastError,
			UpdatedAt:           time.UnixMilli(r.UpdatedAtMs).UTC().Format(time.RFC3339),
		})
	}
	return out
}

// SIPSMSStatus describes the sanitized runtime status of RFC 3428 SIP MESSAGE.
type SIPSMSStatus struct {
	Enabled              bool                    `json:"enabled"`
	SIPListening         bool                    `json:"sip_listening"`
	ListenAddr           string                  `json:"listen_addr,omitempty"`
	RegisteredExtensions []string                `json:"registered_extensions"`
	OTPOfflineReplay     bool                    `json:"otp_offline_replay"`
	TTLSeconds           int                     `json:"ttl_seconds"`
	MaxAttempts          int                     `json:"max_attempts"`
	Counts               map[string]int          `json:"counts"`
	RecentDeliveries     []SIPSMSDeliverySummary `json:"recent_deliveries"`
}

type sipTxInflight struct {
	done       chan struct{}
	recipient  string
	bodySHA256 string
	res        sipbridge.SIPMessageResult
}

type sipTxCached struct {
	recipient  string
	bodySHA256 string
	res        sipbridge.SIPMessageResult
}

type extScanKey struct {
	enabledAtMs int64
	extID       string
	cardICCID   string
	grantEpoch  int64
	sinceMs     int64
}

type extScanCursor struct {
	maxRowID int64
	maxMsgID string
}

const maxSIPTxRecentEntries = 1024

// SIPSMSEngine coordinates RFC 3428 SIP MESSAGE outbound authorization/dedup and
// durable per-(message_id, extension_id) inbound delivery with revocation,
// expiry, backoff, and OTP offline suppression. It never relies on SQLite rowid
// across restarts and never logs plaintext SMS bodies or credentials.
type SIPSMSEngine struct {
	store     *store.V2Store
	rm        *gateway.ReaderManager
	bridge    *SMSBridge
	transport SIPMessageTransport
	logger    *slog.Logger
	poll      time.Duration
	baseBack  time.Duration
	maxBack   time.Duration
	offlineIV time.Duration
	otpWindow time.Duration
	now       func() time.Time
	onChange  func(kind string)

	wakeCh     chan struct{}
	dispatchMu sync.Mutex
	extScan    map[extScanKey]extScanCursor

	txMu       sync.Mutex
	txInflight map[string]*sipTxInflight
	txRecent   map[string]sipTxCached
	txOrder    []string
}

func NewSIPSMSEngine(st *store.V2Store, rm *gateway.ReaderManager, bridge *SMSBridge, transport SIPMessageTransport, opts SIPSMSEngineOptions) *SIPSMSEngine {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	baseBack := opts.BaseBackoff
	if baseBack <= 0 {
		baseBack = time.Second
	}
	maxBack := opts.MaxBackoff
	if maxBack <= 0 {
		maxBack = 30 * time.Second
	}
	offlineIV := opts.OfflineRetryInterval
	if offlineIV <= 0 {
		offlineIV = 5 * time.Second
	}
	otpWin := opts.OTPLiveWindow
	if otpWin <= 0 {
		otpWin = 60 * time.Second
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &SIPSMSEngine{
		store:      st,
		rm:         rm,
		bridge:     bridge,
		transport:  transport,
		logger:     logger,
		poll:       poll,
		baseBack:   baseBack,
		maxBack:    maxBack,
		offlineIV:  offlineIV,
		otpWindow:  otpWin,
		now:        nowFn,
		onChange:   opts.OnStateChange,
		wakeCh:     make(chan struct{}, 1),
		extScan:    make(map[extScanKey]extScanCursor),
		txInflight: make(map[string]*sipTxInflight),
		txRecent:   make(map[string]sipTxCached),
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func maskTail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 4 {
		return s
	}
	return "•••• " + s[len(s)-4:]
}

var otpDigitRe = regexp.MustCompile(`\b\d{4,8}\b`)

// IsSensitiveOTP detects verification/OTP SMS so offline replay is suppressed
// by default while ordinary Chinese/English chat with numbers is unaffected.
func IsSensitiveOTP(peer, body string) bool {
	_ = peer
	lower := strings.ToLower(body)
	for _, kw := range []string{"验证码", "动态码", "校验码", "动态密码", "登录码", "确认码", "一次性密码"} {
		if strings.Contains(body, kw) {
			return true
		}
	}
	if strings.Contains(lower, "verification code") ||
		strings.Contains(lower, "security code") ||
		strings.Contains(lower, "one-time password") ||
		strings.Contains(lower, "one-time passcode") ||
		strings.Contains(lower, "one-time code") {
		return true
	}
	hasCode := otpDigitRe.MatchString(lower)
	if hasCode {
		for _, kw := range []string{"otp", "2fa", "passcode", "auth code", "login code", "pin code", "verify"} {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	}
	return false
}

func (e *SIPSMSEngine) Enabled() bool {
	if e == nil || e.store == nil {
		return false
	}
	cfg, err := e.store.GetSIPSMSConfig()
	return err == nil && cfg.Enabled
}

func (e *SIPSMSEngine) NotifyWake() {
	if e == nil {
		return
	}
	select {
	case e.wakeCh <- struct{}{}:
	default:
	}
}

func (e *SIPSMSEngine) emitChange(kind string) {
	if e != nil && e.onChange != nil {
		e.onChange(kind)
	}
}

// OnExtensionRegistered wakes pending non-OTP deliveries for extID without
// touching OTP messages or replaying revoked/expired rows.
func (e *SIPSMSEngine) OnExtensionRegistered(extID, _ string) {
	if e == nil || e.store == nil || !e.Enabled() {
		return
	}
	_ = e.store.WakePendingSIPDeliveriesForExtension(extID, e.now().UTC().UnixMilli())
	e.NotifyWake()
}

func (e *SIPSMSEngine) recordTxRecentLocked(txKey, recipient, bodyHash string, res sipbridge.SIPMessageResult) {
	if _, exists := e.txRecent[txKey]; !exists {
		e.txOrder = append(e.txOrder, txKey)
	}
	e.txRecent[txKey] = sipTxCached{recipient: recipient, bodySHA256: bodyHash, res: res}
	for len(e.txOrder) > maxSIPTxRecentEntries {
		oldest := e.txOrder[0]
		e.txOrder = e.txOrder[1:]
		delete(e.txRecent, oldest)
	}
}

func (e *SIPSMSEngine) checkExistingTx(txKey, recipient, bodyHash string) (dup *sipbridge.SIPMessageResult, waitInf *sipTxInflight, finish func(sipbridge.SIPMessageResult, bool)) {
	e.txMu.Lock()
	if inf, ok := e.txInflight[txKey]; ok {
		if inf.recipient != recipient || inf.bodySHA256 != bodyHash {
			e.txMu.Unlock()
			c := sipbridge.SIPMessageResult{
				StatusCode: 409,
				Reason:     "Conflict",
				ErrorCode:  "sms_id_conflict",
			}
			return &c, nil, nil
		}
		e.txMu.Unlock()
		return nil, inf, nil
	}
	if rec, ok := e.txRecent[txKey]; ok {
		e.txMu.Unlock()
		if rec.recipient != recipient || rec.bodySHA256 != bodyHash {
			c := sipbridge.SIPMessageResult{
				StatusCode: 409,
				Reason:     "Conflict",
				ErrorCode:  "sms_id_conflict",
			}
			return &c, nil, nil
		}
		out := rec.res
		out.Duplicate = true
		return &out, nil, nil
	}
	entry := &sipTxInflight{
		done:       make(chan struct{}),
		recipient:  recipient,
		bodySHA256: bodyHash,
	}
	e.txInflight[txKey] = entry
	e.txMu.Unlock()

	return nil, nil, func(res sipbridge.SIPMessageResult, cache bool) {
		e.txMu.Lock()
		entry.res = res
		delete(e.txInflight, txKey)
		if cache {
			e.recordTxRecentLocked(txKey, recipient, bodyHash, res)
		}
		close(entry.done)
		e.txMu.Unlock()
	}
}

// HandleOutboundSIPMessage enforces Digest-authenticated extension ownership,
// sender/recipient validation, transaction-level deduplication BEFORE slot
// resolution (preventing retransmissions from jumping cards), and honest
// 3-layer state reporting via ReaderManager.SendSMSEx.
func (e *SIPSMSEngine) HandleOutboundSIPMessage(ctx context.Context, msg sipbridge.InboundSIPMessage) sipbridge.SIPMessageResult {
	if !e.Enabled() {
		return sipbridge.SIPMessageResult{StatusCode: 405, Reason: "Method Not Allowed", ErrorCode: "sip_sms_disabled"}
	}
	if e.bridge == nil || e.store == nil || e.rm == nil {
		return sipbridge.SIPMessageResult{StatusCode: 503, Reason: "Service Unavailable", ErrorCode: "bridge_unavailable"}
	}
	recipient, errCode, sipStatus := sipbridge.ParseOutboundSMSRecipient(msg.RecipientUser)
	if errCode != "" {
		return sipbridge.SIPMessageResult{StatusCode: sipStatus, ErrorCode: errCode}
	}
	if msg.Body == "" {
		return sipbridge.SIPMessageResult{StatusCode: 400, ErrorCode: "invalid_body"}
	}

	txKey := msg.AuthExtensionID + "|" + msg.CallID + "|" + strconv.FormatUint(uint64(msg.CSeq), 10)
	clientMsgID := "sip:" + sha256Hex(msg.AuthExtensionID + "\x00" + msg.CallID + "\x00" + strconv.FormatUint(uint64(msg.CSeq), 10))[:32]
	bodyHash := sha256Hex(msg.Body)

	dup, waitInf, finish := e.checkExistingTx(txKey, recipient, bodyHash)
	if waitInf != nil {
		select {
		case <-waitInf.done:
			out := waitInf.res
			out.Duplicate = true
			return out
		case <-ctx.Done():
			return sipbridge.SIPMessageResult{StatusCode: 504, Reason: "Gateway Timeout", ErrorCode: "timeout"}
		}
	}
	if dup != nil {
		return *dup
	}
	finished := false
	defer func() {
		if !finished {
			finish(sipbridge.SIPMessageResult{StatusCode: 500, ErrorCode: "aborted"}, false)
		}
	}()

	// Persistent cross-restart transaction dedup BEFORE slot resolution so a
	// retransmission after restart or card swap never jumps to another card.
	if existing, gErr := e.store.GetSIPOutboundTx(txKey); gErr == nil {
		if existing.Recipient != recipient || existing.BodySHA256 != bodyHash {
			out := sipbridge.SIPMessageResult{
				StatusCode: 409,
				Reason:     "Conflict",
				ErrorCode:  "sms_id_conflict",
			}
			finished = true
			finish(out, false)
			return out
		}
		out := sipbridge.SIPMessageResult{
			StatusCode:    existing.SIPStatus,
			DeliveryState: existing.DeliveryState,
			MessageID:     existing.MessageID,
			Duplicate:     true,
			ErrorCode:     existing.ErrorCode,
		}
		finished = true
		finish(out, true)
		return out
	} else if !errors.Is(gErr, store.ErrNotFound) {
		out := sipbridge.SIPMessageResult{StatusCode: 500, ErrorCode: "storage_error"}
		finished = true
		finish(out, false)
		return out
	}

	target, err := e.bridge.ResolveExtensionSMSTarget(msg.AuthUsername)
	if err != nil {
		out := mapOutboundError(err)
		finished = true
		finish(out, false)
		return out
	}
	if target.ExtensionID != msg.AuthExtensionID {
		out := sipbridge.SIPMessageResult{StatusCode: 403, Reason: "Forbidden", ErrorCode: "permission_denied"}
		finished = true
		finish(out, false)
		return out
	}

	tx := store.SIPOutboundTxRecord{
		TxKey:       txKey,
		ExtensionID: target.ExtensionID,
		CardICCID:   target.CardICCID,
		ReaderID:    target.ReaderID,
		SlotVersion: target.SlotVersion,
		ClientMsgID: clientMsgID,
		Recipient:   recipient,
		BodySHA256:  bodyHash,
		CreatedAtMs: e.now().UTC().UnixMilli(),
	}
	if err := e.store.ReserveSIPOutboundTx(tx); err != nil {
		e.logger.Warn("SIP SMS outbound transaction reservation failed",
			"extension", msg.AuthUsername,
			"card_tail", maskTail(target.CardICCID),
			"error", err,
		)
		out := sipbridge.SIPMessageResult{StatusCode: 503, Reason: "Service Unavailable", ErrorCode: "sms_reservation_failed"}
		finished = true
		finish(out, false)
		return out
	}

	res, err := e.bridge.SendSMSForResolvedTarget(ctx, target, recipient, msg.Body, clientMsgID)
	var out sipbridge.SIPMessageResult

	switch {
	case errors.Is(err, gateway.ErrSMSIDConflict):
		out = sipbridge.SIPMessageResult{StatusCode: 409, Reason: "Conflict", ErrorCode: "sms_id_conflict"}
	case res.EngineExecuted || res.Duplicate:
		out.DeliveryState = res.DeliveryState
		out.MessageID = res.Message.ID
		out.Duplicate = res.Duplicate
		switch res.DeliveryState {
		case "delivered":
			out.StatusCode = 200
			out.Reason = "OK"
		case "accepted":
			out.StatusCode = 202
			out.Reason = "Accepted"
		case "failed":
			out.StatusCode = 502
			out.Reason = "Bad Gateway"
			out.ErrorCode = "sms_send_failed"
		case "unknown":
			out.StatusCode = 504
			out.Reason = "Gateway Timeout"
			out.ErrorCode = "sms_outcome_unknown"
		case "history_save_failed":
			out.StatusCode = 500
			out.Reason = "Internal Server Error"
			out.ErrorCode = "history_save_failed"
		default:
			out.StatusCode = 202
			out.Reason = "Accepted"
			out.DeliveryState = "accepted"
		}
	default:
		out = mapOutboundError(err)
	}

	tx.SIPStatus = out.StatusCode
	tx.DeliveryState = out.DeliveryState
	tx.MessageID = out.MessageID
	tx.EngineExecuted = res.EngineExecuted
	tx.HistoryPersisted = res.HistoryPersisted
	tx.ErrorCode = out.ErrorCode
	tx.UpdatedAtMs = e.now().UTC().UnixMilli()
	saveErr := e.store.SaveSIPOutboundTx(tx)
	if saveErr != nil {
		e.logger.Warn("SIP SMS outbound final status write failed; durable unknown state retained",
			"extension", msg.AuthUsername,
			"card_tail", maskTail(target.CardICCID),
			"error", saveErr,
		)
	}

	finished = true
	finish(out, saveErr == nil)
	if res.EngineExecuted {
		e.emitChange("sms")
	}
	return out
}

func mapOutboundError(err error) sipbridge.SIPMessageResult {
	switch {
	case errors.Is(err, ErrSMSPermissionDenied):
		return sipbridge.SIPMessageResult{StatusCode: 403, Reason: "Forbidden", ErrorCode: "permission_denied"}
	case errors.Is(err, gateway.ErrSMSIDConflict):
		return sipbridge.SIPMessageResult{StatusCode: 409, Reason: "Conflict", ErrorCode: "sms_id_conflict"}
	case errors.Is(err, gateway.ErrTargetConflict), errors.Is(err, gateway.ErrPreconditionFailed):
		return sipbridge.SIPMessageResult{StatusCode: 409, Reason: "Conflict", ErrorCode: "slot_changed"}
	case errors.Is(err, gateway.ErrNoActiveCard), errors.Is(err, gateway.ErrSlotBusyESIM), errors.Is(err, gateway.ErrTeardownPending):
		return sipbridge.SIPMessageResult{StatusCode: 480, Reason: "Temporarily Unavailable", ErrorCode: "card_unavailable"}
	default:
		return sipbridge.SIPMessageResult{StatusCode: 500, Reason: "Internal Server Error", ErrorCode: "send_error"}
	}
}

func isPermanentSIPReject(statusCode int) bool {
	if statusCode < 400 || statusCode >= 500 {
		return false
	}
	switch statusCode {
	case 408, 480, 486, 487, 491:
		return false
	default:
		return true
	}
}

func (e *SIPSMSEngine) hasLiveOTPSince(extID, username string, arrival time.Time) bool {
	if !e.transport.HasActiveRegistration(extID) {
		return false
	}
	if live, ok := e.transport.(interface {
		HasLiveRegistrationSince(string, string, time.Time) bool
	}); ok {
		return live.HasLiveRegistrationSince(extID, username, arrival)
	}
	return false
}

// SyncAndDispatch scans newly persisted eligible inbound SMS (since the
// durable global enable watermark, never persisting rowid), enqueues durable
// delivery rows per authorized extension via bounded keyset pagination, and
// dispatches due rows with atomic pre-send claim, re-auth, expiry, backoff,
// and continuous-registration OTP protection.
func (e *SIPSMSEngine) SyncAndDispatch(ctx context.Context) (int, error) {
	if e == nil || e.store == nil || e.transport == nil {
		return 0, nil
	}
	e.dispatchMu.Lock()
	defer e.dispatchMu.Unlock()

	cfg, err := e.store.GetSIPSMSConfig()
	if err != nil {
		return 0, err
	}
	if !cfg.Enabled {
		return 0, nil
	}
	nowMs := e.now().UTC().UnixMilli()

	// Phase 1: enqueue eligible inbound SMS per authorized extension with
	// keyset pagination and an in-process verified tail shortcut.
	snapMaxRowID, snapMaxMsgID, err := e.store.InboundMessageTail()
	if err != nil {
		return 0, err
	}
	exts, err := e.store.ListSMSReceivingExtensions()
	if err != nil {
		return 0, err
	}
	activeKeys := make(map[extScanKey]bool, len(exts))
	exclude := make(map[string]bool, len(cfg.EnabledExcludeIDs))
	for _, id := range cfg.EnabledExcludeIDs {
		exclude[id] = true
	}
	const pageSize = 200
	for _, ext := range exts {
		if ctx != nil && ctx.Err() != nil {
			return 0, ctx.Err()
		}
		key := extScanKey{
			enabledAtMs: cfg.EnabledAtMs,
			extID:       ext.ID,
			cardICCID:   ext.CardICCID,
			grantEpoch:  ext.SMSGrantEpoch,
			sinceMs:     ext.SMSReceiveSinceMs,
		}
		activeKeys[key] = true

		var minRowID int64
		if prev, ok := e.extScan[key]; ok {
			if prev.maxRowID == snapMaxRowID && prev.maxMsgID == snapMaxMsgID {
				continue
			}
			if prev.maxRowID > 0 && snapMaxRowID > prev.maxRowID {
				idAtPrev, exists, mErr := e.store.MessageIDAtRowID(prev.maxRowID)
				if mErr == nil && exists && idAtPrev == prev.maxMsgID {
					minRowID = prev.maxRowID
				}
			}
		}

		since := cfg.EnabledAtMs
		if ext.SMSReceiveSinceMs > since {
			since = ext.SMSReceiveSinceMs
		}
		var afterMs int64 = -1
		var afterID string
		for {
			eligible, pErr := e.store.ListUndispatchedSIPPageForExtension(ext.ID, ext.CardICCID, since, minRowID, afterMs, afterID, pageSize)
			if pErr != nil {
				return 0, pErr
			}
			for _, msg := range eligible {
				if ctx != nil && ctx.Err() != nil {
					return 0, ctx.Err()
				}
				afterMs, afterID = msg.PersistedAt.UnixMilli(), msg.ID
				if afterMs == cfg.EnabledAtMs && exclude[afterID] {
					continue
				}
				if !store.ExtensionAcceptsInboundWatermark(ext, msg) {
					continue
				}
				isOTP := IsSensitiveOTP(msg.Peer, msg.Body)
				persistedMs := msg.PersistedAt.UnixMilli()
				expiresAt := persistedMs + int64(cfg.TTLSeconds)*1000
				maxAtt := cfg.MaxAttempts
				if isOTP {
					expiresAt = persistedMs + e.otpWindow.Milliseconds()
					maxAtt = 1
				}
				initState := "pending"
				lastErr := ""
				if nowMs >= expiresAt {
					initState = "expired"
					lastErr = "ttl_expired"
				} else if isOTP && !e.hasLiveOTPSince(ext.ID, ext.Username, msg.PersistedAt) {
					initState = "expired"
					lastErr = "otp_offline_suppressed"
				}
				_, enqueueErr := e.store.EnqueueSIPDelivery(store.SIPDeliveryRecord{
					MessageID:         msg.ID,
					ExtensionID:       ext.ID,
					ExtensionUsername: ext.Username,
					CardICCID:         msg.CardICCID,
					GrantEpoch:        ext.SMSGrantEpoch,
					SensitiveOTP:      isOTP,
					State:             initState,
					Attempts:          0,
					MaxAttempts:       maxAtt,
					NextAttemptAtMs:   nowMs,
					ExpiresAtMs:       expiresAt,
					LastError:         lastErr,
					CreatedAtMs:       nowMs,
					UpdatedAtMs:       nowMs,
				})
				if enqueueErr != nil {
					return 0, enqueueErr
				}
			}
			if len(eligible) < pageSize {
				break
			}
		}
		e.extScan[key] = extScanCursor{maxRowID: snapMaxRowID, maxMsgID: snapMaxMsgID}
	}
	for k := range e.extScan {
		if !activeKeys[k] {
			delete(e.extScan, k)
		}
	}

	// Phase 2: dispatch due pending rows with atomic pre-send claim.
	nowMs = e.now().UTC().UnixMilli()
	due, err := e.store.ListDueSIPDeliveries(nowMs, 100)
	if err != nil {
		return 0, err
	}
	delivered := 0
	var firstErr error
	changed := false

	for _, d := range due {
		nowMs = e.now().UTC().UnixMilli()
		if ctx != nil && ctx.Err() != nil {
			return delivered, ctx.Err()
		}
		if nowMs >= d.ExpiresAtMs {
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "expired", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "ttl_expired", nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
			changed = true
			continue
		}
		ext, gErr := e.store.GetSIPExtension(d.ExtensionID)
		if gErr != nil && !errors.Is(gErr, store.ErrNotFound) {
			return delivered, gErr
		}
		if gErr != nil || !ext.Enabled || ext.BindType != "card" || !ext.SMSReceiveEnabled ||
			ext.CardICCID != d.CardICCID || ext.Username != d.ExtensionUsername || ext.SMSGrantEpoch != d.GrantEpoch {
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "revoked", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "authorization_invalid", nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
			changed = true
			continue
		}
		msg, mErr := e.store.GetMessageByID(d.MessageID)
		if mErr != nil && !errors.Is(mErr, store.ErrNotFound) {
			return delivered, mErr
		}
		persisted := msg.PersistedAt.UnixMilli()
		stale := persisted < cfg.EnabledAtMs || (persisted == cfg.EnabledAtMs && exclude[msg.ID])
		if mErr != nil || stale || msg.Direction != "in" || msg.Incomplete || msg.CardICCID != d.CardICCID ||
			strings.HasPrefix(strings.ToLower(msg.CardICCID), "unassigned:") {
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "revoked", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "message_ineligible", nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
			changed = true
			continue
		}
		if d.SensitiveOTP {
			if d.Attempts > 0 || !e.transport.HasActiveRegistration(d.ExtensionID) {
				if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "expired", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "otp_no_offline_replay", nil, cfg.EnabledAtMs, nowMs); err != nil {
					return delivered, err
				}
				changed = true
				continue
			}
			if !e.hasLiveOTPSince(d.ExtensionID, d.ExtensionUsername, msg.PersistedAt) {
				if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "expired", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "otp_offline_suppressed", nil, cfg.EnabledAtMs, nowMs); err != nil {
					return delivered, err
				}
				changed = true
				continue
			}
		} else if !e.transport.HasActiveRegistration(d.ExtensionID) {
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "pending", d.Attempts, nowMs+e.offlineIV.Milliseconds(), 0, "client_offline", nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
			changed = true
			continue
		}

		// Atomically reserve before network I/O; no SQLite transaction spans SIP.
		nowMs = e.now().UTC().UnixMilli()
		claimed, claimErr := e.store.ClaimSIPDelivery(d, cfg.EnabledAtMs, nowMs)
		if claimErr != nil {
			return delivered, claimErr
		}
		if !claimed {
			changed = true
			continue
		}

		var sendRes sipbridge.SIPMessageSendResult
		var sErr error
		if d.SensitiveOTP {
			if live, ok := e.transport.(interface {
				SendLiveSIPMessage(context.Context, string, string, string, string, string, time.Time) (sipbridge.SIPMessageSendResult, error)
			}); ok {
				sendRes, sErr = live.SendLiveSIPMessage(ctx, d.ExtensionID, d.ExtensionUsername, msg.Peer, msg.Body, msg.ID, msg.PersistedAt)
			} else {
				sErr = sipbridge.ErrNoSIPRegistration
			}
		} else {
			sendRes, sErr = e.transport.SendSIPMessage(ctx, d.ExtensionID, d.ExtensionUsername, msg.Peer, msg.Body, msg.ID)
		}

		nowMs = e.now().UTC().UnixMilli()
		if sErr == nil {
			delAt := nowMs
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "delivered", d.Attempts+1, nowMs, sendRes.StatusCode, "", &delAt, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
			delivered++
			changed = true
			e.logger.Info("SIP MESSAGE inbound delivered",
				"extension", d.ExtensionUsername,
				"card_tail", maskTail(d.CardICCID),
				"message_id_tail", maskTail(d.MessageID),
				"sip_status", sendRes.StatusCode,
			)
			continue
		}

		if errors.Is(sErr, sipbridge.ErrNoSIPRegistration) {
			if d.SensitiveOTP {
				if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "expired", d.Attempts, nowMs, 0, "otp_offline_suppressed", nil, cfg.EnabledAtMs, nowMs); err != nil {
					return delivered, err
				}
			} else {
				if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "pending", d.Attempts, nowMs+e.offlineIV.Milliseconds(), 0, "client_offline", nil, cfg.EnabledAtMs, nowMs); err != nil {
					return delivered, err
				}
			}
			changed = true
			continue
		}

		attempts := d.Attempts + 1
		if firstErr == nil {
			firstErr = sErr
		}
		if sendRes.Unconfirmed {
			// Keep the pre-send reservation non-replayable. Missing final
			// response is not evidence of rejection, even on the last attempt or OTP.
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "failed", attempts, nowMs, 0, "outcome_unknown", nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
			changed = true
			e.logger.Warn("SIP MESSAGE final response unavailable; automatic replay paused",
				"extension", d.ExtensionUsername,
				"card_tail", maskTail(d.CardICCID),
				"message_id_tail", maskTail(d.MessageID),
				"attempt", attempts,
			)
			continue
		}
		if d.SensitiveOTP {
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "expired", attempts, nowMs, sendRes.StatusCode, "otp_delivery_failed_no_retry", nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
		} else if isPermanentSIPReject(sendRes.StatusCode) {
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "failed", attempts, nowMs, sendRes.StatusCode, fmt.Sprintf("sip_permanent_%d", sendRes.StatusCode), nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
		} else if attempts >= d.MaxAttempts {
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "failed", attempts, nowMs, sendRes.StatusCode, "max_attempts_reached", nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
		} else {
			backoff := e.baseBack << (attempts - 1)
			if backoff > e.maxBack || backoff <= 0 {
				backoff = e.maxBack
			}
			if err := e.store.UpdateSIPDeliveryOutcomeChecked(d.MessageID, d.ExtensionID, "pending", attempts, nowMs+backoff.Milliseconds(), sendRes.StatusCode, fmt.Sprintf("sip_error_%d", sendRes.StatusCode), nil, cfg.EnabledAtMs, nowMs); err != nil {
				return delivered, err
			}
		}
		changed = true
		e.logger.Warn("SIP MESSAGE inbound delivery failed",
			"extension", d.ExtensionUsername,
			"card_tail", maskTail(d.CardICCID),
			"message_id_tail", maskTail(d.MessageID),
			"sip_status", sendRes.StatusCode,
			"attempt", attempts,
		)
	}

	if len(due) == 100 && delivered > 0 {
		e.NotifyWake()
	}
	if changed {
		e.emitChange("sip_sms_delivery")
	}
	return delivered, firstErr
}

// Run uses ReaderManager.Subscribe() as a low-latency wake-up alongside wakeCh
// and periodic polling backed by durable SQLite state.
func (e *SIPSMSEngine) Run(ctx context.Context) error {
	if e == nil || e.store == nil || e.rm == nil {
		return nil
	}
	evCh, unsub := e.rm.Subscribe()
	defer unsub()
	dispatch := func() {
		if _, err := e.SyncAndDispatch(ctx); err != nil && ctx.Err() == nil {
			e.logger.Warn("SIP SMS dispatch incomplete; check delivery status")
		}
	}
	dispatch()
	ticker := time.NewTicker(e.poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-e.wakeCh:
			dispatch()
		case ev, ok := <-evCh:
			if !ok {
				return nil
			}
			if ev.Type == "sms" {
				dispatch()
			}
		case <-ticker.C:
			dispatch()
		}
	}
}

func (e *SIPSMSEngine) Status() (SIPSMSStatus, error) {
	st := SIPSMSStatus{
		OTPOfflineReplay:     false,
		RegisteredExtensions: []string{},
		Counts: map[string]int{
			"pending": 0, "delivered": 0, "outcome_unknown": 0, "failed": 0, "expired": 0, "revoked": 0,
		},
		RecentDeliveries: []SIPSMSDeliverySummary{},
	}
	if e == nil || e.store == nil {
		return st, nil
	}
	cfg, err := e.store.GetSIPSMSConfig()
	if err != nil {
		return st, err
	}
	st.Enabled = cfg.Enabled
	st.TTLSeconds = cfg.TTLSeconds
	st.MaxAttempts = cfg.MaxAttempts
	if e.transport != nil {
		st.SIPListening = true
		st.ListenAddr = e.transport.ListenAddr()
		st.RegisteredExtensions = e.transport.RegisteredUsernames()
	}
	counts, recent, err := e.store.SummarizeSIPDeliveries(20)
	if err != nil {
		return st, err
	}
	st.Counts = counts
	st.RecentDeliveries = BuildSIPSMSDeliverySummaries(recent)
	return st, nil
}
