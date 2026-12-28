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
	MessageIDTail string `json:"message_id_tail"`
	Extension     string `json:"extension"`
	CardTail      string `json:"card_tail"`
	SensitiveOTP  bool   `json:"sensitive_otp"`
	State         string `json:"state"`
	Attempts      int    `json:"attempts"`
	MaxAttempts   int    `json:"max_attempts"`
	LastSIPStatus int    `json:"last_sip_status,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	UpdatedAt     string `json:"updated_at"`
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

	res, err := e.bridge.SendSMSForResolvedTarget(ctx, target, recipient, msg.Body, clientMsgID)
	var out sipbridge.SIPMessageResult
	persistTx := false

	switch {
	case errors.Is(err, gateway.ErrSMSIDConflict):
		out = sipbridge.SIPMessageResult{StatusCode: 409, Reason: "Conflict", ErrorCode: "sms_id_conflict"}
	case res.EngineExecuted || res.Duplicate:
		persistTx = true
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
		if out.StatusCode == 409 {
			// Freeze slot-conflict outcomes for this transaction so a late
			// retransmission never silently resolves onto a different card.
			persistTx = true
		}
	}

	if persistTx {
		nowMs := e.now().UTC().UnixMilli()
		if sErr := e.store.SaveSIPOutboundTx(store.SIPOutboundTxRecord{
			TxKey:            txKey,
			ExtensionID:      target.ExtensionID,
			CardICCID:        target.CardICCID,
			ReaderID:         target.ReaderID,
			SlotVersion:      target.SlotVersion,
			ClientMsgID:      clientMsgID,
			Recipient:        recipient,
			BodySHA256:       bodyHash,
			SIPStatus:        out.StatusCode,
			DeliveryState:    out.DeliveryState,
			MessageID:        out.MessageID,
			EngineExecuted:   res.EngineExecuted,
			HistoryPersisted: res.HistoryPersisted,
			ErrorCode:        out.ErrorCode,
			CreatedAtMs:      nowMs,
			UpdatedAtMs:      nowMs,
		}); sErr != nil {
			e.logger.Warn("failed to persist outbound SIP SMS tx record", "extension", msg.AuthUsername, "error", sErr)
		}
	}

	finished = true
	finish(out, persistTx)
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

// SyncAndDispatch scans newly persisted eligible inbound SMS (since the
// durable global enable watermark, never rowid), enqueues durable delivery rows
// per authorized extension, and dispatches due rows with re-auth, expiry,
// backoff, and OTP offline suppression.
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

	// Phase 1: enqueue eligible inbound SMS persisted after the enable watermark.
	eligible, err := e.store.ListEligibleInboundMessagesForSIP(cfg.EnabledAtMs, cfg.EnabledExcludeIDs, 200)
	if err != nil {
		return 0, err
	}
	for _, msg := range eligible {
		if ctx != nil && ctx.Err() != nil {
			return 0, ctx.Err()
		}
		exts, lErr := e.store.ListSIPExtensionsForCard(msg.CardICCID)
		if lErr != nil {
			return 0, lErr
		}
		isOTP := IsSensitiveOTP(msg.Peer, msg.Body)
		persistedMs := msg.PersistedAt.UnixMilli()
		expiresAt := persistedMs + int64(cfg.TTLSeconds)*1000
		maxAtt := cfg.MaxAttempts
		if isOTP {
			expiresAt = persistedMs + e.otpWindow.Milliseconds()
			maxAtt = 1
		}
		for _, ext := range exts {
			if !store.ExtensionAcceptsInboundWatermark(ext, msg) {
				continue
			}
			initState := "pending"
			lastErr := ""
			if nowMs >= expiresAt {
				initState = "expired"
				lastErr = "ttl_expired"
			} else if isOTP && !e.transport.HasActiveRegistration(ext.ID) {
				initState = "expired"
				lastErr = "otp_offline_suppressed"
			}
			_, _ = e.store.EnqueueSIPDelivery(store.SIPDeliveryRecord{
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
		}
	}

	// Phase 2: dispatch due pending rows with live authorization re-check.
	due, err := e.store.ListDueSIPDeliveries(nowMs, 100)
	if err != nil {
		return 0, err
	}
	delivered := 0
	var firstErr error
	changed := false

	for _, d := range due {
		if ctx != nil && ctx.Err() != nil {
			return delivered, ctx.Err()
		}
		if nowMs >= d.ExpiresAtMs {
			_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "expired", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "ttl_expired", nil, nowMs)
			changed = true
			continue
		}
		ext, gErr := e.store.GetSIPExtension(d.ExtensionID)
		if gErr != nil || !ext.Enabled || ext.BindType != "card" || !ext.SMSReceiveEnabled ||
			ext.CardICCID != d.CardICCID || ext.Username != d.ExtensionUsername || ext.SMSGrantEpoch != d.GrantEpoch {
			_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "revoked", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "authorization_invalid", nil, nowMs)
			changed = true
			continue
		}
		msg, mErr := e.store.GetMessageByID(d.MessageID)
		if mErr != nil || msg.Direction != "in" || msg.Incomplete || msg.CardICCID != d.CardICCID ||
			strings.HasPrefix(strings.ToLower(msg.CardICCID), "unassigned:") {
			_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "revoked", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "message_ineligible", nil, nowMs)
			changed = true
			continue
		}
		if d.SensitiveOTP && (d.Attempts > 0 || !e.transport.HasActiveRegistration(d.ExtensionID)) {
			_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "expired", d.Attempts, d.NextAttemptAtMs, d.LastSIPStatus, "otp_no_offline_replay", nil, nowMs)
			changed = true
			continue
		}

		sendRes, sErr := e.transport.SendSIPMessage(ctx, d.ExtensionID, d.ExtensionUsername, msg.Peer, msg.Body, msg.ID)
		if sErr == nil {
			delAt := nowMs
			_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "delivered", d.Attempts+1, nowMs, sendRes.StatusCode, "", &delAt, nowMs)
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
				_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "expired", d.Attempts, nowMs, 0, "otp_offline_suppressed", nil, nowMs)
			} else {
				// Offline clients do not burn retry attempts; wait for REGISTER wake or TTL expiry.
				_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "pending", d.Attempts, nowMs+e.offlineIV.Milliseconds(), 0, "client_offline", nil, nowMs)
			}
			changed = true
			continue
		}

		attempts := d.Attempts + 1
		if firstErr == nil {
			firstErr = sErr
		}
		if d.SensitiveOTP {
			_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "expired", attempts, nowMs, sendRes.StatusCode, "otp_delivery_failed_no_retry", nil, nowMs)
		} else if attempts >= d.MaxAttempts {
			_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "failed", attempts, nowMs, sendRes.StatusCode, "max_attempts_reached", nil, nowMs)
		} else {
			backoff := e.baseBack << (attempts - 1)
			if backoff > e.maxBack || backoff <= 0 {
				backoff = e.maxBack
			}
			_ = e.store.UpdateSIPDeliveryOutcome(d.MessageID, d.ExtensionID, "pending", attempts, nowMs+backoff.Milliseconds(), sendRes.StatusCode, fmt.Sprintf("sip_error_%d", sendRes.StatusCode), nil, nowMs)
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
	_, _ = e.SyncAndDispatch(ctx)
	ticker := time.NewTicker(e.poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-e.wakeCh:
			_, _ = e.SyncAndDispatch(ctx)
		case ev, ok := <-evCh:
			if !ok {
				return nil
			}
			if ev.Type == "sms" {
				_, _ = e.SyncAndDispatch(ctx)
			}
		case <-ticker.C:
			_, _ = e.SyncAndDispatch(ctx)
		}
	}
}

func (e *SIPSMSEngine) Status() (SIPSMSStatus, error) {
	st := SIPSMSStatus{
		OTPOfflineReplay:     false,
		RegisteredExtensions: []string{},
		Counts: map[string]int{
			"pending": 0, "delivered": 0, "failed": 0, "expired": 0, "revoked": 0,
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
	for _, r := range recent {
		st.RecentDeliveries = append(st.RecentDeliveries, SIPSMSDeliverySummary{
			MessageIDTail: maskTail(r.MessageID),
			Extension:     r.ExtensionUsername,
			CardTail:      maskTail(r.CardICCID),
			SensitiveOTP:  r.SensitiveOTP,
			State:         r.State,
			Attempts:      r.Attempts,
			MaxAttempts:   r.MaxAttempts,
			LastSIPStatus: r.LastSIPStatus,
			LastError:     r.LastError,
			UpdatedAt:     time.UnixMilli(r.UpdatedAtMs).UTC().Format(time.RFC3339),
		})
	}
	return st, nil
}
