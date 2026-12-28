package v2runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// ErrSMSPermissionDenied is returned when a SIP extension is disabled,
// reader-bound (voice-only), missing SMS send permission, or unbound.
var ErrSMSPermissionDenied = errors.New("v2runtime: SIP extension is not authorized for SMS")

// InboundSMSDelivery is the sanitized, durable, assembled inbound SMS payload
// handed to a downstream adapter (in-process fake sink in 3B, sipbridge in 3C).
type InboundSMSDelivery struct {
	ExtensionID string    `json:"extension_id"`
	Username    string    `json:"username"`
	CardICCID   string    `json:"card_iccid"`
	ReaderID    string    `json:"reader_id,omitempty"`
	MessageID   string    `json:"message_id"`
	DedupKey    string    `json:"dedup_key,omitempty"`
	Peer        string    `json:"peer"`
	Body        string    `json:"body"`
	Incomplete  bool      `json:"incomplete,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	PersistedAt time.Time `json:"persisted_at"`
}

// SMSMessageSink receives assembled, authorized inbound SMS deliveries.
// Implementations must be idempotent on (ExtensionID, MessageID).
type SMSMessageSink interface {
	DeliverInboundSMS(ctx context.Context, msg InboundSMSDelivery) error
}

// ResolvedSMSTarget freezes the target card, slot, and slot_version at SIP
// authorization time so a later card swap invalidates the in-flight send.
type ResolvedSMSTarget struct {
	ExtensionID string
	Username    string
	CardICCID   string
	ReaderID    string
	SlotVersion string
}

// SMSBridge is the minimal shared seam between future SIP MESSAGE handlers
// (Stage 3C) and Stage 2's ReaderManager/V2Store SMS core. It never calls
// engines directly and never relies solely on lossy Subscribe() events.
type SMSBridge struct {
	store  *store.V2Store
	rm     *gateway.ReaderManager
	sink   SMSMessageSink
	logger *slog.Logger
	poll   time.Duration

	mu               sync.Mutex
	cursorPersisted  int64
	cursorID         string
	deliveredByExtMs map[string]struct{} // key: extID + "\x00" + msgID
}

// SMSBridgeOptions configures optional logger and fallback DB poll interval.
type SMSBridgeOptions struct {
	Logger       *slog.Logger
	PollInterval time.Duration
}

func NewSMSBridge(st *store.V2Store, rm *gateway.ReaderManager, sink SMSMessageSink, opts SMSBridgeOptions) *SMSBridge {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	return &SMSBridge{
		store:            st,
		rm:               rm,
		sink:             sink,
		logger:           logger,
		poll:             poll,
		deliveredByExtMs: make(map[string]struct{}),
	}
}

// ResolveExtensionSMSTarget authorizes a SIP extension for outbound SMS and
// freezes the card's current ready slot & slot_version. Reader-bound voice
// extensions and unassigned placeholders are always rejected.
func (b *SMSBridge) ResolveExtensionSMSTarget(username string) (ResolvedSMSTarget, error) {
	if b == nil || b.store == nil || b.rm == nil {
		return ResolvedSMSTarget{}, errors.New("v2runtime: SMS bridge unavailable")
	}
	ext, err := b.store.GetSIPExtensionByUsername(strings.TrimSpace(username))
	if err != nil {
		return ResolvedSMSTarget{}, fmt.Errorf("%w: %v", ErrSMSPermissionDenied, err)
	}
	if !ext.Enabled || ext.BindType != "card" || !ext.SMSSendEnabled {
		return ResolvedSMSTarget{}, ErrSMSPermissionDenied
	}
	iccid := strings.TrimSpace(ext.CardICCID)
	if iccid == "" || strings.HasPrefix(iccid, "unassigned:") {
		return ResolvedSMSTarget{}, ErrSMSPermissionDenied
	}
	readerID, slotVer, ok := b.rm.ResolveActiveSlotForCard(iccid)
	if !ok {
		return ResolvedSMSTarget{}, gateway.ErrNoActiveCard
	}
	return ResolvedSMSTarget{
		ExtensionID: ext.ID,
		Username:    ext.Username,
		CardICCID:   iccid,
		ReaderID:    readerID,
		SlotVersion: slotVer,
	}, nil
}

// SendSMSForResolvedTarget re-verifies extension authorization and submits
// through ReaderManager.SendSMSEx using the frozen slot_version and ICCID.
func (b *SMSBridge) SendSMSForResolvedTarget(ctx context.Context, target ResolvedSMSTarget, recipient, text, clientMsgID string) (gateway.SMSSendResult, error) {
	if b == nil || b.store == nil || b.rm == nil {
		return gateway.SMSSendResult{}, errors.New("v2runtime: SMS bridge unavailable")
	}
	ext, err := b.store.GetSIPExtension(target.ExtensionID)
	if err != nil || !ext.Enabled || ext.BindType != "card" || !ext.SMSSendEnabled || ext.CardICCID != target.CardICCID {
		return gateway.SMSSendResult{}, ErrSMSPermissionDenied
	}
	if strings.HasPrefix(target.CardICCID, "unassigned:") || strings.TrimSpace(target.SlotVersion) == "" {
		return gateway.SMSSendResult{}, gateway.ErrTargetConflict
	}
	return b.rm.SendSMSEx(ctx, target.ReaderID, gateway.ReaderTargetGuard{
		ExpectedSlotVersion: target.SlotVersion,
		ExpectedICCID:       target.CardICCID,
		UseIfMatch:          true,
	}, gateway.SMSRequest{
		Recipient:   recipient,
		Text:        text,
		ClientMsgID: clientMsgID,
	})
}

// SendSMSForExtension resolves the extension's bound card slot and sends one SMS.
func (b *SMSBridge) SendSMSForExtension(ctx context.Context, username, recipient, text, clientMsgID string) (gateway.SMSSendResult, error) {
	target, err := b.ResolveExtensionSMSTarget(username)
	if err != nil {
		return gateway.SMSSendResult{}, err
	}
	return b.SendSMSForResolvedTarget(ctx, target, recipient, text, clientMsgID)
}

// SyncPendingInbound scans durable persisted inbound SMS messages (ignoring
// outbound rows, raw sms_parts, and unassigned:* history) and delivers each
// assembled message once per authorized card-bound extension with
// sms_receive_enabled=true. Never relies on Subscribe() events for correctness.
func (b *SMSBridge) SyncPendingInbound(ctx context.Context) (int, error) {
	if b == nil || b.store == nil || b.sink == nil {
		return 0, nil
	}
	b.mu.Lock()
	afterMs := b.cursorPersisted
	afterID := b.cursorID
	b.mu.Unlock()

	deliveredTotal := 0
	var firstErr error
	for {
		if ctx != nil && ctx.Err() != nil {
			return deliveredTotal, ctx.Err()
		}
		msgs, err := b.store.ListInboundMessagesAfter(afterMs, afterID, 100)
		if err != nil {
			return deliveredTotal, err
		}
		if len(msgs) == 0 {
			break
		}
		allCurrentBatchOK := true
		for _, m := range msgs {
			if ctx != nil && ctx.Err() != nil {
				return deliveredTotal, ctx.Err()
			}
			// Defense in depth: never echo outbound or deliver unassigned history.
			if m.Direction != "in" || strings.HasPrefix(m.CardICCID, "unassigned:") {
				if allCurrentBatchOK {
					afterMs = m.PersistedAt.UnixMilli()
					afterID = m.ID
					b.advanceCursor(afterMs, afterID)
				}
				continue
			}
			exts, err := b.store.ListSIPExtensionsForCard(m.CardICCID)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				allCurrentBatchOK = false
				continue
			}
			msgOK := true
			for _, ext := range exts {
				if !ext.Enabled || ext.BindType != "card" || !ext.SMSReceiveEnabled || ext.CardICCID != m.CardICCID {
					continue
				}
				dKey := ext.ID + "\x00" + m.ID
				if b.alreadyDelivered(dKey) {
					continue
				}
				d := InboundSMSDelivery{
					ExtensionID: ext.ID,
					Username:    ext.Username,
					CardICCID:   m.CardICCID,
					ReaderID:    m.ReaderID,
					MessageID:   m.ID,
					DedupKey:    m.DedupKey,
					Peer:        m.Peer,
					Body:        m.Body,
					Incomplete:  m.Incomplete,
					CreatedAt:   m.CreatedAt,
					PersistedAt: m.PersistedAt,
				}
				if dErr := b.sink.DeliverInboundSMS(ctx, d); dErr != nil {
					b.logger.Warn("inbound SMS delivery failed; will retry from durable store",
						"extension", ext.Username, "message_id", m.ID)
					if firstErr == nil {
						firstErr = dErr
					}
					msgOK = false
					continue
				}
				b.markDelivered(dKey)
				deliveredTotal++
			}
			if !msgOK {
				allCurrentBatchOK = false
			}
			if allCurrentBatchOK {
				afterMs = m.PersistedAt.UnixMilli()
				afterID = m.ID
				b.advanceCursor(afterMs, afterID)
			} else {
				// Advance scan cursor locally for this call so later messages
				// aren't starved, while persistent cursor stays behind the failed row.
				afterMs = m.PersistedAt.UnixMilli()
				afterID = m.ID
			}
		}
		if len(msgs) < 100 {
			break
		}
	}
	return deliveredTotal, firstErr
}

func (b *SMSBridge) alreadyDelivered(key string) bool {
	b.mu.Lock()
	_, ok := b.deliveredByExtMs[key]
	b.mu.Unlock()
	return ok
}

func (b *SMSBridge) markDelivered(key string) {
	b.mu.Lock()
	b.deliveredByExtMs[key] = struct{}{}
	b.mu.Unlock()
}

func (b *SMSBridge) advanceCursor(ms int64, id string) {
	b.mu.Lock()
	if ms > b.cursorPersisted || (ms == b.cursorPersisted && id > b.cursorID) {
		b.cursorPersisted = ms
		b.cursorID = id
	}
	b.mu.Unlock()
}

// Run uses ReaderManager.Subscribe() purely as a low-latency wake-up signal
// backed by a periodic durable DB scan so dropped events never lose deliveries.
func (b *SMSBridge) Run(ctx context.Context) error {
	if b == nil || b.rm == nil || b.store == nil || b.sink == nil {
		return nil
	}
	evCh, unsub := b.rm.Subscribe()
	defer unsub()
	_, _ = b.SyncPendingInbound(ctx)
	ticker := time.NewTicker(b.poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-evCh:
			if !ok {
				return nil
			}
			if ev.Type == "sms" {
				_, _ = b.SyncPendingInbound(ctx)
			}
		case <-ticker.C:
			_, _ = b.SyncPendingInbound(ctx)
		}
	}
}
