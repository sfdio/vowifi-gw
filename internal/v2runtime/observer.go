package v2runtime

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/store"
	"modernc.org/sqlite"
)

// ObserverStatus is a sanitized snapshot of the single ordered observation loop.
type ObserverStatus struct {
	Degraded            bool       `json:"degraded"`
	DegradedReason      string     `json:"degraded_reason,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	LastSampleAt        *time.Time `json:"last_sample_at,omitempty"`
	LastRecoveryAt      *time.Time `json:"last_recovery_at,omitempty"`
	FullRecoveryCount   uint64     `json:"full_recovery_count"`
	NeedsFullSync       bool       `json:"needs_full_sync"`
}

// ObserverOptions configures backoff and callbacks for the single ordered observer.
type ObserverOptions struct {
	BaseBackoff    time.Duration
	MaxBackoff     time.Duration
	Logger         *slog.Logger
	Now            func() time.Time
	OnStatusChange func()
}

// SnapshotManager abstracts the ReaderManager methods driven by Observer.
type SnapshotManager interface {
	HandleWatchEvent(ctx context.Context, ev pcsc.WatchEvent) error
	SyncSnapshot(ctx context.Context, raw []pcsc.RawReader) error
}

// Observer owns the single serial PC/SC WatchSnapshots loop feeding ReaderManager.
// Normal batches deliver incremental DiffReaderSnapshots events; after any
// recoverable persistence error, the next fresh complete raw sample is handed
// to SyncSnapshot exactly once (without replaying stale diffs).
type Observer struct {
	pcsc        *pcsc.Service
	mgr         SnapshotManager
	baseBackoff time.Duration
	maxBackoff  time.Duration
	logger      *slog.Logger
	now         func() time.Time
	onStatus    func()

	mu                sync.RWMutex
	needsFullSync     bool
	degraded          bool
	degradedReason    string
	consecutiveFails  int
	lastSampleAt      *time.Time
	lastRecoveryAt    *time.Time
	fullRecoveryCount uint64
}

func NewObserver(pcscSvc *pcsc.Service, mgr SnapshotManager, opts ObserverOptions) *Observer {
	base := opts.BaseBackoff
	if base <= 0 {
		base = 200 * time.Millisecond
	}
	maxB := opts.MaxBackoff
	if maxB < base {
		maxB = 5 * time.Second
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Observer{
		pcsc:        pcscSvc,
		mgr:         mgr,
		baseBackoff: base,
		maxBackoff:  maxB,
		logger:      logger,
		now:         nowFn,
		onStatus:    opts.OnStatusChange,
	}
}

func (o *Observer) Status() ObserverStatus {
	o.mu.RLock()
	defer o.mu.RUnlock()
	var lastSample, lastRec *time.Time
	if o.lastSampleAt != nil {
		t := *o.lastSampleAt
		lastSample = &t
	}
	if o.lastRecoveryAt != nil {
		t := *o.lastRecoveryAt
		lastRec = &t
	}
	return ObserverStatus{
		Degraded:            o.degraded,
		DegradedReason:      o.degradedReason,
		ConsecutiveFailures: o.consecutiveFails,
		LastSampleAt:        lastSample,
		LastRecoveryAt:      lastRec,
		FullRecoveryCount:   o.fullRecoveryCount,
		NeedsFullSync:       o.needsFullSync,
	}
}

func (o *Observer) Run(ctx context.Context) error {
	if o.pcsc == nil || o.mgr == nil {
		return pcsc.ErrUnavailable
	}
	return o.pcsc.WatchSnapshots(ctx, func(prev, cur []pcsc.RawReader) time.Duration {
		return o.handleBatch(ctx, prev, cur)
	}, o.handleSampleError)
}

func (o *Observer) notifyStatus() {
	if o.onStatus != nil {
		o.onStatus()
	}
}

func (o *Observer) backoff(attempt int) time.Duration {
	if attempt <= 1 {
		return o.baseBackoff
	}
	d := o.baseBackoff
	for i := 1; i < attempt; i++ {
		if d >= o.maxBackoff/2 {
			return o.maxBackoff
		}
		d *= 2
	}
	if d > o.maxBackoff {
		return o.maxBackoff
	}
	return d
}

func (o *Observer) handleSampleError(err error) {
	o.mu.Lock()
	o.degraded = true
	o.degradedReason = "pcsc reader watch temporarily unavailable"
	o.consecutiveFails++
	attempt := o.consecutiveFails
	o.mu.Unlock()
	o.logger.Warn("pcsc watch sampling failed; keeping previous snapshot", "attempt", attempt, "error", err)
	o.notifyStatus()
}

func (o *Observer) handleBatch(ctx context.Context, prev, cur []pcsc.RawReader) time.Duration {
	now := o.now()
	o.mu.Lock()
	o.lastSampleAt = &now
	recoverMode := o.needsFullSync
	o.mu.Unlock()

	if recoverMode {
		err := o.mgr.SyncSnapshot(ctx, cur)
		if err == nil {
			recAt := o.now()
			o.mu.Lock()
			o.needsFullSync = false
			o.degraded = false
			o.degradedReason = ""
			o.consecutiveFails = 0
			o.fullRecoveryCount++
			o.lastRecoveryAt = &recAt
			o.mu.Unlock()
			o.logger.Info("observer recovered via fresh full raw snapshot")
			o.notifyStatus()
			return 0
		}
		if IsRecoverableObservationError(err) {
			o.mu.Lock()
			o.needsFullSync = true
			o.degraded = true
			o.degradedReason = "storage persistence temporarily unavailable"
			o.consecutiveFails++
			attempt := o.consecutiveFails
			o.mu.Unlock()
			delay := o.backoff(attempt)
			o.logger.Warn("observer full snapshot recovery failed; backing off", "attempt", attempt, "delay", delay, "error", err)
			o.notifyStatus()
			return delay
		}
		// Non-recoverable card/PIN/business error: do not loop full recovery.
		o.mu.Lock()
		o.needsFullSync = false
		o.degraded = false
		o.degradedReason = ""
		o.consecutiveFails = 0
		o.mu.Unlock()
		o.logger.Warn("observer full snapshot completed with non-recoverable card/business error", "error", err)
		o.notifyStatus()
		return 0
	}

	// A storage failure on one reader must not suppress later removal or
	// swap events for another reader in the same successful sample.
	var recoveryDelay time.Duration
	evs := pcsc.DiffReaderSnapshots(prev, cur)
	for _, ev := range evs {
		if ctx.Err() != nil {
			return 0
		}
		if err := o.mgr.HandleWatchEvent(ctx, ev); err != nil {
			if IsRecoverableObservationError(err) {
				// Count one failure per batch.
				if recoveryDelay > 0 {
					o.logger.Warn("observer watch commit failed in degraded batch", "event", ev.Type, "error", err)
					continue
				}
				o.mu.Lock()
				o.needsFullSync = true
				o.degraded = true
				o.degradedReason = "storage persistence temporarily unavailable"
				o.consecutiveFails++
				attempt := o.consecutiveFails
				o.mu.Unlock()
				recoveryDelay = o.backoff(attempt)
				o.logger.Warn("observer watch commit failed; scheduling full snapshot recovery", "event", ev.Type, "attempt", attempt, "delay", recoveryDelay, "error", err)
				o.notifyStatus()
				continue
			}
			o.logger.Warn("observer watch event returned non-recoverable error; not scheduling recovery", "event", ev.Type, "error", err)
		}
	}

	if recoveryDelay > 0 {
		return recoveryDelay
	}
	var clearedDegraded bool
	o.mu.Lock()
	if o.degraded && !o.needsFullSync {
		o.degraded = false
		o.degradedReason = ""
		o.consecutiveFails = 0
		clearedDegraded = true
	}
	o.mu.Unlock()
	if clearedDegraded {
		o.notifyStatus()
	}
	return 0
}

// IsRecoverableObservationError returns true only for transient SQLite storage
// persistence failures (never for PIN, card, cancellation, or business errors).
func IsRecoverableObservationError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	nonRecoverable := []error{
		pcsc.ErrUnavailable,
		pcsc.ErrReaderNotFound,
		pcsc.ErrNoCard,
		pcsc.ErrCardChanged,
		pcsc.ErrICCIDUnreadable,
		pcsc.ErrInvalidSelector,
		pcsc.ErrAmbiguousReader,
		pcsc.ErrReaderChanged,
		gateway.ErrTargetConflict,
		gateway.ErrPreconditionFailed,
		gateway.ErrCallInProgress,
		gateway.ErrSlotBusyESIM,
		gateway.ErrSlotBusy,
		gateway.ErrTeardownPending,
		gateway.ErrCardNeedsReview,
		gateway.ErrDuplicateICCID,
		gateway.ErrReaderNotFound,
		gateway.ErrNoActiveCard,
		gateway.ErrSessionEnded,
		esim.ErrEIDMismatch,
		esim.ErrProfileNotFound,
		esim.ErrUncertainOutcome,
		proxy.ErrWaitingProxy,
		store.ErrAmbiguousReader,
		store.ErrInvalidTarget,
		store.ErrVersionConflict,
		store.ErrCardNeedsReview,
		store.ErrNotFound,
		store.ErrLegacyVowifidDB,
		store.ErrUnsupportedSchemaVersion,
	}
	for _, sentinel := range nonRecoverable {
		if errors.Is(err, sentinel) {
			return false
		}
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "pin") {
		return false
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		// SQLITE_CONSTRAINT_TRIGGER (1811) is raised by BEFORE/AFTER triggers
		// using RAISE(ABORT, ...); treat it as recoverable with backoff while
		// keeping real data constraints (CHECK=275, FOREIGNKEY=787,
		// NOTNULL=1299, UNIQUE=2067, primary 19) non-recoverable.
		if se.Code() == 1811 {
			return true
		}
		switch se.Code() & 0xFF {
		case 4, // SQLITE_ABORT
			5,  // SQLITE_BUSY
			6,  // SQLITE_LOCKED
			7,  // SQLITE_NOMEM
			8,  // SQLITE_READONLY
			10, // SQLITE_IOERR
			13, // SQLITE_FULL
			15: // SQLITE_PROTOCOL
			return true
		default:
			// Explicitly excludes 19 (SQLITE_CONSTRAINT), etc.
			return false
		}
	}
	return strings.Contains(lower, "database is locked") ||
		strings.Contains(lower, "database table is locked") ||
		strings.Contains(lower, "sqlite_busy")
}
