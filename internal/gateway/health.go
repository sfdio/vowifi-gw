package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// Health states reported in status.health.state.
const (
	healthHealthy   = "healthy"
	healthUnhealthy = "unhealthy"
	healthStopped   = "stopped" // the user does not want the SIM running
)

// healthState is guarded by healthMonitor.mu.
type healthMonitor struct {
	mu  sync.Mutex
	cfg config.Health
	// saveMu serializes saves of the episode, so an older state read by
	// one save is never written after a newer one.
	saveMu sync.Mutex

	state  string
	reason string
	since  time.Time // start of the current healthy / unhealthy spell (view)

	// The alert episode, persisted in the store (health_episodes) so a
	// restart neither restarts the alert_after timer, nor forgets that an
	// alert went out (its recovery notice is still owed), nor alerts twice.
	episodeSince    time.Time       // start of the open unhealthy spell; zero: none
	alerted         bool            // its "down" alert is in the outbox
	pendingUp       []*notify.Event // recovery notices not yet in the outbox, one per spell, oldest first
	warnedSince     time.Time       // spell whose alert was logged with no channel to send it
	warnedUpWaiting bool            // owed recovery notices logged as waiting for a channel
	everWanted      bool            // the SIM was wanted running in this process
	lastSaved       store.HealthEpisode
	saveFailed      bool
	lastSMSIn       time.Time
	lastSMSOut      time.Time
	lastCall        time.Time
	lastSelfCheck   time.Time
	selfCheckErr    string
	selfCheckFails  int
	selfChecking    bool
	core            coreHealth
	failures        int
	deviceMissing   time.Time // reader / serial device absent since (recovery)
}

// coreHealth is the part of the core status the monitor reads.
type coreHealth struct {
	Phase              string `json:"phase"`
	Registered         bool   `json:"registered"`
	MessagingReady     bool   `json:"messaging_ready"`
	CheckingConnection bool   `json:"checking_connection"`
	Error              string `json:"error"`
	IKEStage           string `json:"ike_stage"`
	IKESAUp            bool   `json:"ike_sa_up"`
	IKEUpSince         string `json:"ike_up_since"`
	LastRegisterAt     string `json:"last_register_at"`
	RegistrationExpiry string `json:"registration_expires_at"`
	LastPathOKAt       string `json:"last_path_ok_at"`
	PathError          string `json:"path_error"`
	PathErrorAt        string `json:"path_error_at"`
}

func newHealthMonitor(cfg config.Health) *healthMonitor {
	cfg.ApplyDefaults()
	return &healthMonitor{cfg: cfg, state: healthStopped}
}

func (h *healthMonitor) noteSMSIn(t time.Time)  { h.mu.Lock(); h.lastSMSIn = t; h.mu.Unlock() }
func (h *healthMonitor) noteSMSOut(t time.Time) { h.mu.Lock(); h.lastSMSOut = t; h.mu.Unlock() }
func (h *healthMonitor) noteCall(t time.Time)   { h.mu.Lock(); h.lastCall = t; h.mu.Unlock() }

// seedActivity fills the last-activity times from the database at start.
func (s *Session) seedActivity() {
	if s.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	in, out, call, err := s.store.LastActivity(ctx, s.ID)
	if err != nil {
		return
	}
	s.health.mu.Lock()
	defer s.health.mu.Unlock()
	s.health.lastSMSIn, s.health.lastSMSOut, s.health.lastCall = in, out, call
}

// restoreHealthEpisode loads the alert episode saved before a restart.
func (s *Session) restoreHealthEpisode() {
	if s.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	e, ok, err := s.store.LoadHealthEpisode(ctx, s.ID)
	if err != nil {
		s.log.Warn("health alert state not restored", "error", err)
		return
	}
	if !ok {
		return
	}
	h := s.health
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastSaved = e
	if e.SinceMs != 0 {
		h.episodeSince, h.alerted = time.UnixMilli(e.SinceMs), e.Alerted
	}
	for _, p := range e.Pending {
		h.pendingUp = append(h.pendingUp, s.upEvent(time.UnixMilli(p.SinceMs), time.UnixMilli(p.AtMs), p.Detail))
	}
}

func (s *Session) downEvent(since time.Time, detail string) *notify.Event {
	return &notify.Event{Key: fmt.Sprintf("health:%s:down:%d", s.ID, since.UnixMilli()), Type: "health", SIM: s.ID, State: "down", Detail: detail}
}

func (s *Session) upEvent(since, at time.Time, detail string) *notify.Event {
	return &notify.Event{Key: fmt.Sprintf("health:%s:up:%d", s.ID, since.UnixMilli()), Type: "health", SIM: s.ID, State: "up", Detail: detail, At: at.UTC().Format(time.RFC3339)}
}

// episodeLocked is what to persist. h.mu held.
func (h *healthMonitor) episodeLocked() store.HealthEpisode {
	var e store.HealthEpisode
	if !h.episodeSince.IsZero() {
		e.SinceMs, e.Alerted = h.episodeSince.UnixMilli(), h.alerted
	}
	for _, up := range h.pendingUp {
		at, _ := time.Parse(time.RFC3339, up.At)
		e.Pending = append(e.Pending, store.PendingUp{SinceMs: strconvSince(up.Key), AtMs: at.UnixMilli(), Detail: up.Detail})
	}
	return e
}

// healthLoop evaluates the SIM's health every supervise interval.
func (s *Session) healthLoop() {
	ticker := time.NewTicker(s.superviseEvery)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			s.evaluateHealth(s.now())
		}
	}
}

// classifyHealth decides whether a SIM the user wants running is healthy,
// and why not.
func classifyHealth(c coreHealth, running, blocked bool, recState, recError string) (bool, string) {
	switch {
	case blocked:
		return false, "egress unhealthy; SIM held stopped (fail closed)"
	case !running:
		reason := "session not running"
		switch recState {
		case recoveryWaiting:
			reason = "session failed; waiting to restart"
		case recoveryWaitingDevice:
			reason = "reader / modem not available"
		case recoveryGaveUp:
			reason = "recovery gave up"
		case recoveryConfigError:
			reason = "configuration error"
		}
		if recError != "" {
			reason += ": " + recError
		}
		return false, reason
	case c.Phase != "ready":
		reason := "phase " + c.Phase
		if c.IKEStage != "" && c.Phase == "ike" {
			reason += " (" + c.IKEStage + ")"
		}
		if c.Error != "" {
			reason += ": " + c.Error
		}
		return false, reason
	case !c.Registered:
		return false, "IMS not registered"
	case !c.MessagingReady && !c.CheckingConnection:
		return false, "IMS transport not ready (registered, signalling path down)"
	}
	return true, ""
}

func (s *Session) evaluateHealth(now time.Time) {
	var c coreHealth
	if err := json.Unmarshal([]byte(s.engine.Status()), &c); err != nil {
		c.Phase = "unknown"
	}
	s.mu.Lock()
	want, blocked := s.want, s.blocked
	running := s.running && s.engineActiveLocked()
	recState, recError, failures := s.rec.state, s.rec.lastError, s.rec.failures
	deviceMissing := s.rec.deviceMissingSince
	s.mu.Unlock()

	h := s.health
	h.mu.Lock()
	h.core, h.failures, h.deviceMissing = c, failures, deviceMissing
	var down *notify.Event
	switch {
	case !want:
		if h.everWanted && !h.episodeSince.IsZero() {
			// Stopped by the user: the spell ends without a notice (an
			// open alert is answered by the user's own action). A spell
			// restored from before a restart is kept until the SIM is
			// started again or stopped by the user.
			h.episodeSince, h.alerted = time.Time{}, false
		}
		if h.state != healthStopped {
			h.state, h.reason, h.since = healthStopped, "", now
		}
	default:
		h.everWanted = true
		ok, reason := classifyHealth(c, running, blocked, recState, recError)
		if ok {
			if !h.episodeSince.IsZero() {
				if h.alerted {
					// Owed until it is in the outbox, across restarts;
					// one per spell, so a second spell recovering before
					// the first notice is queued does not replace it.
					h.pendingUp = append(h.pendingUp, s.upEvent(h.episodeSince, now, fmt.Sprintf("Unhealthy for %s.", now.Sub(h.episodeSince).Round(time.Second))))
				}
				h.episodeSince, h.alerted = time.Time{}, false
			}
			if h.state != healthHealthy {
				h.state, h.reason, h.since = healthHealthy, "", now
			}
		} else {
			if h.episodeSince.IsZero() {
				h.episodeSince = now
			}
			h.state, h.since, h.reason = healthUnhealthy, h.episodeSince, reason
			if !h.alerted && now.Sub(h.episodeSince) >= h.cfg.AlertAfter {
				down = s.downEvent(h.episodeSince, fmt.Sprintf("Unhealthy for %s: %s", now.Sub(h.episodeSince).Round(time.Second), reason))
				down.At = now.UTC().Format(time.RFC3339)
			}
		}
	}
	ups := append([]*notify.Event(nil), h.pendingUp...)
	selfCheck := h.state == healthHealthy && h.cfg.SelfCheckInterval > 0 && !h.selfChecking && now.Sub(h.lastSelfCheck) >= h.cfg.SelfCheckInterval
	if selfCheck {
		h.selfChecking, h.lastSelfCheck = true, now
	}
	disabled := h.cfg.DisableAlerts
	// With no notification channel, Send queues nothing and returns nil:
	// that is not an alert that went out. The spell stays unalerted, so a
	// channel configured later (after a restart) still gets its down alert,
	// and no recovery notice is owed for it.
	noChannel := !disabled && down != nil && !s.notify.Enabled()
	if noChannel {
		if !h.warnedSince.Equal(h.episodeSince) {
			h.warnedSince = h.episodeSince
			s.log.Warn("SIM unhealthy past alert threshold; no notification channel configured", "reason", down.Detail)
		}
		down = nil
	}
	// Likewise a recovery notice owed for an alert that went out stays owed
	// while there is no channel to queue it on (Send would return nil and
	// queue nothing): it is kept, across restarts, until a channel exists.
	if !disabled && len(ups) > 0 && !s.notify.Enabled() {
		if !h.warnedUpWaiting {
			h.warnedUpWaiting = true
			s.log.Warn("SIM healthy again; recovery notice kept until a notification channel is configured", "owed", len(ups))
		}
		ups = nil
	}
	h.mu.Unlock()

	if disabled {
		ups, down = nil, nil
	}
	// The outbox is durable: once an alert is in it, it is delivered (with
	// retries) even through an egress outage. Getting it in can fail
	// (database busy / locked): then the episode is not marked alerted and
	// the same event (same key: one per spell) is queued again on the next
	// evaluation. A recovery notice is only owed for an alert that was
	// queued.
	for _, up := range ups {
		if err := s.notify.Send(*up); err != nil {
			s.log.Warn("health recovery notice not queued; retrying", "error", err)
			continue
		}
		s.log.Info("SIM healthy again", "detail", up.Detail)
		h.mu.Lock()
		h.warnedUpWaiting = false
		for i, p := range h.pendingUp {
			if p == up {
				h.pendingUp = append(h.pendingUp[:i:i], h.pendingUp[i+1:]...)
				break
			}
		}
		h.mu.Unlock()
	}
	if down != nil {
		s.log.Warn("SIM unhealthy past alert threshold", "reason", down.Detail)
		if err := s.notify.Send(*down); err != nil {
			s.log.Error("health alert not queued; retrying on the next check", "error", err)
		} else {
			h.mu.Lock()
			if h.episodeSince.UnixMilli() == strconvSince(down.Key) {
				h.alerted = true
			}
			h.mu.Unlock()
		}
	}
	_ = s.saveHealthEpisode() // logged; retried on the next evaluation
	if selfCheck {
		go s.runSelfCheck()
	}
}

// stopSaveAttempts and stopSaveBackoff bound how often a user's stop
// retries persisting the end of the spell before it reports the failure.
const (
	stopSaveAttempts = 3
	stopSaveBackoff  = 25 * time.Millisecond
)

// endHealthSpellByUser ends the open unhealthy spell because the user
// stopped the SIM, and persists that, retrying a few times. No recovery
// notice is owed for it; notices owed for earlier spells stay owed. When
// the end could not be saved it returns the error; the ended state stays
// in memory, marked unsaved, and is saved by the next health evaluation or
// at the latest by Close, so a restart does not bring the spell back.
func (s *Session) endHealthSpellByUser() error {
	h := s.health
	h.mu.Lock()
	if h.episodeSince.IsZero() && !h.saveFailed {
		h.mu.Unlock()
		return nil
	}
	h.episodeSince, h.alerted = time.Time{}, false
	h.mu.Unlock()
	return s.saveHealthEpisodeRetrying(stopSaveAttempts)
}

// saveHealthEpisodeRetrying calls saveHealthEpisode up to attempts times.
func (s *Session) saveHealthEpisodeRetrying(attempts int) error {
	var err error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			time.Sleep(time.Duration(i) * stopSaveBackoff)
		}
		if err = s.saveHealthEpisode(); err == nil {
			return nil
		}
	}
	return err
}

func strconvSince(key string) int64 {
	var v int64
	_, _ = fmt.Sscanf(key[strings.LastIndex(key, ":")+1:], "%d", &v)
	return v
}

// saveHealthEpisode persists the episode when it changed (or the last save
// failed).
func (s *Session) saveHealthEpisode() error {
	if s.store == nil {
		return nil
	}
	h := s.health
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	h.mu.Lock()
	e := h.episodeLocked()
	if e.Equal(h.lastSaved) && !h.saveFailed {
		h.mu.Unlock()
		return nil
	}
	h.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := s.store.SaveHealthEpisode(ctx, s.ID, e)
	cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.saveFailed = true
		s.log.Warn("health alert state not saved; retrying", "error", err)
		return err
	}
	h.saveFailed, h.lastSaved = false, e
	return nil
}

// flushHealthEpisode saves the episode as it is in memory if the last
// save failed (a clean shutdown: an open spell stays open, a spell the
// user ended stays ended).
func (s *Session) flushHealthEpisode() error {
	h := s.health
	h.mu.Lock()
	failed := h.saveFailed
	h.mu.Unlock()
	if !failed {
		return nil
	}
	return s.saveHealthEpisodeRetrying(stopSaveAttempts)
}

// runSelfCheck asks the core to verify the IMS path now. The outcome shows
// in the core status (last_path_ok_at / path_error); a failed verification
// ends the run and the supervisor restarts it.
func (s *Session) runSelfCheck() {
	request, _ := json.Marshal(map[string]any{"action": "check_connection", "generation": s.generation.Load(), "reason": "self_check"})
	_, err := s.engine.Command(string(request))
	h := s.health
	h.mu.Lock()
	defer h.mu.Unlock()
	h.selfChecking = false
	if err != nil {
		h.selfCheckFails++
		h.selfCheckErr = err.Error()
		s.log.Warn("IMS self-check could not start", "error", err)
		return
	}
	h.selfCheckErr = ""
}

// healthView is status.health.
func (s *Session) healthView() map[string]any {
	h := s.health
	h.mu.Lock()
	defer h.mu.Unlock()
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	c := h.core
	pcscfOK := c.PathError == "" || (c.LastPathOKAt != "" && c.LastPathOKAt >= c.PathErrorAt)
	view := map[string]any{
		"state":                   h.state,
		"reason":                  h.reason,
		"since":                   stamp(h.since),
		"ims_registered":          c.Phase == "ready" && c.Registered,
		"last_register_at":        c.LastRegisterAt,
		"registration_expires_at": c.RegistrationExpiry,
		"ike_sa_up":               c.IKESAUp,
		"ike_up_since":            c.IKEUpSince,
		"pcscf_reachable":         c.Phase == "ready" && c.MessagingReady && pcscfOK,
		"pcscf_last_ok_at":        c.LastPathOKAt,
		"pcscf_error":             c.PathError,
		"pcscf_error_at":          c.PathErrorAt,
		"last_sms_in_at":          stamp(h.lastSMSIn),
		"last_sms_out_at":         stamp(h.lastSMSOut),
		"last_call_at":            stamp(h.lastCall),
		"consecutive_failures":    h.failures,
		"alert": map[string]any{
			"enabled": !h.cfg.DisableAlerts,
			"after":   h.cfg.AlertAfter.String(),
			"sent":    h.alerted,
		},
	}
	if !h.deviceMissing.IsZero() {
		view["device_missing_since"] = stamp(h.deviceMissing)
	}
	if h.cfg.SelfCheckInterval > 0 {
		view["self_check"] = map[string]any{"interval": h.cfg.SelfCheckInterval.String(), "last_at": stamp(h.lastSelfCheck), "last_error": h.selfCheckErr, "failures": h.selfCheckFails}
	}
	return view
}
