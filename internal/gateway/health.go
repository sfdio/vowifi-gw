package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
	"github.com/sfdio/vowifi-gw/internal/notify"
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

	state          string
	reason         string
	since          time.Time // start of the current healthy / unhealthy spell
	alerted        bool      // a "down" alert went out for this unhealthy spell
	lastSMSIn      time.Time
	lastSMSOut     time.Time
	lastCall       time.Time
	lastSelfCheck  time.Time
	selfCheckErr   string
	selfCheckFails int
	selfChecking   bool
	core           coreHealth
	failures       int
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
	s.mu.Unlock()

	h := s.health
	h.mu.Lock()
	h.core, h.failures = c, failures
	var alert *notify.Event
	switch {
	case !want:
		h.state, h.reason, h.since, h.alerted = healthStopped, "", now, false
	default:
		ok, reason := classifyHealth(c, running, blocked, recState, recError)
		if ok {
			if h.state != healthHealthy {
				if h.state == healthUnhealthy && h.alerted {
					alert = &notify.Event{Key: fmt.Sprintf("health:%s:up:%d", s.ID, h.since.UnixMilli()), Type: "health", SIM: s.ID, State: "up",
						Detail: fmt.Sprintf("Unhealthy for %s.", now.Sub(h.since).Round(time.Second))}
				}
				h.state, h.reason, h.since, h.alerted = healthHealthy, "", now, false
			}
		} else {
			if h.state != healthUnhealthy {
				h.state, h.since, h.alerted = healthUnhealthy, now, false
			}
			h.reason = reason
			if !h.alerted && now.Sub(h.since) >= h.cfg.AlertAfter {
				h.alerted = true
				alert = &notify.Event{Key: fmt.Sprintf("health:%s:down:%d", s.ID, h.since.UnixMilli()), Type: "health", SIM: s.ID, State: "down",
					Detail: fmt.Sprintf("Unhealthy for %s: %s", now.Sub(h.since).Round(time.Second), reason)}
			}
		}
	}
	selfCheck := h.state == healthHealthy && h.cfg.SelfCheckInterval > 0 && !h.selfChecking && now.Sub(h.lastSelfCheck) >= h.cfg.SelfCheckInterval
	if selfCheck {
		h.selfChecking, h.lastSelfCheck = true, now
	}
	disabled := h.cfg.DisableAlerts
	h.mu.Unlock()

	if alert != nil {
		alert.At = now.UTC().Format(time.RFC3339)
		if alert.State == "down" {
			s.log.Warn("SIM unhealthy past alert threshold", "reason", alert.Detail)
		} else {
			s.log.Info("SIM healthy again", "detail", alert.Detail)
		}
		if !disabled {
			// The key is per unhealthy spell: one alert and one recovery
			// notice each, however often this runs.
			if err := s.notify.Send(*alert); err != nil {
				s.log.Error("health notification not queued", "error", err)
			}
		}
	}
	if selfCheck {
		go s.runSelfCheck()
	}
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
	if h.cfg.SelfCheckInterval > 0 {
		view["self_check"] = map[string]any{"interval": h.cfg.SelfCheckInterval.String(), "last_at": stamp(h.lastSelfCheck), "last_error": h.selfCheckErr, "failures": h.selfCheckFails}
	}
	return view
}
