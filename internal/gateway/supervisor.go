package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"github.com/sfdio/vowifi-gw/internal/apdu"
	"github.com/sfdio/vowifi-gw/internal/config"
)

// Recovery states reported in status.recovery.state.
const (
	recoveryIdle          = ""               // running, or nothing to recover
	recoveryWaiting       = "waiting"        // backing off before the next restart
	recoveryWaitingDevice = "waiting_device" // restart due, reader / serial device absent
	recoveryGaveUp        = "gave_up"        // a recovery limit was reached (gaveUpReason)
	recoveryConfigError   = "config_error"   // not retryable without a config change
)

// recoveryState is guarded by Session.mu.
type recoveryState struct {
	state        string
	restarts     int
	failures     int // consecutive failed runs; reset after a stable ready period
	authFailures int // consecutive runs that ended in an authentication failure
	firstFailure time.Time
	nextRetry    time.Time
	lastError    string
	readySince   time.Time
	// deviceMissingSince is when the device check first failed in the
	// current wait (zero while the device is present).
	deviceMissingSince time.Time
	// gaveUpReason: "give_up_after", "device_missing" or "auth_failures".
	gaveUpReason string
}

// giveUpLocked stops automatic recovery; only a manual start resumes it.
func (s *Session) giveUpLocked(reason, detail string) {
	rec := &s.rec
	rec.state, rec.gaveUpReason, rec.nextRetry = recoveryGaveUp, reason, time.Time{}
	if detail != "" {
		rec.lastError = detail
	}
	s.log.Error("SIM recovery gave up; start it manually to retry", "reason", reason, "error", rec.lastError)
}

type engineStatus struct {
	Phase     string `json:"phase"`
	Terminal  bool   `json:"terminal"`
	Error     string `json:"error"`
	ErrorKind string `json:"error_kind"`
}

func (s *Session) engineStatus() engineStatus {
	var st engineStatus
	if err := json.Unmarshal([]byte(s.engine.Status()), &st); err != nil {
		st.Phase = "unknown"
	}
	return st
}

// DeviceAvailable reports whether the SIM's transport can be reached again:
// the serial device node exists (a /dev/serial/by-id symlink is followed, so
// a modem that re-enumerates under another ttyUSB still matches), or the
// PC/SC reader opens with a card present.
func DeviceAvailable(t config.Transport, open func(config.Transport) (apdu.Transport, error)) error {
	switch t.Type {
	case "at":
		_, err := os.Stat(t.Device)
		return err
	case "pcsc":
		transport, err := open(t)
		if err != nil {
			return err
		}
		return transport.Close()
	}
	return nil
}

// supervise restarts a SIM whose engine ended on its own (terminal failure,
// reader/serial error, card removed, repeated IKE failures) while the user
// still wants it running. Egress fail-closed holds are left to the egress
// monitor: a blocked SIM is never started here.
func (s *Session) supervise() {
	ticker := time.NewTicker(s.superviseEvery)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
		case <-s.kick:
		}
		s.superviseOnce()
	}
}

func (s *Session) kickSupervisor() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Session) superviseOnce() {
	// Start/Stop/egress reconciliation own the session while they run.
	if !s.op.TryLock() {
		return
	}
	defer s.op.Unlock()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := &s.rec
	if !s.want || s.blocked {
		rec.state, rec.nextRetry, rec.readySince = recoveryIdle, time.Time{}, time.Time{}
		return
	}
	st := s.engineStatus()
	if s.running && s.engineActiveLocked() {
		if st.Phase == "ready" {
			if rec.readySince.IsZero() {
				rec.readySince = now
			}
			if rec.failures > 0 && now.Sub(rec.readySince) >= s.recovery.StableAfter {
				s.log.Info("SIM stable again; recovery backoff reset", "after_failures", rec.failures)
				rec.failures, rec.authFailures, rec.firstFailure = 0, 0, time.Time{}
			}
		} else {
			rec.readySince = time.Time{}
		}
		return
	}
	rec.readySince = time.Time{}
	switch rec.state {
	case recoveryGaveUp, recoveryConfigError:
		return
	case recoveryWaiting, recoveryWaitingDevice:
	default:
		s.recordFailureLocked(now, st)
		return
	}
	// The overall deadline comes first: waiting for an absent device is
	// part of "failing continuously", so a device that returns after
	// give_up_after does not restart the SIM on its own.
	if limit := s.recovery.GiveUpAfter; limit > 0 && !rec.firstFailure.IsZero() && now.Sub(rec.firstFailure) >= limit {
		s.giveUpLocked("give_up_after", "")
		return
	}
	if limit := s.recovery.DeviceTimeout; limit > 0 && rec.state == recoveryWaitingDevice && !rec.deviceMissingSince.IsZero() && now.Sub(rec.deviceMissingSince) >= limit {
		s.giveUpLocked("device_missing", fmt.Sprintf("reader / device missing for %s: %s", now.Sub(rec.deviceMissingSince).Round(time.Second), rec.lastError))
		return
	}
	if now.Before(rec.nextRetry) {
		return
	}
	if err := s.deviceCheck(s.cfg.Transport); err != nil {
		if rec.state != recoveryWaitingDevice {
			s.log.Warn("SIM reader / device not available; waiting for it to come back", "error", err)
		}
		if rec.deviceMissingSince.IsZero() {
			rec.deviceMissingSince = now
		}
		// Waiting is not a failure: failures and the backoff stay as they
		// are, and the SIM restarts as soon as the device is back.
		rec.state, rec.lastError = recoveryWaitingDevice, "device not available: "+err.Error()
		return
	}
	rec.deviceMissingSince = time.Time{}
	s.log.Info("restarting SIM", "attempt", rec.failures, "restarts", rec.restarts)
	rec.state = recoveryIdle
	// startOp takes mu itself; the op lock still excludes Start/Stop.
	s.mu.Unlock()
	_ = s.bridge.Close() // reopen the reader / serial port from scratch
	err := s.startOp()
	s.mu.Lock()
	rec.restarts++
	if err != nil && !s.blocked {
		rec.lastError = err.Error()
		s.log.Warn("SIM restart failed", "error", err)
	}
}

// recordFailureLocked classifies a run that ended and schedules the retry.
func (s *Session) recordFailureLocked(now time.Time, st engineStatus) {
	rec := &s.rec
	message, kind := st.Error, st.ErrorKind
	if s.startErr != nil {
		message, kind = s.startErr.Error(), s.startErrKind
	}
	if message == "" {
		message = "engine stopped (phase " + st.Phase + ")"
	}
	rec.lastError = message
	if kind == "config" {
		rec.state = recoveryConfigError
		s.log.Error("SIM failed with a configuration error; not restarting until the config is fixed", "error", message)
		return
	}
	rec.failures++
	if rec.firstFailure.IsZero() {
		rec.firstFailure = now
	}
	streak := rec.failures
	if kind == "auth" {
		rec.authFailures++
		streak = rec.authFailures
	} else {
		rec.authFailures = 0
	}
	if limit := s.recovery.GiveUpAfter; limit > 0 && now.Sub(rec.firstFailure) >= limit {
		s.giveUpLocked("give_up_after", "")
		return
	}
	if limit := s.recovery.AuthFailureGiveUp; kind == "auth" && limit > 0 && rec.authFailures >= limit {
		// Repeated authentication failures can get a SIM or subscription
		// blocked: stop until someone looks at it.
		s.giveUpLocked("auth_failures", fmt.Sprintf("%d consecutive authentication failures: %s", rec.authFailures, message))
		return
	}
	delay := s.recoveryBackoff(streak, kind)
	rec.state, rec.nextRetry = recoveryWaiting, now.Add(delay)
	s.log.Warn("SIM stopped; scheduling restart", "error", message, "kind", kind, "failures", rec.failures, "retry_in", delay.Round(time.Millisecond))
}

// recoveryBackoff is the wait before restart number failures (counted
// within its streak). Ordinary failures double from initial_backoff up to
// max_backoff with ±20% jitter. Authentication failures (kind "auth";
// failures = consecutive authentication failures) double from
// auth_failure_min_backoff up to auth_failure_max_backoff, also jittered;
// the minimum is enforced after the jitter and wins over a smaller
// max_backoff or auth_failure_max_backoff.
func (s *Session) recoveryBackoff(failures int, kind string) time.Duration {
	r := s.recovery
	d, max, floor := r.InitialBackoff, r.MaxBackoff, time.Duration(0)
	if kind == "auth" {
		floor = r.AuthFailureMinBackoff
		if floor <= 0 {
			floor = 5 * time.Minute
		}
		d, max = floor, r.AuthFailureMaxBackoff
		if max < floor {
			max = floor
		}
	}
	for i := 1; i < failures && d < max; i++ {
		d *= 2
	}
	d = time.Duration(float64(d) * (0.8 + 0.4*rand.Float64()))
	if d > max {
		d = max
	}
	if d < floor {
		d = floor
	}
	return d
}

// classifyStartErr: errors returned synchronously by Engine.Start are
// validation failures of the rendered configuration, except a race with a
// run that is still tearing down.
func classifyStartErr(err error) string {
	if err == nil || errors.Is(err, errAlreadyRunning) || strings.Contains(err.Error(), "stop the current") {
		return ""
	}
	return "config"
}

// recoveryView is status.recovery.
func (s *Session) recoveryViewLocked() map[string]any {
	view := map[string]any{"enabled": !s.recovery.Disabled, "state": s.rec.state, "restarts": s.rec.restarts, "consecutive_failures": s.rec.failures, "consecutive_auth_failures": s.rec.authFailures}
	if s.rec.lastError != "" {
		view["last_error"] = s.rec.lastError
	}
	if (s.rec.state == recoveryWaiting || s.rec.state == recoveryWaitingDevice) && !s.rec.nextRetry.IsZero() {
		view["next_retry_at"] = s.rec.nextRetry.UTC().Format(time.RFC3339)
	}
	if s.rec.state == recoveryGaveUp && s.rec.gaveUpReason != "" {
		view["gave_up_reason"] = s.rec.gaveUpReason
	}
	if !s.rec.deviceMissingSince.IsZero() {
		view["device_missing_since"] = s.rec.deviceMissingSince.UTC().Format(time.RFC3339)
		view["device_missing_for"] = s.now().Sub(s.rec.deviceMissingSince).Round(time.Second).String()
	}
	return view
}
