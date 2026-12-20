package mobilecore

import "time"

// serviceHealth is what the status reports about the tunnel and the IMS
// binding for unattended monitoring. Guarded by Engine.mu.
type serviceHealth struct {
	tunnelUpSince  time.Time // IKE SA / child SA established in this cycle
	lastRegister   time.Time // last successful REGISTER (initial or refresh)
	registeredTill time.Time // lastRegister + granted expiry
	lastPathOK     time.Time // last successful refresh / OPTIONS verification
	pathError      string    // last failed refresh / verification
	pathErrorAt    time.Time
}

func (e *Engine) markTunnel(run *runningSession, up bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.run != run {
		return
	}
	if up {
		e.health.tunnelUpSince = time.Now()
	} else {
		e.health.tunnelUpSince = time.Time{}
	}
}

func (e *Engine) markRegistered(run *runningSession, expires int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.run != run {
		return
	}
	now := time.Now()
	e.health.lastRegister, e.health.registeredTill = now, registrationFreshUntil(now, expires)
	e.health.lastPathOK, e.health.pathError, e.health.pathErrorAt = now, "", time.Time{}
}

func (e *Engine) markPath(run *runningSession, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.run != run {
		return
	}
	if err == nil {
		e.health.lastPathOK, e.health.pathError, e.health.pathErrorAt = time.Now(), "", time.Time{}
		return
	}
	e.health.pathError, e.health.pathErrorAt = err.Error(), time.Now()
}

// appendHealthStatus adds the monitoring fields. Caller holds e.mu.
func (e *Engine) appendHealthStatusLocked(status map[string]any) {
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	h := e.health
	status["ike_sa_up"] = !h.tunnelUpSince.IsZero()
	status["ike_up_since"] = stamp(h.tunnelUpSince)
	status["last_register_at"] = stamp(h.lastRegister)
	status["registration_expires_at"] = stamp(h.registeredTill)
	status["last_path_ok_at"] = stamp(h.lastPathOK)
	status["path_error"] = h.pathError
	status["path_error_at"] = stamp(h.pathErrorAt)
}
