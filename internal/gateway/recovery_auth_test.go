package gateway

import (
	"log/slog"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

// IKE / SIM authentication failures back off from
// auth_failure_min_backoff (after jitter), doubling per consecutive auth
// failure up to auth_failure_max_backoff, and give up after
// auth_failure_give_up of them.
func TestRecoveryAuthBackoffAndGiveUp(t *testing.T) {
	s := &Session{log: slog.Default()}
	s.recovery.ApplyDefaults()
	if s.recovery.AuthFailureMinBackoff != 5*time.Minute || s.recovery.AuthFailureMaxBackoff != time.Hour || s.recovery.AuthFailureGiveUp != 10 {
		t.Fatalf("defaults %+v", s.recovery)
	}
	for n, lo := range map[int]time.Duration{1: 5 * time.Minute, 2: 8 * time.Minute, 3: 16 * time.Minute, 8: 48 * time.Minute} {
		for i := 0; i < 200; i++ {
			d := s.recoveryBackoff(n, "auth")
			if d < 5*time.Minute || d < lo || d > time.Hour {
				t.Fatalf("auth failure %d: backoff %s", n, d)
			}
		}
	}
	// max_backoff below the floor: the floor wins.
	s.recovery = config.Recovery{MaxBackoff: 30 * time.Second, AuthFailureMinBackoff: 2 * time.Minute, AuthFailureMaxBackoff: time.Minute}
	s.recovery.ApplyDefaults()
	for i := 0; i < 200; i++ {
		if d := s.recoveryBackoff(1, "auth"); d != 2*time.Minute {
			t.Fatalf("floor not enforced: %s", d)
		}
		if d := s.recoveryBackoff(3, ""); d > 30*time.Second {
			t.Fatalf("ordinary failure above max_backoff: %s", d)
		}
	}

	now := time.Unix(1_800_000_000, 0)
	absent := false
	s2, _ := limitSession(t, config.Recovery{AuthFailureGiveUp: 3}, &now, &absent)
	auth := engineStatus{Phase: "failed", Terminal: true, Error: "ePDG authentication failed", ErrorKind: "auth"}
	other := engineStatus{Phase: "failed", Terminal: true, Error: "timeout"}
	s2.mu.Lock()
	defer s2.mu.Unlock()
	for _, st := range []engineStatus{auth, auth, other, auth, auth} {
		s2.recordFailureLocked(now, st)
	}
	if s2.rec.state != recoveryWaiting || s2.rec.authFailures != 2 {
		t.Fatalf("an ordinary failure must reset the auth streak: %q %d", s2.rec.state, s2.rec.authFailures)
	}
	s2.recordFailureLocked(now, auth)
	if s2.rec.state != recoveryGaveUp || s2.rec.gaveUpReason != "auth_failures" {
		t.Fatalf("state %q reason %q", s2.rec.state, s2.rec.gaveUpReason)
	}
}
