package gateway

import (
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/config"
)

func limitSession(t *testing.T, rc config.Recovery, now *time.Time, absent *bool) (*Session, *fakeEngine) {
	t.Helper()
	e := &fakeEngine{status: `{"phase":"failed","terminal":true,"error":"reader unavailable"}`}
	s := NewSession(config.SIM{ID: "sim1"}, Deps{
		Recovery:       rc,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		SuperviseEvery: time.Hour,
		Clock:          func() time.Time { return *now },
		DeviceCheck: func(config.Transport) error {
			if *absent {
				return errors.New("offline")
			}
			return nil
		},
	})
	t.Cleanup(func() { _ = s.Close() })
	s.engine = e
	s.want = true
	return s, e
}

// recovery.device_timeout gives up on a device that stays away, without
// give_up_after; the wait is not counted as failures.
func TestRecoveryDeviceTimeout(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	absent := true
	s, e := limitSession(t, config.Recovery{DeviceTimeout: 2 * time.Minute}, &now, &absent)
	s.superviseOnce() // failure 1, backoff ~5s
	for i := 0; i < 12; i++ {
		now = now.Add(10 * time.Second)
		s.superviseOnce()
	}
	if s.rec.state != recoveryWaitingDevice || s.rec.failures != 1 {
		t.Fatalf("after 115s waiting: state %q failures %d", s.rec.state, s.rec.failures)
	}
	v := s.recoveryViewLocked()
	if v["device_missing_since"] == nil || v["device_missing_for"] == nil {
		t.Fatalf("view %+v", v)
	}
	now = now.Add(10 * time.Second)
	s.superviseOnce()
	if s.rec.state != recoveryGaveUp || s.rec.gaveUpReason != "device_missing" {
		t.Fatalf("state %q reason %q", s.rec.state, s.rec.gaveUpReason)
	}
	absent = false
	s.superviseOnce()
	if len(e.started) != 0 {
		t.Fatal("restarted after giving up")
	}
}
