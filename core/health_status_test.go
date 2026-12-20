package mobilecore

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestStatusReportsTunnelRegistrationAndPathHealth(t *testing.T) {
	engine, run := checkTestEngine(t)
	status := func() map[string]any {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(engine.Status()), &parsed); err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	if s := status(); s["ike_sa_up"] != false || s["last_register_at"] != "" {
		t.Fatalf("fresh status %+v", s)
	}
	engine.markTunnel(run, true)
	engine.markRegistered(run, 600)
	s := status()
	if s["ike_sa_up"] != true || s["ike_up_since"] == "" || s["last_register_at"] == "" || s["registration_expires_at"] == "" || s["last_path_ok_at"] == "" || s["path_error"] != "" {
		t.Fatalf("after registration %+v", s)
	}
	engine.markPath(run, errors.New("IMS connection verification failed: timeout"))
	if s := status(); s["path_error"] == "" || s["path_error_at"] == "" || s["last_register_at"] == "" {
		t.Fatalf("after failed check %+v", s)
	}
	// Another cycle's callbacks never touch this one.
	engine.markPath(&runningSession{}, nil)
	if s := status(); s["path_error"] == "" {
		t.Fatal("stale cycle cleared the error")
	}
	engine.markTunnel(run, false)
	if s := status(); s["ike_sa_up"] != false || s["last_register_at"] == "" {
		t.Fatalf("after tunnel down %+v", s)
	}
	// The gateway's periodic self-check is an accepted reason.
	if _, err := engine.Command(`{"action":"check_connection","generation":42,"reason":"self_check"}`); err != nil {
		t.Fatal(err)
	}
}
