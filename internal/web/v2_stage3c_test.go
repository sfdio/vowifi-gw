package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/v2runtime"
)

func TestStage3CSIPSMSStatusConfigAPIAndPrivacy(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	bridge := v2runtime.NewSMSBridge(f.st, f.rm, nil, v2runtime.SMSBridgeOptions{})
	engine := v2runtime.NewSIPSMSEngine(f.st, f.rm, bridge, nil, v2runtime.SIPSMSEngineOptions{})
	f.srv.cfg.SIPSMS = engine

	// Unauthenticated access rejected.
	resp, err := http.Get(f.ts.URL + "/api/v2/sip/sms/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	// Defaults to OFF and otp_offline_replay=false.
	code, st := f.doJSON(t, http.MethodGet, "/api/v2/sip/sms/status", nil, nil)
	if code != 200 || st["enabled"] != false || st["otp_offline_replay"] != false {
		t.Fatalf("unexpected default sip sms status: code=%d body=%v", code, st)
	}

	// CSRF cross-origin PATCH rejected.
	if code, _ := f.doJSON(t, http.MethodPatch, "/api/v2/sip/sms/config", map[string]any{"enabled": true}, map[string]string{"Origin": "https://evil.example"}); code != 403 {
		t.Fatalf("expected 403 CSRF reject, got %d", code)
	}

	// Strict JSON validation rejects unknown field / out-of-range TTL / empty body.
	doRawPatch := func(raw string) int {
		req, err := http.NewRequest(http.MethodPatch, f.ts.URL+"/api/v2/sip/sms/config", bytes.NewBufferString(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(f.ck)
		r, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"{}", 400},
		{`{"enabled":true,"extra":1}`, 400},
		{`{"enabled":true} {}`, 400},
		{`{"ttl_seconds":5}`, 400},
		{`{"max_attempts":99}`, 400},
	} {
		if got := doRawPatch(tc.raw); got != tc.want {
			t.Fatalf("PATCH %s got %d want %d", tc.raw, got, tc.want)
		}
	}

	// Valid enable + seed one OTP delivery row -> verify status exposes NO plaintext body/OTP/password.
	if code, body := f.doJSON(t, http.MethodPatch, "/api/v2/sip/sms/config", map[string]any{"enabled": true, "ttl_seconds": 3600, "max_attempts": 4}, nil); code != 200 || body["enabled"] != true || int(body["ttl_seconds"].(float64)) != 3600 {
		t.Fatalf("enable PATCH failed: code=%d body=%v", code, body)
	}
	const secretBody = "SECRET-OTP-993311"
	_, _, _ = f.st.SaveMessage(store.V2Message{
		ID: "priv-msg-1", CardICCID: simdev.CardAICCID, ReaderID: "rdr-demo-01",
		Direction: "in", Peer: "+18005550199", Body: secretBody, Status: "received",
	})
	now := time.Now().UTC().UnixMilli()
	_, _ = f.st.EnqueueSIPDelivery(store.SIPDeliveryRecord{
		MessageID: "priv-msg-1", ExtensionID: "ext-demo-1001", ExtensionUsername: "1001",
		CardICCID: simdev.CardAICCID, GrantEpoch: 1, SensitiveOTP: true,
		State: "expired", NextAttemptAtMs: now, ExpiresAtMs: now, LastError: "otp_offline_suppressed",
	})
	code, st2 := f.doJSON(t, http.MethodGet, "/api/v2/sip/sms/status", nil, nil)
	raw, _ := json.Marshal(st2)
	if code != 200 || strings.Contains(string(raw), secretBody) || strings.Contains(string(raw), "993311") || strings.Contains(string(raw), "demo-sip-1001") {
		t.Fatalf("status endpoint leaked sensitive data: code=%d raw=%s", code, raw)
	}
}

func TestStage3CSIPSMSStatusDistinguishesOutcomeUnknownVsFailed(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	const secretBody = "SENSITIVE-OTP-445566"
	_, _, _ = f.st.SaveMessage(store.V2Message{
		ID: "rec-unk-1", CardICCID: simdev.CardAICCID, ReaderID: "rdr-demo-01",
		Direction: "in", Peer: "+18005550199", Body: secretBody, Status: "received",
	})
	now := time.Now().UTC().UnixMilli()
	_, _ = f.st.EnqueueSIPDelivery(store.SIPDeliveryRecord{
		MessageID: "rec-unk-1", ExtensionID: "ext-demo-1001", ExtensionUsername: "1001",
		CardICCID: simdev.CardAICCID, GrantEpoch: 1, State: "failed",
		NextAttemptAtMs: now, ExpiresAtMs: now + 60000, LastError: "outcome_unknown",
	})
	_, _ = f.st.EnqueueSIPDelivery(store.SIPDeliveryRecord{
		MessageID: "rec-fail-1", ExtensionID: "ext-demo-1001", ExtensionUsername: "1001",
		CardICCID: simdev.CardAICCID, GrantEpoch: 1, State: "failed",
		Attempts: 5, MaxAttempts: 5, LastSIPStatus: 503,
		NextAttemptAtMs: now, ExpiresAtMs: now + 60000, LastError: "max_attempts_reached",
	})

	// Test both nil-engine fallback path and live-engine path.
	for _, tc := range []struct {
		name string
		eng  *v2runtime.SIPSMSEngine
	}{
		{"fallback_nil_engine", nil},
		{"live_engine", v2runtime.NewSIPSMSEngine(f.st, f.rm, nil, nil, v2runtime.SIPSMSEngineOptions{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.srv.cfg.SIPSMS = tc.eng
			code, body := f.doJSON(t, http.MethodGet, "/api/v2/sip/sms/status", nil, nil)
			if code != 200 {
				t.Fatalf("expected 200, got %d body=%v", code, body)
			}
			counts := body["counts"].(map[string]any)
			if int(counts["outcome_unknown"].(float64)) != 1 || int(counts["failed"].(float64)) != 1 {
				t.Fatalf("expected outcome_unknown=1 failed=1, got counts=%v", counts)
			}
			recent := body["recent_deliveries"].([]any)
			if len(recent) != 2 {
				t.Fatalf("expected 2 recent deliveries, got %d", len(recent))
			}
			var gotUnk, gotFail bool
			for _, item := range recent {
				m := item.(map[string]any)
				if m["display_state"] == "outcome_unknown" && m["needs_reconciliation"] == true {
					gotUnk = true
				}
				if m["display_state"] == "failed" && m["needs_reconciliation"] == false && m["last_error"] == "max_attempts_reached" {
					gotFail = true
				}
			}
			if !gotUnk || !gotFail {
				t.Fatalf("recent deliveries did not distinguish outcome_unknown vs failed: %v", recent)
			}
			raw, _ := json.Marshal(body)
			if strings.Contains(string(raw), secretBody) || strings.Contains(string(raw), "445566") {
				t.Fatalf("status endpoint leaked message content: %s", raw)
			}
		})
	}
}
