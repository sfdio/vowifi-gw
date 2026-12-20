package mobilecore

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/1239t/swu-go/pkg/swu"
)

func TestErrorKindClassification(t *testing.T) {
	if errorKind(nil) != "" || errorKind(errors.New("APDU timeout")) != "" {
		t.Fatal("ordinary failures must stay retryable")
	}
	if errorKind(fmt.Errorf("wrapped: %w", ConfigError{errors.New("bad overrides")})) != "config" {
		t.Fatal("config error not classified")
	}
	if errorKind(terminalSessionError(swu.ErrPeerAuthentication)) != "auth" {
		t.Fatal("IKE peer authentication failure not classified")
	}
}

func TestStatusReportsConfigErrorKind(t *testing.T) {
	engine := NewEngine(&fakeHost{})
	// Complete identity (no card probe) with carrier overrides that do not parse.
	cfg := `{"generation":1,"imsi":"001010123456789","mcc":"001","mnc":"01","usim_aid":"A0000000871002","iccid":"8900000000000000000","imei":"350000000000006","carrier_overrides_yaml":"profiles: [unclosed"}`
	if err := engine.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer engine.Stop()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var status map[string]any
		_ = json.Unmarshal([]byte(engine.Status()), &status)
		if status["phase"] == "failed" {
			if status["error_kind"] != "config" || status["terminal"] != true {
				t.Fatalf("status %v", status)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("engine never failed")
}
