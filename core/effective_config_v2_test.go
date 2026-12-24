package mobilecore

import (
	"testing"

	"github.com/sfdio/vowifi-gw/core/internal/vowifi"
	"github.com/sfdio/vowifi-gw/core/internal/vowifi/carrier"
)

func TestAPNOverrideAndIdentityPrecedence(t *testing.T) {
	profile, err := carrier.ResolveWithError(carrier.SIMIdentity{MCC: "310", MNC: "280", IMSI: "310280000000001"})
	if err != nil {
		t.Fatal(err)
	}
	yamlRaw := `carrier_overrides:
  "310/280":
    apn: yaml-ims
    device_identity_imei: "354912000000008"
    ims_user_agent: "YAML-UA/1.0"
`
	ovSet, err := carrier.LoadOverrides([]byte(yamlRaw))
	if err != nil {
		t.Fatal(err)
	}
	ov, matched := ovSet.Match("310", "280")
	if !matched {
		t.Fatal("expected override match")
	}
	sim := &vowifi.SIMInfo{IMSI: "310280000000001", MCC: "310", MNC: "280"}

	// 1. YAML wins over reader-default and carrier-preset when card fields are empty.
	eff, err := resolveReaderVoWiFiEffectiveConfig(profile, ov, matched, sim, "", 0, "354912000000016")
	if err != nil {
		t.Fatal(err)
	}
	if err := applyCardOverrides(eff, "", "", "", "Reader-UA/1.0"); err != nil {
		t.Fatal(err)
	}
	if eff.APN != "yaml-ims" || eff.APNSource != "carrier-override" {
		t.Fatalf("expected YAML APN, got %q (%s)", eff.APN, eff.APNSource)
	}
	if eff.DeviceIdentityIMEI != "354912000000008" || eff.IMEISource != "carrier-override" {
		t.Fatalf("expected YAML IMEI, got %q (%s)", eff.DeviceIdentityIMEI, eff.IMEISource)
	}
	if eff.IMSUserAgent != "YAML-UA/1.0" || eff.UserAgentSource != "carrier-override" {
		t.Fatalf("expected YAML UA, got %q (%s)", eff.IMSUserAgent, eff.UserAgentSource)
	}

	// 2. Card-level overrides win over YAML and reader-default.
	if err := applyCardOverrides(eff, "card-ims", "354912000000024", "Card-UA/2.0", "Reader-UA/1.0"); err != nil {
		t.Fatal(err)
	}
	if eff.APN != "card-ims" || eff.APNSource != "card" {
		t.Fatalf("expected card APN, got %q (%s)", eff.APN, eff.APNSource)
	}
	if eff.DeviceIdentityIMEI != "354912000000024" || eff.IMEISource != "card" {
		t.Fatalf("expected card IMEI, got %q (%s)", eff.DeviceIdentityIMEI, eff.IMEISource)
	}
	if eff.IMSUserAgent != "Card-UA/2.0" || eff.UserAgentSource != "card" {
		t.Fatalf("expected card UA, got %q (%s)", eff.IMSUserAgent, eff.UserAgentSource)
	}

	// 3. Invalid APN with whitespace is rejected.
	if err := applyCardOverrides(eff, "bad apn", "", "", ""); err == nil {
		t.Fatal("expected error for APN containing whitespace")
	}

	// 4. Without YAML or card overrides, reader-default applies cleanly.
	eff2, err := resolveReaderVoWiFiEffectiveConfig(profile, nil, false, sim, "", 0, "354912000000016")
	if err != nil {
		t.Fatal(err)
	}
	if err := applyCardOverrides(eff2, "", "", "", "Reader-UA/1.0"); err != nil {
		t.Fatal(err)
	}
	if eff2.APNSource != "carrier-preset" {
		t.Fatalf("expected carrier-preset APN source, got %s", eff2.APNSource)
	}
	if eff2.IMEISource != "reader-default" || eff2.DeviceIdentityIMEI != "354912000000016" {
		t.Fatalf("expected reader-default IMEI, got %q (%s)", eff2.DeviceIdentityIMEI, eff2.IMEISource)
	}
	if eff2.UserAgentSource != "reader-default" || eff2.IMSUserAgent != "Reader-UA/1.0" {
		t.Fatalf("expected reader-default UA, got %q (%s)", eff2.IMSUserAgent, eff2.UserAgentSource)
	}
}
