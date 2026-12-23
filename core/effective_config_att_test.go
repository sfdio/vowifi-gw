package mobilecore

import (
	"slices"
	"testing"

	"github.com/sfdio/vowifi-gw/core/internal/vowifi"
	"github.com/sfdio/vowifi-gw/core/internal/vowifi/carrier"
)

func TestATTIMSRegisterDefaultsForRedPocket(t *testing.T) {
	profile, err := carrier.ResolveWithError(carrier.SIMIdentity{MCC: "310", MNC: "280", GID1: "42"})
	if err != nil {
		t.Fatal(err)
	}
	if profile.ID != "apple_att_redpocket_us" {
		t.Fatalf("profile.ID = %q, want apple_att_redpocket_us", profile.ID)
	}
	effective, err := resolveReaderVoWiFiEffectiveConfig(profile, nil, false, &vowifi.SIMInfo{
		IMSI:            "310280229159884",
		MCC:             "310",
		MNC:             "280",
		PrivateIdentity: "310280229159884@private.att.net",
		PublicIdentity:  "sip:310280229159884@one.att.net",
		HomeDomain:      "one.att.net",
	}, "", 0, makeDeviceIMEI())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := effective.IMSRegisterTemplate
	if tmpl.FixedPANI != "IEEE-802.11;i-wlan-node-id=000000000000" {
		t.Fatalf("FixedPANI = %q", tmpl.FixedPANI)
	}
	if !tmpl.IncludePANI || tmpl.IncludePANIAuthenticated || !tmpl.IncludePAccessNetworkInfo {
		t.Fatalf("AT&T PANI flags mismatch: %+v", tmpl)
	}
	if tmpl.Expires != 18400 {
		t.Fatalf("Expires = %d, want 18400", tmpl.Expires)
	}
	if tmpl.InitialAuthorization != "digest_empty" || !tmpl.EnableInitialRejectFallback {
		t.Fatalf("AT&T initial auth mismatch: %+v", tmpl)
	}
	if !slices.Equal(tmpl.RegisterPolicy.InitialRejectFallbackStatusCodes, []int{403, 480}) {
		t.Fatalf("InitialRejectFallbackStatusCodes = %v, want [403 480]", tmpl.RegisterPolicy.InitialRejectFallbackStatusCodes)
	}
	if !tmpl.SupportPEarlyMedia || !tmpl.EarlyMediaNeedsHeader {
		t.Fatalf("expected P-Early-Media enabled for AT&T RedPocket: %+v", tmpl)
	}

	// Non-AT&T profile remains untouched.
	nzProfile, err := carrier.ResolveWithError(carrier.SIMIdentity{MCC: "530", MNC: "24"})
	if err != nil {
		t.Fatal(err)
	}
	nzEff, err := resolveReaderVoWiFiEffectiveConfig(nzProfile, nil, false, &vowifi.SIMInfo{
		IMSI: "530240210091121", MCC: "530", MNC: "24",
	}, "", 0, makeDeviceIMEI())
	if err != nil {
		t.Fatal(err)
	}
	if nzEff.IMSRegisterTemplate.FixedPANI != "" || !nzEff.IMSRegisterTemplate.IncludePANIAuthenticated || nzEff.IMSRegisterTemplate.Expires == 18400 {
		t.Fatalf("non-AT&T profile was modified: %+v", nzEff.IMSRegisterTemplate)
	}
}
