package mobilecore

import (
	"strings"

	"github.com/1239t/swu-go/pkg/swu"
)

const (
	threeUKCertificateHostname = "epdg.epc.mnc020.mcc234.pub.3gppnetwork.org"
	threeUKResponderIdentity   = "epdg.epc.mnc020.mcc234.3gppnetwork.org"
	sparkNZCertificateHostname = "epdg.epc.mnc005.mcc530.pub.3gppnetwork.spark.co.nz"
)

// This explicit local authorization profile is scoped to the published Three
// UK template. It retains a fixed certificate name, an exact signed IDr alias,
// server-authentication EKU, and the existing system trust anchors. Other
// carriers, overrides, custom endpoints and authenticated redirects stay on
// the default strict IKE certificate policy.
func useThreeUKCertificateProfile(config engineConfig, effective *readerVoWiFiEffectiveConfig) bool {
	if effective == nil || effective.Profile == nil {
		return false
	}
	profile := effective.Profile
	return config.MCC == "234" && config.MNC == "20" &&
		profile.ID == "apple_hutchison_uk" && profile.MCC == "234" && profile.MNC == "20" &&
		profile.ValidateRemoteCertificate && effective.ValidateRemoteCertificate &&
		!effective.OverrideMatched && effective.EPDGSource == "carrier-template" && effective.EPDGPort == 500 &&
		strings.EqualFold(effective.EPDG, threeUKCertificateHostname) &&
		strings.EqualFold(effective.RemoteCertificateHostname, threeUKCertificateHostname)
}

// Spark NZ / Skinny NZ publish a DigiCert Global Root G2 certificate with TLS
// ServerAuth EKU rather than id-kp-ipsecIKE. Keep full chain, hostname, and
// responder IDr checks enabled while selecting ServerAuth purpose.
func useSparkNZCertificateProfile(config engineConfig, effective *readerVoWiFiEffectiveConfig) bool {
	if effective == nil || effective.Profile == nil {
		return false
	}
	profile := effective.Profile
	if profile.ID != "apple_telecom_skinny_nz" && profile.ID != "apple_telecom_nz" {
		return false
	}
	return config.MCC == "530" && (config.MNC == "05" || config.MNC == "5") &&
		profile.ValidateRemoteCertificate && effective.ValidateRemoteCertificate &&
		effective.EPDGSource == "carrier-template" && effective.EPDGPort == 500 &&
		strings.EqualFold(effective.EPDG, sparkNZCertificateHostname) &&
		strings.EqualFold(effective.RemoteCertificateHostname, sparkNZCertificateHostname)
}

func applyReaderCertificateProfile(config engineConfig, effective *readerVoWiFiEffectiveConfig, cfg *swu.Config) {
	if useThreeUKCertificateProfile(config, effective) {
		cfg.CertificatePurpose = swu.CertificatePurposeServerAuth
		cfg.ResponderIDrAliases = []string{threeUKResponderIdentity}
		// These are only untrusted issuer candidates. Verification still ends at
		// the platform trust store; no local or peer certificate becomes an anchor.
		cfg.CertificateIntermediates = swu.ThreeUKCertificateIntermediates()
		return
	}
	if useSparkNZCertificateProfile(config, effective) {
		cfg.CertificatePurpose = swu.CertificatePurposeServerAuth
	}
}
