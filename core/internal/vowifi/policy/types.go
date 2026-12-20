package policy

import "github.com/sfdio/vowifi-gw/core/internal/vowifi/carrier"

type SIPReRegisterRule = carrier.SIPReRegisterRule

// IMSRegisterTemplate describes carrier-specific IMS REGISTER header and
// sec-agree behavior. Field layout matches vowifi-go v1.1.2 RE extraction.
type IMSRegisterTemplate struct {
	ID                        string
	InitialAuthorization      string
	UsePlainDigestPlaceholder bool
	Expires                   int
	ReRegisterOn              []SIPReRegisterRule
	Transport                 string
	SMSReceiverTransport      string
	ContactMode               string
	FixedPANI                 string
	SupportedHeader           string
	AllowHeader               string
	AccessType                string
	ICSIRef                   string
	ContactParamOrder         []string
	ContactFeatures           string
	VoiceSupportedHeader      string
	VoiceAllowHeader          string
	VoiceAcceptContact        string
	VoicePPreferredService    string
	ForceHeaderPort5060       bool
	// IncludePANI controls REGISTER independently of the call-side P-Access-
	// Network-Info option. IncludePANIAuthenticated preserves the historic
	// behavior and adds the network-provided marker.
	IncludePANI                         bool
	IncludePANIAuthenticated            bool
	IncludePAccessNetworkInfo           bool
	AllowPlainIMS                       bool
	SupportPEarlyMedia                  bool
	EarlyMediaNeedsHeader               bool
	IncludeConnectionKeepaliveInAuth    bool
	SecAgreeMode                        string
	SecurityClientIncludesServerParams  bool
	SecurityClientMechanisms            []IPSec3GPPSecurityMechanism
	StrictSecurityServerOffer           bool
	EnableInitialRejectFallback         bool
	FallbackIncludesServerParamsInSecCl bool
	RegisterPolicy                      IMSRegisterPolicy
}

// IPSec3GPPSecurityMechanism is one ipsec-3gpp offer the client advertises in
// Security-Client.
type IPSec3GPPSecurityMechanism struct {
	Alg  string `yaml:"alg"`
	EAlg string `yaml:"ealg"`
	Prot string `yaml:"prot"`
	Mode string `yaml:"mode"`
}

// IMSRegisterPolicy controls REGISTER retry and fallback status-code handling.
type IMSRegisterPolicy struct {
	ID                               string `yaml:"id"`
	TemporaryStatusCodes             []int  `yaml:"temporary_status_codes"`
	ForbiddenStatusCodes             []int  `yaml:"forbidden_status_codes"`
	InitialRejectFallbackStatusCodes []int  `yaml:"initial_reject_fallback_status_codes"`
	TemporaryRetrySeconds            int    `yaml:"temporary_retry_seconds"`
}
