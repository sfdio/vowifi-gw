package esim

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

type ActivationCode struct {
	Raw                      string `json:"raw"`
	ActivationCode           string `json:"activation_code"`
	SMDP                     string `json:"smdp"`
	MatchingID               string `json:"matching_id"`
	OID                      string `json:"oid,omitempty"`
	ConfirmationCodeRequired bool   `json:"confirmation_code_required"`
}

// ParseActivationCode parses and validates an SGP.22 LPA:1$<smdp>$<matchingId>[$<oid>[$<confFlag>]] string.
func ParseActivationCode(raw string) (ActivationCode, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ActivationCode{}, errors.New("activation code is empty")
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return ActivationCode{}, errors.New("activation code contains invalid control characters")
	}
	if len(s) < 6 || !strings.EqualFold(s[:4], "LPA:") {
		return ActivationCode{}, errors.New("activation code must start with LPA:1$")
	}
	body := s[4:]
	parts := strings.Split(body, "$")
	if len(parts) < 3 || parts[0] != "1" {
		return ActivationCode{}, errors.New("activation code must follow LPA:1$<SM-DP+>$<MatchingID>")
	}
	smdp := strings.TrimSpace(parts[1])
	matchingID := strings.TrimSpace(parts[2])
	if smdp == "" {
		return ActivationCode{}, errors.New("SM-DP+ server address is missing in activation code")
	}
	if strings.HasPrefix(smdp, "-") {
		return ActivationCode{}, errors.New("SM-DP+ server address cannot start with '-'")
	}
	var oid string
	if len(parts) >= 4 {
		oid = strings.TrimSpace(parts[3])
	}
	confReq := false
	if len(parts) >= 5 {
		flag := strings.TrimSpace(parts[4])
		confReq = flag == "1" || strings.EqualFold(flag, "true")
	}

	norm := fmt.Sprintf("LPA:1$%s$%s", smdp, matchingID)
	if oid != "" || confReq {
		norm += "$" + oid
		if confReq {
			norm += "$1"
		}
	}
	return ActivationCode{
		Raw:                      s,
		ActivationCode:           norm,
		SMDP:                     smdp,
		MatchingID:               matchingID,
		OID:                      oid,
		ConfirmationCodeRequired: confReq,
	}, nil
}

// ValidateHexID validates an ICCID or ISD-P AID string (10..34 hex chars).
func ValidateHexID(v string) (string, error) {
	s := strings.TrimSpace(v)
	if len(s) < 10 || len(s) > 34 {
		return "", errors.New("identifier must be 10 to 34 hexadecimal characters")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", errors.New("identifier must contain only hexadecimal characters")
		}
	}
	return strings.ToUpper(s), nil
}

// ValidateNoControl trims s, rejects CR/LF/NUL, and enforces maxRunes.
func ValidateNoControl(v string, maxRunes int) (string, error) {
	s := strings.TrimSpace(v)
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("value contains invalid control characters")
	}
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		return "", fmt.Errorf("value exceeds maximum length of %d characters", maxRunes)
	}
	return s, nil
}
