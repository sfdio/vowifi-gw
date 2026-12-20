package mobilecore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// fakeCardHost serves a USIM with test identity 234/30, ICCID and an SMSC
// record, counting card reads.
func fakeCardHost(t *testing.T, reads *int) *fakeHost {
	t.Helper()
	aid := []byte{0xa0, 0, 0, 0, 0x87, 0x10, 2}
	directory := append([]byte{0x61, 9, 0x4f, 7}, aid...)
	files := map[uint16][]byte{0x2fe2: {0x98, 0x44, 0x70, 0x10, 0x21, 0x43, 0x65, 0x87, 0x09, 0xf1}, 0x6f07: {8, 0x29, 0x43, 0x03, 0x21, 0x43, 0x65, 0x87, 0xf9}, 0x6fad: {0, 0, 0, 2}, 0x6f46: append([]byte{0}, []byte("CardSPN")...)}
	smsp := bytes.Repeat([]byte{0xff}, 28)
	smsp[0] = 0xfd
	copy(smsp[13:], []byte{7, 0x91, 0x44, 0x77, 0x58, 0x10, 0, 0xf0})
	files[0x6f42] = smsp
	return &fakeHost{exchange: func(input string) (string, error) {
		*reads++
		var request struct {
			Commands []string `json:"commands"`
		}
		_ = json.Unmarshal([]byte(input), &request)
		selected, _ := hex.DecodeString(request.Commands[1])
		id := uint16(selected[5])<<8 | uint16(selected[6])
		read, _ := hex.DecodeString(request.Commands[2])
		var data []byte
		if id == 0x2f00 {
			if read[2] != 1 {
				return "", errors.New("SIM status 6A83")
			}
			data = directory
		} else {
			var ok bool
			if data, ok = files[id]; !ok {
				return "", errors.New("SIM status 6A82")
			}
		}
		return fmt.Sprintf(`{"responses":["9000","9000","%s9000"]}`, hex.EncodeToString(data)), nil
	}}
}

func TestProbeKeepsConfiguredCardOverrides(t *testing.T) {
	reads := 0
	engine := NewEngine(fakeCardHost(t, &reads))
	var config engineConfig
	// What the gateway sends for card: {smsc, msisdn, spn} without identity.
	if err := json.Unmarshal([]byte(`{"generation":3,"smsc":"+15550100999","msisdn":"+15550100123","spn":"Override"}`), &config); err != nil {
		t.Fatal(err)
	}
	resolved, err := engine.resolveCard(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if reads == 0 {
		t.Fatal("card was not probed")
	}
	card := resolved.cardConfig
	if card.SMSC != "+15550100999" || card.SMSCTarget != "tel:+15550100999" {
		t.Fatalf("configured smsc lost after probe: smsc=%q target=%q", card.SMSC, card.SMSCTarget)
	}
	if card.MSISDN != "+15550100123" || card.SPN != "Override" {
		t.Fatalf("configured msisdn/spn lost after probe: %+v", card)
	}
	// Absent fields come from the card.
	if card.IMSI != "23430123456789" || card.MCC != "234" || card.MNC != "30" || card.USIMAID == "" || card.ICCID == "" {
		t.Fatalf("probed identity missing: %+v", card)
	}
	if card.Generation != 3 {
		t.Fatalf("generation %d", card.Generation)
	}
}

func TestProbeKeepsExplicitSMSCTargetAndFallsBackToCard(t *testing.T) {
	reads := 0
	engine := NewEngine(fakeCardHost(t, &reads))
	resolved, err := engine.resolveCard(context.Background(), engineConfig{cardConfig: cardConfig{Generation: 1, SMSCTarget: "sip:smsc@ims.example.test", MNC: "30"}})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.SMSC != "+44778501000" || resolved.SMSCTarget != "sip:smsc@ims.example.test" {
		t.Fatalf("smsc=%q target=%q", resolved.SMSC, resolved.SMSCTarget)
	}
	// No overrides at all: the probe result is used unchanged.
	resolved, err = engine.resolveCard(context.Background(), engineConfig{cardConfig: cardConfig{Generation: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.SMSC != "+44778501000" || resolved.SMSCTarget != "tel:+44778501000" || resolved.SPN != "CardSPN" {
		t.Fatalf("probe values not used: %+v", resolved.cardConfig)
	}
}

func TestFullIdentitySkipsProbeAndDerivesSMSCTarget(t *testing.T) {
	reads := 0
	engine := NewEngine(fakeCardHost(t, &reads))
	resolved, err := engine.resolveCard(context.Background(), engineConfig{cardConfig: cardConfig{IMSI: "001010123456789", MCC: "001", MNC: "01", USIMAID: "A0000000871002", ICCID: "8900000000000000000", SMSC: "+15550100999"}})
	if err != nil {
		t.Fatal(err)
	}
	if reads != 0 {
		t.Fatal("complete configured identity must not probe the card")
	}
	if resolved.SMSCTarget != "tel:+15550100999" {
		t.Fatalf("smsc_target not derived: %q", resolved.SMSCTarget)
	}
}
