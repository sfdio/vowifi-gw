package mobilecore

import (
	"context"
	"encoding/json"
	"testing"
)

func TestSixteenBitConcatReferenceReachesHost(t *testing.T) {
	// SMS-DELIVER, UCS-2, UDH IEI 0x08 (16-bit reference 0x1234), part 1/2.
	tpdu := []byte{0x40, 3, 0x81, 0x88, 0xf8, 0, 8, 0x62, 0x90, 0x60, 0, 0, 0, 0, 9, 6, 8, 4, 0x12, 0x34, 2, 1, 0, 0x41}
	message, handled, err := decodeIncomingSMS(tpdu)
	if err != nil || !handled || message.ConcatReference != 0x1234 || message.ConcatReferenceBits != 16 || message.ConcatSequence != 1 || message.Content != "A" {
		t.Fatalf("16-bit UDH: %+v %v", message, err)
	}
	var event map[string]any
	host := &fakeHost{store: func(input string) error { return json.Unmarshal([]byte(input), &event) }}
	if err := NewEngine(host).storeIncomingSMSMessage(context.Background(), cardConfig{ICCID: "test-sim"}, message); err != nil {
		t.Fatal(err)
	}
	if event["concat_ref_bits"] != float64(16) || event["concat_reference"] != float64(0x1234) {
		t.Fatalf("event %+v", event)
	}
	// 8-bit IEI 0x00 reports 8.
	tpdu8 := []byte{0x40, 3, 0x81, 0x88, 0xf8, 0, 8, 0x62, 0x90, 0x60, 0, 0, 0, 0, 8, 5, 0, 3, 42, 2, 1, 0, 0x41}
	if message, _, err = decodeIncomingSMS(tpdu8); err != nil || message.ConcatReferenceBits != 8 {
		t.Fatalf("8-bit UDH: %+v %v", message, err)
	}
}

// gsm7Deliver builds an SMS-DELIVER TPDU (GSM-7, 8-bit concat UDH) carrying
// septets, packed after the header with the fill bits 3GPP TS 23.040 needs.
func gsm7Deliver(ref, total, seq byte, septets []byte) []byte {
	udh := []byte{5, 0, 3, ref, total, seq}
	headerSeptets := (len(udh)*8 + 6) / 7
	udl := headerSeptets + len(septets)
	ud := make([]byte, (udl*7+7)/8)
	copy(ud, udh)
	for i, s := range septets {
		bit := (headerSeptets + i) * 7
		ud[bit/8] |= s << (bit % 8)
		if bit%8 > 1 {
			ud[bit/8+1] |= s >> (8 - bit%8)
		}
	}
	tpdu := []byte{0x40, 3, 0x81, 0x88, 0xf8, 0, 0, 0x62, 0x90, 0x60, 0, 0, 0, 0, byte(udl)}
	return append(tpdu, ud...)
}

func ucs2Deliver(ref, total, seq byte, payload []byte) []byte {
	tpdu := []byte{0x40, 3, 0x81, 0x88, 0xf8, 0, 8, 0x62, 0x90, 0x60, 0, 0, 0, 0, byte(6 + len(payload)), 5, 0, 3, ref, total, seq}
	return append(tpdu, payload...)
}

func TestConcatPartsCarryRawPayloadForJoinedDecode(t *testing.T) {
	// "€" is ESC 0x65 in GSM-7; the escape ends part 1 and its extension
	// code starts part 2.
	p1 := gsm7Deliver(7, 2, 1, []byte{0x50, 0x61, 0x79, 0x20, 0x31, 0x30, 0x1b})
	p2 := gsm7Deliver(7, 2, 2, []byte{0x65, 0x20, 0x6e, 0x6f, 0x77})
	var payloads [][]byte
	for i, tpdu := range [][]byte{p1, p2} {
		m, handled, err := decodeIncomingSMS(tpdu)
		if err != nil || !handled || m.ConcatAlphabet != "gsm7" || m.ConcatLockingShift != -1 {
			t.Fatalf("part %d: %+v %v", i+1, m, err)
		}
		payloads = append(payloads, m.ConcatPayload)
	}
	text, err := DecodeConcatUserData("gsm7", payloads, -1, -1)
	if err != nil || text != "Pay 10€ now" {
		t.Fatalf("joined GSM-7 = %q, %v", text, err)
	}

	// U+1F600 (D83D DE00) split between two UCS-2 parts: each part is
	// accepted (acknowledged) and the joined payload decodes the emoji.
	u1 := ucs2Deliver(8, 2, 1, []byte{0x00, 0x48, 0x00, 0x69, 0xd8, 0x3d})
	u2 := ucs2Deliver(8, 2, 2, []byte{0xde, 0x00, 0x00, 0x21})
	payloads = nil
	for i, tpdu := range [][]byte{u1, u2} {
		m, _, err := decodeIncomingSMS(tpdu)
		if err != nil || m.ConcatAlphabet != "ucs2" {
			t.Fatalf("UCS-2 part %d rejected: %+v %v", i+1, m, err)
		}
		payloads = append(payloads, m.ConcatPayload)
	}
	if text, err := DecodeConcatUserData("ucs2", payloads, -1, -1); err != nil || text != "Hi\U0001F600!" {
		t.Fatalf("joined UCS-2 = %q, %v", text, err)
	}

	// The event carries the payload for the gateway.
	var event map[string]any
	host := &fakeHost{store: func(input string) error { return json.Unmarshal([]byte(input), &event) }}
	m, _, _ := decodeIncomingSMS(u1)
	if err := NewEngine(host).storeIncomingSMSMessage(context.Background(), cardConfig{ICCID: "test-sim"}, m); err != nil {
		t.Fatal(err)
	}
	if event["concat_alphabet"] != "ucs2" || event["concat_payload"] != "00480069d83d" {
		t.Fatalf("event %+v", event)
	}
}

func TestGSM7FillBitsAfterHeader(t *testing.T) {
	// A 6-octet UDH (48 bits) needs one fill bit before the first septet;
	// a 7-octet one (16-bit reference, 56 bits) needs none.
	for _, udh := range [][]byte{{5, 0, 3, 1, 1, 1}, {6, 8, 4, 0, 1, 1, 1}} {
		septets := []byte("Hello")
		headerSeptets := (len(udh)*8 + 6) / 7
		udl := headerSeptets + len(septets)
		ud := make([]byte, (udl*7+7)/8)
		copy(ud, udh)
		for i, s := range septets {
			bit := (headerSeptets + i) * 7
			ud[bit/8] |= s << (bit % 8)
			if bit%8 > 1 {
				ud[bit/8+1] |= s >> (8 - bit%8)
			}
		}
		tpdu := append([]byte{0x40, 3, 0x81, 0x88, 0xf8, 0, 0, 0x62, 0x90, 0x60, 0, 0, 0, 0, byte(udl)}, ud...)
		m, _, err := decodeIncomingSMS(tpdu)
		if err != nil || m.Content != "Hello" || string(m.ConcatPayload) != "Hello" {
			t.Fatalf("udh %x: %q %q %v", udh, m.Content, m.ConcatPayload, err)
		}
	}
}

func TestSenderKindReachesHost(t *testing.T) {
	// SMS-DELIVER from alphanumeric sender "AB" (TOA 0xD0, 4 useful
	// semi-octets), 8-bit concat UDH, UCS-2 "A".
	tpdu := []byte{0x40, 4, 0xd0, 0x41, 0x21, 0, 8, 0x62, 0x90, 0x60, 0, 0, 0, 0, 8, 5, 0, 3, 42, 2, 1, 0, 0x41}
	message, handled, err := decodeIncomingSMS(tpdu)
	if err != nil || !handled || message.Sender != "AB" || message.SenderKind != "alphanumeric" {
		t.Fatalf("decoded %+v %v", message, err)
	}
	var event map[string]any
	host := &fakeHost{store: func(input string) error { return json.Unmarshal([]byte(input), &event) }}
	if err := NewEngine(host).storeIncomingSMSMessage(context.Background(), cardConfig{ICCID: "test-sim"}, message); err != nil {
		t.Fatal(err)
	}
	if event["sender_kind"] != "alphanumeric" {
		t.Fatalf("event %+v", event)
	}
	// International numeric sender.
	tpdu[1], tpdu[2], tpdu[3], tpdu[4] = 3, 0x91, 0x88, 0xf8
	if message, _, err = decodeIncomingSMS(tpdu); err != nil || message.SenderKind != "international" {
		t.Fatalf("international: %+v %v", message, err)
	}
}
