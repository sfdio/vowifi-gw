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
