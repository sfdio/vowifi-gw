//go:build linux && cgo && amrwb

package amrwb

import (
	"math"
	"testing"
)

func TestAMRWBAllModesAndWideband5kHz(t *testing.T) {
	if !Available() {
		t.Fatal("AMR-WB compiled in but Available() returned false")
	}
	enc, err := NewEncoder()
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	dec, err := NewDecoder()
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()

	// All speech modes 0..8 must match RFC 4867 / 3GPP TS 26.201 frame byte sizes.
	samples := make([]int16, FrameSamples)
	for i := range samples {
		samples[i] = int16(8000 * math.Sin(2*math.Pi*1000*float64(i)/16000))
	}
	for mode := WB660; mode <= WB2385; mode++ {
		frame, err := enc.Encode(mode, samples, false)
		if err != nil {
			t.Fatalf("Encode mode %d: %v", mode, err)
		}
		wantLen, ok := FrameBytes(int(mode))
		if !ok || len(frame) != wantLen {
			t.Fatalf("mode %d frame len=%d, want %d", mode, len(frame), wantLen)
		}
		if gotFT := int((frame[0] >> 3) & 0x0f); gotFT != int(mode) {
			t.Fatalf("mode %d header FT=%d", mode, gotFT)
		}
		decoded, err := dec.Decode(frame, false)
		if err != nil || len(decoded) != FrameSamples {
			t.Fatalf("Decode mode %d: len=%d err=%v", mode, len(decoded), err)
		}
	}

	// Verify genuine 16 kHz wideband response with a 5 kHz sine wave (> 4 kHz Nyquist of 8 kHz).
	var energyIn, energyOut float64
	for f := 0; f < 40; f++ {
		for i := 0; i < FrameSamples; i++ {
			s := int16(8000 * math.Sin(2*math.Pi*5000*float64(f*FrameSamples+i)/16000))
			samples[i] = s
			if f >= 10 {
				energyIn += float64(s) * float64(s)
			}
		}
		frame, err := enc.Encode(WB2385, samples, false)
		if err != nil {
			t.Fatalf("Encode 5kHz frame %d: %v", f, err)
		}
		decoded, err := dec.Decode(frame, false)
		if err != nil {
			t.Fatalf("Decode 5kHz frame %d: %v", f, err)
		}
		if f >= 10 {
			for _, s := range decoded {
				energyOut += float64(s) * float64(s)
			}
		}
	}
	if ratio := math.Sqrt(energyOut / energyIn); ratio < 0.35 || ratio > 1.8 {
		t.Fatalf("5 kHz wideband energy ratio = %.2f, want in [0.35, 1.8]", ratio)
	}

	enc.Close()
	if _, err := enc.Encode(WB2385, samples, false); err == nil {
		t.Fatal("closed encoder succeeded")
	}
	dec.Close()
	if _, err := dec.Decode([]byte{0x44}, false); err == nil {
		t.Fatal("closed decoder succeeded")
	}
}
