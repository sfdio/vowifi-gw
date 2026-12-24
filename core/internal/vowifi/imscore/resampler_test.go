package imscore

import (
	"encoding/binary"
	"math"
	"testing"
)

func TestResampler8kAnd16k(t *testing.T) {
	var up resampler8to16
	var down resampler16to8

	// 1 kHz sine passes 8k -> 16k -> 8k with near-unity energy.
	var energyIn, energyOut float64
	in8 := make([]byte, 320)
	for f := 0; f < 30; f++ {
		for i := 0; i < 160; i++ {
			s := int16(8000 * math.Sin(2*math.Pi*1000*float64(f*160+i)/8000))
			binary.LittleEndian.PutUint16(in8[i*2:], uint16(s))
			if f >= 5 {
				energyIn += float64(s) * float64(s)
			}
		}
		mid16 := up.process(in8)
		if len(mid16) != 640 {
			t.Fatalf("upsampled frame len=%d, want 640", len(mid16))
		}
		out8 := down.process(mid16)
		if len(out8) != 320 {
			t.Fatalf("downsampled frame len=%d, want 320", len(out8))
		}
		if f >= 5 {
			for i := 0; i < 160; i++ {
				s := float64(int16(binary.LittleEndian.Uint16(out8[i*2:])))
				energyOut += s * s
			}
		}
	}
	if ratio := math.Sqrt(energyOut / energyIn); ratio < 0.85 || ratio > 1.15 {
		t.Fatalf("1 kHz roundtrip energy ratio = %.3f, want in [0.85, 1.15]", ratio)
	}

	// 6 kHz tone is above 8 kHz Nyquist (4 kHz) and must be strongly attenuated by anti-aliasing filter.
	var downHigh resampler16to8
	var hiIn, hiOut float64
	in16 := make([]byte, 640)
	for f := 0; f < 30; f++ {
		for i := 0; i < 320; i++ {
			s := int16(8000 * math.Sin(2*math.Pi*6000*float64(f*320+i)/16000))
			binary.LittleEndian.PutUint16(in16[i*2:], uint16(s))
			if f >= 5 {
				hiIn += float64(s) * float64(s)
			}
		}
		out8 := downHigh.process(in16)
		if f >= 5 {
			for i := 0; i < 160; i++ {
				s := float64(int16(binary.LittleEndian.Uint16(out8[i*2:])))
				hiOut += s * s
			}
		}
	}
	// hiIn covers 320 samples/frame vs hiOut 160 samples/frame, so compare mean-square power.
	db := 10 * math.Log10((hiOut/float64(25*160))/(hiIn/float64(25*320)))
	if db > -20 {
		t.Fatalf("6 kHz stopband attenuation = %.1f dB, want <= -20 dB", db)
	}
}
