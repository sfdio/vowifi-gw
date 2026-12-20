package amrnb

import (
	"math"
	"testing"
)

func TestStubMatchesBuild(t *testing.T) {
	enc, err := NewEncoder(false)
	if Available() != (err == nil) {
		t.Fatalf("Available()=%v but NewEncoder err=%v", Available(), err)
	}
	enc.Close()
}

// TestRoundTripTone encodes a 1 kHz tone at 12.2 kbit/s and checks that the
// decoded signal keeps its level and frequency (lossy codec: compare shape,
// not samples).
func TestRoundTripTone(t *testing.T) {
	if !Available() {
		t.Skip("AMR-NB not built (CGO_ENABLED=0 or noamrcodec)")
	}
	enc, err := NewEncoder(false)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	dec, err := NewDecoder()
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	const frames = 50 // 1 s
	var in, out []int16
	for f := 0; f < frames; f++ {
		pcm := make([]int16, FrameSamples)
		for i := range pcm {
			n := f*FrameSamples + i
			pcm[i] = int16(8000 * math.Sin(2*math.Pi*1000*float64(n)/8000))
		}
		original := append([]int16(nil), pcm...)
		frame, err := enc.Encode(MR122, pcm)
		if err != nil {
			t.Fatal(err)
		}
		for i := range pcm {
			if pcm[i] != original[i] {
				t.Fatal("encoder modified the caller's PCM buffer")
			}
		}
		if len(frame) != 32 || (frame[0]>>3)&0x0f != 7 {
			t.Fatalf("frame %d: len=%d header=%#x, want 32-byte mode-7 frame", f, len(frame), frame[0])
		}
		decoded, err := dec.Decode(frame, false)
		if err != nil {
			t.Fatal(err)
		}
		in, out = append(in, pcm...), append(out, decoded...)
	}
	// Skip the first 10 frames (codec start-up).
	rms := func(s []int16) float64 {
		var sum float64
		for _, v := range s {
			sum += float64(v) * float64(v)
		}
		return math.Sqrt(sum / float64(len(s)))
	}
	inRMS, outRMS := rms(in[10*FrameSamples:]), rms(out[10*FrameSamples:])
	if ratio := outRMS / inRMS; ratio < 0.5 || ratio > 1.5 {
		t.Fatalf("decoded level ratio %.2f (in %.0f, out %.0f)", ratio, inRMS, outRMS)
	}
	crossings := 0
	tail := out[10*FrameSamples:]
	for i := 1; i < len(tail); i++ {
		if (tail[i-1] < 0) != (tail[i] < 0) {
			crossings++
		}
	}
	// 1 kHz over 0.8 s = 800 cycles = ~1600 zero crossings.
	if crossings < 1400 || crossings > 1800 {
		t.Fatalf("decoded tone has %d zero crossings, want ~1600", crossings)
	}
	// Lost-frame concealment must still produce a full frame.
	silence, err := enc.Encode(MR122, make([]int16, FrameSamples))
	if err != nil {
		t.Fatal(err)
	}
	if pcm, err := dec.Decode(silence, true); err != nil || len(pcm) != FrameSamples {
		t.Fatalf("bfi decode: %v len=%d", err, len(pcm))
	}
}

func TestRejectsBadInput(t *testing.T) {
	if !Available() {
		t.Skip("AMR-NB not built")
	}
	enc, _ := NewEncoder(false)
	defer enc.Close()
	if _, err := enc.Encode(MR122, make([]int16, 10)); err == nil {
		t.Fatal("short frame accepted")
	}
	if _, err := enc.Encode(Mode(9), make([]int16, FrameSamples)); err == nil {
		t.Fatal("invalid mode accepted")
	}
	dec, _ := NewDecoder()
	if _, err := dec.Decode([]byte{7 << 3, 1, 2}, false); err == nil {
		t.Fatal("truncated frame accepted")
	}
	dec.Close()
	dec.Close()
	if _, err := dec.Decode(make([]byte, 32), false); err == nil {
		t.Fatal("closed decoder used")
	}
}
