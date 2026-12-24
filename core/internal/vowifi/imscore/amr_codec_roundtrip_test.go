//go:build (darwin && arm64 && amrcodec && !ios) || (linux && cgo && !noamrcodec)

package imscore

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
)

func TestAMRNBMode7RoundTrip(t *testing.T) {
	codec, err := newAMRNBCodec()
	if err != nil {
		t.Fatal(err)
	}
	defer codec.close()
	pcm := make([]byte, 320)
	payload, err := codec.encode(pcm)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) != 33 || payload[0] != 0xf0 || (payload[1]>>3)&0x0f != 7 {
		t.Fatalf("unexpected AMR RTP payload: len=%d", len(payload))
	}
	decoded, err := codec.decode(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 320 {
		t.Fatalf("decoded PCM length=%d", len(decoded))
	}
}

func TestAMRNBBuiltCodecIsAdvertised(t *testing.T) {
	if !AMRNBAvailable() {
		t.Fatal("AMR-NB codec compiled in but AMRNBAvailable() is false")
	}
}

// TestAMRNBToneRoundTripThroughRTPFraming runs a 1 kHz tone through the RTP
// payload encoder, the bandwidth-efficient repacking used for carriers that
// do not negotiate octet-align, and back through the decoder.
func TestAMRNBToneRoundTripThroughRTPFraming(t *testing.T) {
	codec, err := newAMRNBCodec()
	if err != nil {
		t.Fatal(err)
	}
	defer codec.close()
	var energyIn, energyOut float64
	for frame := 0; frame < 50; frame++ {
		pcm := make([]byte, 320)
		for i := 0; i < 160; i++ {
			sample := int16(8000 * math.Sin(2*math.Pi*1000*float64(frame*160+i)/8000))
			binary.LittleEndian.PutUint16(pcm[i*2:], uint16(sample))
			if frame >= 10 {
				energyIn += float64(sample) * float64(sample)
			}
		}
		payload, err := codec.encode(pcm)
		if err != nil {
			t.Fatal(err)
		}
		packed, err := amrOctetAlignedToBandwidthEfficient(payload)
		if err != nil {
			t.Fatal(err)
		}
		unpacked, err := amrBandwidthEfficientToOctetAligned(packed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(unpacked, payload) {
			t.Fatalf("frame %d: bandwidth-efficient repacking changed the payload", frame)
		}
		decoded, err := codec.decode(unpacked)
		if err != nil {
			t.Fatal(err)
		}
		if frame >= 10 {
			for i := 0; i < 160; i++ {
				sample := float64(int16(binary.LittleEndian.Uint16(decoded[i*2:])))
				energyOut += sample * sample
			}
		}
	}
	if ratio := math.Sqrt(energyOut / energyIn); ratio < 0.5 || ratio > 1.5 {
		t.Fatalf("decoded level ratio %.2f", ratio)
	}
	codec.close()
	if _, err := codec.encode(make([]byte, 320)); err == nil {
		t.Fatal("closed codec encoded")
	}
}

func TestAMRNBAllModesSIDNoDataAndMultiFrame(t *testing.T) {
	codec, err := newAMRNBCodec()
	if err != nil {
		t.Fatal(err)
	}
	defer codec.close()

	pcm := make([]byte, 320)
	for i := 0; i < 160; i++ {
		sample := int16(6000 * math.Sin(2*math.Pi*440*float64(i)/8000))
		binary.LittleEndian.PutUint16(pcm[i*2:], uint16(sample))
	}

	var frame7, frame4 []byte
	for _, mode := range []int{0, 2, 4, 7} {
		oa, err := codec.encodeMode(pcm, mode)
		if err != nil {
			t.Fatalf("encodeMode(%d): %v", mode, err)
		}
		if gotFT := int((oa[1] >> 3) & 0x0f); gotFT != mode {
			t.Fatalf("encodeMode(%d) produced FT=%d", mode, gotFT)
		}
		if _, err := codec.decode(oa); err != nil {
			t.Fatalf("decode OA mode %d: %v", mode, err)
		}
		be, err := amrOctetAlignedToBandwidthEfficient(oa)
		if err != nil {
			t.Fatalf("oa->be mode %d: %v", mode, err)
		}
		back, err := amrBandwidthEfficientToOctetAligned(be)
		if err != nil {
			t.Fatalf("be->oa mode %d: %v", mode, err)
		}
		if !bytes.Equal(back, oa) {
			t.Fatalf("roundtrip mismatch mode %d:\n got %x\nwant %x", mode, back, oa)
		}
		if mode == 7 {
			frame7 = oa
		} else if mode == 4 {
			frame4 = oa
		}
	}

	// SID (FT=8): CMR + ToC + 5 comfort-noise bytes.
	sid := []byte{0xf0, (8 << 3) | 0x04, 0x10, 0x20, 0x30, 0x40, 0x00}
	if decoded, err := codec.decode(sid); err != nil || len(decoded) != 320 {
		t.Fatalf("SID decode failed: len=%d err=%v", len(decoded), err)
	}

	// NO_DATA (FT=15): CMR + ToC only -> 320 zero bytes.
	noData := []byte{0xf0, (15 << 3) | 0x04}
	if decoded, err := codec.decode(noData); err != nil || !bytes.Equal(decoded, make([]byte, 320)) {
		t.Fatalf("NO_DATA decode unexpected: len=%d err=%v", len(decoded), err)
	}

	// Bad quality frame (Q=0) -> 320 zero bytes without error.
	badFrame := append([]byte(nil), frame4...)
	badFrame[1] &^= 0x04
	if decoded, err := codec.decode(badFrame); err != nil || !bytes.Equal(decoded, make([]byte, 320)) {
		t.Fatalf("Q=0 decode unexpected: len=%d err=%v", len(decoded), err)
	}

	// Multi-frame packet: mode 4 followed by mode 7 -> 640 bytes (40 ms).
	multi := make([]byte, 0, 1+2+len(frame4[2:])+len(frame7[2:]))
	multi = append(multi, 0xf0, frame4[1]|0x80, frame7[1]&0x7f)
	multi = append(multi, frame4[2:]...)
	multi = append(multi, frame7[2:]...)
	if decoded, err := codec.decode(multi); err != nil || len(decoded) != 640 {
		t.Fatalf("multi-frame decode failed: len=%d err=%v", len(decoded), err)
	}
}
