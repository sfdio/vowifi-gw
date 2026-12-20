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
