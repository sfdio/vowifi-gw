//go:build linux && cgo && amrwb

package imscore

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"strings"
	"testing"
)

func TestAMRWBCodecAndBitRepacking(t *testing.T) {
	if !AMRWBAvailable() {
		t.Fatal("AMR-WB compiled in but AMRWBAvailable() is false")
	}
	codec, err := newAMRWBCodec()
	if err != nil {
		t.Fatal(err)
	}
	defer codec.close()

	pcm := make([]byte, 640)
	for i := 0; i < 320; i++ {
		s := int16(7000 * math.Sin(2*math.Pi*1000*float64(i)/16000))
		binary.LittleEndian.PutUint16(pcm[i*2:], uint16(s))
	}

	var frame8, frame2 []byte
	for _, mode := range []int{0, 2, 5, 8} {
		oa, err := codec.encodeMode(pcm, mode)
		if err != nil {
			t.Fatalf("encodeMode(%d): %v", mode, err)
		}
		if gotFT := int((oa[1] >> 3) & 0x0f); gotFT != mode {
			t.Fatalf("encodeMode(%d) got FT=%d", mode, gotFT)
		}
		if decoded, err := codec.decode(oa); err != nil || len(decoded) != 640 {
			t.Fatalf("decode OA mode %d: len=%d err=%v", mode, len(decoded), err)
		}
		be, err := amrWBOctetAlignedToBandwidthEfficient(oa)
		if err != nil {
			t.Fatalf("oa->be mode %d: %v", mode, err)
		}
		back, err := amrWBBandwidthEfficientToOctetAligned(be)
		if err != nil {
			t.Fatalf("be->oa mode %d: %v", mode, err)
		}
		if !bytes.Equal(back, oa) {
			t.Fatalf("roundtrip mismatch mode %d:\n got %x\nwant %x", mode, back, oa)
		}
		if mode == 8 {
			frame8 = oa
		} else if mode == 2 {
			frame2 = oa
		}
	}

	// SID (FT=9): CMR + ToC + 5 bytes -> 640 bytes output.
	sid := []byte{0xf0, (9 << 3) | 0x04, 0x10, 0x20, 0x30, 0x40, 0x00}
	if decoded, err := codec.decode(sid); err != nil || len(decoded) != 640 {
		t.Fatalf("SID decode failed: len=%d err=%v", len(decoded), err)
	}

	// SPEECH_LOST (FT=14) and NO_DATA (FT=15) -> 640 zero bytes.
	for _, ft := range []byte{14, 15} {
		pkt := []byte{0xf0, (ft << 3) | 0x04}
		if decoded, err := codec.decode(pkt); err != nil || !bytes.Equal(decoded, make([]byte, 640)) {
			t.Fatalf("FT=%d decode unexpected: len=%d err=%v", ft, len(decoded), err)
		}
	}

	// Bad quality frame (Q=0) -> 640 zero bytes without error.
	bad := append([]byte(nil), frame2...)
	bad[1] &^= 0x04
	if decoded, err := codec.decode(bad); err != nil || !bytes.Equal(decoded, make([]byte, 640)) {
		t.Fatalf("Q=0 decode unexpected: len=%d err=%v", len(decoded), err)
	}

	// Multi-frame packet: mode 2 + mode 8 -> 1280 bytes (40 ms @ 16 kHz).
	multi := make([]byte, 0, 1+2+len(frame2[2:])+len(frame8[2:]))
	multi = append(multi, 0xf0, frame2[1]|0x80, frame8[1]&0x7f)
	multi = append(multi, frame2[2:]...)
	multi = append(multi, frame8[2:]...)
	if decoded, err := codec.decode(multi); err != nil || len(decoded) != 1280 {
		t.Fatalf("multi-frame decode failed: len=%d err=%v", len(decoded), err)
	}

	// 5 kHz wideband sine energy check through BE repacking.
	var energyIn, energyOut float64
	for f := 0; f < 40; f++ {
		for i := 0; i < 320; i++ {
			s := int16(8000 * math.Sin(2*math.Pi*5000*float64(f*320+i)/16000))
			binary.LittleEndian.PutUint16(pcm[i*2:], uint16(s))
			if f >= 10 {
				energyIn += float64(s) * float64(s)
			}
		}
		oa, err := codec.encodeMode(pcm, 8)
		if err != nil {
			t.Fatal(err)
		}
		be, err := amrWBOctetAlignedToBandwidthEfficient(oa)
		if err != nil {
			t.Fatal(err)
		}
		unpacked, err := amrWBBandwidthEfficientToOctetAligned(be)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := codec.decode(unpacked)
		if err != nil {
			t.Fatal(err)
		}
		if f >= 10 {
			for i := 0; i < 320; i++ {
				s := float64(int16(binary.LittleEndian.Uint16(decoded[i*2:])))
				energyOut += s * s
			}
		}
	}
	if ratio := math.Sqrt(energyOut / energyIn); ratio < 0.35 || ratio > 1.8 {
		t.Fatalf("5 kHz AMR-WB BE energy ratio = %.2f, want in [0.35, 1.8]", ratio)
	}
}

func TestAMRWBOfferAnswerAndDTMF(t *testing.T) {
	rt := newCallRuntime(&Service{cfg: Config{
		LocalIP:     net.ParseIP("192.0.2.1"),
		EnableAMRWB: true,
		DisableAMR:  false,
	}})
	rt.state.Direction = "outgoing"
	sdp := string(rt.localSDP(40000))
	for _, want := range []string{
		"m=audio 40000 RTP/AVP 104 105 97 8 0 106 101",
		"a=rtpmap:104 AMR-WB/16000",
		"a=rtpmap:105 AMR-WB/16000",
		"a=rtpmap:97 AMR/8000",
		"a=rtpmap:106 telephone-event/16000",
		"a=rtpmap:101 telephone-event/8000",
	} {
		if !strings.Contains(sdp, want) {
			t.Fatalf("localSDP missing %q:\n%s", want, sdp)
		}
	}

	// Peer offers PCMA, AMR-NB, and bandwidth-efficient AMR-WB with 16 kHz DTMF.
	remote := "v=0\r\nc=IN IP6 2001:db8::10\r\nm=audio 32000 RTP/AVP 8 97 109 110 101\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n" +
		"a=rtpmap:97 AMR/8000\r\na=fmtp:97 mode-set=7\r\n" +
		"a=rtpmap:109 AMR-WB/16000\r\na=fmtp:109 mode-set=0,2,8;max-red=0\r\n" +
		"a=rtpmap:110 telephone-event/16000\r\na=fmtp:110 0-15\r\n" +
		"a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"
	if err := rt.applyRemoteSDP([]byte(remote), false); err != nil {
		t.Fatalf("applyRemoteSDP failed: %v", err)
	}
	if rt.state.Codec != "AMR-WB" || rt.payloadType != 109 || rt.amrMode != 8 || rt.amrOctetAligned {
		t.Fatalf("unexpected AMR-WB negotiation: codec=%s pt=%d mode=%d oa=%v", rt.state.Codec, rt.payloadType, rt.amrMode, rt.amrOctetAligned)
	}
	if !rt.dtmfReady || rt.dtmfPayload != 110 {
		t.Fatalf("expected 16 kHz DTMF pt=110, got ready=%v pt=%d", rt.dtmfReady, rt.dtmfPayload)
	}

	rt.state.Direction = "incoming"
	ans := string(rt.localSDP(40002))
	for _, want := range []string{
		"m=audio 40002 RTP/AVP 109 110",
		"a=rtpmap:109 AMR-WB/16000",
		"a=fmtp:109 mode-set=8;max-red=0",
		"a=rtpmap:110 telephone-event/16000",
	} {
		if !strings.Contains(ans, want) {
			t.Fatalf("negotiatedSDP missing %q:\n%s", want, ans)
		}
	}
}
