package imscore

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
)

func TestWidebandPacketFormats(t *testing.T) {
	for ft, bits := range wbSpeechBits {
		frame := make([]byte, 1+(bits+7)/8)
		frame[0] = byte(ft<<3 | 4)
		for i := 0; i < bits; i++ {
			writeBits(frame[1:], i, uint64((i+1)%2), 1)
		}
		for _, aligned := range []bool{true, false} {
			payload := packWB(frame, aligned)
			if payload[0]>>4 != 15 {
				t.Fatal("unexpected CMR")
			}
			out, err := unpackWB(payload, aligned)
			if err != nil || !bytes.Equal(out, frame) {
				t.Fatalf("ft=%d aligned=%t: %x %v", ft, aligned, out, err)
			}
			for n := 0; n < len(payload); n++ {
				if _, err := unpackWB(payload[:n], aligned); err == nil {
					t.Fatalf("accepted truncated packet, ft=%d n=%d", ft, n)
				}
			}
		}
	}
	for _, toc := range []byte{0x84, 0x00, 0x54, 0x7c} {
		if _, err := unpackWB(append([]byte{0xf0, toc}, make([]byte, 17)...), true); err == nil {
			t.Fatalf("accepted invalid ToC %02x", toc)
		}
	}
}

func TestWidebandModeSetAndRequests(t *testing.T) {
	f, aligned, ok := parseWBFormat("mode-set=0, 2, 4, 8;octet-align=1;mode-change-period=2")
	if !ok || !aligned || f.parameters(aligned) != "octet-align=1;mode-set=0,2,4,8;max-red=0" {
		t.Fatalf("wrong format: %+v", f)
	}
	f.request(3)
	if f.nextMode() != 8 {
		t.Fatal("out-of-set CMR changed mode")
	}
	f.request(0)
	for _, want := range []int{4, 4, 2, 2, 0} {
		if got := f.nextMode(); got != want {
			t.Fatalf("mode=%d want=%d", got, want)
		}
	}
	for _, params := range []string{"mode-set=", "mode-set=9", "mode-set=0,2,2", "mode-set=2;mode-set=8", "interleaving=1", "crc=1", "robust-sorting=1", "octet-align=2"} {
		if _, _, ok := parseWBFormat(params); ok {
			t.Fatalf("accepted %s", params)
		}
	}
	if f, aligned, ok := parseWBFormat(""); !ok || aligned || f.mode != 8 {
		t.Fatal("invalid default bandwidth-efficient mode")
	}
}

func requireWideband(t *testing.T) {
	t.Helper()
	if !AMRWBAvailable() {
		if os.Getenv("VOWIFID_REQUIRE_AMRWB") == "1" {
			t.Fatal("wideband libraries required but not available")
		}
		t.Skip("wideband native libraries unavailable")
	}
}

func TestWidebandNativeRoundTrip(t *testing.T) {
	requireWideband(t)
	c, err := newAMRWBCodec()
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	pcm := make([]byte, 640)
	for i := 0; i < 320; i++ {
		sample := int16(12000 * math.Sin(2*math.Pi*5100*float64(i)/16000))
		binary.LittleEndian.PutUint16(pcm[2*i:], uint16(sample))
	}
	for mode := 0; mode < 9; mode++ {
		for _, aligned := range []bool{true, false} {
			payload, err := c.encode(pcm, mode, aligned)
			if err != nil {
				t.Fatal(err)
			}
			out, err := c.decode(payload, aligned)
			if err != nil || len(out) != 640 {
				t.Fatalf("mode=%d aligned=%t: len=%d err=%v", mode, aligned, len(out), err)
			}
			if mode == 8 && bytes.Equal(out, make([]byte, 640)) {
				t.Fatal("wideband decoder produced only silence")
			}
		}
	}
	if _, err := c.encode(pcm[:320], 8, true); err == nil {
		t.Fatal("accepted short PCM")
	}
	c.close()
	if _, err := c.encode(pcm, 8, true); err == nil {
		t.Fatal("encoder still available after close")
	}
}

func TestWidebandOutgoingOfferAndFallback(t *testing.T) {
	h := newDialogHarness(t)
	c := h.runtime
	c.service.cfg.EnableAMRWB = true
	c.state.Direction = "outgoing"
	offer := string(c.localSDP(40000))
	if strings.Contains(offer, "AMR-WB/16000") != AMRWBAvailable() {
		t.Fatalf("offer and local capability disagree: %s", offer)
	}
	if AMRWBAvailable() && (!strings.Contains(offer, "RTP/AVP 104 105 8 97 102 101") || !strings.Contains(offer, "a=fmtp:105 octet-align=0")) {
		t.Fatalf("missing alternate payload or fallback: %s", offer)
	}
	body := []byte("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 40100 RTP/AVP 104 8 101\r\na=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=1;crc=1\r\na=rtpmap:101 telephone-event/8000\r\n")
	if err := c.applyRemoteSDP(body, true); err != nil || c.snapshot().Codec != "PCMA" || !c.dtmfReady {
		t.Fatalf("unsupported WB did not fall back: %v", err)
	}
}

func TestWidebandReinviteMedia(t *testing.T) {
	requireWideband(t)
	rtp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rtp.Close()
	port := rtp.LocalAddr().(*net.UDPAddr).Port
	h := newDialogHarness(t)
	h.runtime.service.cfg.EnableAMRWB = true
	tag := h.establishIncoming(port)
	state := h.runtime.snapshot()
	mic, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: state.AudioPort})
	if err != nil {
		t.Fatal(err)
	}
	defer mic.Close()
	prefix := []byte(state.AudioToken + "\x00")
	send := func(pt byte) parsedRTPPacket {
		t.Helper()
		if _, err := mic.Write(append(prefix, make([]byte, 640)...)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		_ = rtp.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, dest, err := rtp.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		pkt, ok := parseRTPPacket(buf[:n])
		if !ok || pkt.payloadType != pt {
			t.Fatalf("unexpected RTP: %+v", pkt)
		}
		if _, err := rtp.WriteToUDP(buf[:n], dest); err != nil {
			t.Fatal(err)
		}
		_ = mic.SetReadDeadline(time.Now().Add(2 * time.Second))
		echo := make([]byte, 1024)
		got, err := mic.Read(echo)
		want := 320
		if pt == 112 {
			want = 640
		}
		if err != nil || got != len(prefix)+want || !bytes.HasPrefix(echo[:got], prefix) {
			t.Fatalf("echo len=%d want=%d err=%v", got, len(prefix)+want, err)
		}
		return pkt
	}
	reinvite := func(seq uint32, body []byte, code int) string {
		t.Helper()
		h.runtime.handleRequest(dialogRequest(sip.INVITE, dialogTestCallID, seq, tag, body), h.respond)
		res := h.last()
		if res == nil || int(res.StatusCode) != code || h.runtime.snapshot().State != "active" {
			t.Fatalf("re-INVITE %d: %v", seq, res)
		}
		return string(res.Body())
	}
	narrow := send(8)
	offer := []byte(fmt.Sprintf("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio %d RTP/AVP 8 112 101 114\r\na=rtpmap:112 AMR-WB/16000\r\na=fmtp:112 octet-align=1;mode-set=0,2,4\r\na=rtpmap:101 telephone-event/8000\r\na=rtpmap:114 telephone-event/16000\r\n", port))
	answer := reinvite(2, offer, 200)
	if !strings.Contains(answer, "RTP/AVP 112 114") || !strings.Contains(answer, "mode-set=0,2,4") || !strings.Contains(answer, "telephone-event/16000") {
		t.Fatalf("bad WB answer: %s", answer)
	}
	one, two := send(112), send(112)
	if one.ssrc == narrow.ssrc || two.timestamp-one.timestamp != 320 || len(one.payload) != 42 || one.payload[1]>>3 != 4 {
		t.Fatalf("wrong WB rate, mode, or source: %+v %+v", one, two)
	}
	reinvite(3, bytes.Replace(offer, []byte("8 112"), []byte("112"), 1), 200)
	bad := bytes.Replace(offer, []byte("8 112"), []byte("112"), 1)
	bad = bytes.Replace(bad, []byte("mode-set=0,2,4"), []byte("mode-set=9"), 1)
	reinvite(4, bad, 488)
	if h.runtime.snapshot().Codec != "AMR-WB" {
		t.Fatal("rejected offer broke the current call")
	}
	send(112)
	if err := h.runtime.sendDTMF(context.Background(), "5"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		buf := make([]byte, 64)
		_ = rtp.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := rtp.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		pkt, ok := parseRTPPacket(buf[:n])
		if !ok || pkt.payloadType != 114 || len(pkt.payload) != 4 || binary.BigEndian.Uint16(pkt.payload[2:]) != uint16(320*min(i+1, 5)) {
			t.Fatalf("incorrect 16 kHz event: %+v", pkt)
		}
	}
	reinvite(5, pcmaSDP("127.0.0.1", port, "a=sendrecv\r\n"), 200)
	if last := send(8); last.ssrc == two.ssrc || len(last.payload) != 160 {
		t.Fatalf("failed to return to PCMA: %+v", last)
	}
}
