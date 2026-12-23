package sipbridge

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

func TestG711AndRTPAndDTMF(t *testing.T) {
	samples := []int16{0, 500, -500, 4000, -4000, 16000, -16000}
	for _, s := range samples {
		u := LinearToMuLaw(s)
		du := MuLawToLinear(u)
		diffU := int(s) - int(du)
		if diffU < 0 {
			diffU = -diffU
		}
		if diffU > 700 {
			t.Fatalf("mu-law error too big for %d: got %d", s, du)
		}
		a := LinearToALaw(s)
		da := ALawToLinear(a)
		diffA := int(s) - int(da)
		if diffA < 0 {
			diffA = -diffA
		}
		if diffA > 700 {
			t.Fatalf("a-law error too big for %d: got %d", s, da)
		}
	}

	raw := EncodeRTP(RTPPacket{
		Marker:      true,
		PayloadType: PayloadPCMA,
		Sequence:    42,
		Timestamp:   3200,
		SSRC:        0x12345678,
		Payload:     []byte{1, 2, 3, 4},
	})
	dec, err := DecodeRTP(raw)
	if err != nil || !dec.Marker || dec.PayloadType != PayloadPCMA || dec.Sequence != 42 || dec.Timestamp != 3200 || dec.SSRC != 0x12345678 || len(dec.Payload) != 4 {
		t.Fatalf("RTP roundtrip failed: %+v err=%v", dec, err)
	}

	d, end, dur, ok := DecodeRFC4733([]byte{11, 0x80, 0x03, 0x20})
	if !ok || d != "#" || !end || dur != 800 {
		t.Fatalf("RFC4733 decode failed: %q %v %d %v", d, end, dur, ok)
	}
}

func TestSDPParsingAndBuilding(t *testing.T) {
	offer := BuildSDPOffer("192.168.0.108", 20010, 99)
	info, err := ParseSDP(offer)
	if err != nil {
		t.Fatal(err)
	}
	if info.IP != "192.168.0.108" || info.Port != 20010 || info.Codec != "PCMA" || info.PayloadType != PayloadPCMA || !info.HasDTMF || info.DTMFPT != 101 {
		t.Fatalf("unexpected parsed SDP: %+v", info)
	}
	ans := BuildSDPAnswer("10.0.0.1", 20020, 100, PayloadPCMU, 101, true)
	info2, err := ParseSDP(ans)
	if err != nil || info2.Codec != "PCMU" || info2.Port != 20020 {
		t.Fatalf("unexpected parsed answer SDP: %+v err=%v", info2, err)
	}
}

type fakePCM struct {
	mu      sync.Mutex
	written [][]byte
	readCh  chan []byte
}

func (f *fakePCM) ReadPCM() []byte {
	select {
	case frame := <-f.readCh:
		return frame
	case <-time.After(40 * time.Millisecond):
		return nil
	}
}

func (f *fakePCM) WritePCM(pcm []byte) error {
	f.mu.Lock()
	f.written = append(f.written, append([]byte(nil), pcm...))
	f.mu.Unlock()
	return nil
}

func TestRTPBridgeLoopbackAndDTMF(t *testing.T) {
	pool := NewPortPool(26000, 26020)
	bConn, bPort, err := pool.AllocateUDP()
	if err != nil {
		t.Fatal(err)
	}
	peerConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peerConn.Close()

	pcm := &fakePCM{readCh: make(chan []byte, 4)}
	dtmfCh := make(chan string, 2)
	bridge := NewRTPBridge(bConn, bPort, pool, peerConn.LocalAddr().(*net.UDPAddr), PayloadPCMA, 101, pcm, func(d string) {
		dtmfCh <- d
	})
	bridge.Start()
	defer bridge.Close()

	// Carrier -> Softphone
	frame := make([]byte, PCMBytesPerFrame)
	for i := 0; i < SamplesPerFrame; i++ {
		binary.LittleEndian.PutUint16(frame[i*2:], uint16(int16(1200)))
	}
	pcm.readCh <- frame
	_ = peerConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 512)
	n, _, err := peerConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("softphone did not receive RTP: %v", err)
	}
	pkt, err := DecodeRTP(buf[:n])
	if err != nil || pkt.PayloadType != PayloadPCMA || len(pkt.Payload) != SamplesPerFrame {
		t.Fatalf("unexpected outbound RTP: %+v err=%v", pkt, err)
	}

	// Softphone -> Carrier audio (push 3 frames to prime jitter buffer)
	bridgeAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bPort}
	for i := 0; i < 3; i++ {
		in := EncodeRTP(RTPPacket{
			PayloadType: PayloadPCMA,
			Sequence:    uint16(i),
			Timestamp:   uint32(i * SamplesPerFrame),
			SSRC:        999,
			Payload:     EncodePCMFrame(frame, PayloadPCMA),
		})
		_, _ = peerConn.WriteToUDP(in, bridgeAddr)
	}
	// Send DTMF '5' twice with same timestamp -> expect single callback
	for i := 0; i < 2; i++ {
		dtmfPkt := EncodeRTP(RTPPacket{
			PayloadType: 101,
			Sequence:    uint16(10 + i),
			Timestamp:   4800,
			SSRC:        999,
			Payload:     []byte{5, 0x80, 0x01, 0x40},
		})
		_, _ = peerConn.WriteToUDP(dtmfPkt, bridgeAddr)
	}
	select {
	case d := <-dtmfCh:
		if d != "5" {
			t.Fatalf("expected DTMF '5', got %q", d)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for DTMF callback")
	}
	time.Sleep(120 * time.Millisecond)
	pcm.mu.Lock()
	written := len(pcm.written)
	pcm.mu.Unlock()
	if written == 0 {
		t.Fatal("expected WritePCM frames from jitter buffer")
	}
}

type fakeController struct {
	user string
	pass string
	line string
}

func (f *fakeController) LookupSIPAccount(username string) (string, string, bool) {
	if username == f.user {
		return f.line, f.pass, true
	}
	return "", "", false
}
func (f *fakeController) Dial(_ context.Context, _, _ string) (PCMStream, <-chan CallEvent, error) {
	ch := make(chan CallEvent, 2)
	ch <- CallEvent{State: "active"}
	return &fakePCM{readCh: make(chan []byte)}, ch, nil
}
func (f *fakeController) Answer(_ context.Context, _ string) (PCMStream, error) {
	return &fakePCM{readCh: make(chan []byte)}, nil
}
func (f *fakeController) Reject(string) error                  { return nil }
func (f *fakeController) Hangup(context.Context, string) error { return nil }
func (f *fakeController) SendDTMF(context.Context, string, string) error {
	return nil
}

func TestSIPOptionsAndDigestRegister(t *testing.T) {
	// Pick a free UDP port
	tmpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tmpConn.LocalAddr().(*net.UDPAddr).Port
	_ = tmpConn.Close()

	srv, err := NewServer(Config{
		ListenPort:  port,
		AdvertiseIP: "127.0.0.1",
		RTPStart:    27000,
		RTPEnd:      27010,
	}, &fakeController{user: "sim_test", pass: "s3cr3t", line: "line-1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ua, err := sipgo.NewUA()
	if err != nil {
		t.Fatal(err)
	}
	defer ua.Close()
	cli, err := sipgo.NewClient(ua)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	var target sip.Uri
	_ = sip.ParseUri(fmt.Sprintf("sip:127.0.0.1:%d", port), &target)

	// 1. OPTIONS -> 200 OK
	optReq := sip.NewRequest(sip.OPTIONS, target)
	optReq.SetDestination(fmt.Sprintf("127.0.0.1:%d", port))
	optRes, err := cli.Do(context.Background(), optReq)
	if err != nil || optRes.StatusCode != sip.StatusOK {
		t.Fatalf("OPTIONS failed: res=%v err=%v", optRes, err)
	}

	// 2. Unauthenticated REGISTER -> 401
	regReq := sip.NewRequest(sip.REGISTER, target)
	regReq.SetDestination(fmt.Sprintf("127.0.0.1:%d", port))
	regReq.AppendHeader(sip.NewHeader("From", fmt.Sprintf("<sip:sim_test@127.0.0.1:%d>;tag=t1", port)))
	regReq.AppendHeader(sip.NewHeader("To", fmt.Sprintf("<sip:sim_test@127.0.0.1:%d>", port)))
	regReq.AppendHeader(sip.NewHeader("Contact", "<sip:sim_test@127.0.0.1:5099>"))
	regReq.AppendHeader(sip.NewHeader("Expires", "120"))
	regRes, err := cli.Do(context.Background(), regReq)
	if err != nil || regRes.StatusCode != sip.StatusUnauthorized {
		t.Fatalf("expected 401 challenge, got res=%v err=%v", regRes, err)
	}

	// 3. Authenticated REGISTER -> 200 OK
	challenge := parseDigestParams(regRes.GetHeader("WWW-Authenticate").Value())
	uri := fmt.Sprintf("sip:127.0.0.1:%d", port)
	ha1 := md5Hex("sim_test:" + digestRealm + ":s3cr3t")
	ha2 := md5Hex("REGISTER:" + uri)
	respHash := md5Hex(ha1 + ":" + challenge["nonce"] + ":00000001:abc123:auth:" + ha2)

	regReq2 := sip.NewRequest(sip.REGISTER, target)
	regReq2.SetDestination(fmt.Sprintf("127.0.0.1:%d", port))
	regReq2.AppendHeader(sip.NewHeader("From", fmt.Sprintf("<sip:sim_test@127.0.0.1:%d>;tag=t2", port)))
	regReq2.AppendHeader(sip.NewHeader("To", fmt.Sprintf("<sip:sim_test@127.0.0.1:%d>", port)))
	regReq2.AppendHeader(sip.NewHeader("Contact", "<sip:sim_test@127.0.0.1:5099>"))
	regReq2.AppendHeader(sip.NewHeader("Expires", "120"))
	regReq2.AppendHeader(sip.NewHeader("Authorization",
		fmt.Sprintf(`Digest username="sim_test", realm="%s", nonce="%s", uri="%s", qop=auth, nc=00000001, cnonce="abc123", response="%s"`,
			digestRealm, challenge["nonce"], uri, respHash)))
	regRes2, err := cli.Do(context.Background(), regReq2)
	if err != nil || regRes2.StatusCode != sip.StatusOK {
		t.Fatalf("authenticated REGISTER failed: res=%v err=%v", regRes2, err)
	}

	regs := srv.Registrations()
	if len(regs) != 1 || regs[0].LineID != "line-1" || !strings.Contains(regs[0].Contact, "sim_test") {
		t.Fatalf("expected 1 active registration, got %+v", regs)
	}
}
