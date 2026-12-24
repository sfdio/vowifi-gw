package sipbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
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
	if info.IP != "192.168.0.108" || info.Port != 20010 || info.Codec != "G722" || info.PayloadType != PayloadG722 || !info.HasDTMF || info.DTMFPT != 101 {
		t.Fatalf("unexpected parsed SDP: %+v", info)
	}
	ansG722 := BuildSDPAnswer("10.0.0.1", 20020, 100, PayloadG722, 101, true)
	infoG, err := ParseSDP(ansG722)
	if err != nil || infoG.Codec != "G722" || infoG.PayloadType != PayloadG722 || !strings.Contains(string(ansG722), "G722/8000") {
		t.Fatalf("unexpected G722 answer SDP: %+v err=%v\n%s", infoG, err, string(ansG722))
	}
	ansPCMA := BuildSDPAnswer("10.0.0.1", 20020, 100, PayloadPCMA, 101, true)
	infoA, err := ParseSDP(ansPCMA)
	if err != nil || infoA.Codec != "PCMA" || infoA.Port != 20020 {
		t.Fatalf("unexpected PCMA answer SDP: %+v err=%v", infoA, err)
	}
	ans2 := BuildSDPAnswer("10.0.0.1", 20020, 100, PayloadPCMU, 101, true)
	info2, err := ParseSDP(ans2)
	if err != nil || info2.Codec != "PCMU" || info2.Port != 20020 {
		t.Fatalf("unexpected PCMU answer SDP: %+v err=%v", info2, err)
	}
}

func TestG722CodecWidebandRoundTrip(t *testing.T) {
	enc := NewG722Encoder()
	dec := NewG722Decoder()
	for _, freq := range []float64{1000, 5000} {
		var energyIn, energyOut float64
		pcm := make([]byte, PCMBytesPerFrameWB)
		for f := 0; f < 40; f++ {
			for i := 0; i < SamplesPerFrameWB; i++ {
				s := int16(8000 * math.Sin(2*math.Pi*freq*float64(f*SamplesPerFrameWB+i)/16000))
				binary.LittleEndian.PutUint16(pcm[i*2:], uint16(s))
				if f >= 10 {
					energyIn += float64(s) * float64(s)
				}
			}
			encoded := enc.Encode(pcm)
			if len(encoded) != 160 {
				t.Fatalf("freq=%.0f frame=%d encoded len=%d, want 160", freq, f, len(encoded))
			}
			decoded := dec.Decode(encoded)
			if len(decoded) != PCMBytesPerFrameWB {
				t.Fatalf("freq=%.0f frame=%d decoded len=%d, want %d", freq, f, len(decoded), PCMBytesPerFrameWB)
			}
			if f >= 10 {
				for i := 0; i < SamplesPerFrameWB; i++ {
					s := float64(int16(binary.LittleEndian.Uint16(decoded[i*2:])))
					energyOut += s * s
				}
			}
		}
		if ratio := math.Sqrt(energyOut / energyIn); ratio < 0.7 || ratio > 1.3 {
			t.Fatalf("G.722 %.0f Hz energy ratio = %.2f, want in [0.7, 1.3]", freq, ratio)
		}
	}
}

func TestRTPBridgeG722AndCrossRateResampling(t *testing.T) {
	makeTone := func(samples, sampleRate int) []byte {
		buf := make([]byte, samples*2)
		for i := 0; i < samples; i++ {
			s := int16(6000 * math.Sin(2*math.Pi*1000*float64(i)/float64(sampleRate)))
			binary.LittleEndian.PutUint16(buf[i*2:], uint16(s))
		}
		return buf
	}

	cases := []struct {
		name         string
		codecPT      byte
		inPCM        []byte
		wantWireLen  int
		wantDecBytes int
	}{
		{"G722_16k_direct", PayloadG722, makeTone(SamplesPerFrameWB, 16000), 160, PCMBytesPerFrameWB},
		{"G722_8k_upsample", PayloadG722, makeTone(SamplesPerFrame, 8000), 160, PCMBytesPerFrameWB},
		{"PCMA_16k_downsample", PayloadPCMA, makeTone(SamplesPerFrameWB, 16000), 160, PCMBytesPerFrame},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pool := NewPortPool(26200+i*10, 26209+i*10)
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
			bridge := NewRTPBridge(bConn, bPort, pool, peerConn.LocalAddr().(*net.UDPAddr), tc.codecPT, 101, pcm, nil)
			bridge.Start()
			defer bridge.Close()

			// Send direction: stream PCM -> RTP packet
			pcm.readCh <- tc.inPCM
			_ = peerConn.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 512)
			n, _, err := peerConn.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("softphone did not receive RTP: %v", err)
			}
			pkt, err := DecodeRTP(buf[:n])
			if err != nil || pkt.PayloadType != tc.codecPT || len(pkt.Payload) != tc.wantWireLen {
				t.Fatalf("unexpected RTP packet: pt=%d len=%d err=%v", pkt.PayloadType, len(pkt.Payload), err)
			}

			// Recv direction: send 3 RTP packets back -> verify WritePCM frame size
			bridgeAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bPort}
			for seq := 0; seq < 3; seq++ {
				in := EncodeRTP(RTPPacket{
					PayloadType: tc.codecPT,
					Sequence:    uint16(seq),
					Timestamp:   uint32(seq * SamplesPerFrame),
					SSRC:        1234,
					Payload:     pkt.Payload,
				})
				_, _ = peerConn.WriteToUDP(in, bridgeAddr)
			}
			time.Sleep(100 * time.Millisecond)
			pcm.mu.Lock()
			var gotLen int
			if len(pcm.written) > 0 {
				gotLen = len(pcm.written[len(pcm.written)-1])
			}
			pcm.mu.Unlock()
			if gotLen != tc.wantDecBytes {
				t.Fatalf("decoded WritePCM len=%d, want %d", gotLen, tc.wantDecBytes)
			}
		})
	}
}

type fakePCM struct {
	mu      sync.Mutex
	written [][]byte
	readCh  chan []byte
	onDrain func()
}

func (f *fakePCM) DrainPCM() {
	if f.onDrain != nil {
		f.onDrain()
	}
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
	rx, tx, peer := bridge.Stats()
	if rx == 0 || tx == 0 || peer == "" {
		t.Fatalf("expected non-zero RTP bridge stats, got rx=%d tx=%d peer=%q", rx, tx, peer)
	}
	drx, drxVoice, dtx, dtxVoice, dpeer := bridge.DetailedStats()
	if drx != rx || dtx != tx || dpeer != peer || drxVoice == 0 || dtxVoice == 0 {
		t.Fatalf("unexpected detailed RTP stats: rx=%d(%d) tx=%d(%d) peer=%q", drx, drxVoice, dtx, dtxVoice, dpeer)
	}
	if pcmHasVoice(make([]byte, PCMBytesPerFrame)) {
		t.Fatal("expected silence frame to report pcmHasVoice=false")
	}
}

type fakeController struct {
	user     string
	pass     string
	line     string
	onDial   func(ctx context.Context, lineID, dest string) (PCMStream, <-chan CallEvent, error)
	onAnswer func(string) (PCMStream, error)
	onReject func(string) error
	onHangup func(string) error
}

func (f *fakeController) LookupSIPAccount(username string) (string, string, bool) {
	if username == f.user {
		return f.line, f.pass, true
	}
	return "", "", false
}
func (f *fakeController) Dial(ctx context.Context, lineID, dest string) (PCMStream, <-chan CallEvent, error) {
	if f.onDial != nil {
		return f.onDial(ctx, lineID, dest)
	}
	ch := make(chan CallEvent, 2)
	ch <- CallEvent{State: "active"}
	return &fakePCM{readCh: make(chan []byte)}, ch, nil
}
func (f *fakeController) Answer(_ context.Context, lineID string) (PCMStream, error) {
	if f.onAnswer != nil {
		return f.onAnswer(lineID)
	}
	return &fakePCM{readCh: make(chan []byte)}, nil
}
func (f *fakeController) Reject(lineID string) error {
	if f.onReject != nil {
		return f.onReject(lineID)
	}
	return nil
}
func (f *fakeController) Hangup(_ context.Context, lineID string) error {
	if f.onHangup != nil {
		return f.onHangup(lineID)
	}
	return nil
}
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

func registerRawSoftphone(t *testing.T, conn *net.UDPConn, srvPort int, user, pass, contact string) {
	t.Helper()
	srvAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srvPort}
	localPort := conn.LocalAddr().(*net.UDPAddr).Port
	uri := fmt.Sprintf("sip:127.0.0.1:%d", srvPort)

	sendAndRecv := func(msg string) *sip.Response {
		if _, err := conn.WriteToUDP([]byte(msg), srvAddr); err != nil {
			t.Fatalf("write REGISTER: %v", err)
		}
		buf := make([]byte, 4096)
		deadline := time.Now().Add(2 * time.Second)
		for {
			_ = conn.SetReadDeadline(deadline)
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("read REGISTER response: %v", err)
			}
			parsed, err := sip.ParseMessage(buf[:n])
			if err != nil {
				continue
			}
			if res, ok := parsed.(*sip.Response); ok {
				return res
			}
		}
	}

	reg1 := fmt.Sprintf(
		"REGISTER %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-reg1-%d;rport\r\n"+
			"From: <sip:%s@127.0.0.1:%d>;tag=r1-%d\r\nTo: <sip:%s@127.0.0.1:%d>\r\n"+
			"Call-ID: reg-%s-%d\r\nCSeq: 1 REGISTER\r\nContact: <%s>\r\nExpires: 120\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		uri, localPort, localPort, user, srvPort, localPort, user, srvPort, user, localPort, contact,
	)
	res1 := sendAndRecv(reg1)
	if res1.StatusCode != sip.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res1.StatusCode)
	}
	ch := parseDigestParams(res1.GetHeader("WWW-Authenticate").Value())
	ha1 := md5Hex(user + ":" + digestRealm + ":" + pass)
	ha2 := md5Hex("REGISTER:" + uri)
	respHash := md5Hex(ha1 + ":" + ch["nonce"] + ":00000001:cnonce1:auth:" + ha2)

	reg2 := fmt.Sprintf(
		"REGISTER %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-reg2-%d;rport\r\n"+
			"From: <sip:%s@127.0.0.1:%d>;tag=r2-%d\r\nTo: <sip:%s@127.0.0.1:%d>\r\n"+
			"Call-ID: reg-%s-%d\r\nCSeq: 2 REGISTER\r\nContact: <%s>\r\nExpires: 120\r\n"+
			"Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", qop=auth, nc=00000001, cnonce=\"cnonce1\", response=\"%s\"\r\n"+
			"Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		uri, localPort, localPort, user, srvPort, localPort, user, srvPort, user, localPort, contact,
		user, digestRealm, ch["nonce"], uri, respHash,
	)
	res2 := sendAndRecv(reg2)
	if res2.StatusCode != sip.StatusOK {
		t.Fatalf("expected 200 on auth REGISTER, got %d", res2.StatusCode)
	}
}

func startTestSIPServer(t *testing.T, ctrl LineController, rtpStart, rtpEnd int) *Server {
	t.Helper()
	tmpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tmpConn.LocalAddr().(*net.UDPAddr).Port
	_ = tmpConn.Close()

	srv, err := NewServer(Config{
		ListenPort:  port,
		AdvertiseIP: "127.0.0.1",
		RTPStart:    rtpStart,
		RTPEnd:      rtpEnd,
	}, ctrl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func readSIPRequest(t *testing.T, conn *net.UDPConn, timeout time.Duration) (*sip.Request, *net.UDPAddr) {
	t.Helper()
	buf := make([]byte, 4096)
	deadline := time.Now().Add(timeout)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read SIP request: %v", err)
		}
		parsed, err := sip.ParseMessage(buf[:n])
		if err != nil {
			continue
		}
		if req, ok := parsed.(*sip.Request); ok {
			return req, addr
		}
	}
}

func TestNotifyIncomingCallSurvivesCallerContextCancelAndAnswers(t *testing.T) {
	var (
		mu       sync.Mutex
		rejected int
		answered = make(chan string, 1)
	)
	ctrl := &fakeController{
		user: "sim_in",
		pass: "s3cr3t",
		line: "line-in",
		onAnswer: func(lineID string) (PCMStream, error) {
			answered <- lineID
			return &fakePCM{readCh: make(chan []byte)}, nil
		},
		onReject: func(string) error {
			mu.Lock()
			rejected++
			mu.Unlock()
			return nil
		},
	}
	srv := startTestSIPServer(t, ctrl, 27100, 27110)

	softConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer softConn.Close()
	softPort := softConn.LocalAddr().(*net.UDPAddr).Port
	registerRawSoftphone(t, softConn, srv.ListenPort(), "sim_in", "s3cr3t", fmt.Sprintf("sip:sim_in@198.18.0.1:%d;transport=udp", softPort))

	callerCtx, callerCancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ok, err := srv.NotifyIncomingCall(callerCtx, "line-in", "carrier-call-1@att.net", "+15032107299", done)
	// Immediately cancel the caller's context, mirroring gateway/manager.go's defer cancel().
	callerCancel()
	if err != nil || !ok {
		t.Fatalf("NotifyIncomingCall ok=%v err=%v", ok, err)
	}

	invite, fromAddr := readSIPRequest(t, softConn, 2*time.Second)
	if invite.Method != sip.INVITE {
		t.Fatalf("expected INVITE, got %s", invite.Method)
	}
	if strings.Contains(invite.Via().Value(), "0.0.0.0") {
		t.Fatalf("INVITE Via used unspecified IP: %s", invite.Via().Value())
	}
	if invite.CSeq() == nil || invite.CSeq().SeqNo != 1 || invite.CSeq().MethodName != sip.INVITE {
		t.Fatalf("unexpected INVITE CSeq: %v", invite.CSeq())
	}

	// Send 180 Ringing and wait past any premature cancel window.
	r180 := sip.NewResponseFromRequest(invite, sip.StatusRinging, "Ringing", nil)
	r180.To().Params.Add("tag", "soft-tag-1")
	_, _ = softConn.WriteToUDP([]byte(r180.String()), fromAddr)

	time.Sleep(150 * time.Millisecond)
	mu.Lock()
	rejCount := rejected
	mu.Unlock()
	if rejCount != 0 {
		t.Fatalf("expected 0 Reject calls while ringing after callerCtx cancel, got %d", rejCount)
	}

	// Answer with 200 OK carrying SDP (using fake-IP to verify initial peer substitution).
	sdp := BuildSDPAnswer("198.18.0.1", 28100, 77, PayloadPCMA, 101, true)
	r200 := sip.NewResponseFromRequest(invite, sip.StatusOK, "OK", sdp)
	r200.To().Params.Add("tag", "soft-tag-1")
	r200.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:sim_in@198.18.0.1:%d>", softPort)))
	r200.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	_, _ = softConn.WriteToUDP([]byte(r200.String()), fromAddr)

	ack, _ := readSIPRequest(t, softConn, 2*time.Second)
	if ack.Method != sip.ACK || ack.CSeq() == nil || ack.CSeq().SeqNo != 1 || ack.CSeq().MethodName != sip.ACK {
		t.Fatalf("expected ACK CSeq 1, got %s %v", ack.Method, ack.CSeq())
	}

	select {
	case lineID := <-answered:
		if lineID != "line-in" {
			t.Fatalf("Answer lineID=%q, want line-in", lineID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for controller.Answer")
	}

	// Verify fake-IP in SDP was substituted with NAT source IP.
	peer := resolveInitialRTPPeer("198.18.0.1", 28100, "100.121.132.0:47831")
	if !peer.IP.Equal(net.ParseIP("100.121.132.0")) || peer.Port != 28100 {
		t.Fatalf("resolveInitialRTPPeer = %v, want 100.121.132.0:28100", peer)
	}

	// Carrier hangs up -> softphone must receive valid BYE with CSeq 2 BYE and matching Call-ID/From/To.
	close(done)
	bye, _ := readSIPRequest(t, softConn, 2*time.Second)
	if bye.Method != sip.BYE || bye.CSeq() == nil || bye.CSeq().SeqNo != 2 || bye.CSeq().MethodName != sip.BYE {
		t.Fatalf("expected BYE CSeq 2, got %s %v", bye.Method, bye.CSeq())
	}
	if bye.CallID() == nil || bye.CallID().Value() != "carrier-call-1@att.net" {
		t.Fatalf("unexpected BYE Call-ID: %v", bye.CallID())
	}
	if bye.From() == nil || bye.To() == nil || !strings.Contains(bye.To().Value(), "tag=soft-tag-1") {
		t.Fatalf("unexpected BYE From/To: from=%v to=%v", bye.From(), bye.To())
	}
}

func TestNotifyIncomingCallCarrierCancelSendsValidSIPCancel(t *testing.T) {
	var (
		mu       sync.Mutex
		rejected int
	)
	ctrl := &fakeController{
		user: "sim_cancel",
		pass: "s3cr3t",
		line: "line-cancel",
		onReject: func(string) error {
			mu.Lock()
			rejected++
			mu.Unlock()
			return nil
		},
	}
	srv := startTestSIPServer(t, ctrl, 27200, 27200) // single RTP port to verify leak-free release

	softConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer softConn.Close()
	softPort := softConn.LocalAddr().(*net.UDPAddr).Port
	registerRawSoftphone(t, softConn, srv.ListenPort(), "sim_cancel", "s3cr3t", fmt.Sprintf("sip:sim_cancel@127.0.0.1:%d;transport=udp", softPort))

	done := make(chan struct{})
	if _, err := srv.NotifyIncomingCall(context.Background(), "line-cancel", "carrier-cancel@att.net", "+15032107299", done); err != nil {
		t.Fatalf("NotifyIncomingCall: %v", err)
	}
	invite, fromAddr := readSIPRequest(t, softConn, 2*time.Second)
	inviteBranch, _ := invite.Via().Params.Get("branch")
	r180 := sip.NewResponseFromRequest(invite, sip.StatusRinging, "Ringing", nil)
	_, _ = softConn.WriteToUDP([]byte(r180.String()), fromAddr)

	time.Sleep(50 * time.Millisecond)
	close(done)

	cancelReq, cancelFrom := readSIPRequest(t, softConn, 2*time.Second)
	if cancelReq.Method != sip.CANCEL {
		t.Fatalf("expected CANCEL, got %s", cancelReq.Method)
	}
	cancelBranch, _ := cancelReq.Via().Params.Get("branch")
	if cancelBranch == "" || cancelBranch != inviteBranch {
		t.Fatalf("CANCEL Via branch=%q, want INVITE branch %q", cancelBranch, inviteBranch)
	}
	if cancelReq.CSeq() == nil || cancelReq.CSeq().SeqNo != 1 || cancelReq.CSeq().MethodName != sip.CANCEL {
		t.Fatalf("unexpected CANCEL CSeq: %v", cancelReq.CSeq())
	}
	r200c := sip.NewResponseFromRequest(cancelReq, sip.StatusOK, "OK", nil)
	_, _ = softConn.WriteToUDP([]byte(r200c.String()), cancelFrom)
	r487 := sip.NewResponseFromRequest(invite, 487, "Request Terminated", nil)
	_, _ = softConn.WriteToUDP([]byte(r487.String()), fromAddr)

	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	rejCount := rejected
	mu.Unlock()
	if rejCount != 0 {
		t.Fatalf("carrier-initiated cancel must not call Reject, got %d", rejCount)
	}
	// Confirm the single RTP port (27200) was released back to the pool.
	c, p, err := srv.pool.AllocateUDP()
	if err != nil {
		t.Fatalf("RTP port leaked after carrier cancel: %v", err)
	}
	_ = c.Close()
	srv.pool.Release(p)
}

func TestNotifyIncomingCallPrefersNewestRegistration(t *testing.T) {
	srv := startTestSIPServer(t, &fakeController{user: "sim_multi", pass: "s3cr3t", line: "line-multi"}, 27300, 27310)

	oldConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer oldConn.Close()
	newConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer newConn.Close()

	registerRawSoftphone(t, oldConn, srv.ListenPort(), "sim_multi", "s3cr3t", fmt.Sprintf("sip:sim_multi@127.0.0.1:%d;transport=udp", oldConn.LocalAddr().(*net.UDPAddr).Port))
	time.Sleep(20 * time.Millisecond)
	registerRawSoftphone(t, newConn, srv.ListenPort(), "sim_multi", "s3cr3t", fmt.Sprintf("sip:sim_multi@127.0.0.1:%d;transport=udp", newConn.LocalAddr().(*net.UDPAddr).Port))

	done := make(chan struct{})
	defer close(done)
	if _, err := srv.NotifyIncomingCall(context.Background(), "line-multi", "multi-call@att.net", "+15032107299", done); err != nil {
		t.Fatalf("NotifyIncomingCall: %v", err)
	}
	inv, _ := readSIPRequest(t, newConn, 2*time.Second)
	if inv.Method != sip.INVITE {
		t.Fatalf("expected INVITE on newest registration, got %s", inv.Method)
	}
}

func TestRegisterCapsExpiresForNAT(t *testing.T) {
	srv := startTestSIPServer(t, &fakeController{user: "sim_exp", pass: "s3cr3t", line: "line-exp"}, 27400, 27410)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	srvPort := srv.ListenPort()
	localPort := conn.LocalAddr().(*net.UDPAddr).Port
	srvAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srvPort}
	uri := fmt.Sprintf("sip:127.0.0.1:%d", srvPort)

	sendAndRecv := func(msg string) *sip.Response {
		if _, err := conn.WriteToUDP([]byte(msg), srvAddr); err != nil {
			t.Fatalf("write REGISTER: %v", err)
		}
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read REGISTER response: %v", err)
		}
		parsed, err := sip.ParseMessage(buf[:n])
		if err != nil {
			t.Fatalf("parse REGISTER response: %v", err)
		}
		return parsed.(*sip.Response)
	}

	reg1 := fmt.Sprintf(
		"REGISTER %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-exp1;rport\r\n"+
			"From: <sip:sim_exp@127.0.0.1:%d>;tag=e1\r\nTo: <sip:sim_exp@127.0.0.1:%d>\r\n"+
			"Call-ID: reg-exp-1\r\nCSeq: 1 REGISTER\r\nContact: <sip:sim_exp@127.0.0.1:%d>\r\n"+
			"Expires: 3600\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		uri, localPort, srvPort, srvPort, localPort,
	)
	res1 := sendAndRecv(reg1)
	ch := parseDigestParams(res1.GetHeader("WWW-Authenticate").Value())
	ha1 := md5Hex("sim_exp:" + digestRealm + ":s3cr3t")
	ha2 := md5Hex("REGISTER:" + uri)
	respHash := md5Hex(ha1 + ":" + ch["nonce"] + ":00000001:cnonce1:auth:" + ha2)

	reg2 := fmt.Sprintf(
		"REGISTER %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-exp2;rport\r\n"+
			"From: <sip:sim_exp@127.0.0.1:%d>;tag=e2\r\nTo: <sip:sim_exp@127.0.0.1:%d>\r\n"+
			"Call-ID: reg-exp-1\r\nCSeq: 2 REGISTER\r\nContact: <sip:sim_exp@127.0.0.1:%d>\r\n"+
			"Expires: 3600\r\nAuthorization: Digest username=\"sim_exp\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", qop=auth, nc=00000001, cnonce=\"cnonce1\", response=\"%s\"\r\n"+
			"Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		uri, localPort, srvPort, srvPort, localPort, digestRealm, ch["nonce"], uri, respHash,
	)
	res2 := sendAndRecv(reg2)
	if res2.StatusCode != sip.StatusOK {
		t.Fatalf("expected 200 OK, got %d", res2.StatusCode)
	}
	if exp := res2.GetHeader("Expires"); exp == nil || exp.Value() != "120" {
		t.Fatalf("expected Expires capped at 120, got %v", exp)
	}
	if c := res2.GetHeader("Contact"); c == nil || !strings.Contains(c.Value(), ";expires=120") {
		t.Fatalf("expected Contact expires=120, got %v", c)
	}
}

func TestAdvertiseIPRouteAware(t *testing.T) {
	// External (non-local) AdvertiseIP must be preserved verbatim (Docker bridge / WAN port-forward).
	ext := &Server{cfg: Config{AdvertiseIP: "203.0.113.10"}}
	if got := ext.advertiseIP("127.0.0.1:5060"); got != "203.0.113.10" {
		t.Fatalf("external AdvertiseIP overwritten: got %q, want 203.0.113.10", got)
	}

	// Local host IP on multi-homed host must adapt to the routed local source IP for each peer.
	localIP := "127.0.0.1"
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
				localIP = ipNet.IP.String()
				break
			}
		}
	}
	multi := &Server{cfg: Config{AdvertiseIP: localIP}}
	if got := multi.advertiseIP("127.0.0.1:5060"); got != "127.0.0.1" {
		t.Fatalf("multi-homed local AdvertiseIP(%q) for loopback = %q, want 127.0.0.1", localIP, got)
	}
	if got := multi.advertiseIP(""); got != localIP {
		t.Fatalf("advertiseIP(\"\") = %q, want %q", got, localIP)
	}

	// Empty AdvertiseIP uses routed local IP.
	empty := &Server{cfg: Config{AdvertiseIP: ""}}
	if got := empty.advertiseIP("127.0.0.1:5060"); got != "127.0.0.1" {
		t.Fatalf("empty AdvertiseIP for loopback = %q, want 127.0.0.1", got)
	}
}

func readSIPMessage(t *testing.T, conn *net.UDPConn, timeout time.Duration) (sip.Message, *net.UDPAddr) {
	t.Helper()
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	n, addr, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read SIP message: %v", err)
	}
	parsed, err := sip.ParseMessage(buf[:n])
	if err != nil {
		t.Fatalf("parse SIP message: %v\n%s", err, string(buf[:n]))
	}
	return parsed, addr
}

func readSIPResponse(t *testing.T, conn *net.UDPConn, timeout time.Duration, minStatus int) (*sip.Response, *net.UDPAddr) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out waiting for SIP response >= %d", minStatus)
		}
		msg, addr := readSIPMessage(t, conn, rem)
		res, ok := msg.(*sip.Response)
		if !ok {
			continue
		}
		if res.StatusCode >= minStatus {
			return res, addr
		}
	}
}

func sendAuthInvite(t *testing.T, conn *net.UDPConn, srvPort int, user, pass, dest, callID, fromTag string, sdp []byte) (branch string, srvAddr *net.UDPAddr) {
	t.Helper()
	srvAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srvPort}
	localPort := conn.LocalAddr().(*net.UDPAddr).Port
	reqURI := fmt.Sprintf("sip:%s@127.0.0.1:%d", dest, srvPort)

	inv1 := fmt.Sprintf(
		"INVITE %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-inv1-%s;rport\r\n"+
			"From: <sip:%s@127.0.0.1:%d>;tag=%s\r\nTo: <%s>\r\n"+
			"Call-ID: %s\r\nCSeq: 1 INVITE\r\nContact: <sip:%s@198.18.0.1:%d;transport=udp>\r\n"+
			"Max-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		reqURI, localPort, fromTag, user, srvPort, fromTag, reqURI, callID, user, localPort, len(sdp), string(sdp),
	)
	if _, err := conn.WriteToUDP([]byte(inv1), srvAddr); err != nil {
		t.Fatalf("write unauth INVITE: %v", err)
	}
	res401, _ := readSIPResponse(t, conn, 2*time.Second, 200)
	if res401.StatusCode != sip.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth INVITE, got %d %s", res401.StatusCode, res401.Reason)
	}
	ack401 := fmt.Sprintf(
		"ACK %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-inv1-%s;rport\r\n"+
			"From: <sip:%s@127.0.0.1:%d>;tag=%s\r\nTo: %s\r\n"+
			"Call-ID: %s\r\nCSeq: 1 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		reqURI, localPort, fromTag, user, srvPort, fromTag, res401.To().Value(), callID,
	)
	_, _ = conn.WriteToUDP([]byte(ack401), srvAddr)

	ch := parseDigestParams(res401.GetHeader("WWW-Authenticate").Value())
	ha1 := md5Hex(user + ":" + digestRealm + ":" + pass)
	ha2 := md5Hex("INVITE:" + reqURI)
	respHash := md5Hex(ha1 + ":" + ch["nonce"] + ":00000001:cnonce2:auth:" + ha2)

	branch = "z9hG4bK-inv2-" + fromTag
	inv2 := fmt.Sprintf(
		"INVITE %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport\r\n"+
			"From: <sip:%s@127.0.0.1:%d>;tag=%s\r\nTo: <%s>\r\n"+
			"Call-ID: %s\r\nCSeq: 2 INVITE\r\nContact: <sip:%s@198.18.0.1:%d;transport=udp>\r\n"+
			"Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", qop=auth, nc=00000001, cnonce=\"cnonce2\", response=\"%s\"\r\n"+
			"Max-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		reqURI, localPort, branch, user, srvPort, fromTag, reqURI, callID, user, localPort,
		user, digestRealm, ch["nonce"], reqURI, respHash, len(sdp), string(sdp),
	)
	if _, err := conn.WriteToUDP([]byte(inv2), srvAddr); err != nil {
		t.Fatalf("write auth INVITE: %v", err)
	}
	return branch, srvAddr
}

func TestHandleInviteEarly180NoSDP_200RetransmitUntilACK_AndSoftphoneBYENo481(t *testing.T) {
	evCh := make(chan CallEvent, 4)
	hangupCalled := make(chan string, 1)
	ctrl := &fakeController{
		user: "sim_out",
		pass: "s3cr3t",
		line: "line-out",
		onDial: func(_ context.Context, lineID, dest string) (PCMStream, <-chan CallEvent, error) {
			if lineID != "line-out" || dest != "+18002428478" {
				t.Errorf("unexpected dial target: line=%q dest=%q", lineID, dest)
			}
			return &fakePCM{readCh: make(chan []byte)}, evCh, nil
		},
		onHangup: func(lineID string) error {
			// Simulate synchronous carrier ended event arriving immediately during Hangup.
			evCh <- CallEvent{State: "ended"}
			hangupCalled <- lineID
			return nil
		},
	}
	srv := startTestSIPServer(t, ctrl, 27500, 27510)

	softConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer softConn.Close()
	localPort := softConn.LocalAddr().(*net.UDPAddr).Port

	sdp := BuildSDPOffer("198.18.0.1", 29000, 11)
	callID := "out-call-1"
	fromTag := "out1"
	_, srvAddr := sendAuthInvite(t, softConn, srv.ListenPort(), "sim_out", "s3cr3t", "+18002428478", callID, fromTag, sdp)

	r100, _ := readSIPResponse(t, softConn, 2*time.Second, 100)
	if r100.StatusCode != sip.StatusTrying {
		t.Fatalf("expected 100 Trying, got %d %s", r100.StatusCode, r100.Reason)
	}

	// Early event without early media must produce 180 Ringing with NO SDP (never 183).
	evCh <- CallEvent{State: "early", EarlyMedia: false}
	r180, _ := readSIPResponse(t, softConn, 2*time.Second, 180)
	if r180.StatusCode != sip.StatusRinging {
		t.Fatalf("expected 180 Ringing for EarlyMedia=false, got %d %s", r180.StatusCode, r180.Reason)
	}
	if len(r180.Body()) != 0 {
		t.Fatalf("expected empty body on 180 Ringing, got %d bytes", len(r180.Body()))
	}

	// Active event sends 200 OK with SDP and Contact ;transport=udp.
	evCh <- CallEvent{State: "active"}
	r200, _ := readSIPResponse(t, softConn, 2*time.Second, 200)
	if r200.StatusCode != sip.StatusOK || len(r200.Body()) == 0 {
		t.Fatalf("expected 200 OK with SDP, got %d len=%d", r200.StatusCode, len(r200.Body()))
	}
	contact := r200.GetHeader("Contact")
	if contact == nil || !strings.Contains(contact.Value(), ";transport=udp") {
		t.Fatalf("expected 200 OK Contact with ;transport=udp, got %v", contact)
	}
	toHdr := r200.To().Value()
	if !strings.Contains(toHdr, "tag=") {
		t.Fatalf("expected To tag on 200 OK, got %q", toHdr)
	}

	// Before ACK is sent, UDP server must retransmit 200 OK after ~500ms.
	r200Retry, _ := readSIPResponse(t, softConn, 1500*time.Millisecond, 200)
	if r200Retry.StatusCode != sip.StatusOK {
		t.Fatalf("expected retransmitted 200 OK, got %d", r200Retry.StatusCode)
	}

	// Send ACK for 200 OK.
	reqURI := fmt.Sprintf("sip:+18002428478@127.0.0.1:%d", srv.ListenPort())
	ack200 := fmt.Sprintf(
		"ACK %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-ack200-out1;rport\r\n"+
			"From: <sip:sim_out@127.0.0.1:%d>;tag=%s\r\nTo: %s\r\n"+
			"Call-ID: %s\r\nCSeq: 2 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		reqURI, localPort, srv.ListenPort(), fromTag, toHdr, callID,
	)
	_, _ = softConn.WriteToUDP([]byte(ack200), srvAddr)
	time.Sleep(50 * time.Millisecond)

	// Softphone sends BYE -> server replies 200 OK and must NOT send a duplicate BYE back.
	byeMsg := fmt.Sprintf(
		"BYE %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-bye-out1;rport\r\n"+
			"From: <sip:sim_out@127.0.0.1:%d>;tag=%s\r\nTo: %s\r\n"+
			"Call-ID: %s\r\nCSeq: 3 BYE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		reqURI, localPort, srv.ListenPort(), fromTag, toHdr, callID,
	)
	_, _ = softConn.WriteToUDP([]byte(byeMsg), srvAddr)

	select {
	case id := <-hangupCalled:
		if id != "line-out" {
			t.Fatalf("Hangup lineID=%q, want line-out", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Hangup on outbound BYE")
	}

	gotBye200 := false
	deadline := time.Now().Add(250 * time.Millisecond)
	buf := make([]byte, 4096)
	for time.Now().Before(deadline) {
		_ = softConn.SetReadDeadline(deadline)
		n, _, err := softConn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		parsed, err := sip.ParseMessage(buf[:n])
		if err != nil {
			continue
		}
		if req, ok := parsed.(*sip.Request); ok && req.Method == sip.BYE {
			t.Fatalf("unexpected duplicate BYE sent back to softphone after softphone BYE: %s", req.StartLine())
		}
		if res, ok := parsed.(*sip.Response); ok && res.StatusCode == sip.StatusOK && res.CSeq() != nil && res.CSeq().MethodName == sip.BYE {
			gotBye200 = true
		}
	}
	if !gotBye200 {
		t.Fatal("expected 200 OK response to softphone BYE")
	}
}

func TestHandleInviteCancelWhileRingingSends487AndHangup(t *testing.T) {
	evCh := make(chan CallEvent, 4)
	hangupCalled := make(chan string, 1)
	ctrl := &fakeController{
		user: "sim_cnl",
		pass: "s3cr3t",
		line: "line-cnl",
		onDial: func(_ context.Context, _, _ string) (PCMStream, <-chan CallEvent, error) {
			return &fakePCM{readCh: make(chan []byte)}, evCh, nil
		},
		onHangup: func(lineID string) error {
			hangupCalled <- lineID
			return nil
		},
	}
	srv := startTestSIPServer(t, ctrl, 27600, 27610)

	softConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer softConn.Close()
	localPort := softConn.LocalAddr().(*net.UDPAddr).Port

	sdp := BuildSDPOffer("127.0.0.1", 29100, 12)
	callID := "out-cancel-1"
	fromTag := "cnl1"
	invBranch, srvAddr := sendAuthInvite(t, softConn, srv.ListenPort(), "sim_cnl", "s3cr3t", "+18002428478", callID, fromTag, sdp)

	_, _ = readSIPResponse(t, softConn, 2*time.Second, 100)
	evCh <- CallEvent{State: "early", EarlyMedia: false}
	r180, _ := readSIPResponse(t, softConn, 2*time.Second, 180)
	if r180.StatusCode != sip.StatusRinging {
		t.Fatalf("expected 180 Ringing, got %d", r180.StatusCode)
	}

	reqURI := fmt.Sprintf("sip:+18002428478@127.0.0.1:%d", srv.ListenPort())
	cancelMsg := fmt.Sprintf(
		"CANCEL %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport\r\n"+
			"From: <sip:sim_cnl@127.0.0.1:%d>;tag=%s\r\nTo: <%s>\r\n"+
			"Call-ID: %s\r\nCSeq: 2 CANCEL\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		reqURI, localPort, invBranch, srv.ListenPort(), fromTag, reqURI, callID,
	)
	if _, err := softConn.WriteToUDP([]byte(cancelMsg), srvAddr); err != nil {
		t.Fatalf("write CANCEL: %v", err)
	}

	var gotCancel200, gotInvite487 bool
	deadline := time.Now().Add(2 * time.Second)
	for !(gotCancel200 && gotInvite487) && time.Now().Before(deadline) {
		msg, _ := readSIPMessage(t, softConn, time.Until(deadline))
		res, ok := msg.(*sip.Response)
		if !ok || res.CSeq() == nil {
			continue
		}
		if res.CSeq().MethodName == sip.CANCEL && res.StatusCode == sip.StatusOK {
			gotCancel200 = true
		}
		if res.CSeq().MethodName == sip.INVITE && res.StatusCode == sip.StatusRequestTerminated {
			gotInvite487 = true
		}
	}
	if !gotCancel200 || !gotInvite487 {
		t.Fatalf("expected CANCEL 200 and INVITE 487, got cancel200=%v invite487=%v", gotCancel200, gotInvite487)
	}

	select {
	case id := <-hangupCalled:
		if id != "line-cnl" {
			t.Fatalf("Hangup lineID=%q, want line-cnl", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Hangup on outbound CANCEL")
	}
}

func TestNotifyIncomingCallSoftphoneBYEDoesNotSendDuplicateBYE(t *testing.T) {
	done := make(chan struct{})
	var closeOnce sync.Once
	hangupCalled := make(chan string, 1)
	ctrl := &fakeController{
		user: "sim_in_bye",
		pass: "s3cr3t",
		line: "line-in-bye",
		onAnswer: func(string) (PCMStream, error) {
			return &fakePCM{readCh: make(chan []byte)}, nil
		},
		onHangup: func(lineID string) error {
			// Simulate synchronous carrier teardown closing done during Hangup.
			closeOnce.Do(func() { close(done) })
			hangupCalled <- lineID
			return nil
		},
	}
	srv := startTestSIPServer(t, ctrl, 27700, 27710)

	softConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer softConn.Close()
	softPort := softConn.LocalAddr().(*net.UDPAddr).Port
	registerRawSoftphone(t, softConn, srv.ListenPort(), "sim_in_bye", "s3cr3t", fmt.Sprintf("sip:sim_in_bye@198.18.0.1:%d;transport=udp", softPort))

	callID := "carrier-in-bye@att.net"
	if _, err := srv.NotifyIncomingCall(context.Background(), "line-in-bye", callID, "+15032107299", done); err != nil {
		t.Fatalf("NotifyIncomingCall: %v", err)
	}
	invite, fromAddr := readSIPRequest(t, softConn, 2*time.Second)

	sdp := BuildSDPAnswer("198.18.0.1", 28200, 88, PayloadPCMA, 101, true)
	r200 := sip.NewResponseFromRequest(invite, sip.StatusOK, "OK", sdp)
	r200.To().Params.Add("tag", "soft-bye-1")
	r200.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:sim_in_bye@198.18.0.1:%d>", softPort)))
	r200.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	_, _ = softConn.WriteToUDP([]byte(r200.String()), fromAddr)

	ack, _ := readSIPRequest(t, softConn, 2*time.Second)
	if ack.Method != sip.ACK {
		t.Fatalf("expected ACK, got %s", ack.Method)
	}

	// Softphone hangs up -> server replies 200 OK and must NOT send BYE back.
	reqURI := fmt.Sprintf("sip:sim_in_bye@127.0.0.1:%d;transport=udp", srv.ListenPort())
	byeMsg := fmt.Sprintf(
		"BYE %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-in-bye1;rport\r\n"+
			"From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: 2 BYE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		reqURI, softPort, r200.To().Value(), r200.From().Value(), callID,
	)
	_, _ = softConn.WriteToUDP([]byte(byeMsg), fromAddr)

	select {
	case id := <-hangupCalled:
		if id != "line-in-bye" {
			t.Fatalf("Hangup lineID=%q, want line-in-bye", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Hangup on incoming BYE")
	}

	gotBye200 := false
	deadline := time.Now().Add(250 * time.Millisecond)
	buf := make([]byte, 4096)
	for time.Now().Before(deadline) {
		_ = softConn.SetReadDeadline(deadline)
		n, _, err := softConn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		parsed, err := sip.ParseMessage(buf[:n])
		if err != nil {
			continue
		}
		if req, ok := parsed.(*sip.Request); ok && req.Method == sip.BYE {
			t.Fatalf("unexpected duplicate BYE sent back to softphone after incoming BYE: %s", req.StartLine())
		}
		if res, ok := parsed.(*sip.Response); ok && res.StatusCode == sip.StatusOK && res.CSeq() != nil && res.CSeq().MethodName == sip.BYE {
			gotBye200 = true
		}
	}
	if !gotBye200 {
		t.Fatal("expected 200 OK response to incoming softphone BYE")
	}
}

func TestRTPBridgeStartupDrainMarkerAndPeerSwitchReset(t *testing.T) {
	pool := NewPortPool(26400, 26410)
	bConn, bPort, err := pool.AllocateUDP()
	if err != nil {
		t.Fatal(err)
	}
	peer1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer1.Close()
	peer2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer2.Close()

	var drainedMu sync.Mutex
	drained := 0
	pcm := &fakePCM{
		readCh: make(chan []byte, 4),
		onDrain: func() {
			drainedMu.Lock()
			drained++
			drainedMu.Unlock()
		},
	}
	bridge := NewRTPBridge(bConn, bPort, pool, peer1.LocalAddr().(*net.UDPAddr), PayloadG722, 101, pcm, nil)
	bridge.Start()
	defer bridge.Close()

	drainedMu.Lock()
	gotDrained := drained
	drainedMu.Unlock()
	if gotDrained != 1 {
		t.Fatalf("expected DrainPCM called once on Start, got %d", gotDrained)
	}

	frame := make([]byte, PCMBytesPerFrameWB)
	for i := 0; i < SamplesPerFrameWB; i++ {
		s := int16(5000 * math.Sin(2*math.Pi*1000*float64(i)/16000))
		binary.LittleEndian.PutUint16(frame[i*2:], uint16(s))
	}

	// Send 2 frames to peer1: packet 1 must have Marker=true, packet 2 Marker=false, spaced >= 12ms.
	pcm.readCh <- frame
	pcm.readCh <- frame

	buf := make([]byte, 512)
	_ = peer1.SetReadDeadline(time.Now().Add(time.Second))
	n1, _, err := peer1.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peer1 packet 1 read: %v", err)
	}
	t1 := time.Now()
	p1, err := DecodeRTP(buf[:n1])
	if err != nil || !p1.Marker || p1.PayloadType != PayloadG722 || len(p1.Payload) != 160 {
		t.Fatalf("unexpected peer1 packet 1: marker=%v pt=%d len=%d err=%v", p1.Marker, p1.PayloadType, len(p1.Payload), err)
	}

	_ = peer1.SetReadDeadline(time.Now().Add(time.Second))
	n2, _, err := peer1.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peer1 packet 2 read: %v", err)
	}
	gap := time.Since(t1)
	p2, err := DecodeRTP(buf[:n2])
	if err != nil || p2.Marker || p2.PayloadType != PayloadG722 || len(p2.Payload) != 160 {
		t.Fatalf("unexpected peer1 packet 2: marker=%v pt=%d len=%d err=%v", p2.Marker, p2.PayloadType, len(p2.Payload), err)
	}
	if gap < 12*time.Millisecond {
		t.Fatalf("expected burst pacing >= 12ms between frames, got %v", gap)
	}

	// Simulate symmetric-RTP NAT port switch to peer2; next packet must go to peer2 with Marker=true.
	bridgeAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bPort}
	probe := EncodeRTP(RTPPacket{
		PayloadType: PayloadG722,
		Sequence:    1,
		Timestamp:   SamplesPerFrame,
		SSRC:        777,
		Payload:     p1.Payload,
	})
	_, _ = peer2.WriteToUDP(probe, bridgeAddr)
	time.Sleep(30 * time.Millisecond)

	pcm.readCh <- frame
	_ = peer2.SetReadDeadline(time.Now().Add(time.Second))
	n3, _, err := peer2.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("peer2 packet read after peer switch: %v", err)
	}
	p3, err := DecodeRTP(buf[:n3])
	if err != nil || !p3.Marker || p3.PayloadType != PayloadG722 || len(p3.Payload) != 160 {
		t.Fatalf("unexpected peer2 packet: marker=%v pt=%d len=%d err=%v", p3.Marker, p3.PayloadType, len(p3.Payload), err)
	}
}

func TestRTPBridgeDownlinkComfortWarmupAndSmoothPlayout(t *testing.T) {
	pool := NewPortPool(26420, 26430)
	bConn, bPort, err := pool.AllocateUDP()
	if err != nil {
		t.Fatal(err)
	}
	peerConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peerConn.Close()

	pcm := &fakePCM{readCh: make(chan []byte, 16)}
	bridge := NewRTPBridge(bConn, bPort, pool, peerConn.LocalAddr().(*net.UDPAddr), PayloadG722, 101, pcm, nil)
	txCh := make(chan struct {
		pkt    RTPPacket
		sentAt time.Time
	}, 64)
	bridge.SetTxObserver(func(pkt RTPPacket, sentAt time.Time) {
		txCh <- struct {
			pkt    RTPPacket
			sentAt time.Time
		}{pkt: pkt, sentAt: sentAt}
	})
	bridge.Start()
	defer bridge.Close()

	// 1. Simulate softphone sending 1 uplink RTP packet after 183 (reveals NAT endpoint).
	bridgeAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bPort}
	probe := EncodeRTP(RTPPacket{
		PayloadType: PayloadG722,
		Sequence:    10,
		Timestamp:   1600,
		SSRC:        0x44556677,
		Payload:     make([]byte, 160),
	})
	if _, err := peerConn.WriteToUDP(probe, bridgeAddr); err != nil {
		t.Fatal(err)
	}

	// 2. Read 3 consecutive comfort-silence warmup packets while no carrier PCM arrives,
	// checking aggregate pacing window (deterministic single-tick spacing is tested separately).
	buf := make([]byte, 512)
	var prevSeq uint16
	var prevTS uint32
	var firstComfortAt, lastComfortAt time.Time
	readTx := func() (RTPPacket, time.Time) {
		select {
		case ev := <-txCh:
			return ev.pkt, ev.sentAt
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for txObserver packet")
			return RTPPacket{}, time.Time{}
		}
	}
	for i := 0; i < 3; i++ {
		_ = peerConn.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := peerConn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read comfort packet %d: %v", i, err)
		}
		pkt, err := DecodeRTP(buf[:n])
		if err != nil {
			t.Fatalf("decode comfort packet %d: %v", i, err)
		}
		_, sentAt := readTx()
		if i == 0 {
			if !pkt.Marker {
				t.Fatalf("expected Marker=true on first comfort packet")
			}
			firstComfortAt = sentAt
		} else {
			if pkt.Marker {
				t.Fatalf("expected Marker=false on comfort packet %d", i)
			}
			if pkt.Sequence != prevSeq+1 {
				t.Fatalf("comfort seq gap: got %d, want %d", pkt.Sequence, prevSeq+1)
			}
			if pkt.Timestamp != prevTS+SamplesPerFrame {
				t.Fatalf("comfort ts gap: got %d, want %d", pkt.Timestamp, prevTS+SamplesPerFrame)
			}
			lastComfortAt = sentAt
		}
		prevSeq, prevTS = pkt.Sequence, pkt.Timestamp
	}
	if span := lastComfortAt.Sub(firstComfortAt); span < 25*time.Millisecond {
		t.Fatalf("comfort 3-packet window too short: %v", span)
	}
	var st BridgeStats
	for wait := 0; wait < 100; wait++ {
		st = bridge.ExtendedStats()
		if st.TxComfort >= 3 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if st.TxComfort < 3 || st.TxVoice != 0 {
		t.Fatalf("unexpected stats after comfort warmup: comfort=%d voice=%d", st.TxComfort, st.TxVoice)
	}

	// 3. Burst-push 5 voice 8 kHz PCM frames simultaneously and verify smooth monotonic playout.
	voice8k := make([]byte, PCMBytesPerFrame)
	for i := 0; i < SamplesPerFrame; i++ {
		s := int16(6000 * math.Sin(2*math.Pi*1000*float64(i)/8000))
		binary.LittleEndian.PutUint16(voice8k[i*2:], uint16(s))
	}
	for i := 0; i < 5; i++ {
		pcm.readCh <- voice8k
	}
	var firstVoiceAt, lastVoiceAt time.Time
	voiceSeen := 0
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		_ = peerConn.SetReadDeadline(deadline)
		n, _, err := peerConn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read transition packet: %v", err)
		}
		pkt, err := DecodeRTP(buf[:n])
		if err != nil {
			t.Fatalf("decode transition packet: %v", err)
		}
		_, sentAt := readTx()
		if pkt.Marker {
			t.Fatalf("expected Marker=false across comfort->speech transition (seq=%d)", pkt.Sequence)
		}
		if pkt.Sequence != prevSeq+1 {
			t.Fatalf("transition seq gap: got %d, want %d", pkt.Sequence, prevSeq+1)
		}
		if pkt.Timestamp != prevTS+SamplesPerFrame {
			t.Fatalf("transition ts gap: got %d, want %d", pkt.Timestamp, prevTS+SamplesPerFrame)
		}
		prevSeq, prevTS = pkt.Sequence, pkt.Timestamp
		if bridge.ExtendedStats().TxVoice > uint64(voiceSeen) {
			voiceSeen = int(bridge.ExtendedStats().TxVoice)
			if firstVoiceAt.IsZero() {
				firstVoiceAt = sentAt
			}
			lastVoiceAt = sentAt
		}
		if bridge.ExtendedStats().TxVoice >= 5 {
			break
		}
	}
	if got := bridge.ExtendedStats().TxVoice; got < 5 {
		t.Fatalf("expected TxVoice >= 5 after burst push, got %d", got)
	}
	if span := lastVoiceAt.Sub(firstVoiceAt); span < 55*time.Millisecond {
		t.Fatalf("voice 5-packet burst window too short: %v", span)
	}

	// 4. Stop pushing carrier PCM for ~100ms and read >=2 packets to confirm PLC/underflow continuity.
	time.Sleep(100 * time.Millisecond)
	for i := 0; i < 2; i++ {
		_ = peerConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _, err := peerConn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read underflow packet %d: %v", i, err)
		}
		pkt, err := DecodeRTP(buf[:n])
		if err != nil {
			t.Fatalf("decode underflow packet %d: %v", i, err)
		}
		if pkt.Sequence != prevSeq+1 || pkt.Timestamp != prevTS+SamplesPerFrame {
			t.Fatalf("underflow seq/ts discontinuity: got seq=%d ts=%d, want seq=%d ts=%d",
				pkt.Sequence, pkt.Timestamp, prevSeq+1, prevTS+SamplesPerFrame)
		}
		prevSeq, prevTS = pkt.Sequence, pkt.Timestamp
	}
	for wait := 0; wait < 100; wait++ {
		st = bridge.ExtendedStats()
		if st.TxUnderflows > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if st.TxUnderflows == 0 {
		t.Fatalf("expected TxUnderflows > 0 after carrier PCM stopped, got %+v", st)
	}
}

func TestUplinkPacketDurationAndReorder(t *testing.T) {
	// 1. 10ms, 20ms, 30ms PCMA packets totaling 120ms must produce exact 6 non-silent 20ms PCM frames.
	for _, ms := range []int{20, 10, 30} {
		t.Run(fmt.Sprintf("ptime_%dms", ms), func(t *testing.T) {
			open := func() *net.UDPConn {
				c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			src, dst := open(), open()
			defer src.Close()
			dest := dst.LocalAddr().(*net.UDPAddr)
			pcm := &fakePCM{readCh: make(chan []byte)}
			b := NewRTPBridge(dst, dest.Port, nil, src.LocalAddr().(*net.UDPAddr), PayloadPCMA, 101, pcm, nil)
			b.Start()
			defer b.Close()

			size := ms * 8
			n := 120 / ms
			for i := 0; i < n; i++ {
				pkt := RTPPacket{
					Sequence:    uint16(i),
					Timestamp:   uint32(i * size),
					SSRC:        1,
					PayloadType: PayloadPCMA,
					Payload:     bytes.Repeat([]byte{0xa0}, size),
				}
				if _, err := src.WriteToUDP(EncodeRTP(pkt), dest); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
			time.Sleep(260 * time.Millisecond)
			pcm.mu.Lock()
			nonempty := 0
			for _, f := range pcm.written {
				if pcmHasVoice(f) {
					nonempty++
				}
			}
			pcm.mu.Unlock()
			if nonempty != 6 {
				t.Fatalf("%d valid packets (%d ms), expected 6 non-silent PCM frames, got %d", n, n*ms, nonempty)
			}
		})
	}

	// 2. Unit-test pre-decode rtpReorderQueue: out-of-order delivery & duplicate filtering.
	rq := newRTPReorderQueue(30*time.Millisecond, 8)
	now := time.Now()
	p0 := RTPPacket{SSRC: 42, PayloadType: PayloadG722, Sequence: 100, Timestamp: 0}
	p1 := RTPPacket{SSRC: 42, PayloadType: PayloadG722, Sequence: 101, Timestamp: 160}
	p2 := RTPPacket{SSRC: 42, PayloadType: PayloadG722, Sequence: 102, Timestamp: 320}
	ready, reset, gap := rq.push(p0, now)
	if !reset || gap || len(ready) != 1 || ready[0].Sequence != 100 {
		t.Fatalf("expected p0 initial emit: ready=%v reset=%v gap=%v", ready, reset, gap)
	}
	// Duplicate p0 dropped.
	if ready, _, _ := rq.push(p0, now); len(ready) != 0 {
		t.Fatalf("expected dup p0 dropped, got %v", ready)
	}
	// Out-of-order p2 held.
	if ready, _, _ := rq.push(p2, now); len(ready) != 0 {
		t.Fatalf("expected out-of-order p2 buffered, got %v", ready)
	}
	// Duplicate buffered p2 dropped.
	if ready, _, _ := rq.push(p2, now); len(ready) != 0 {
		t.Fatalf("expected dup buffered p2 dropped, got %v", ready)
	}
	// Missing p1 arrives -> emits [p1, p2] in order without gap!
	ready, reset, gap = rq.push(p1, now.Add(5*time.Millisecond))
	if reset || gap || len(ready) != 2 || ready[0].Sequence != 101 || ready[1].Sequence != 102 {
		t.Fatalf("expected ordered [101, 102], got ready=%v reset=%v gap=%v", ready, reset, gap)
	}
	// Out-of-order p4 expires after maxWait -> emits with gap=true.
	p4 := RTPPacket{SSRC: 42, PayloadType: PayloadG722, Sequence: 104, Timestamp: 640}
	if ready, _, _ := rq.push(p4, now.Add(10*time.Millisecond)); len(ready) != 0 {
		t.Fatalf("expected p4 buffered, got %v", ready)
	}
	exp, gap := rq.flushExpired(now.Add(50 * time.Millisecond))
	if !gap || len(exp) != 1 || exp[0].Sequence != 104 {
		t.Fatalf("expected p4 flushed with gap=true, got exp=%v gap=%v", exp, gap)
	}
}

func TestInDialogReInviteHoldResumePortChangeAndReject488(t *testing.T) {
	evCh := make(chan CallEvent, 4)
	ctrl := &fakeController{
		user: "sim_ri",
		pass: "s3cr3t",
		line: "line-ri",
		onDial: func(_ context.Context, _, _ string) (PCMStream, <-chan CallEvent, error) {
			return &fakePCM{readCh: make(chan []byte)}, evCh, nil
		},
	}
	srv := startTestSIPServer(t, ctrl, 27800, 27810)

	softConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer softConn.Close()
	localPort := softConn.LocalAddr().(*net.UDPAddr).Port
	callID := "reinvite-call-1"
	fromTag := "ri1"
	reqURI := fmt.Sprintf("sip:+18002428478@127.0.0.1:%d", srv.ListenPort())

	_, srvAddr := sendAuthInvite(t, softConn, srv.ListenPort(), "sim_ri", "s3cr3t", "+18002428478", callID, fromTag, BuildSDPOffer("127.0.0.1", 29300, 1))
	_, _ = readSIPResponse(t, softConn, 2*time.Second, 100)
	evCh <- CallEvent{State: "active"}
	r200, _ := readSIPResponse(t, softConn, 2*time.Second, 200)
	toHdr := r200.To().Value()
	ack200 := fmt.Sprintf(
		"ACK %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-ack-ri;rport\r\n"+
			"From: <sip:sim_ri@127.0.0.1:%d>;tag=%s\r\nTo: %s\r\n"+
			"Call-ID: %s\r\nCSeq: 2 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		reqURI, localPort, srv.ListenPort(), fromTag, toHdr, callID,
	)
	_, _ = softConn.WriteToUDP([]byte(ack200), srvAddr)
	time.Sleep(30 * time.Millisecond)

	sendReinv := func(cseq int, branch, to, sdp string) *sip.Response {
		msg := fmt.Sprintf(
			"INVITE %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport\r\n"+
				"From: <sip:sim_ri@127.0.0.1:%d>;tag=%s\r\nTo: %s\r\n"+
				"Call-ID: %s\r\nCSeq: %d INVITE\r\nContact: <sip:sim_ri@127.0.0.1:%d;transport=udp>\r\n"+
				"Max-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
			reqURI, localPort, branch, srv.ListenPort(), fromTag, to, callID, cseq, localPort, len(sdp), sdp,
		)
		if _, err := softConn.WriteToUDP([]byte(msg), srvAddr); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			rem := time.Until(deadline)
			if rem <= 0 {
				t.Fatalf("timed out waiting for response to branch=%s cseq=%d", branch, cseq)
			}
			parsed, _ := readSIPMessage(t, softConn, rem)
			res, ok := parsed.(*sip.Response)
			if !ok || res.StatusCode < 200 {
				continue
			}
			if v := res.Via(); v != nil {
				if b, ok := v.Params.Get("branch"); ok && b == branch {
					return res
				}
			}
		}
	}
	sendAck := func(cseq int, branch string) {
		msg := fmt.Sprintf(
			"ACK %s SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport\r\n"+
				"From: <sip:sim_ri@127.0.0.1:%d>;tag=%s\r\nTo: %s\r\n"+
				"Call-ID: %s\r\nCSeq: %d ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
			reqURI, localPort, branch, srv.ListenPort(), fromTag, toHdr, callID, cseq,
		)
		_, _ = softConn.WriteToUDP([]byte(msg), srvAddr)
	}

	// 1. Mismatched To tag -> 481.
	badTo := "<" + reqURI + ">;tag=wrong-tag"
	res481 := sendReinv(3, "z9hG4bK-ri-bad", badTo, string(BuildSDPOffer("127.0.0.1", 29300, 1)))
	if res481.StatusCode != sip.StatusCallTransactionDoesNotExists {
		t.Fatalf("expected 481 for mismatched To tag, got %d", res481.StatusCode)
	}
	sendAck(3, "z9hG4bK-ri-bad")

	// 2. Hold (sendonly) -> 200 OK with a=recvonly and held=true.
	holdSDP := strings.ReplaceAll(string(BuildSDPOffer("127.0.0.1", 29300, 2)), "a=sendrecv", "a=sendonly")
	resHold := sendReinv(3, "z9hG4bK-ri-hold", toHdr, holdSDP)
	if resHold.StatusCode != sip.StatusOK || !strings.Contains(string(resHold.Body()), "a=recvonly") {
		t.Fatalf("expected 200 a=recvonly on hold, got %d body=%s", resHold.StatusCode, string(resHold.Body()))
	}
	sendAck(3, "z9hG4bK-ri-hold-ack")

	srv.mu.RLock()
	ac := srv.calls[callID]
	bridge := ac.bridge
	srv.mu.RUnlock()
	bridge.mu.RLock()
	isHeld := bridge.held
	bridge.mu.RUnlock()
	if !isHeld {
		t.Fatal("expected bridge.held=true after sendonly re-INVITE")
	}

	// 3. Repeated CSeq 3 with new branch returns cached 200 OK with recvonly.
	resDup := sendReinv(3, "z9hG4bK-ri-hold-dup", toHdr, holdSDP)
	if resDup.StatusCode != sip.StatusOK || !strings.Contains(string(resDup.Body()), "a=recvonly") {
		t.Fatalf("expected cached 200 recvonly on repeated CSeq, got %d", resDup.StatusCode)
	}
	sendAck(3, "z9hG4bK-ri-hold-dup-ack")

	// 4. Resume (sendrecv) with new port 29444 -> 200 OK with a=sendrecv, peer updated, held=false.
	resResume := sendReinv(4, "z9hG4bK-ri-res", toHdr, string(BuildSDPOffer("127.0.0.1", 29444, 3)))
	if resResume.StatusCode != sip.StatusOK || !strings.Contains(string(resResume.Body()), "a=sendrecv") {
		t.Fatalf("expected 200 a=sendrecv on resume, got %d body=%s", resResume.StatusCode, string(resResume.Body()))
	}
	sendAck(4, "z9hG4bK-ri-res-ack")
	bridge.mu.RLock()
	isHeld = bridge.held
	peerStr := bridge.peer.String()
	bridge.mu.RUnlock()
	if isHeld || peerStr != "127.0.0.1:29444" {
		t.Fatalf("expected held=false peer=127.0.0.1:29444 after resume, got held=%v peer=%s", isHeld, peerStr)
	}

	// 5. Lower CSeq -> 500.
	res500 := sendReinv(2, "z9hG4bK-ri-old", toHdr, string(BuildSDPOffer("127.0.0.1", 29444, 3)))
	if res500.StatusCode != sip.StatusInternalServerError {
		t.Fatalf("expected 500 for stale CSeq, got %d", res500.StatusCode)
	}

	// 6. Unsupported codec -> 488 while preserving active call & bridge peer.
	badSDP := "v=0\r\no=- 4 4 IN IP4 127.0.0.1\r\ns=x\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 29555 RTP/AVP 98\r\na=rtpmap:98 opus/48000/2\r\na=sendrecv\r\n"
	res488 := sendReinv(5, "z9hG4bK-ri-488", toHdr, badSDP)
	if res488.StatusCode != sip.StatusNotAcceptableHere {
		t.Fatalf("expected 488 for unsupported codec, got %d", res488.StatusCode)
	}
	bridge.mu.RLock()
	peerAfter := bridge.peer.String()
	bridge.mu.RUnlock()
	if peerAfter != "127.0.0.1:29444" || srv.isCallClosed(callID) {
		t.Fatalf("expected active call preserved after 488, closed=%v peer=%s", srv.isCallClosed(callID), peerAfter)
	}
}

type fakeBridgeTicker struct {
	ch chan time.Time
}

func (f *fakeBridgeTicker) Chan() <-chan time.Time { return f.ch }
func (f *fakeBridgeTicker) Stop()                  {}

type fakeBridgeClock struct {
	mu      sync.Mutex
	cur     time.Time
	tickers []*fakeBridgeTicker
}

func newFakeBridgeClock(start time.Time) *fakeBridgeClock {
	return &fakeBridgeClock{cur: start}
}

func (c *fakeBridgeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

func (c *fakeBridgeClock) NewTicker(time.Duration) bridgeTicker {
	c.mu.Lock()
	defer c.mu.Unlock()
	tk := &fakeBridgeTicker{ch: make(chan time.Time, 8)}
	c.tickers = append(c.tickers, tk)
	return tk
}

func (c *fakeBridgeClock) waitTickers(t *testing.T, want int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		c.mu.Lock()
		n := len(c.tickers)
		c.mu.Unlock()
		if n >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d ticker(s)", want)
}

func (c *fakeBridgeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.cur = c.cur.Add(d)
	now := c.cur
	tks := append([]*fakeBridgeTicker(nil), c.tickers...)
	c.mu.Unlock()
	for _, tk := range tks {
		tk.ch <- now
	}
}

func TestRTPBridgeDownlinkPacingDeterministicClock(t *testing.T) {
	pool := NewPortPool(28200, 28240)
	bConn, bPort, err := pool.AllocateUDP()
	if err != nil {
		t.Fatal(err)
	}
	peerConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = bConn.Close()
		pool.Release(bPort)
		t.Fatal(err)
	}
	defer peerConn.Close()
	peerAddr := peerConn.LocalAddr().(*net.UDPAddr)
	pcm := &fakePCM{readCh: make(chan []byte, 16)}
	clk := newFakeBridgeClock(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))

	bridge := NewRTPBridge(bConn, bPort, pool, peerAddr, PayloadG722, 101, pcm, nil)
	bridge.setClock(clk)
	type txEv struct {
		pkt    RTPPacket
		sentAt time.Time
	}
	txCh := make(chan txEv, 32)
	bridge.SetTxObserver(func(pkt RTPPacket, sentAt time.Time) {
		txCh <- txEv{pkt: pkt, sentAt: sentAt}
	})
	bridge.Start()
	defer bridge.Close()
	clk.waitTickers(t, 1)

	// Reveal peer with one uplink packet so comfort warmup activates.
	probe := EncodeRTP(RTPPacket{PayloadType: PayloadG722, Sequence: 1, Timestamp: 160, SSRC: 0x11223344, Payload: make([]byte, 160)})
	if _, err := peerConn.WriteToUDP(probe, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bPort}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && bridge.ExtendedStats().RxPackets == 0; i++ {
		time.Sleep(time.Millisecond)
	}
	readTx := func() txEv {
		t.Helper()
		select {
		case ev := <-txCh:
			return ev
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for deterministic tx packet")
			return txEv{}
		}
	}
	expectNone := func(label string) {
		t.Helper()
		select {
		case ev := <-txCh:
			t.Fatalf("%s: unexpected packet seq=%d", label, ev.pkt.Sequence)
		case <-time.After(25 * time.Millisecond):
		}
	}

	// 1. Exact 20 ms comfort spacing across 3 ticks.
	var prevSeq uint16
	var prevTS uint32
	var prevAt time.Time
	for i := 0; i < 3; i++ {
		clk.advance(20 * time.Millisecond)
		ev := readTx()
		if i == 0 {
			if !ev.pkt.Marker {
				t.Fatalf("expected Marker=true on comfort packet 0")
			}
		} else {
			if ev.pkt.Marker || ev.pkt.Sequence != prevSeq+1 || ev.pkt.Timestamp != prevTS+SamplesPerFrame {
				t.Fatalf("unexpected comfort packet %d: marker=%v seq=%d(prev %d) ts=%d(prev %d)", i, ev.pkt.Marker, ev.pkt.Sequence, prevSeq, ev.pkt.Timestamp, prevTS)
			}
			if got := ev.sentAt.Sub(prevAt); got != 20*time.Millisecond {
				t.Fatalf("expected exact 20ms gap, got %v", got)
			}
		}
		prevSeq, prevTS, prevAt = ev.pkt.Sequence, ev.pkt.Timestamp, ev.sentAt
	}

	// 2. Burst-push 5 voice frames: zero immediate sends, strictly 1 per tick.
	voice8k := make([]byte, PCMBytesPerFrame)
	for i := 0; i < SamplesPerFrame; i++ {
		s := int16(6000 * math.Sin(2*math.Pi*1000*float64(i)/8000))
		binary.LittleEndian.PutUint16(voice8k[i*2:], uint16(s))
	}
	for i := 0; i < 5; i++ {
		pcm.readCh <- voice8k
	}
	for i := 0; i < 100; i++ {
		bridge.dlJB.mu.Lock()
		queued := len(bridge.dlJB.frames)
		bridge.dlJB.mu.Unlock()
		if queued == 5 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	expectNone("burst push before tick")
	for i := 0; i < 5; i++ {
		clk.advance(20 * time.Millisecond)
		ev := readTx()
		if ev.pkt.Marker || ev.pkt.Sequence != prevSeq+1 || ev.pkt.Timestamp != prevTS+SamplesPerFrame {
			t.Fatalf("unexpected voice packet %d: marker=%v seq=%d ts=%d", i, ev.pkt.Marker, ev.pkt.Sequence, ev.pkt.Timestamp)
		}
		prevSeq, prevTS = ev.pkt.Sequence, ev.pkt.Timestamp
	}
	if bridge.ExtendedStats().TxVoice != 5 {
		t.Fatalf("expected TxVoice=5, got %d", bridge.ExtendedStats().TxVoice)
	}

	// 3. Simulated 75 ms scheduler stall emits at most 1 packet (no catch-up burst) and triggers underflow PLC.
	clk.advance(75 * time.Millisecond)
	ev := readTx()
	if ev.pkt.Sequence != prevSeq+1 || ev.pkt.Timestamp != prevTS+SamplesPerFrame {
		t.Fatalf("unexpected post-stall packet: seq=%d ts=%d", ev.pkt.Sequence, ev.pkt.Timestamp)
	}
	prevSeq, prevTS = ev.pkt.Sequence, ev.pkt.Timestamp
	expectNone("no catch-up burst after stall")
	if bridge.ExtendedStats().TxUnderflows < 1 {
		t.Fatalf("expected TxUnderflows >= 1, got %d", bridge.ExtendedStats().TxUnderflows)
	}

	// 4. Hold suppresses sends; resume emits Marker=true.
	bridge.SetHold(true)
	clk.advance(20 * time.Millisecond)
	expectNone("while held")
	bridge.SetHold(false)
	clk.advance(20 * time.Millisecond)
	resumed := readTx()
	if !resumed.pkt.Marker || resumed.pkt.Sequence != prevSeq+1 || resumed.pkt.Timestamp != prevTS+SamplesPerFrame {
		t.Fatalf("expected Marker=true on resume packet: marker=%v seq=%d ts=%d", resumed.pkt.Marker, resumed.pkt.Sequence, resumed.pkt.Timestamp)
	}
}
