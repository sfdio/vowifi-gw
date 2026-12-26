package imscore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/sfdio/vowifi-gw/core/internal/vowifi/ipsec3gpp"
	"github.com/sfdio/vowifi-gw/core/internal/vowifi/policy"
)

func TestG711SilenceVectors(t *testing.T) {
	pcm := make([]byte, 2)
	binary.LittleEndian.PutUint16(pcm, 0)
	if got := encodeG711(pcm, false); len(got) != 1 || got[0] != 0xff {
		t.Fatalf("mu-law silence = %x, want ff", got)
	}
	if got := encodeG711(pcm, true); len(got) != 1 || got[0] != 0xd5 {
		t.Fatalf("A-law silence = %x, want d5", got)
	}
}

func TestRTPPayloadStripsCSRCHeaderExtensionAndPadding(t *testing.T) {
	packet := make([]byte, 0, 32)
	packet = append(packet, 0xb1, 0x88) // v2, padding, extension, one CSRC; marker + PT 8
	packet = append(packet, make([]byte, 10)...)
	packet = append(packet, 0, 0, 0, 1)       // one CSRC
	packet = append(packet, 0xbe, 0xde, 0, 1) // extension header, one word
	packet = append(packet, 1, 2, 3, 4)
	packet = append(packet, 0xd5, 0xd5) // G.711 payload
	packet = append(packet, 0, 2)       // two padding bytes

	payload, payloadType, ok := rtpPayload(packet)
	if !ok || payloadType != 8 || len(payload) != 2 || payload[0] != 0xd5 || payload[1] != 0xd5 {
		t.Fatalf("payload=%x type=%d ok=%v", payload, payloadType, ok)
	}
}

func TestRTPPayloadRejectsMalformedExtension(t *testing.T) {
	packet := append([]byte{0x90, 0x08}, make([]byte, 10)...)
	packet = append(packet, 0xbe, 0xde, 0, 4, 1, 2)
	if _, _, ok := rtpPayload(packet); ok {
		t.Fatal("malformed RTP extension was accepted")
	}
}

func TestParsedRTPPacketCarriesSequenceTimestampAndMarker(t *testing.T) {
	packet := append([]byte{0x80, 0x80 | 97, 0x12, 0x34, 0, 0, 0x56, 0x78, 0, 0, 0, 1}, []byte{0xf0, 0x3c}...)
	parsed, ok := parseRTPPacket(packet)
	if !ok || parsed.payloadType != 97 || parsed.sequence != 0x1234 || parsed.timestamp != 0x5678 || parsed.ssrc != 1 || !parsed.marker {
		t.Fatalf("parsed RTP = %#v ok=%v", parsed, ok)
	}
}

func TestConcealPCMFrameAttenuatesPreviousSpeech(t *testing.T) {
	previous := make([]byte, 320)
	for offset := 0; offset < len(previous); offset += 2 {
		binary.LittleEndian.PutUint16(previous[offset:], uint16(int16(10_000)))
	}
	first := concealPCMFrame(previous, 1)
	second := concealPCMFrame(previous, 2)
	third := concealPCMFrame(previous, 3)
	if got := int16(binary.LittleEndian.Uint16(first)); got != 9_000 {
		t.Fatalf("first concealment sample=%d, want 9000", got)
	}
	if end, start := int16(binary.LittleEndian.Uint16(first[318:])), int16(binary.LittleEndian.Uint16(second)); int(end)-int(start) < -1 || int(end)-int(start) > 1 {
		t.Fatalf("concealment boundary jumps: first end=%d second start=%d", end, start)
	}
	if got := int16(binary.LittleEndian.Uint16(third[318:])); got != 0 {
		t.Fatalf("third concealment end=%d, want 0", got)
	}
}

func TestFadeInPCMFrameUsesRaisedCosine(t *testing.T) {
	frame := make([]byte, 320)
	for offset := 0; offset < len(frame); offset += 2 {
		binary.LittleEndian.PutUint16(frame[offset:], uint16(int16(10_000)))
	}
	fadeInPCMFrame(frame, 40)
	first := int16(binary.LittleEndian.Uint16(frame))
	fortieth := int16(binary.LittleEndian.Uint16(frame[78:]))
	unchanged := int16(binary.LittleEndian.Uint16(frame[80:]))
	if first <= 0 || first >= 100 || fortieth != 10_000 || unchanged != 10_000 {
		t.Fatalf("fade samples first=%d fortieth=%d unchanged=%d", first, fortieth, unchanged)
	}
}

func TestDTMFEventMapping(t *testing.T) {
	for digit, want := range map[string]byte{"0": 0, "9": 9, "*": 10, "#": 11} {
		got, ok := dtmfEvent(digit)
		if !ok || got != want {
			t.Fatalf("DTMF %q=%d,%v; want %d,true", digit, got, ok, want)
		}
	}
	if _, ok := dtmfEvent("A"); ok {
		t.Fatal("unsupported DTMF digit accepted")
	}
}

func TestResolveDTMFEventUsesNativeValidatorWithoutFallback(t *testing.T) {
	called := false
	runtime := &callRuntime{service: &Service{cfg: Config{
		DTMFEvent: func(_ context.Context, digit string) (byte, error) {
			called = true
			if digit != "#" {
				t.Fatalf("validator digit=%q", digit)
			}
			return 11, nil
		},
	}}}
	got, err := runtime.resolveDTMFEvent(context.Background(), " # ")
	if err != nil || !called || got != 11 {
		t.Fatalf("native DTMF got=%d called=%v err=%v", got, called, err)
	}

	runtime.service.cfg.DTMFEvent = func(context.Context, string) (byte, error) {
		return 0, errors.New("native unavailable")
	}
	if _, err := runtime.resolveDTMFEvent(context.Background(), "1"); err == nil || !strings.Contains(err.Error(), "native unavailable") {
		t.Fatalf("native DTMF error was not returned: %v", err)
	}
}

func TestSendDTMFUsesNegotiatedRFC4733Payload(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	runtime := &callRuntime{
		state:        CallState{State: "active"},
		media:        sender,
		remoteRTP:    receiver.LocalAddr().(*net.UDPAddr),
		dtmfPayload:  110,
		dtmfReady:    true,
		rtpSeq:       40,
		rtpTimestamp: 8_000,
		ssrc:         99,
	}
	errChannel := make(chan error, 1)
	go func() { errChannel <- runtime.sendDTMF(context.Background(), "1") }()
	_ = receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 128)
	for index := 0; index < 7; index++ {
		n, _, readErr := receiver.ReadFromUDP(buffer)
		if readErr != nil {
			t.Fatal(readErr)
		}
		packet, ok := parseRTPPacket(buffer[:n])
		if !ok || packet.payloadType != 110 || packet.sequence != uint16(40+index) || packet.timestamp != 8_000 {
			t.Fatalf("event packet %d = %#v ok=%v", index, packet, ok)
		}
		if len(packet.payload) != 4 || packet.payload[0] != 1 {
			t.Fatalf("event payload %d = %x", index, packet.payload)
		}
		if (packet.payload[1]&0x80 != 0) != (index >= 4) {
			t.Fatalf("event end bit at packet %d = %x", index, packet.payload[1])
		}
	}
	if err := <-errChannel; err != nil {
		t.Fatal(err)
	}
	if runtime.rtpTimestamp != 9_120 {
		t.Fatalf("RTP timestamp=%d, want 9120", runtime.rtpTimestamp)
	}
}

func TestRemoteSDPStaticPCMAWithoutRTPMap(t *testing.T) {
	runtime := &callRuntime{}
	sdp := []byte("v=0\r\nc=IN IP4 192.0.2.8\r\nm=audio 49170 RTP/AVP 8 101\r\n")
	if err := runtime.applyRemoteSDP(sdp, true); err != nil {
		t.Fatal(err)
	}
	if runtime.state.Codec != "PCMA" || runtime.payloadType != 8 {
		t.Fatalf("codec=%q payload=%d", runtime.state.Codec, runtime.payloadType)
	}
	if runtime.remoteRTP == nil || runtime.remoteRTP.Port != 49170 {
		t.Fatalf("remote RTP = %#v", runtime.remoteRTP)
	}
}

func TestRemoteSDPAllowsBodylessFinalAfterNegotiatedEarlyMedia(t *testing.T) {
	runtime := &callRuntime{
		remoteRTP: &net.UDPAddr{IP: net.ParseIP("192.0.2.8"), Port: 49170},
		state:     CallState{Codec: "PCMA"},
	}
	if err := runtime.applyRemoteSDP(nil, true); err != nil {
		t.Fatalf("bodyless final SDP must reuse negotiated early media: %v", err)
	}
	if err := runtime.applyRemoteSDP(nil, false); err == nil {
		t.Fatal("bodyless offer must not reuse negotiated early media")
	}
}

func TestLocalSDPAdvertisesPCMAFirstWithCTExcelAMRFallback(t *testing.T) {
	runtime := &callRuntime{service: &Service{cfg: Config{LocalIP: net.ParseIP("192.0.2.10")}}}
	sdp := string(runtime.localSDP(49170))
	for _, want := range []string{
		"m=audio 49170 RTP/AVP 8 97 101",
		"a=rtpmap:8 PCMA/8000",
		"a=rtpmap:97 AMR/8000",
		"a=fmtp:97 octet-align=1;mode-set=7;max-red=0",
		"telephone-event/8000",
	} {
		if !strings.Contains(sdp, want) {
			t.Errorf("local SDP missing %q\n%s", want, sdp)
		}
	}
	if strings.Index(sdp, "PCMA/8000") > strings.Index(sdp, "AMR/8000") || strings.Contains(sdp, "PCMU") {
		t.Fatalf("unexpected codec advertised: %s", sdp)
	}
}

func TestRemoteSDPFallsBackToCTExcelAMRMode7(t *testing.T) {
	runtime := &callRuntime{}
	err := runtime.applyRemoteSDP([]byte("v=0\r\nc=IN IP6 2001:db8::8\r\nm=audio 49170 RTP/AVP 97 101\r\na=rtpmap:97 AMR/8000\r\na=fmtp:97 max-red=0; mode-change-capability=2; mode-set=0,2,4,7; octet-align=1\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"), true)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.state.Codec != "AMR" || runtime.payloadType != 97 || !runtime.dtmfReady {
		t.Fatalf("codec=%q payload=%d dtmf=%v", runtime.state.Codec, runtime.payloadType, runtime.dtmfReady)
	}
}

func TestRemoteSDPAcceptsBandwidthEfficientAMRMode7(t *testing.T) {
	runtime := &callRuntime{
		service: &Service{cfg: Config{LocalIP: net.ParseIP("2001:db8::10")}},
		state:   CallState{Direction: "incoming"},
	}
	err := runtime.applyRemoteSDP([]byte("v=0\r\nc=IN IP6 2001:db8::8\r\nm=audio 49170 RTP/AVP 96 98\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 mode-set=0,2,4,7;mode-change-period=2;max-red=0\r\na=rtpmap:98 telephone-event/8000\r\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.state.Codec != "AMR" || runtime.payloadType != 96 || runtime.amrOctetAligned {
		t.Fatalf("codec=%q payload=%d octetAligned=%v", runtime.state.Codec, runtime.payloadType, runtime.amrOctetAligned)
	}
	sdp := string(runtime.localSDP(49172))
	if strings.Contains(sdp, "octet-align=1") || !strings.Contains(sdp, "a=fmtp:96 mode-set=7;max-red=0") {
		t.Fatalf("bandwidth-efficient answer mismatch:\n%s", sdp)
	}
}

func TestAMRMode7BandwidthEfficientRoundTrip(t *testing.T) {
	octetAligned := make([]byte, 33)
	octetAligned[0] = 0xf0
	octetAligned[1] = 7<<3 | 1<<2
	for index := 2; index < len(octetAligned); index++ {
		octetAligned[index] = byte(index*17 + 3)
	}
	// The final octet contains only four speech bits for mode 7.
	octetAligned[32] &= 0xf0
	packed, err := amrOctetAlignedToBandwidthEfficient(octetAligned)
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) != 32 {
		t.Fatalf("packed length=%d, want 32", len(packed))
	}
	roundTrip, err := amrBandwidthEfficientToOctetAligned(packed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(roundTrip, octetAligned) {
		t.Fatalf("round-trip mismatch\n got %x\nwant %x", roundTrip, octetAligned)
	}
}

func TestIncomingO2ViaResponseRemainsValid(t *testing.T) {
	raw := "INVITE sip:user@example.invalid SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP [2a03:dd00:1f80:1860::4]:6060;oc-algo=\"LOSS\";oc;branch=z9hG4bK-test\r\n" +
		"From: <sip:caller@example.invalid>;tag=caller\r\n" +
		"To: <sip:user@example.invalid>\r\n" +
		"Call-ID: test-call\r\n" +
		"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
	msg, err := sip.ParseMessage([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	req, ok := msg.(*sip.Request)
	if !ok {
		t.Fatalf("message type %T", msg)
	}
	response := newIncomingResponse(req, 180, "Ringing", nil)
	if strings.Count(response.Via().Value(), "branch=") != 1 {
		t.Fatalf("malformed response Via: %s", response.Via().Value())
	}
	if !strings.Contains(response.Via().Value(), `oc-algo="LOSS";oc;branch=z9hG4bK-test`) {
		t.Fatalf("response Via lost O2 overload-control parameters: %s", response.Via().Value())
	}
}

func TestRemoteSDPPrefersPCMAWhenBothAreAvailable(t *testing.T) {
	runtime := &callRuntime{}
	err := runtime.applyRemoteSDP([]byte("v=0\r\nc=IN IP4 192.0.2.8\r\nm=audio 49170 RTP/AVP 97 8\r\na=rtpmap:97 AMR/8000\r\na=fmtp:97 octet-align=1;mode-set=7\r\na=rtpmap:8 PCMA/8000\r\n"), true)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.state.Codec != "PCMA" || runtime.payloadType != 8 {
		t.Fatalf("codec=%q payload=%d", runtime.state.Codec, runtime.payloadType)
	}
}

func TestRemoteSDPAcceptsDynamicPCMAOffer(t *testing.T) {
	runtime := &callRuntime{}
	err := runtime.applyRemoteSDP([]byte("v=0\r\nc=IN IP4 192.0.2.8\r\nm=audio 49170 RTP/AVP 97 101\r\na=rtpmap:97 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.state.Codec != "PCMA" || runtime.payloadType != 97 {
		t.Fatalf("codec=%q payload=%d", runtime.state.Codec, runtime.payloadType)
	}
	if !runtime.dtmfReady || runtime.dtmfPayload != 101 {
		t.Fatalf("DTMF ready=%v payload=%d", runtime.dtmfReady, runtime.dtmfPayload)
	}
}

func TestRemoteSDPRejectsUnsupportedAMRWBOnlyOffer(t *testing.T) {
	runtime := &callRuntime{}
	err := runtime.applyRemoteSDP([]byte("v=0\r\nc=IN IP4 192.0.2.8\r\nm=audio 49170 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\n"), false)
	if err == nil || !strings.Contains(err.Error(), "PCMA 或 AMR-NB") {
		t.Fatalf("AMR-WB-only offer error = %v", err)
	}
}

func TestRemoteSDPRejectsHostname(t *testing.T) {
	runtime := &callRuntime{}
	err := runtime.applyRemoteSDP([]byte("v=0\r\nc=IN IP4 media.example.test\r\nm=audio 49170 RTP/AVP 8\r\n"), false)
	if err == nil {
		t.Fatal("expected hostname SDP to fail closed")
	}
}

func TestPCMAAnswerPreservesDynamicMappingWithoutAddingDTMF(t *testing.T) {
	runtime := &callRuntime{service: &Service{cfg: Config{LocalIP: net.ParseIP("192.0.2.10")}}}
	runtime.state.Direction = "incoming"
	if err := runtime.applyRemoteSDP([]byte("v=0\r\nc=IN IP4 192.0.2.8\r\nm=audio 49170 RTP/AVP 110\r\na=rtpmap:110 PCMA/8000/1\r\nm=video 49172 RTP/AVP 96\r\nc=IN IP4 192.0.2.99\r\na=rtpmap:96 H264/90000\r\n"), false); err != nil {
		t.Fatal(err)
	}
	sdp := string(runtime.localSDP(49174))
	if !strings.Contains(sdp, "m=audio 49174 RTP/AVP 110\r\n") || strings.Contains(sdp, "telephone-event") {
		t.Fatalf("answer changed offered mappings: %s", sdp)
	}
	if !runtime.remoteRTP.IP.Equal(net.ParseIP("192.0.2.8")) {
		t.Fatalf("video address overwrote audio: %v", runtime.remoteRTP)
	}
}

func TestPCMARejectsUnadvertisedAnswerMapping(t *testing.T) {
	runtime := &callRuntime{}
	err := runtime.applyRemoteSDP([]byte("v=0\r\nc=IN IP4 192.0.2.8\r\nm=audio 49170 RTP/AVP 110\r\na=rtpmap:110 PCMA/8000\r\n"), true)
	if err == nil || runtime.remoteRTP != nil {
		t.Fatal("answer must not introduce an unoffered payload type")
	}
}

func TestEmergencyNumberGuard(t *testing.T) {
	for _, value := range []string{"112", "911", "999", "+1 911"} {
		if !isEmergencyNumber(value) {
			t.Fatalf("%q was not classified as emergency", value)
		}
	}
	if isEmergencyNumber("+447700900123") {
		t.Fatal("ordinary number classified as emergency")
	}
}

func TestInviteUsesRegisteredE164MMTELIdentity(t *testing.T) {
	const domain = "ims.mnc010.mcc234.3gppnetwork.org"
	service := &Service{
		cfg: Config{
			LocalIP:        net.ParseIP("2001:db8::10"),
			PCSCFAddr:      "[2001:db8::20]:5060",
			Realm:          domain,
			HomeDomain:     domain,
			PublicURI:      "sip:234109876543210@" + domain,
			IMSI:           "234109876543210",
			SIPInstanceURN: "urn:gsma:imei:35123456-789012-3",
			UserAgent:      "Proletarius/0.04",
			Template: policy.IMSRegisterTemplate{
				ContactMode:              "gsma",
				ContactParamOrder:        []string{"audio", "icsi_ref"},
				IncludePANIAuthenticated: true,
			},
		},
		registeredMSISDN: "+447831803313",
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{
			LocalPortC: 5064,
			LocalPortS: 5063,
		}},
	}
	runtime := newCallRuntime(service)
	wire, err := runtime.buildRequest(sip.INVITE, "+8618907313060", "call@example.test", 1, []byte("v=0\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	message := string(wire)
	for _, want := range []string{
		"INVITE tel:+8618907313060 SIP/2.0",
		"Via: SIP/2.0/TCP [2001:db8::10]:5064;branch=",
		";rport",
		"From: <sip:+447831803313@" + domain + ";user=phone>;tag=",
		"P-Preferred-Identity: <tel:+447831803313>",
		"P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel",
		`Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`,
		"P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=000000000000;network-provided",
		"Contact: <sip:[2001:db8::10]:5063>;audio;+g.3gpp.icsi-ref=",
		"Session-Expires: 1800;refresher=uac",
		"Min-SE: 90",
		"Supported: 100rel,timer,replaces",
		"User-Agent: Proletarius/0.04",
		"Accept: application/sdp",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("INVITE missing %q\n%s", want, message)
		}
	}
	if strings.Contains(message, "Supported: 100rel,timer,precondition") {
		t.Fatalf("INVITE advertised unsupported precondition token\n%s", message)
	}
}

func TestInviteIdentityFallsBackToPublicURI(t *testing.T) {
	const publicURI = "sip:234109876543210@ims.example.test"
	runtime := &callRuntime{service: &Service{cfg: Config{PublicURI: publicURI}}}
	from, preferred := runtime.originatingIdentities()
	if from != publicURI || preferred != publicURI {
		t.Fatalf("fallback identities = %q, %q; want %q", from, preferred, publicURI)
	}
}

func TestLocalServiceNumberUsesHomePhoneContext(t *testing.T) {
	service := &Service{
		cfg: Config{
			LocalIP:    net.ParseIP("2001:db8::10"),
			PCSCFAddr:  "[2001:db8::20]:5060",
			HomeDomain: "ims.mnc033.mcc234.3gppnetwork.org",
			PublicURI:  "sip:subscriber@ims.mnc033.mcc234.3gppnetwork.org",
		},
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{LocalPortC: 5064, LocalPortS: 5063}},
	}
	runtime := newCallRuntime(service)
	wire, err := runtime.buildRequest(sip.INVITE, "888", "short@example.test", 1, []byte("v=0\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	message := string(wire)
	target := "tel:888;phone-context=ims.mnc033.mcc234.3gppnetwork.org"
	if !strings.Contains(message, "INVITE "+target+" SIP/2.0") {
		t.Fatalf("local service Request-URI missing phone-context\n%s", message)
	}
	if !strings.Contains(message, "To: <"+target+">") {
		t.Fatalf("local service To missing phone-context\n%s", message)
	}
}

func TestInviteAddsCarrierEarlyMediaHeader(t *testing.T) {
	service := &Service{
		cfg: Config{
			LocalIP:    net.ParseIP("2001:db8::10"),
			PCSCFAddr:  "[2001:db8::20]:5060",
			HomeDomain: "ims.mnc033.mcc234.3gppnetwork.org",
			PublicURI:  "sip:subscriber@ims.mnc033.mcc234.3gppnetwork.org",
			Template:   policy.IMSRegisterTemplate{SupportPEarlyMedia: true, EarlyMediaNeedsHeader: true},
		},
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{LocalPortC: 5064, LocalPortS: 5063}},
	}
	wire, err := newCallRuntime(service).buildRequest(sip.INVITE, "888", "early@example.test", 1, []byte("v=0\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wire), "P-Early-Media: supported") {
		t.Fatalf("missing P-Early-Media header\n%s", wire)
	}
}

func TestLocalServiceNumberPrefersCarrierPhoneContext(t *testing.T) {
	service := &Service{
		cfg: Config{
			LocalIP:          net.ParseIP("2001:db8::10"),
			PCSCFAddr:        "[2001:db8::20]:5060",
			HomeDomain:       "ims.mnc033.mcc234.3gppnetwork.org",
			CallPhoneContext: "ims.mnc030.mcc234.3gppnetwork.org",
			PublicURI:        "sip:subscriber@ims.mnc033.mcc234.3gppnetwork.org",
		},
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{LocalPortC: 5064, LocalPortS: 5063}},
	}
	runtime := newCallRuntime(service)
	wire, err := runtime.buildRequest(sip.INVITE, "888", "ctexcel@example.test", 1, []byte("v=0\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if target := "tel:888;phone-context=ims.mnc030.mcc234.3gppnetwork.org"; !strings.Contains(string(wire), "INVITE "+target+" SIP/2.0") {
		t.Fatalf("CTExcel short code did not use host IMS context\n%s", wire)
	}
}

func TestNormalizeCallTargetPreservesGlobalNumber(t *testing.T) {
	got, err := normalizeCallTarget("+86 189-0731-3060", "ims.example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	if got != "tel:+8618907313060" {
		t.Fatalf("global target=%q", got)
	}
}

func TestNetwork487HasDistinctError(t *testing.T) {
	err := callRejectionError(sip.NewResponse(487, "Request Terminated"))
	if err == nil || !strings.Contains(err.Error(), "运营商终止呼叫") {
		t.Fatalf("487 error=%v", err)
	}
}

func TestLocalCancelStaysStickyAcrossProvisionalRetransmission(t *testing.T) {
	runtime := &callRuntime{
		state:           CallState{State: "cancelling", EarlyMedia: true, MediaReady: true},
		cancelRequested: true,
	}
	if runtime.updateProvisionalState(true) {
		t.Fatal("retransmitted 183 restarted media after local CANCEL")
	}
	if runtime.state.State != "cancelling" {
		t.Fatalf("state=%q, want cancelling", runtime.state.State)
	}
}

func TestRepeatedHangupWhileCancellingIsIdempotent(t *testing.T) {
	runtime := &callRuntime{state: CallState{State: "cancelling"}, cseq: 9, cancelRequested: true}
	if err := runtime.hangup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.cseq != 9 || runtime.state.State != "cancelling" {
		t.Fatalf("repeated hangup mutated transaction: cseq=%d state=%q", runtime.cseq, runtime.state.State)
	}
}

func TestIncomingInvitePublishesCallerAndRinging(t *testing.T) {
	runtime := newCallRuntime(&Service{cfg: Config{LocalIP: net.ParseIP("192.0.2.10")}})
	request := sip.NewRequest(sip.INVITE, sip.Uri{User: "callee", Host: "ims.example.test"})
	request.AppendHeader(sip.NewHeader("From", `"Caller" <sip:+447700900123@ims.example.test;user=phone>;tag=remote`))
	request.AppendHeader(sip.NewHeader("To", "<sip:callee@ims.example.test>"))
	request.AppendHeader(sip.NewHeader("Call-ID", "incoming@example.test"))
	request.AppendHeader(sip.NewHeader("CSeq", "1 INVITE"))
	request.SetBody([]byte("v=0\r\nc=IN IP4 192.0.2.20\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"))

	var statuses []int
	runtime.handleRequest(request, func(response *sip.Response) error {
		statuses = append(statuses, response.StatusCode)
		return nil
	})
	state := runtime.snapshot()
	if state.State != "incoming" || state.Direction != "incoming" || state.Peer != "+447700900123" || !state.SignalingOK {
		t.Fatalf("incoming state=%+v", state)
	}
	if len(statuses) != 2 || statuses[0] != 100 || statuses[1] != 180 {
		t.Fatalf("responses=%v, want [100 180]", statuses)
	}
}

func TestIncomingInviteResponseWriteFailureDoesNotLeaveGhostCall(t *testing.T) {
	for _, failOn := range []int{100, 180} {
		t.Run(fmt.Sprintf("status_%d", failOn), func(t *testing.T) {
			runtime := newCallRuntime(&Service{cfg: Config{LocalIP: net.ParseIP("192.0.2.10")}})
			runtime.handleRequest(testIncomingInvite(fmt.Sprintf("write-failure-%d@example.test", failOn), 1), func(response *sip.Response) error {
				if response.StatusCode == failOn {
					return net.ErrClosed
				}
				return nil
			})

			state := runtime.snapshot()
			if state.State != "failed" || state.LastError == "" {
				t.Fatalf("state after %d write failure = %+v", failOn, state)
			}
			runtime.mu.Lock()
			if runtime.incoming != nil || runtime.respond != nil || runtime.remoteRTP != nil || runtime.media != nil || runtime.audioConn != nil {
				runtime.mu.Unlock()
				t.Fatalf("write failure %d left incoming call resources allocated", failOn)
			}
			runtime.mu.Unlock()

			var retryStatuses []int
			runtime.handleRequest(testIncomingInvite(fmt.Sprintf("after-write-failure-%d@example.test", failOn), 1), func(response *sip.Response) error {
				retryStatuses = append(retryStatuses, response.StatusCode)
				return nil
			})
			if len(retryStatuses) != 2 || retryStatuses[0] != 100 || retryStatuses[1] != 180 {
				t.Fatalf("responses after %d write failure = %v, want [100 180]", failOn, retryStatuses)
			}
			if state := runtime.snapshot(); state.State != "incoming" {
				t.Fatalf("new INVITE after %d write failure state = %+v", failOn, state)
			}
		})
	}
}

func TestInitialIncomingTryingFailureCannotTerminateQueuedLocalDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Keep the outbound SIP write pending after dial has claimed its own call
	// slot. This makes the assertion sensitive to the old race: an initial
	// inbound 100 failure used to run finish() after a concurrent local dial had
	// already populated this runtime.
	runtime := newCallRuntime(&Service{
		cfg: Config{
			LocalIP:    net.ParseIP("192.0.2.10"),
			HomeDomain: "ims.example.test",
			Realm:      "ims.example.test",
		},
		network:      localMediaIMSNetwork{},
		lifecycleCtx: ctx,
		transportRuntime: &transportRuntime{
			policy:     ipsec3gpp.Policy{LocalPortC: 5064, LocalPortS: 5063},
			responses:  make(map[string]map[uint64]chan *sip.Response),
			tcpWriteCh: make(chan sipWriteTask),
		},
	})
	defer runtime.finish("ended", nil)

	tryingStarted := make(chan struct{})
	allowTryingFailure := make(chan struct{})
	incomingDone := make(chan struct{})
	go func() {
		runtime.handleRequest(testIncomingInvite("blocked-trying@example.test", 1), func(response *sip.Response) error {
			if response.StatusCode == 100 {
				close(tryingStarted)
				<-allowTryingFailure
				return net.ErrClosed
			}
			return nil
		})
		close(incomingDone)
	}()
	select {
	case <-tryingStarted:
	case <-time.After(time.Second):
		t.Fatal("initial 100 Trying did not start")
	}

	dialDone := make(chan error, 1)
	go func() { dialDone <- runtime.dial(ctx, "+447700900123") }()
	// dial must wait at the call-slot boundary, rather than replace idle state
	// while the first INVITE's responder is still unresolved.
	select {
	case err := <-dialDone:
		t.Fatalf("local dial escaped inbound transaction reservation early: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	if state := runtime.snapshot(); state.State != "idle" || state.CallID != "" {
		t.Fatalf("queued local dial mutated inbound reservation state: %+v", state)
	}

	close(allowTryingFailure)
	select {
	case <-incomingDone:
	case <-time.After(time.Second):
		t.Fatal("initial INVITE did not finish after response failure")
	}
	// The intentionally unserved write channel is released by cancellation.
	// Its terminal state must still retain the local call identity; the failed
	// inbound transaction is no longer allowed to clear it.
	cancel()
	select {
	case <-dialDone:
	case <-time.After(time.Second):
		t.Fatal("queued local dial did not observe cancellation")
	}
	state := runtime.snapshot()
	if state.Direction != "outgoing" || state.CallID == "" || state.CallID == "blocked-trying@example.test" {
		t.Fatalf("inbound failure cleared later local dial: %+v", state)
	}
}

func TestIncomingDuplicateRingingCannotFollowFinalAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime := newCallRuntime(&Service{
		cfg:          Config{LocalIP: net.ParseIP("192.0.2.10")},
		network:      localMediaIMSNetwork{},
		lifecycleCtx: ctx,
	})
	defer runtime.finish("ended", nil)

	invite := testIncomingInvite("duplicate-before-answer@example.test", 1)
	var responsesMu sync.Mutex
	var responses []int
	ringingCount := 0
	duplicateRingingStarted := make(chan struct{})
	allowDuplicateRinging := make(chan struct{})
	respond := func(response *sip.Response) error {
		if response.StatusCode == 180 {
			responsesMu.Lock()
			ringingCount++
			duplicate := ringingCount == 2
			responsesMu.Unlock()
			if duplicate {
				close(duplicateRingingStarted)
				<-allowDuplicateRinging
			}
		}
		responsesMu.Lock()
		responses = append(responses, response.StatusCode)
		responsesMu.Unlock()
		return nil
	}

	runtime.handleRequest(invite, respond)
	duplicateDone := make(chan struct{})
	go func() {
		runtime.handleRequest(invite, respond)
		close(duplicateDone)
	}()
	select {
	case <-duplicateRingingStarted:
	case <-time.After(time.Second):
		t.Fatal("duplicate INVITE did not reach its ringing response")
	}

	answerDone := make(chan error, 1)
	go func() { answerDone <- runtime.answer(ctx) }()
	// A duplicate provisional response is serialized with the final answer. If
	// it was allowed to unlock before write, the 200 could be emitted first and
	// the delayed 180 would violate SIP transaction ordering.
	select {
	case err := <-answerDone:
		t.Fatalf("answer completed before duplicate 180 committed: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	close(allowDuplicateRinging)
	select {
	case <-duplicateDone:
	case <-time.After(time.Second):
		t.Fatal("duplicate INVITE did not complete")
	}
	if err := <-answerDone; err != nil {
		t.Fatalf("answer incoming call: %v", err)
	}
	responsesMu.Lock()
	got := append([]int(nil), responses...)
	responsesMu.Unlock()
	if want := []int{100, 180, 180, 200}; !slices.Equal(got, want) {
		t.Fatalf("responses=%v, want %v", got, want)
	}
}

func TestIncomingRetransmitAndUnrelatedDialogCannotInterruptCall(t *testing.T) {
	runtime := newCallRuntime(&Service{cfg: Config{LocalIP: net.ParseIP("192.0.2.10")}})
	invite := sip.NewRequest(sip.INVITE, sip.Uri{User: "callee", Host: "ims.example.test"})
	invite.AppendHeader(sip.NewHeader("From", "<sip:caller@ims.example.test>;tag=remote"))
	invite.AppendHeader(sip.NewHeader("To", "<sip:callee@ims.example.test>"))
	invite.AppendHeader(sip.NewHeader("Call-ID", "first@example.test"))
	invite.AppendHeader(sip.NewHeader("CSeq", "1 INVITE"))
	invite.SetBody([]byte("v=0\r\nc=IN IP4 192.0.2.20\r\nm=audio 40000 RTP/AVP 8\r\n"))
	var responses []*sip.Response
	respond := func(response *sip.Response) error {
		responses = append(responses, response)
		return nil
	}
	runtime.handleRequest(invite, respond)
	if len(responses) != 2 || responses[0].StatusCode != 100 || responses[1].StatusCode != 180 {
		t.Fatalf("initial INVITE responses=%v", responses)
	}
	tag, _ := responses[1].To().Params.Get("tag")
	runtime.handleRequest(invite, respond)
	if len(responses) != 3 || responses[2].StatusCode != 180 {
		t.Fatalf("retransmitted INVITE responses=%v, want another 180", responses)
	}
	duplicateTag, _ := responses[2].To().Params.Get("tag")
	if tag == "" || duplicateTag != tag {
		t.Fatalf("retransmitted INVITE changed To tag: %q -> %q", tag, duplicateTag)
	}
	newTransaction := sip.NewRequest(sip.INVITE, sip.Uri{User: "callee", Host: "ims.example.test"})
	newTransaction.AppendHeader(sip.NewHeader("Call-ID", "first@example.test"))
	newTransaction.AppendHeader(sip.NewHeader("CSeq", "2 INVITE"))
	runtime.handleRequest(newTransaction, respond)
	if responses[len(responses)-1].StatusCode != 486 || runtime.snapshot().State != "incoming" {
		t.Fatal("different INVITE transaction was treated as a retransmission")
	}

	for _, method := range []sip.RequestMethod{sip.CANCEL, sip.BYE, sip.ACK} {
		unrelated := sip.NewRequest(method, sip.Uri{User: "callee", Host: "ims.example.test"})
		unrelated.AppendHeader(sip.NewHeader("Call-ID", "other@example.test"))
		unrelated.AppendHeader(sip.NewHeader("CSeq", "1 "+string(method)))
		before := len(responses)
		runtime.handleRequest(unrelated, respond)
		if method == sip.ACK {
			if len(responses) != before {
				t.Fatal("ACK must not receive a SIP response")
			}
		} else if len(responses) != before+1 || responses[before].StatusCode != 481 {
			t.Fatalf("unrelated %s responses=%v, want 481", method, responses[before:])
		}
		if got := runtime.snapshot().State; got != "incoming" {
			t.Fatalf("unrelated %s ended current call: %s", method, got)
		}
	}
	wrongSequence := sip.NewRequest(sip.CANCEL, sip.Uri{User: "callee", Host: "ims.example.test"})
	wrongSequence.AppendHeader(sip.NewHeader("Call-ID", "first@example.test"))
	wrongSequence.AppendHeader(sip.NewHeader("CSeq", "2 CANCEL"))
	runtime.handleRequest(wrongSequence, respond)
	if responses[len(responses)-1].StatusCode != 481 || runtime.snapshot().State != "incoming" {
		t.Fatal("CANCEL with the right Call-ID but wrong CSeq ended the call")
	}
	validCancel := sip.NewRequest(sip.CANCEL, sip.Uri{User: "callee", Host: "ims.example.test"})
	validCancel.AppendHeader(sip.NewHeader("Call-ID", "first@example.test"))
	validCancel.AppendHeader(sip.NewHeader("CSeq", "1 CANCEL"))
	before := len(responses)
	runtime.handleRequest(validCancel, respond)
	if len(responses) != before+2 || responses[before].StatusCode != 200 || responses[before+1].StatusCode != 487 || runtime.snapshot().State != "ended" {
		t.Fatalf("matching CANCEL responses=%v, state=%s", responses[before:], runtime.snapshot().State)
	}
}

func TestIncomingAnsweredInviteRetransmitResendsOK(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime := newCallRuntime(&Service{
		cfg:          Config{LocalIP: net.ParseIP("192.0.2.10")},
		network:      localMediaIMSNetwork{},
		lifecycleCtx: ctx,
	})
	defer runtime.finish("ended", nil)

	newInvite := func() *sip.Request {
		invite := sip.NewRequest(sip.INVITE, sip.Uri{User: "callee", Host: "ims.example.test"})
		invite.AppendHeader(sip.NewHeader("From", "<sip:caller@ims.example.test>;tag=remote"))
		invite.AppendHeader(sip.NewHeader("To", "<sip:callee@ims.example.test>"))
		invite.AppendHeader(sip.NewHeader("Call-ID", "answered-retransmit@example.test"))
		invite.AppendHeader(sip.NewHeader("CSeq", "1 INVITE"))
		invite.SetBody([]byte("v=0\r\nc=IN IP4 192.0.2.20\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"))
		return invite
	}

	var responses []*sip.Response
	respond := func(response *sip.Response) error {
		responses = append(responses, response)
		return nil
	}
	runtime.handleRequest(newInvite(), respond)
	if err := runtime.answer(context.Background()); err != nil {
		t.Fatalf("answer incoming call: %v", err)
	}
	if got := runtime.snapshot().State; got != "connecting" {
		t.Fatalf("state after answer=%q, want connecting", got)
	}
	if len(responses) != 3 || responses[2].StatusCode != 200 {
		t.Fatalf("initial answer responses=%v, want [100 180 200]", responses)
	}
	firstAnswer := responses[2]
	firstTag, _ := firstAnswer.To().Params.Get("tag")

	// The same transaction must be answered with the cached final response until
	// its ACK arrives; replying 486 here makes a successfully answered call fail.
	runtime.handleRequest(newInvite(), respond)
	if len(responses) != 4 || responses[3].StatusCode != 200 {
		t.Fatalf("answered INVITE retransmit responses=%v, want a second 200", responses)
	}
	retransmittedAnswer := responses[3]
	retransmittedTag, _ := retransmittedAnswer.To().Params.Get("tag")
	if firstTag == "" || retransmittedTag != firstTag {
		t.Fatalf("retransmitted final response changed To tag: %q -> %q", firstTag, retransmittedTag)
	}
	if !bytes.Equal(firstAnswer.Body(), retransmittedAnswer.Body()) {
		t.Fatalf("retransmitted final response changed SDP:\nfirst=%q\nsecond=%q", firstAnswer.Body(), retransmittedAnswer.Body())
	}
}

type localMediaIMSNetwork struct{}

func (localMediaIMSNetwork) DialContext(context.Context, string, net.Addr, string, DialOptions) (net.Conn, error) {
	return nil, errors.New("dial is not used by incoming-call media tests")
}

func (localMediaIMSNetwork) HasLocalIP([]byte) bool { return true }

func (localMediaIMSNetwork) ListenPacket(context.Context, string, net.Addr) (net.PacketConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
}

func (localMediaIMSNetwork) ListenTCP(context.Context, *net.TCPAddr) (net.Listener, error) {
	return nil, errors.New("TCP is not used by incoming-call media tests")
}

func (localMediaIMSNetwork) LocalIP() []byte { return net.ParseIP("192.0.2.10") }

func (localMediaIMSNetwork) ResolveIP(context.Context, string, bool) ([]byte, error) {
	return net.ParseIP("192.0.2.20"), nil
}

func TestIncomingCancelDuringMediaAllocationReleasesLocalSockets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	network := &blockingMediaIMSNetwork{
		listenSignal: make(chan struct{}),
		allowListen:  make(chan struct{}),
	}
	runtime := newCallRuntime(&Service{
		cfg:          Config{LocalIP: net.ParseIP("192.0.2.10")},
		network:      network,
		lifecycleCtx: ctx,
	})
	invite := testIncomingInvite("cancel-during-media@example.test", 1)
	var responses []int
	respond := func(response *sip.Response) error {
		responses = append(responses, response.StatusCode)
		return nil
	}
	runtime.handleRequest(invite, respond)

	answerResult := make(chan error, 1)
	go func() { answerResult <- runtime.answer(context.Background()) }()
	select {
	case <-network.listenSignal:
	case <-time.After(time.Second):
		t.Fatal("answer did not begin media allocation")
	}

	cancelRequest := sip.NewRequest(sip.CANCEL, invite.Recipient)
	cancelRequest.AppendHeader(sip.NewHeader("Call-ID", "cancel-during-media@example.test"))
	cancelRequest.AppendHeader(sip.NewHeader("CSeq", "1 CANCEL"))
	runtime.handleRequest(cancelRequest, respond)
	close(network.allowListen)
	if err := <-answerResult; err == nil || !strings.Contains(err.Error(), "no longer pending") {
		t.Fatalf("answer after matching CANCEL error=%v, want pending rejection", err)
	}
	if network.packet == nil {
		t.Fatal("media packet socket was never created")
	}
	select {
	case <-network.packet.closed:
	case <-time.After(time.Second):
		t.Fatal("media packet socket leaked after matching CANCEL")
	}
	runtime.mu.Lock()
	state, media, audio := runtime.state.State, runtime.media, runtime.audioConn
	runtime.mu.Unlock()
	if state != "ended" || media != nil || audio != nil {
		t.Fatalf("runtime after matching CANCEL: state=%q media=%v audio=%v", state, media, audio)
	}
	if got := strings.Trim(strings.Join(strings.Fields(fmt.Sprint(responses)), " "), "[]"); got != "100 180 200 487" {
		t.Fatalf("CANCEL responses=%v, want [100 180 200 487]", responses)
	}
}

func TestIncomingCancelWaitsForFinalAnswerCommit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime := newCallRuntime(&Service{
		cfg:          Config{LocalIP: net.ParseIP("192.0.2.10")},
		network:      localMediaIMSNetwork{},
		lifecycleCtx: ctx,
	})
	defer runtime.finish("ended", nil)
	invite := testIncomingInvite("cancel-during-answer@example.test", 1)

	var mu sync.Mutex
	var responses []int
	answerWriteStarted := make(chan struct{})
	allowAnswerWrite := make(chan struct{})
	respond := func(response *sip.Response) error {
		if response.StatusCode == 200 && response.CSeq() != nil && strings.EqualFold(string(response.CSeq().MethodName), "INVITE") {
			close(answerWriteStarted)
			<-allowAnswerWrite
		}
		mu.Lock()
		responses = append(responses, response.StatusCode)
		mu.Unlock()
		return nil
	}
	runtime.handleRequest(invite, respond)
	answerResult := make(chan error, 1)
	go func() { answerResult <- runtime.answer(context.Background()) }()
	select {
	case <-answerWriteStarted:
	case <-time.After(time.Second):
		t.Fatal("answer did not start final response write")
	}

	cancelRequest := sip.NewRequest(sip.CANCEL, invite.Recipient)
	cancelRequest.AppendHeader(sip.NewHeader("Call-ID", "cancel-during-answer@example.test"))
	cancelRequest.AppendHeader(sip.NewHeader("CSeq", "1 CANCEL"))
	cancelDone := make(chan struct{})
	go func() {
		runtime.handleRequest(cancelRequest, respond)
		close(cancelDone)
	}()
	select {
	case <-cancelDone:
		t.Fatal("CANCEL completed before the initial 200 OK write committed")
	case <-time.After(100 * time.Millisecond):
	}

	close(allowAnswerWrite)
	if err := <-answerResult; err != nil {
		t.Fatalf("answer incoming call: %v", err)
	}
	select {
	case <-cancelDone:
	case <-time.After(time.Second):
		t.Fatal("CANCEL did not finish after final response committed")
	}
	mu.Lock()
	got := append([]int(nil), responses...)
	mu.Unlock()
	if len(got) != 4 || got[0] != 100 || got[1] != 180 || got[2] != 200 || got[3] != 481 {
		t.Fatalf("responses=%v, want [100 180 200 481]", got)
	}
}

func testIncomingInvite(callID string, sequence uint32) *sip.Request {
	invite := sip.NewRequest(sip.INVITE, sip.Uri{User: "callee", Host: "ims.example.test"})
	invite.AppendHeader(sip.NewHeader("From", "<sip:caller@ims.example.test>;tag=remote"))
	invite.AppendHeader(sip.NewHeader("To", "<sip:callee@ims.example.test>"))
	invite.AppendHeader(sip.NewHeader("Call-ID", callID))
	invite.AppendHeader(sip.NewHeader("CSeq", fmt.Sprintf("%d INVITE", sequence)))
	invite.SetBody([]byte("v=0\r\nc=IN IP4 192.0.2.20\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"))
	return invite
}

type trackedPacketConn struct {
	net.PacketConn
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *trackedPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

type blockingMediaIMSNetwork struct {
	listenStarted sync.Once
	listenSignal  chan struct{}
	allowListen   chan struct{}
	packet        *trackedPacketConn
}

func (n *blockingMediaIMSNetwork) DialContext(context.Context, string, net.Addr, string, DialOptions) (net.Conn, error) {
	return nil, errors.New("dial is not used by incoming-call media tests")
}

func (n *blockingMediaIMSNetwork) HasLocalIP([]byte) bool { return true }

func (n *blockingMediaIMSNetwork) ListenPacket(context.Context, string, net.Addr) (net.PacketConn, error) {
	n.listenStarted.Do(func() { close(n.listenSignal) })
	<-n.allowListen
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return nil, err
	}
	n.packet = &trackedPacketConn{PacketConn: conn, closed: make(chan struct{})}
	return n.packet, nil
}

func (n *blockingMediaIMSNetwork) ListenTCP(context.Context, *net.TCPAddr) (net.Listener, error) {
	return nil, errors.New("TCP is not used by incoming-call media tests")
}

func (n *blockingMediaIMSNetwork) LocalIP() []byte { return net.ParseIP("192.0.2.10") }

func (n *blockingMediaIMSNetwork) ResolveIP(context.Context, string, bool) ([]byte, error) {
	return net.ParseIP("192.0.2.20"), nil
}

func TestIncomingO2BandwidthEfficientAMRInviteRings(t *testing.T) {
	body := "v=0\r\n" +
		"o=ccs 1 1 IN IP6 2001:db8::47\r\n" +
		"s=-\r\nc=IN IP6 2001:db8::47\r\nt=0 0\r\n" +
		"m=audio 41268 RTP/AVP 96 97 99 98\r\n" +
		"a=ptime:20\r\na=rtpmap:96 AMR/8000\r\n" +
		"a=fmtp:96 mode-set=0,2,4,7;mode-change-period=2;mode-change-neighbor=1;max-red=0\r\n" +
		"a=rtpmap:97 AMR/8000\r\na=fmtp:97 mode-set=7;max-red=0\r\n" +
		"a=rtpmap:99 AMR-WB/16000\r\na=rtpmap:98 telephone-event/8000\r\n"
	raw := "INVITE sip:[2001:db8::10]:5063 SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP [2001:db8::4]:6060;oc-algo=\"LOSS\";oc;branch=z9hG4bK-o2-real\r\n" +
		"From: <sip:+8618907313060@uk.pri.o2.com;user=phone>;tag=remote\r\n" +
		"To: <sip:+447831803313@ims.mnc010.mcc234.3gppnetwork.org;user=phone>\r\n" +
		"Call-ID: o2-incoming@example.test\r\nCSeq: 1 INVITE\r\n" +
		"Content-Type: application/sdp\r\n" + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body
	message, err := sip.ParseMessage([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	request := message.(*sip.Request)
	runtime := newCallRuntime(&Service{cfg: Config{LocalIP: net.ParseIP("2001:db8::10")}})
	var responses []*sip.Response
	runtime.handleRequest(request, func(response *sip.Response) error {
		responses = append(responses, response)
		return nil
	})
	state := runtime.snapshot()
	if state.State != "incoming" || state.Codec != "AMR" || runtime.amrOctetAligned {
		t.Fatalf("incoming state=%+v octetAligned=%v", state, runtime.amrOctetAligned)
	}
	if len(responses) != 2 || responses[0].StatusCode != 100 || responses[1].StatusCode != 180 {
		t.Fatalf("responses=%v, want [100 180]", responses)
	}
	for _, response := range responses {
		via := response.Via().Value()
		if strings.Count(via, "branch=") != 1 || !strings.Contains(via, `oc-algo="LOSS";oc;branch=z9hG4bK-o2-real`) {
			t.Fatalf("invalid O2 response Via: %s", via)
		}
	}
	ringingTag, ok := responses[1].To().Params.Get("tag")
	if !ok || ringingTag == "" {
		t.Fatal("180 Ringing did not establish a local To tag")
	}
	answer := newIncomingDialogResponse(request, 200, "OK", runtime.localSDP(49170), runtime.incomingToTag)
	answerTag, _ := answer.To().Params.Get("tag")
	if answerTag != ringingTag {
		t.Fatalf("dialog To tag changed between 180 and 200: %q != %q", ringingTag, answerTag)
	}
}

func TestNetwork487UsesProvisionalQ850ReasonWhenFinalHasNone(t *testing.T) {
	response := sip.NewResponse(487, "Request Terminated")
	err := callRejectionErrorWithFallback(response, `Q.850;cause=20;text="Subscriber absent"`)
	if err == nil || !strings.Contains(err.Error(), "Q.850 20") || !strings.Contains(err.Error(), "被叫暂时不可达") {
		t.Fatalf("fallback Q.850 error = %v", err)
	}
}

func TestNetwork487PrefersFinalReasonOverProvisionalReason(t *testing.T) {
	response := sip.NewResponse(487, "Request Terminated")
	response.AppendHeader(sip.NewHeader("Reason", `Q.850;cause=127;text="Interworking"`))
	err := callRejectionErrorWithFallback(response, `Q.850;cause=20;text="Subscriber absent"`)
	if err == nil || !strings.Contains(err.Error(), "Q.850 127") || strings.Contains(err.Error(), "Q.850 20") {
		t.Fatalf("final Q.850 error = %v", err)
	}
}

func TestQ850InterworkingReasonIsPreserved(t *testing.T) {
	response := sip.NewResponse(487, "Request Terminated")
	response.AppendHeader(sip.NewHeader("Reason", `Q.850;cause=127;text="Interworking"`))
	err := callRejectionError(response)
	if err == nil || !strings.Contains(err.Error(), "Q.850 127") || !strings.Contains(err.Error(), "互通失败") {
		t.Fatalf("Q.850 interworking error = %v", err)
	}
}

func TestQ850ReasonDoesNotMatchSubstrings(t *testing.T) {
	for _, reason := range []string{`Q.850;cause=1270`, `SIP;cause=487;text="Q.850 cause=127"`, `Q.850;cause=16;text="cause=127"`} {
		response := sip.NewResponse(487, "Request Terminated")
		response.AppendHeader(sip.NewHeader("Reason", reason))
		if strings.Contains(callRejectionError(response).Error(), "Q.850 127 互通失败") {
			t.Fatalf("misclassified %s", reason)
		}
	}
	response := sip.NewResponse(487, "Request Terminated")
	response.AppendHeader(sip.NewHeader("Reason", `Q.850; cause = 127; text="Interworking"`))
	if !strings.Contains(callRejectionError(response).Error(), "Q.850 127 互通失败") {
		t.Fatal("whitespace cause was not recognized")
	}
}

func TestPRACKUsesEarlyDialogTargetAndRouteSet(t *testing.T) {
	service := &Service{
		cfg: Config{
			LocalIP:    net.ParseIP("2001:db8::10"),
			PCSCFAddr:  "[2001:db8::20]:5060",
			HomeDomain: "ims.example.test",
			PublicURI:  "sip:subscriber@ims.example.test",
			Template: policy.IMSRegisterTemplate{
				IncludePANIAuthenticated: true,
			},
		},
		registeredMSISDN: "+447831803313",
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{
			LocalPortC: 5064,
			LocalPortS: 5063,
		}},
	}
	runtime := newCallRuntime(service)
	runtime.localTag = "local-tag"
	runtime.inviteCSeq = 7
	runtime.lastRSeq = "2"

	response := sip.NewResponse(183, "Session Progress")
	response.AppendHeader(sip.NewHeader("To", "<tel:+8618907313060>;tag=remote-tag"))
	response.AppendHeader(sip.NewHeader("Contact", "<sip:tas@[2001:db8::40]:6060>"))
	response.AppendHeader(sip.NewHeader("Record-Route", "<sip:edge-a.example.test;lr>"))
	response.AppendHeader(sip.NewHeader("Record-Route", "<sip:edge-b.example.test;lr>"))
	runtime.updateDialogFromResponse(response)

	wire, err := runtime.buildRequest(sip.PRACK, "+8618907313060", "call@example.test", 8, nil)
	if err != nil {
		t.Fatal(err)
	}
	message := string(wire)
	for _, want := range []string{
		"PRACK sip:tas@[2001:db8::40]:6060 SIP/2.0",
		"To: <tel:+8618907313060>;tag=remote-tag",
		"Route: <sip:edge-b.example.test;lr>\r\nRoute: <sip:edge-a.example.test;lr>",
		"RAck: 2 7 INVITE",
		"P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=000000000000;network-provided",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("PRACK missing %q\n%s", want, message)
		}
	}
}

func TestStaleInviteResponseCannotMutateNextCallDialog(t *testing.T) {
	runtime := &callRuntime{state: CallState{State: "outgoing", CallID: "new-call"}}
	response := sip.NewResponse(183, "Session Progress")
	response.AppendHeader(sip.NewHeader("To", "<tel:888>;tag=stale-tag"))
	response.AppendHeader(sip.NewHeader("Contact", "<sip:stale@example.test>"))
	if runtime.updateDialogFromResponseForCall(response, "old-call") {
		t.Fatal("stale response was accepted")
	}
	if runtime.remoteTag != "" || runtime.remoteTarget != "" {
		t.Fatalf("stale dialog leaked: tag=%q target=%q", runtime.remoteTag, runtime.remoteTarget)
	}
}

func TestHeaderAddressURI(t *testing.T) {
	for input, want := range map[string]string{
		"<sip:tas@[2001:db8::40]:6060>;expires=600": "sip:tas@[2001:db8::40]:6060",
		"sip:tas@example.test;expires=600":          "sip:tas@example.test",
	} {
		if got := headerAddressURI(input); got != want {
			t.Errorf("headerAddressURI(%q) = %q; want %q", input, got, want)
		}
	}
}

func TestCancelMatchesOriginalInviteTransaction(t *testing.T) {
	service := &Service{
		cfg: Config{
			LocalIP:    net.ParseIP("2001:db8::10"),
			PCSCFAddr:  "[2001:db8::20]:5060",
			HomeDomain: "ims.example.test",
			PublicURI:  "sip:subscriber@ims.example.test",
		},
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{LocalPortC: 5064}},
	}
	runtime := newCallRuntime(service)
	runtime.localTag = "local-tag"
	runtime.remoteTag = "provisional-tag"
	runtime.inviteBranch = "z9hG4bK.original-branch"
	runtime.inviteCSeq = 7

	wire, err := runtime.buildRequest(sip.CANCEL, "+8618907313060", "call@example.test", 99, nil)
	if err != nil {
		t.Fatal(err)
	}
	message := string(wire)
	for _, want := range []string{
		"CANCEL tel:+8618907313060 SIP/2.0",
		"branch=z9hG4bK.original-branch;rport",
		"To: <tel:+8618907313060>\r\n",
		"CSeq: 7 CANCEL",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("CANCEL missing %q\n%s", want, message)
		}
	}
	if strings.Contains(message, "To: <tel:+8618907313060>;tag=") {
		t.Fatalf("CANCEL must not copy the provisional To-tag\n%s", message)
	}
}

func TestATTInviteIncludesPANIWithoutNetworkProvided(t *testing.T) {
	service := &Service{
		cfg: Config{
			LocalIP:    net.ParseIP("2001:db8::10"),
			PCSCFAddr:  "[2001:db8::20]:5060",
			HomeDomain: "one.att.net",
			Realm:      "one.att.net",
			PublicURI:  "sip:310280229159884@one.att.net",
			Template: policy.IMSRegisterTemplate{
				ID:                        "apple_att_redpocket_us",
				FixedPANI:                 "IEEE-802.11;i-wlan-node-id=000000000000",
				IncludePANI:               true,
				IncludePANIAuthenticated:  false,
				IncludePAccessNetworkInfo: true,
				SupportPEarlyMedia:        true,
				EarlyMediaNeedsHeader:     true,
			},
		},
		registeredMSISDN: "+12132810184",
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{LocalPortC: 5064, LocalPortS: 5063}},
	}
	wire, err := newCallRuntime(service).buildRequest(sip.INVITE, "+18002428478", "att-pani@example.test", 1, []byte("v=0\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	msg := string(wire)
	for _, want := range []string{
		"P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=000000000000\r\n",
		"P-Early-Media: supported\r\n",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("AT&T INVITE missing %q\n%s", want, msg)
		}
	}
	if strings.Contains(msg, ";network-provided") {
		t.Fatalf("AT&T INVITE must not include ;network-provided\n%s", msg)
	}
}

func TestCallSignalingHookReceivesInviteAndResponseEvents(t *testing.T) {
	type sigEvent struct {
		event  string
		fields map[string]string
	}
	var (
		mu     sync.Mutex
		events []sigEvent
	)
	service := refreshTestService(t, true, func(rt *transportRuntime, request *sip.Request) {
		if request.Method != sip.INVITE {
			return
		}
		prog := sip.NewResponseFromRequest(request, 183, "Session Progress", []byte("v=0\r\nc=IN IP4 192.0.2.20\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"))
		prog.To().Params.Add("tag", "att-early")
		prog.AppendHeader(sip.NewHeader("P-Early-Media", "sendonly"))
		prog.AppendHeader(sip.NewHeader("Reason", `SIP;cause=183;text="Early Media"`))
		rt.publishResponse(prog)

		rej := sip.NewResponseFromRequest(request, 480, "Temporarily Unavailable", nil)
		rej.To().Params.Add("tag", "att-early")
		rej.AppendHeader(sip.NewHeader("Warning", `399 ims.att.net "Missing Location"`))
		rt.publishResponse(rej)
	})
	service.cfg.Template.FixedPANI = "IEEE-802.11;i-wlan-node-id=000000000000"
	service.cfg.Template.IncludePANI = true
	service.cfg.Template.IncludePANIAuthenticated = false
	service.cfg.Template.IncludePAccessNetworkInfo = true
	service.cfg.Template.SupportPEarlyMedia = true
	service.cfg.Template.EarlyMediaNeedsHeader = true
	service.cfg.OnCallSignaling = func(event string, fields map[string]string) {
		mu.Lock()
		copied := make(map[string]string, len(fields))
		for k, v := range fields {
			copied[k] = v
		}
		events = append(events, sigEvent{event: event, fields: copied})
		mu.Unlock()
	}
	service.network = localMediaIMSNetwork{}
	service.calls = newCallRuntime(service)
	t.Cleanup(func() { service.calls.finish("ended", nil) })

	if err := service.DialCall(context.Background(), "+18002428478"); err != nil {
		t.Fatalf("DialCall: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if service.CallStatus().State == "failed" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) < 3 {
		t.Fatalf("events = %+v, want >= 3", events)
	}
	if events[0].event != "invite_sent" || events[0].fields["pani"] != "IEEE-802.11;i-wlan-node-id=000000000000" || events[0].fields["p_early_media"] != "supported" {
		t.Fatalf("invite_sent = %+v", events[0])
	}
	if events[1].event != "invite_response" || events[1].fields["status"] != "183" || events[1].fields["p_early_media"] != "sendonly" || events[1].fields["sip_reason"] != `SIP;cause=183;text="Early Media"` {
		t.Fatalf("first response = %+v", events[1])
	}
	if events[2].event != "invite_response" || events[2].fields["status"] != "480" || events[2].fields["warning"] != `399 ims.att.net "Missing Location"` {
		t.Fatalf("second response = %+v", events[2])
	}
}

func TestIncomingInvite100RelAndSessionTimerHeaders(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := &Service{
		cfg: Config{
			LocalIP:        net.ParseIP("2001:db8::10"),
			PCSCFAddr:      "[2001:db8::20]:5060",
			HomeDomain:     "one.att.net",
			Realm:          "one.att.net",
			PublicURI:      "sip:310280229210637@one.att.net",
			IMSI:           "310280229210637",
			SIPInstanceURN: "urn:gsma:imei:35123456-789012-3",
			UserAgent:      "Proletarius/0.04",
			Template: policy.IMSRegisterTemplate{
				ID:                        "apple_att_redpocket_us",
				FixedPANI:                 "IEEE-802.11;i-wlan-node-id=000000000000",
				IncludePANI:               true,
				IncludePANIAuthenticated:  false,
				IncludePAccessNetworkInfo: true,
				SupportPEarlyMedia:        true,
				EarlyMediaNeedsHeader:     true,
			},
		},
		network:          localMediaIMSNetwork{},
		lifecycleCtx:     ctx,
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{LocalPortS: 5063, LocalPortC: 5064}},
	}
	runtime := newCallRuntime(service)
	defer runtime.finish("ended", nil)

	invite := testIncomingInvite("incoming-100rel@example.test", 1)
	invite.AppendHeader(sip.NewHeader("Require", "100rel"))
	invite.AppendHeader(sip.NewHeader("Supported", "100rel,timer"))
	invite.AppendHeader(sip.NewHeader("Session-Expires", "2280;refresher=uac"))

	var (
		mu        sync.Mutex
		responses []*sip.Response
	)
	respond := func(response *sip.Response) error {
		mu.Lock()
		responses = append(responses, response)
		mu.Unlock()
		return nil
	}
	runtime.handleRequest(invite, respond)

	mu.Lock()
	if len(responses) != 2 || responses[0].StatusCode != 100 || responses[1].StatusCode != 180 {
		mu.Unlock()
		t.Fatalf("responses=%v, want [100 180]", responses)
	}
	ring := responses[1]
	mu.Unlock()

	if c := ring.GetHeader("Contact"); c == nil || !strings.Contains(c.Value(), ":5063") {
		t.Fatalf("180 Contact = %v", c)
	}
	if reqHdr := ring.GetHeader("Require"); reqHdr == nil || !strings.Contains(strings.ToLower(reqHdr.Value()), "100rel") {
		t.Fatalf("180 Require = %v", reqHdr)
	}
	if rseq := ring.GetHeader("RSeq"); rseq == nil || rseq.Value() != "1" {
		t.Fatalf("180 RSeq = %v", rseq)
	}
	if pani := ring.GetHeader("P-Access-Network-Info"); pani == nil || pani.Value() != "IEEE-802.11;i-wlan-node-id=000000000000" {
		t.Fatalf("180 PANI = %v", pani)
	}
	if pem := ring.GetHeader("P-Early-Media"); pem == nil || pem.Value() != "supported" {
		t.Fatalf("180 P-Early-Media = %v", pem)
	}

	toTag, _ := ring.To().Params.Get("tag")
	prack := sip.NewRequest(sip.PRACK, invite.Recipient)
	prack.AppendHeader(sip.NewHeader("From", invite.From().Value()))
	prack.AppendHeader(sip.NewHeader("To", invite.To().Value()+";tag="+toTag))
	prack.AppendHeader(sip.NewHeader("Call-ID", "incoming-100rel@example.test"))
	prack.AppendHeader(sip.NewHeader("CSeq", "2 PRACK"))
	prack.AppendHeader(sip.NewHeader("RAck", "1 1 INVITE"))
	runtime.handleRequest(prack, respond)

	if err := runtime.answer(ctx); err != nil {
		t.Fatalf("answer failed: %v", err)
	}

	mu.Lock()
	var finalOK *sip.Response
	for _, r := range responses {
		if r.StatusCode == 200 && r.CSeq() != nil && r.CSeq().MethodName == sip.INVITE {
			finalOK = r
		}
	}
	mu.Unlock()
	if finalOK == nil {
		t.Fatal("missing 200 OK for INVITE")
	}
	if se := finalOK.GetHeader("Session-Expires"); se == nil || se.Value() != "2280;refresher=uac" {
		t.Fatalf("200 Session-Expires = %v", se)
	}
	if reqHdr := finalOK.GetHeader("Require"); reqHdr == nil || !strings.Contains(strings.ToLower(reqHdr.Value()), "timer") {
		t.Fatalf("200 Require = %v", reqHdr)
	}
	if pani := finalOK.GetHeader("P-Access-Network-Info"); pani == nil || pani.Value() != "IEEE-802.11;i-wlan-node-id=000000000000" {
		t.Fatalf("200 PANI = %v", pani)
	}
	if len(finalOK.Body()) == 0 {
		t.Fatal("expected SDP body in 200 OK when no 183 early SDP was sent")
	}
}

func TestIncomingATTPreconditionInviteFlowAndUASBye(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writeCh := make(chan sipWriteTask, 8)
	service := &Service{
		cfg: Config{
			LocalIP:        net.ParseIP("2001:db8::10"),
			PCSCFAddr:      "[2001:db8::20]:5060",
			HomeDomain:     "one.att.net",
			Realm:          "one.att.net",
			PublicURI:      "sip:310280229210637@one.att.net",
			IMSI:           "310280229210637",
			SIPInstanceURN: "urn:gsma:imei:35123456-789012-3",
			Template: policy.IMSRegisterTemplate{
				ID:                        "apple_att_redpocket_us",
				FixedPANI:                 "IEEE-802.11;i-wlan-node-id=000000000000",
				IncludePANI:               true,
				IncludePANIAuthenticated:  false,
				IncludePAccessNetworkInfo: true,
				SupportPEarlyMedia:        true,
				EarlyMediaNeedsHeader:     true,
			},
		},
		network:      localMediaIMSNetwork{},
		lifecycleCtx: ctx,
		transportRuntime: &transportRuntime{
			policy:     ipsec3gpp.Policy{LocalPortS: 5063, LocalPortC: 5064},
			tcpWriteCh: writeCh,
		},
	}
	runtime := newCallRuntime(service)
	defer runtime.finish("ended", nil)

	invite := sip.NewRequest(sip.INVITE, sip.Uri{User: "310280229210637", Host: "2001:db8::10"})
	invite.AppendHeader(sip.NewHeader("Via", "SIP/2.0/TCP [2001:db8::20]:6000;branch=z9hG4bK-att-1"))
	invite.AppendHeader(sip.NewHeader("From", `"Caller" <sip:+12132810184@one.att.net>;tag=att-caller`))
	invite.AppendHeader(sip.NewHeader("To", "<sip:+14027998999@one.att.net>"))
	invite.AppendHeader(sip.NewHeader("Call-ID", "att-precond@example.test"))
	invite.AppendHeader(sip.NewHeader("CSeq", "1 INVITE"))
	invite.AppendHeader(sip.NewHeader("Contact", "<sip:tas@[2001:db8::40]:6060>"))
	invite.AppendHeader(sip.NewHeader("Record-Route", "<sip:edge1@att.net;lr>"))
	invite.AppendHeader(sip.NewHeader("Record-Route", "<sip:edge2@att.net;lr>"))
	invite.AppendHeader(sip.NewHeader("Require", "100rel, precondition"))
	invite.AppendHeader(sip.NewHeader("Supported", "100rel,timer,precondition"))
	invite.AppendHeader(sip.NewHeader("Session-Expires", "1800;refresher=uac"))
	invite.SetBody([]byte("v=0\r\nc=IN IP6 2001:db8::40\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=curr:qos local none\r\na=curr:qos remote none\r\na=des:qos mandatory local sendrecv\r\na=des:qos mandatory remote sendrecv\r\n"))

	var (
		mu        sync.Mutex
		responses []*sip.Response
	)
	respond := func(response *sip.Response) error {
		mu.Lock()
		responses = append(responses, response)
		mu.Unlock()
		return nil
	}
	runtime.handleRequest(invite, respond)

	mu.Lock()
	if len(responses) != 2 || responses[0].StatusCode != 100 || responses[1].StatusCode != 183 {
		mu.Unlock()
		t.Fatalf("initial precondition responses=%v, want [100 183]", responses)
	}
	r183 := responses[1]
	mu.Unlock()
	if !strings.Contains(string(r183.Body()), "a=curr:qos local sendrecv") {
		t.Fatalf("183 missing precondition SDP answer:\n%s", r183.Body())
	}
	if reqHdr := r183.GetHeader("Require"); reqHdr == nil || !strings.Contains(strings.ToLower(reqHdr.Value()), "100rel") || !strings.Contains(strings.ToLower(reqHdr.Value()), "precondition") {
		t.Fatalf("183 Require = %v", reqHdr)
	}
	toTag, _ := r183.To().Params.Get("tag")

	prack1 := sip.NewRequest(sip.PRACK, invite.Recipient)
	prack1.AppendHeader(sip.NewHeader("From", invite.From().Value()))
	prack1.AppendHeader(sip.NewHeader("To", invite.To().Value()+";tag="+toTag))
	prack1.AppendHeader(sip.NewHeader("Call-ID", "att-precond@example.test"))
	prack1.AppendHeader(sip.NewHeader("CSeq", "2 PRACK"))
	prack1.AppendHeader(sip.NewHeader("RAck", "1 1 INVITE"))
	runtime.handleRequest(prack1, respond)

	mu.Lock()
	for _, r := range responses {
		if r.StatusCode == 180 {
			mu.Unlock()
			t.Fatal("180 Ringing sent prematurely before precondition UPDATE")
		}
	}
	mu.Unlock()

	updateReq := sip.NewRequest(sip.UPDATE, invite.Recipient)
	updateReq.AppendHeader(sip.NewHeader("From", invite.From().Value()))
	updateReq.AppendHeader(sip.NewHeader("To", invite.To().Value()+";tag="+toTag))
	updateReq.AppendHeader(sip.NewHeader("Call-ID", "att-precond@example.test"))
	updateReq.AppendHeader(sip.NewHeader("CSeq", "3 UPDATE"))
	updateReq.AppendHeader(sip.NewHeader("Session-Expires", "1800;refresher=uac"))
	updateReq.SetBody([]byte("v=0\r\nc=IN IP6 2001:db8::40\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=curr:qos local sendrecv\r\na=curr:qos remote sendrecv\r\na=des:qos mandatory local sendrecv\r\na=des:qos mandatory remote sendrecv\r\n"))
	runtime.handleRequest(updateReq, respond)

	mu.Lock()
	var updateOK, ringing180 *sip.Response
	for _, r := range responses {
		if r.StatusCode == 200 && r.CSeq() != nil && r.CSeq().MethodName == sip.UPDATE {
			updateOK = r
		}
		if r.StatusCode == 180 {
			ringing180 = r
		}
	}
	mu.Unlock()
	if updateOK == nil || len(updateOK.Body()) == 0 {
		t.Fatalf("missing 200 OK with SDP for UPDATE: %v", updateOK)
	}
	if ringing180 == nil || ringing180.GetHeader("RSeq") == nil || ringing180.GetHeader("RSeq").Value() != "2" {
		t.Fatalf("missing deferred 180 Ringing with RSeq 2: %v", ringing180)
	}

	prack2 := sip.NewRequest(sip.PRACK, invite.Recipient)
	prack2.AppendHeader(sip.NewHeader("From", invite.From().Value()))
	prack2.AppendHeader(sip.NewHeader("To", invite.To().Value()+";tag="+toTag))
	prack2.AppendHeader(sip.NewHeader("Call-ID", "att-precond@example.test"))
	prack2.AppendHeader(sip.NewHeader("CSeq", "4 PRACK"))
	prack2.AppendHeader(sip.NewHeader("RAck", "2 1 INVITE"))
	runtime.handleRequest(prack2, respond)

	if err := runtime.answer(ctx); err != nil {
		t.Fatalf("answer failed: %v", err)
	}
	mu.Lock()
	var inviteOK *sip.Response
	for _, r := range responses {
		if r.StatusCode == 200 && r.CSeq() != nil && r.CSeq().MethodName == sip.INVITE {
			inviteOK = r
		}
	}
	mu.Unlock()
	if inviteOK == nil {
		t.Fatal("missing 200 OK for INVITE")
	}
	if len(inviteOK.Body()) != 0 {
		t.Fatalf("200 OK must omit duplicate SDP after reliable 183+PRACK per RFC 6337, got %d bytes", len(inviteOK.Body()))
	}

	ack := sip.NewRequest(sip.ACK, invite.Recipient)
	ack.AppendHeader(sip.NewHeader("From", invite.From().Value()))
	ack.AppendHeader(sip.NewHeader("To", inviteOK.To().Value()))
	ack.AppendHeader(sip.NewHeader("Call-ID", "att-precond@example.test"))
	ack.AppendHeader(sip.NewHeader("CSeq", "1 ACK"))
	runtime.handleRequest(ack, respond)
	if got := runtime.snapshot().State; got != "active" {
		t.Fatalf("state after ACK = %q, want active", got)
	}

	gotBye := make(chan string, 1)
	go func() {
		task := <-writeCh
		if task.done != nil {
			task.done <- nil
		}
		gotBye <- string(task.payload)
	}()
	if err := runtime.hangup(ctx); err != nil {
		t.Fatalf("hangup failed: %v", err)
	}
	bye := <-gotBye
	for _, want := range []string{
		"BYE sip:tas@[2001:db8::40]:6060 SIP/2.0",
		"From: <sip:+14027998999@one.att.net>;tag=" + toTag,
		"To: <sip:+12132810184@one.att.net>;tag=att-caller",
		"Route: <sip:edge1@att.net;lr>\r\nRoute: <sip:edge2@att.net;lr>",
	} {
		if !strings.Contains(bye, want) {
			t.Errorf("UAS BYE missing %q\n%s", want, bye)
		}
	}
}

func TestIncomingATTSupported100RelPreconditionFlow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := &Service{
		cfg: Config{
			LocalIP:        net.ParseIP("2001:db8::10"),
			PCSCFAddr:      "[2001:db8::20]:5060",
			HomeDomain:     "one.att.net",
			Realm:          "one.att.net",
			PublicURI:      "sip:310280229210637@one.att.net",
			IMSI:           "310280229210637",
			SIPInstanceURN: "urn:gsma:imei:35123456-789012-3",
		},
		network:          localMediaIMSNetwork{},
		lifecycleCtx:     ctx,
		transportRuntime: &transportRuntime{policy: ipsec3gpp.Policy{LocalPortS: 5063, LocalPortC: 5064}},
	}
	runtime := newCallRuntime(service)
	defer runtime.finish("ended", nil)

	invite := sip.NewRequest(sip.INVITE, sip.Uri{User: "310280229210637", Host: "2001:db8::10"})
	invite.AppendHeader(sip.NewHeader("Via", "SIP/2.0/TCP [2001:db8::20]:6000;branch=z9hG4bK-att-sup"))
	invite.AppendHeader(sip.NewHeader("From", "<sip:+15032107299@one.att.net>;tag=att-sup"))
	invite.AppendHeader(sip.NewHeader("To", "<sip:+12132810184@one.att.net>"))
	invite.AppendHeader(sip.NewHeader("Call-ID", "att-sup-100rel@example.test"))
	invite.AppendHeader(sip.NewHeader("CSeq", "1 INVITE"))
	invite.AppendHeader(sip.NewHeader("Supported", "tdialog,100rel"))
	invite.SetBody([]byte("v=0\r\nc=IN IP6 2001:db8::40\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=curr:qos local none\r\na=curr:qos remote none\r\na=des:qos mandatory local sendrecv\r\na=des:qos mandatory remote sendrecv\r\n"))

	var (
		mu        sync.Mutex
		responses []*sip.Response
	)
	respond := func(response *sip.Response) error {
		mu.Lock()
		responses = append(responses, response)
		mu.Unlock()
		return nil
	}
	runtime.handleRequest(invite, respond)

	mu.Lock()
	if len(responses) != 2 || responses[0].StatusCode != 100 || responses[1].StatusCode != 183 {
		mu.Unlock()
		t.Fatalf("responses=%v, want [100 183]", responses)
	}
	r183 := responses[1]
	mu.Unlock()
	if reqHdr := r183.GetHeader("Require"); reqHdr == nil || strings.ToLower(reqHdr.Value()) != "100rel" {
		t.Fatalf("183 Require=%v, want 100rel only", reqHdr)
	}
	if rseq := r183.GetHeader("RSeq"); rseq == nil || rseq.Value() != "1" {
		t.Fatalf("183 RSeq=%v, want 1", rseq)
	}
	if !strings.Contains(string(r183.Body()), "a=curr:qos local sendrecv") {
		t.Fatalf("183 missing precondition SDP:\n%s", r183.Body())
	}
	toTag, _ := r183.To().Params.Get("tag")

	prack := sip.NewRequest(sip.PRACK, invite.Recipient)
	prack.AppendHeader(sip.NewHeader("From", invite.From().Value()))
	prack.AppendHeader(sip.NewHeader("To", invite.To().Value()+";tag="+toTag))
	prack.AppendHeader(sip.NewHeader("Call-ID", "att-sup-100rel@example.test"))
	prack.AppendHeader(sip.NewHeader("CSeq", "2 PRACK"))
	prack.AppendHeader(sip.NewHeader("RAck", "1 1 INVITE"))
	runtime.handleRequest(prack, respond)

	mu.Lock()
	for _, r := range responses {
		if r.StatusCode == 180 {
			mu.Unlock()
			t.Fatal("180 sent before precondition UPDATE")
		}
	}
	mu.Unlock()

	updateReq := sip.NewRequest(sip.UPDATE, invite.Recipient)
	updateReq.AppendHeader(sip.NewHeader("From", invite.From().Value()))
	updateReq.AppendHeader(sip.NewHeader("To", invite.To().Value()+";tag="+toTag))
	updateReq.AppendHeader(sip.NewHeader("Call-ID", "att-sup-100rel@example.test"))
	updateReq.AppendHeader(sip.NewHeader("CSeq", "3 UPDATE"))
	updateReq.SetBody([]byte("v=0\r\nc=IN IP6 2001:db8::40\r\nm=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=curr:qos local sendrecv\r\na=curr:qos remote sendrecv\r\na=des:qos mandatory local sendrecv\r\na=des:qos mandatory remote sendrecv\r\n"))
	runtime.handleRequest(updateReq, respond)

	mu.Lock()
	var updateOK, ringing180 *sip.Response
	for _, r := range responses {
		if r.StatusCode == 200 && r.CSeq() != nil && r.CSeq().MethodName == sip.UPDATE {
			updateOK = r
		}
		if r.StatusCode == 180 {
			ringing180 = r
		}
	}
	mu.Unlock()
	if updateOK == nil || len(updateOK.Body()) == 0 {
		t.Fatalf("missing 200 OK with SDP for UPDATE: %v", updateOK)
	}
	if ringing180 == nil || ringing180.GetHeader("RSeq") != nil {
		t.Fatalf("expected unreliable deferred 180 Ringing, got %v", ringing180)
	}

	if err := runtime.answer(ctx); err != nil {
		t.Fatalf("answer failed: %v", err)
	}
	mu.Lock()
	var inviteOK *sip.Response
	for _, r := range responses {
		if r.StatusCode == 200 && r.CSeq() != nil && r.CSeq().MethodName == sip.INVITE {
			inviteOK = r
		}
	}
	mu.Unlock()
	if inviteOK == nil || len(inviteOK.Body()) != 0 {
		t.Fatalf("expected bodyless 200 OK after pracked 183, got %v (body=%d)", inviteOK, len(inviteOK.Body()))
	}

	ack := sip.NewRequest(sip.ACK, invite.Recipient)
	ack.AppendHeader(sip.NewHeader("From", invite.From().Value()))
	ack.AppendHeader(sip.NewHeader("To", inviteOK.To().Value()))
	ack.AppendHeader(sip.NewHeader("Call-ID", "att-sup-100rel@example.test"))
	ack.AppendHeader(sip.NewHeader("CSeq", "1 ACK"))
	runtime.handleRequest(ack, respond)
	if got := runtime.snapshot().State; got != "active" {
		t.Fatalf("state after ACK = %q, want active", got)
	}
}

func TestIncomingInviteAcceptsPCMUOnlyOffer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime := newCallRuntime(&Service{
		cfg:          Config{LocalIP: net.ParseIP("192.0.2.10")},
		network:      localMediaIMSNetwork{},
		lifecycleCtx: ctx,
	})
	defer runtime.finish("ended", nil)

	invite := sip.NewRequest(sip.INVITE, sip.Uri{User: "callee", Host: "ims.example.test"})
	invite.AppendHeader(sip.NewHeader("From", "<sip:caller@ims.example.test>;tag=remote"))
	invite.AppendHeader(sip.NewHeader("To", "<sip:callee@ims.example.test>"))
	invite.AppendHeader(sip.NewHeader("Call-ID", "pcmu-only@example.test"))
	invite.AppendHeader(sip.NewHeader("CSeq", "1 INVITE"))
	invite.SetBody([]byte("v=0\r\nc=IN IP4 192.0.2.20\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"))

	var responses []*sip.Response
	runtime.handleRequest(invite, func(response *sip.Response) error {
		responses = append(responses, response)
		return nil
	})
	if len(responses) != 2 || responses[0].StatusCode != 100 || responses[1].StatusCode != 180 {
		t.Fatalf("PCMU responses=%v, want [100 180]", responses)
	}
	if state := runtime.snapshot(); state.Codec != "PCMU" || runtime.payloadType != 0 {
		t.Fatalf("codec=%q pt=%d, want PCMU pt 0", state.Codec, runtime.payloadType)
	}
	if err := runtime.answer(ctx); err != nil {
		t.Fatalf("answer PCMU failed: %v", err)
	}
	if len(responses) != 3 || responses[2].StatusCode != 200 {
		t.Fatalf("expected 200 OK in responses=%v", responses)
	}
	sdp := string(responses[2].Body())
	if !strings.Contains(sdp, "RTP/AVP 0\r\n") || !strings.Contains(sdp, "a=rtpmap:0 PCMU/8000") {
		t.Fatalf("PCMU answer SDP corrupted PT 0:\n%s", sdp)
	}
}

func TestIncomingCallSignalingEvents(t *testing.T) {
	type sigEvent struct {
		event  string
		fields map[string]string
	}
	var (
		mu     sync.Mutex
		events []sigEvent
	)
	service := &Service{
		cfg: Config{
			LocalIP: net.ParseIP("192.0.2.10"),
			OnCallSignaling: func(event string, fields map[string]string) {
				mu.Lock()
				copied := make(map[string]string, len(fields))
				for k, v := range fields {
					copied[k] = v
				}
				events = append(events, sigEvent{event: event, fields: copied})
				mu.Unlock()
			},
		},
	}
	runtime := newCallRuntime(service)
	invite := testIncomingInvite("incoming-sig@example.test", 1)
	runtime.handleRequest(invite, func(*sip.Response) error { return nil })

	cancelReq := sip.NewRequest(sip.CANCEL, invite.Recipient)
	cancelReq.AppendHeader(sip.NewHeader("Call-ID", "incoming-sig@example.test"))
	cancelReq.AppendHeader(sip.NewHeader("CSeq", "1 CANCEL"))
	runtime.handleRequest(cancelReq, func(*sip.Response) error { return nil })

	mu.Lock()
	defer mu.Unlock()
	seen := make(map[string]bool)
	for _, ev := range events {
		seen[ev.event] = true
	}
	for _, want := range []string{"incoming_invite", "incoming_response_sent", "incoming_cancel"} {
		if !seen[want] {
			t.Fatalf("missing signaling event %q in %+v", want, events)
		}
	}
}

func TestAMRRFC4867PackingAllModesAndSID(t *testing.T) {
	for _, ft := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8} {
		bits, ok := amrSpeechBits(ft)
		if !ok {
			t.Fatalf("amrSpeechBits(%d) not ok", ft)
		}
		octets := (bits + 7) / 8
		oa := make([]byte, 2+octets)
		oa[0] = 0xf0
		oa[1] = byte(ft<<3) | 0x04
		for i := 0; i < octets; i++ {
			oa[2+i] = byte(0xa5 ^ (i*19 + ft))
		}
		if unused := octets*8 - bits; unused > 0 {
			oa[len(oa)-1] &= ^byte((1 << unused) - 1)
		}
		be, err := amrOctetAlignedToBandwidthEfficient(oa)
		if err != nil {
			t.Fatalf("ft=%d oa->be: %v", ft, err)
		}
		back, err := amrBandwidthEfficientToOctetAligned(be)
		if err != nil {
			t.Fatalf("ft=%d be->oa: %v", ft, err)
		}
		if !bytes.Equal(back, oa) {
			t.Fatalf("ft=%d roundtrip mismatch:\n got %x\nwant %x", ft, back, oa)
		}
	}
	// NO_DATA (FT=15)
	noData := []byte{0xf0, (15 << 3) | 0x04}
	be, err := amrOctetAlignedToBandwidthEfficient(noData)
	if err != nil {
		t.Fatalf("NO_DATA oa->be: %v", err)
	}
	back, err := amrBandwidthEfficientToOctetAligned(be)
	if err != nil || !bytes.Equal(back, noData) {
		t.Fatalf("NO_DATA roundtrip: got %x err=%v", back, err)
	}
	// Multi-frame BE <-> OA: FT=2 + FT=8
	b2, _ := amrSpeechBits(2)
	b8, _ := amrSpeechBits(8)
	o2, o8 := (b2+7)/8, (b8+7)/8
	multi := make([]byte, 1+2+o2+o8)
	multi[0] = 0xe0
	multi[1] = 0x80 | (2 << 3) | 0x04
	multi[2] = (8 << 3) | 0x04
	multi[3] = 0x55
	multi[3+o2] = 0x3a
	mbe, err := amrOctetAlignedToBandwidthEfficient(multi)
	if err != nil {
		t.Fatalf("multi oa->be: %v", err)
	}
	mback, err := amrBandwidthEfficientToOctetAligned(mbe)
	if err != nil || !bytes.Equal(mback, multi) {
		t.Fatalf("multi roundtrip mismatch: got %x want %x err=%v", mback, multi, err)
	}
}

func TestRemoteSDPSelectsNon7AMRMode(t *testing.T) {
	rt := &callRuntime{
		service: &Service{cfg: Config{LocalIP: net.ParseIP("192.0.2.10")}},
		state:   CallState{Direction: "incoming"},
		amrMode: 7,
	}
	err := rt.applyRemoteSDP([]byte(
		"v=0\r\nc=IN IP4 192.0.2.20\r\nm=audio 40000 RTP/AVP 99\r\n"+
			"a=rtpmap:99 AMR/8000\r\na=fmtp:99 mode-set=0,2,4;octet-align=1\r\n",
	), false)
	if err != nil {
		t.Fatalf("applyRemoteSDP failed: %v", err)
	}
	if rt.state.Codec != "AMR" || rt.amrMode != 4 || !rt.amrOctetAligned {
		t.Fatalf("unexpected state: codec=%s mode=%d oa=%v", rt.state.Codec, rt.amrMode, rt.amrOctetAligned)
	}
	ans := string(rt.localSDP(40002))
	if !strings.Contains(ans, "octet-align=1;mode-set=4;max-red=0") {
		t.Fatalf("expected mode-set=4 in answer SDP:\n%s", ans)
	}
}

func TestCallMediaStatsEmittedOnFinish(t *testing.T) {
	var (
		mu    sync.Mutex
		stats map[string]string
	)
	rt := newCallRuntime(&Service{
		cfg: Config{
			LocalIP: net.ParseIP("192.0.2.10"),
			OnCallSignaling: func(event string, fields map[string]string) {
				if event != "call_media_stats" {
					return
				}
				mu.Lock()
				stats = make(map[string]string, len(fields))
				for k, v := range fields {
					stats[k] = v
				}
				mu.Unlock()
			},
		},
	})
	rt.mu.Lock()
	rt.state = CallState{
		State:             "active",
		Direction:         "incoming",
		CallID:            "stats-call@example.test",
		Codec:             "AMR",
		RTPTransmitted:    120,
		RTPReceived:       95,
		AudioDecodeErrors: 3,
	}
	rt.remoteRTP = &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: 40000}
	rt.payloadType = 97
	rt.amrMode = 4
	rt.amrOctetAligned = false
	rt.rxFirstMs = 142
	rt.rxLost = 2
	rt.rxLate = 1
	rt.rxSSRCChanges = 1
	rt.rxMaxGapMs = 180
	rt.rxFirst2sGaps = 3
	rt.rxFirst2sMaxGap = 155
	rt.mu.Unlock()

	rt.finish("ended", nil)

	mu.Lock()
	defer mu.Unlock()
	if stats == nil {
		t.Fatal("expected call_media_stats event on finish")
	}
	if stats["call_id"] != "stats-call@example.test" || stats["codec"] != "AMR" || stats["rtp_tx"] != "120" || stats["rtp_rx"] != "95" || stats["decode_err"] != "3" || stats["amr_mode"] != "4" || stats["amr_oa"] != "false" {
		t.Fatalf("unexpected call_media_stats: %+v", stats)
	}
	if stats["rx_first_ms"] != "142" || stats["rx_lost"] != "2" || stats["rx_late"] != "1" || stats["rx_ssrc_changes"] != "1" || stats["rx_max_gap_ms"] != "180" || stats["rx_first2s_gaps"] != "3" || stats["rx_first2s_max_gap_ms"] != "155" {
		t.Fatalf("unexpected call_media_stats downlink diag: %+v", stats)
	}
}

func TestStage2CInFlightBYEDoesNotFinishNewerCall(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	writeTasks := make(chan sipWriteTask)
	c := newCallRuntime(&Service{
		cfg: Config{
			LocalIP:    net.ParseIP("127.0.0.1"),
			HomeDomain: "ims.example.test",
			Realm:      "ims.example.test",
			PublicURI:  "sip:100@ims.example.test",
		},
		lifecycleCtx: ctx,
		network:      localMediaIMSNetwork{},
		transportRuntime: &transportRuntime{
			tcpWriteCh: writeTasks,
			policy:     ipsec3gpp.Policy{LocalPortC: 5064, LocalPortS: 5063},
			responses:  make(map[string]map[uint64]chan *sip.Response),
		},
	})
	defer c.finish("ended", nil)
	c.state = CallState{CallID: "call-a@test", State: "active", Direction: "outgoing", Peer: "+100"}
	c.localTag = "local"
	c.remoteTag = "remote"

	done := make(chan error, 1)
	go func() { done <- c.hangupForCall(ctx, "call-a@test") }()

	var task sipWriteTask
	select {
	case task = <-writeTasks:
	case err := <-done:
		t.Fatalf("expected BYE write queued, returned early: %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for BYE write")
	}
	if !strings.HasPrefix(string(task.payload), "BYE ") || !strings.Contains(string(task.payload), "call-a@test") {
		t.Fatalf("unexpected SIP payload: %q", string(task.payload))
	}

	responder := func(*sip.Response) error { return nil }
	remoteBye := sip.NewRequest(sip.BYE, sip.Uri{User: "100", Host: "ims.example.test"})
	remoteBye.AppendHeader(sip.NewHeader("Call-ID", "call-a@test"))
	remoteBye.AppendHeader(sip.NewHeader("CSeq", "2 BYE"))
	remoteBye.AppendHeader(sip.NewHeader("From", "<sip:peer@ims.example.test>;tag=remote"))
	remoteBye.AppendHeader(sip.NewHeader("To", "<sip:100@ims.example.test>;tag=local"))
	c.handleRequest(remoteBye, responder)
	if got := c.snapshot(); got.State != "ended" {
		t.Fatalf("expected call-a ended after remote BYE, got %+v", got)
	}

	c.handleRequest(testIncomingInvite("call-b@test", 3), responder)
	if got := c.snapshot(); got.State != "incoming" || got.CallID != "call-b@test" {
		t.Fatalf("expected call-b incoming before stale BYE finishes, got %+v", got)
	}
	if err := c.hangupForCall(ctx, "call-a@test"); !errors.Is(err, ErrCallIDMismatch) {
		t.Fatalf("expected ErrCallIDMismatch for stale hangupForCall, got %v", err)
	}

	task.done <- nil
	if err := <-done; err != nil {
		t.Fatalf("unexpected error from completed BYE: %v", err)
	}
	if after := c.snapshot(); after.State != "incoming" || after.CallID != "call-b@test" {
		t.Fatalf("stale BYE completion clobbered newer call: %+v", after)
	}
}

func stage2dNewCallRuntime(t *testing.T) (*callRuntime, chan sipWriteTask) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	wt := make(chan sipWriteTask)
	c := newCallRuntime(&Service{
		cfg: Config{
			LocalIP:    net.ParseIP("127.0.0.1"),
			HomeDomain: "ims.example.test",
			Realm:      "ims.example.test",
			PublicURI:  "sip:100@ims.example.test",
		},
		lifecycleCtx: ctx,
		network:      localMediaIMSNetwork{},
		transportRuntime: &transportRuntime{
			tcpWriteCh: wt,
			policy:     ipsec3gpp.Policy{LocalPortC: 5064, LocalPortS: 5063},
			responses:  make(map[string]map[uint64]chan *sip.Response),
		},
	})
	t.Cleanup(func() { cancel(); c.finish("ended", nil) })
	c.state = CallState{CallID: "call-a@test", State: "active", Direction: "outgoing", Peer: "+100", Codec: "PCMA"}
	c.localTag = "local"
	c.remoteTag = "remote"
	c.payloadType = 8
	c.remoteRTP = &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 41000}
	c.remoteAllow = "INVITE, ACK, BYE"
	c.cseq = 4
	c.session.gen = 8
	c.session.Expires = 90
	return c, wt
}

func stage2dSwapToIncomingB(t *testing.T, c *callRuntime) {
	t.Helper()
	responder := func(*sip.Response) error { return nil }
	bye := sip.NewRequest(sip.BYE, sip.Uri{User: "100", Host: "ims.example.test"})
	bye.AppendHeader(sip.NewHeader("Call-ID", "call-a@test"))
	bye.AppendHeader(sip.NewHeader("CSeq", "2 BYE"))
	bye.AppendHeader(sip.NewHeader("From", "<sip:peer@ims.example.test>;tag=remote"))
	bye.AppendHeader(sip.NewHeader("To", "<sip:100@ims.example.test>;tag=local"))
	c.handleRequest(bye, responder)
	if got := c.snapshot(); got.State != "ended" {
		t.Fatalf("expected call-a ended, got %+v", got)
	}
	c.handleRequest(testIncomingInvite("call-b@test", 3), responder)
	if got := c.snapshot(); got.State != "incoming" || got.CallID != "call-b@test" {
		t.Fatalf("expected call-b incoming, got %+v", got)
	}
}

func TestStage2DSessionExpiryAndRefreshFailureScopedToDialogAndGen(t *testing.T) {
	for _, mode := range []string{"expiry_cross_dialog", "refresh_failure_cross_dialog", "stale_gen_same_call_id"} {
		t.Run(mode, func(t *testing.T) {
			c, wt := stage2dNewCallRuntime(t)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if mode == "expiry_cross_dialog" {
					c.sessionExpired("call-a@test", 8)
				} else {
					c.failSessionRefresh("call-a@test", 8, errors.New("refresh failed"), true)
				}
			}()
			var task sipWriteTask
			select {
			case task = <-wt:
			case <-done:
				t.Fatal("expected queued BYE")
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for BYE")
			}
			if !strings.HasPrefix(string(task.payload), "BYE ") || !strings.Contains(string(task.payload), "call-a@test") {
				t.Fatalf("unexpected BYE payload: %q", string(task.payload))
			}
			if mode == "stale_gen_same_call_id" {
				c.mu.Lock()
				c.session.gen = 9
				c.mu.Unlock()
			} else {
				stage2dSwapToIncomingB(t, c)
			}
			task.done <- nil
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("completion did not return")
			}
			after := c.snapshot()
			if mode == "stale_gen_same_call_id" {
				if after.CallID != "call-a@test" || after.State != "active" {
					t.Fatalf("stale gen BYE ended active call-a: %+v", after)
				}
			} else if after.CallID != "call-b@test" || after.State != "incoming" {
				t.Fatalf("old dialog timer BYE ended call-b: %+v", after)
			}
		})
	}
}

func TestStage2DRefreshACKSDPCrossDialogAndStaleGen(t *testing.T) {
	for _, mode := range []string{"cross_dialog", "stale_gen_same_call_id", "same_dialog_control"} {
		t.Run(mode, func(t *testing.T) {
			c, wt := stage2dNewCallRuntime(t)
			done := make(chan struct{})
			go func() {
				defer close(done)
				c.refreshSession("call-a@test", 8, 0)
			}()
			var invTask sipWriteTask
			select {
			case invTask = <-wt:
			case <-done:
				t.Fatal("expected refresh re-INVITE")
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for re-INVITE")
			}
			msg, err := sip.ParseMessage(invTask.payload)
			if err != nil {
				t.Fatal(err)
			}
			inv := msg.(*sip.Request)
			invTask.done <- nil
			resp := sip.NewResponseFromRequest(inv, 200, "OK", pcmaSDP("192.0.2.99", 49000, ""))
			c.service.transportRuntime.publishResponse(resp)
			var ackTask sipWriteTask
			select {
			case ackTask = <-wt:
			case <-done:
				t.Fatal("expected refresh ACK")
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for ACK")
			}
			if mode == "cross_dialog" {
				stage2dSwapToIncomingB(t, c)
			} else if mode == "stale_gen_same_call_id" {
				c.mu.Lock()
				c.session.gen = 9
				c.mu.Unlock()
			}
			c.mu.Lock()
			before := c.remoteRTP.String()
			c.mu.Unlock()
			ackTask.done <- nil
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("refresh did not return")
			}
			c.mu.Lock()
			after := c.remoteRTP.String()
			s := c.state
			c.mu.Unlock()
			switch mode {
			case "cross_dialog":
				if before != "192.0.2.20:40000" || after != before || s.CallID != "call-b@test" || s.State != "incoming" {
					t.Fatalf("late refresh SDP overwrote call-b: before=%s after=%s state=%+v", before, after, s)
				}
			case "stale_gen_same_call_id":
				if after != before || before != "192.0.2.10:41000" || s.State != "active" {
					t.Fatalf("stale gen refresh SDP overwrote active call-a: before=%s after=%s state=%+v", before, after, s)
				}
			case "same_dialog_control":
				if after != "192.0.2.99:49000" || s.State != "active" {
					t.Fatalf("same-dialog refresh SDP did not apply: after=%s state=%+v", after, s)
				}
			}
		})
	}
}

func TestStage2ERearmedUpdateStillACKsRefreshReinvite(t *testing.T) {
	for _, status := range []int{200, 488} {
		name := "status_200"
		if status == 488 {
			name = "status_488"
		}
		t.Run(name, func(t *testing.T) {
			c, wt := stage2dNewCallRuntime(t)
			done := make(chan struct{})
			go func() {
				defer close(done)
				c.refreshSession("call-a@test", 8, 0)
			}()
			var send sipWriteTask
			select {
			case send = <-wt:
			case <-done:
				t.Fatal("expected refresh re-INVITE")
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for re-INVITE")
			}
			msg, err := sip.ParseMessage(send.payload)
			if err != nil {
				t.Fatal(err)
			}
			inv := msg.(*sip.Request)
			send.done <- nil

			upd := sip.NewRequest(sip.UPDATE, sip.Uri{User: "100", Host: "ims.example.test"})
			for _, h := range [][2]string{
				{"Call-ID", "call-a@test"},
				{"CSeq", "30 UPDATE"},
				{"From", "<sip:peer@ims.example.test>;tag=remote"},
				{"To", "<sip:100@ims.example.test>;tag=local"},
				{"Supported", "timer"},
				{"Session-Expires", "1800;refresher=uac"},
			} {
				upd.AppendHeader(sip.NewHeader(h[0], h[1]))
			}
			updStatus := 0
			c.handleRequest(upd, func(r *sip.Response) error { updStatus = r.StatusCode; return nil })
			if updStatus != 200 {
				t.Fatalf("expected UPDATE 200, got %d", updStatus)
			}
			c.mu.Lock()
			genAfterUpdate := c.session.gen
			c.mu.Unlock()
			if genAfterUpdate == 8 {
				t.Fatal("expected timer gen incremented by UPDATE")
			}

			resp := sip.NewResponseFromRequest(inv, status, "Final", nil)
			if status == 200 {
				resp.SetBody(pcmaSDP("192.0.2.99", 49000, ""))
			}
			c.service.transportRuntime.publishResponse(resp)

			ackCount := 0
		drain:
			for {
				select {
				case task := <-wt:
					parsed, pErr := sip.ParseMessage(task.payload)
					if pErr != nil {
						t.Fatal(pErr)
					}
					ack := parsed.(*sip.Request)
					if ack.Method != sip.ACK || sipCallIDFromRequest(ack) != "call-a@test" || ack.CSeq().SeqNo != inv.CSeq().SeqNo {
						t.Fatalf("unexpected ACK: %s", task.payload)
					}
					if status >= 300 && ack.Via().Params.GetOr("branch", "") != inv.Via().Params.GetOr("branch", "") {
						t.Fatalf("non-2xx ACK branch mismatch")
					}
					ackCount++
					task.done <- nil
				case <-done:
					break drain
				case <-time.After(3 * time.Second):
					t.Fatal("timed out waiting for ACK/completion")
				}
			}
			c.mu.Lock()
			afterGen := c.session.gen
			expires := c.session.Expires
			rtp := c.remoteRTP.String()
			state := c.state.State
			c.mu.Unlock()
			if ackCount != 1 {
				t.Fatalf("expected 1 ACK for matching re-INVITE, got %d", ackCount)
			}
			if afterGen != genAfterUpdate || expires != 1800 || rtp != "192.0.2.10:41000" || state != "active" {
				t.Fatalf("stale refresh modified current state: gen=%d/%d expires=%d rtp=%s state=%s", afterGen, genAfterUpdate, expires, rtp, state)
			}
		})
	}
}

func TestStage2FRefreshACKRouteAndNewContact(t *testing.T) {
	cases := []struct {
		name           string
		status         int
		rearmUpdate    bool
		contact        string
		wantTarget     string
		wantACKURI     string
		wantOrigRoutes bool
	}{
		{
			name:           "non2xx_488_preserves_route_and_ruri",
			status:         488,
			rearmUpdate:    true,
			wantTarget:     "sip:mutated@192.0.2.50:5060",
			wantOrigRoutes: true,
		},
		{
			name:       "2xx_updates_remote_target_contact",
			status:     200,
			contact:    "<sip:peer-new@192.0.2.77:5062;transport=udp>",
			wantTarget: "sip:peer-new@192.0.2.77:5062;transport=udp",
			wantACKURI: "sip:peer-new@192.0.2.77:5062;transport=udp",
		},
		{
			name:        "2xx_stale_gen_keeps_remote_target",
			status:      200,
			rearmUpdate: true,
			contact:     "<sip:peer-new@192.0.2.77:5062;transport=udp>",
			wantTarget:  "sip:peer-old@192.0.2.10:5060;transport=udp",
			wantACKURI:  "sip:peer-old@192.0.2.10:5060;transport=udp",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, wt := stage2dNewCallRuntime(t)
			origRoutes := []string{"<sip:r1.example.test;lr>", "<sip:r2.example.test;lr>"}
			c.mu.Lock()
			c.remoteTarget = "sip:peer-old@192.0.2.10:5060;transport=udp"
			c.routeSet = append([]string(nil), origRoutes...)
			c.mu.Unlock()

			done := make(chan struct{})
			go func() {
				defer close(done)
				c.refreshSession("call-a@test", 8, 0)
			}()
			var invTask sipWriteTask
			select {
			case invTask = <-wt:
			case <-done:
				t.Fatal("expected refresh re-INVITE")
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for re-INVITE")
			}
			parsedInv, err := sip.ParseMessage(invTask.payload)
			if err != nil {
				t.Fatal(err)
			}
			inv := parsedInv.(*sip.Request)
			invTask.done <- nil

			if tc.status >= 300 {
				c.mu.Lock()
				c.remoteTarget = "sip:mutated@192.0.2.50:5060"
				c.routeSet = []string{"<sip:mutated.example.test;lr>"}
				c.mu.Unlock()
			}
			if tc.rearmUpdate {
				upd := sip.NewRequest(sip.UPDATE, sip.Uri{User: "100", Host: "ims.example.test"})
				for _, h := range [][2]string{
					{"Call-ID", "call-a@test"},
					{"CSeq", "30 UPDATE"},
					{"From", "<sip:peer@ims.example.test>;tag=remote"},
					{"To", "<sip:100@ims.example.test>;tag=local"},
					{"Supported", "timer"},
					{"Session-Expires", "1800;refresher=uac"},
				} {
					upd.AppendHeader(sip.NewHeader(h[0], h[1]))
				}
				updStatus := 0
				c.handleRequest(upd, func(r *sip.Response) error { updStatus = r.StatusCode; return nil })
				if updStatus != 200 {
					t.Fatalf("expected UPDATE 200, got %d", updStatus)
				}
			}

			resp := sip.NewResponseFromRequest(inv, tc.status, "Final", nil)
			if tc.contact != "" {
				resp.AppendHeader(sip.NewHeader("Contact", tc.contact))
			}
			if tc.status == 200 {
				resp.SetBody(pcmaSDP("192.0.2.99", 49000, ""))
			}
			c.service.transportRuntime.publishResponse(resp)

			var ack *sip.Request
		drain:
			for {
				select {
				case task := <-wt:
					parsed, pErr := sip.ParseMessage(task.payload)
					if pErr != nil {
						t.Fatal(pErr)
					}
					ack = parsed.(*sip.Request)
					task.done <- nil
				case <-done:
					break drain
				case <-time.After(3 * time.Second):
					t.Fatal("timed out waiting for ACK/completion")
				}
			}
			if ack == nil || ack.Method != sip.ACK {
				t.Fatalf("expected ACK request, got %v", ack)
			}
			if tc.wantOrigRoutes {
				if ack.Recipient.String() != inv.Recipient.String() {
					t.Fatalf("488 ACK R-URI=%q want %q", ack.Recipient.String(), inv.Recipient.String())
				}
				if ack.Via().Params.GetOr("branch", "") != inv.Via().Params.GetOr("branch", "") {
					t.Fatal("488 ACK branch mismatch")
				}
				gotRoutes := ack.GetHeaders("Route")
				if len(gotRoutes) != len(origRoutes) {
					t.Fatalf("488 ACK routes=%v want %v", gotRoutes, origRoutes)
				}
				for i, want := range origRoutes {
					if gotRoutes[i].Value() != want {
						t.Fatalf("488 ACK route[%d]=%q want %q", i, gotRoutes[i].Value(), want)
					}
				}
			} else if ack.Recipient.String() != tc.wantACKURI {
				t.Fatalf("2xx ACK R-URI=%q want %q", ack.Recipient.String(), tc.wantACKURI)
			}
			c.mu.Lock()
			gotTarget := c.remoteTarget
			c.mu.Unlock()
			if gotTarget != tc.wantTarget {
				t.Fatalf("remoteTarget=%q want %q", gotTarget, tc.wantTarget)
			}
		})
	}
}

func TestStage2FOfferlessReinviteACKValidation(t *testing.T) {
	c, _ := stage2dNewCallRuntime(t)
	c.mu.Lock()
	c.reinviteAwaitACK = true
	c.reinviteCSeq = 50
	c.mu.Unlock()

	buildACK := func(cseq, fromTag, toTag string) *sip.Request {
		ack := sip.NewRequest(sip.ACK, sip.Uri{User: "100", Host: "ims.example.test"})
		ack.AppendHeader(sip.NewHeader("Call-ID", "call-a@test"))
		ack.AppendHeader(sip.NewHeader("CSeq", cseq+" ACK"))
		ack.AppendHeader(sip.NewHeader("From", "<sip:peer@ims.example.test>;tag="+fromTag))
		ack.AppendHeader(sip.NewHeader("To", "<sip:100@ims.example.test>;tag="+toTag))
		ack.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		ack.SetBody(pcmaSDP("192.0.2.88", 48000, ""))
		return ack
	}

	for _, bad := range []struct {
		name    string
		cseq    string
		fromTag string
		toTag   string
	}{
		{name: "stale_cseq", cseq: "49", fromTag: "remote", toTag: "local"},
		{name: "wrong_from_tag", cseq: "50", fromTag: "other", toTag: "local"},
		{name: "wrong_to_tag", cseq: "50", fromTag: "remote", toTag: "other"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			c.handleRequest(buildACK(bad.cseq, bad.fromTag, bad.toTag), func(*sip.Response) error { return nil })
			c.mu.Lock()
			awaiting, rtp := c.reinviteAwaitACK, c.remoteRTP.String()
			c.mu.Unlock()
			if !awaiting || rtp != "192.0.2.10:41000" {
				t.Fatalf("bad ACK %s mutated offerless re-INVITE state: awaiting=%v rtp=%s", bad.name, awaiting, rtp)
			}
		})
	}

	c.handleRequest(buildACK("50", "remote", "local"), func(*sip.Response) error { return nil })
	c.mu.Lock()
	awaiting, rtp := c.reinviteAwaitACK, c.remoteRTP.String()
	c.mu.Unlock()
	if awaiting || rtp != "192.0.2.88:48000" {
		t.Fatalf("matching ACK did not apply SDP answer: awaiting=%v rtp=%s", awaiting, rtp)
	}
}

func stage2gNewDialogHarness(t *testing.T) *dialogHarness {
	t.Helper()
	h := newDialogHarness(t)
	c := h.runtime
	c.state = CallState{CallID: dialogTestCallID, State: "active", Peer: "+100", Direction: "incoming", Codec: "PCMA"}
	c.localTag = "local"
	c.remoteTag = dialogTestRemoteTag
	c.remoteTarget = dialogTestContact
	c.routeSet = []string{dialogTestRoute1, dialogTestRoute2}
	c.cseq = 10
	c.remoteCSeq = 3
	c.session.gen = 9
	c.session.Expires = 90
	return h
}

func TestStage2GOtherDialogLegBYEAndUPDATEMustReturn481(t *testing.T) {
	cases := []struct {
		name     string
		method   sip.RequestMethod
		otherLeg bool
	}{
		{name: "current_bye", method: sip.BYE, otherLeg: false},
		{name: "other_leg_bye", method: sip.BYE, otherLeg: true},
		{name: "current_update", method: sip.UPDATE, otherLeg: false},
		{name: "other_leg_update", method: sip.UPDATE, otherLeg: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := stage2gNewDialogHarness(t)
			c := h.runtime
			req := dialogRequest(tc.method, dialogTestCallID, 4, "local", nil)
			if tc.otherLeg {
				req.RemoveHeader("From")
				req.AppendHeader(sip.NewHeader("From", "<sip:peer@ims.example.test>;tag=other-leg"))
			}
			if tc.method == sip.UPDATE {
				req.RemoveHeader("Contact")
				req.AppendHeader(sip.NewHeader("Contact", "<sip:peer@192.0.2.44:5071>"))
			}
			c.handleRequest(req, h.respond)
			resp := h.last()
			if resp == nil {
				t.Fatal("missing SIP response")
			}
			state := c.snapshot().State
			c.mu.Lock()
			saved := c.remoteTarget
			c.mu.Unlock()
			if tc.otherLeg {
				if resp.StatusCode != 481 || state != "active" || saved != dialogTestContact {
					t.Fatalf("other dialog leg affected active call: code=%d state=%s saved=%s", resp.StatusCode, state, saved)
				}
				return
			}
			if resp.StatusCode != 200 || (tc.method == sip.BYE && state != "ended") || (tc.method == sip.UPDATE && saved != "sip:peer@192.0.2.44:5071") {
				t.Fatalf("current dialog failed: code=%d state=%s saved=%s", resp.StatusCode, state, saved)
			}
		})
	}
}

func TestStage2GInitialACKRequiresMatchingCSeqAndTags(t *testing.T) {
	cases := []struct {
		name    string
		seq     uint32
		fromTag string
		toTag   string
		wantOK  bool
	}{
		{name: "stale_cseq", seq: 2, fromTag: dialogTestRemoteTag, toTag: "local", wantOK: false},
		{name: "wrong_to_tag", seq: 3, fromTag: dialogTestRemoteTag, toTag: "old", wantOK: false},
		{name: "wrong_from_tag", seq: 3, fromTag: "other", toTag: "local", wantOK: false},
		{name: "matching_ack", seq: 3, fromTag: dialogTestRemoteTag, toTag: "local", wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := stage2gNewDialogHarness(t)
			c := h.runtime
			c.state.State = "connecting"
			c.incoming = dialogRequest(sip.INVITE, dialogTestCallID, 3, "", nil)
			c.incomingToTag = "local"
			c.incomingAnswered = true

			ack := dialogRequest(sip.ACK, dialogTestCallID, tc.seq, tc.toTag, nil)
			ack.RemoveHeader("From")
			ack.AppendHeader(sip.NewHeader("From", "<sip:peer@ims.example.test>;tag="+tc.fromTag))
			c.handleRequest(ack, h.respond)
			beforeValid := c.snapshot().State
			if tc.wantOK {
				if beforeValid != "active" {
					t.Fatalf("matching initial ACK left state=%s, want active", beforeValid)
				}
				return
			}
			if beforeValid != "connecting" {
				t.Fatalf("invalid initial ACK %s moved state to %s", tc.name, beforeValid)
			}
			c.handleRequest(dialogRequest(sip.ACK, dialogTestCallID, 3, "local", nil), h.respond)
			if final := c.snapshot().State; final != "active" {
				t.Fatalf("valid initial ACK after rejection left state=%s, want active", final)
			}
		})
	}
}

func TestStage2GUpdateRefreshContactUpdatesNextBYETarget(t *testing.T) {
	cases := []struct {
		name    string
		contact string
		rearm   bool
		want    string
	}{
		{name: "new_contact", contact: "sip:new-peer@192.0.2.45:5071", want: "sip:new-peer@192.0.2.45:5071"},
		{name: "absent_contact", contact: "", want: dialogTestContact},
		{name: "rearmed_stale_gen", contact: "sip:stale@192.0.2.43:5081", rearm: true, want: dialogTestContact},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := stage2gNewDialogHarness(t)
			c := h.runtime
			c.remoteAllow = "UPDATE, INVITE, BYE"
			done := make(chan struct{})
			go func() {
				defer close(done)
				c.refreshSession(dialogTestCallID, 9, 0)
			}()
			req := h.nextWrite(2 * time.Second)
			if req == nil || req.Method != sip.UPDATE || req.Recipient.String() != dialogTestContact {
				t.Fatalf("expected UPDATE to %s, got %v", dialogTestContact, req)
			}
			if tc.rearm {
				newer := dialogRequest(sip.UPDATE, dialogTestCallID, 8, "local", nil, "Supported: timer", "Session-Expires: 1800;refresher=uac")
				c.handleRequest(newer, h.respond)
				if h.last() == nil || h.last().StatusCode != 200 {
					t.Fatal("failed to rearm timer generation")
				}
			}
			res := sip.NewResponseFromRequest(req, 200, "OK", nil)
			if tc.contact != "" {
				res.AppendHeader(sip.NewHeader("Contact", "<"+tc.contact+">"))
			}
			h.rt.publishResponse(res)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("refreshSession did not finish")
			}
			raw, err := c.buildRequest(sip.BYE, "+100", dialogTestCallID, 12, nil)
			if err != nil {
				t.Fatal(err)
			}
			msg, err := sip.ParseMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			next := msg.(*sip.Request).Recipient.String()
			c.mu.Lock()
			saved := c.remoteTarget
			c.mu.Unlock()
			if saved != tc.want || next != tc.want {
				t.Fatalf("target mismatch after UPDATE 200: saved=%s nextBYE=%s want=%s", saved, next, tc.want)
			}
		})
	}
}
