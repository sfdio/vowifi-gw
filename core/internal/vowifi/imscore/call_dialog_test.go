package imscore

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/sfdio/vowifi-gw/core/internal/vowifi/ipsec3gpp"
)

// All identities below are documentation values (RFC 5737 / RFC 3849 / fake
// numbers); no real subscriber data is used.

const (
	dialogTestCallID    = "dialog-test@example.test"
	dialogTestRemoteTag = "remote-tag"
	dialogTestContact   = "sip:caller-ue@192.0.2.30:5070"
	dialogTestRoute1    = "<sip:pcscf-a.example.test;lr>"
	dialogTestRoute2    = "<sip:scscf-b.example.test;lr>"
)

type dialogHarness struct {
	t       *testing.T
	runtime *callRuntime
	rt      *transportRuntime
	writes  chan *sip.Request
	cancel  context.CancelFunc

	mu        sync.Mutex
	responses []*sip.Response
}

func newDialogHarness(t *testing.T) *dialogHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	rt := &transportRuntime{
		tcpWriteCh: make(chan sipWriteTask, 16),
		responses:  make(map[string]map[uint64]chan *sip.Response),
		policy:     ipsec3gpp.Policy{LocalPortC: 5064, LocalPortS: 5063},
	}
	service := &Service{
		cfg: Config{
			LocalIP:    net.ParseIP("127.0.0.1"),
			PCSCFAddr:  "192.0.2.1:5060",
			HomeDomain: "ims.example.test",
			Realm:      "ims.example.test",
			PublicURI:  "sip:001010000000001@ims.example.test",
		},
		network:          localMediaIMSNetwork{},
		lifecycleCtx:     ctx,
		transportRuntime: rt,
	}
	h := &dialogHarness{t: t, runtime: newCallRuntime(service), rt: rt, writes: make(chan *sip.Request, 16), cancel: cancel}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case task := <-rt.tcpWriteCh:
				message, err := sip.NewParser().ParseSIP(task.payload)
				task.done <- nil
				if err != nil {
					t.Errorf("unparseable outbound SIP: %v\n%s", err, task.payload)
					continue
				}
				if request, ok := message.(*sip.Request); ok {
					h.writes <- request
				}
			}
		}
	}()
	t.Cleanup(func() {
		h.runtime.finish("ended", nil)
		cancel()
	})
	return h
}

func (h *dialogHarness) respond(response *sip.Response) error {
	h.mu.Lock()
	h.responses = append(h.responses, response)
	h.mu.Unlock()
	return nil
}

func (h *dialogHarness) last() *sip.Response {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.responses) == 0 {
		return nil
	}
	return h.responses[len(h.responses)-1]
}

func (h *dialogHarness) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.responses)
}

func (h *dialogHarness) nextWrite(timeout time.Duration) *sip.Request {
	h.t.Helper()
	select {
	case request := <-h.writes:
		return request
	case <-time.After(timeout):
		return nil
	}
}

func pcmaSDP(ip string, port int, extra string) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=peer 7 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n%s", ip, ip, port, extra))
}

func dialogRequest(method sip.RequestMethod, callID string, cseq uint32, toTag string, body []byte, headers ...string) *sip.Request {
	request := sip.NewRequest(method, sip.Uri{User: "callee", Host: "ims.example.test"})
	request.AppendHeader(sip.NewHeader("Via", "SIP/2.0/TCP 192.0.2.1:5060;branch=z9hG4bK-"+strings.ToLower(string(method))+fmt.Sprint(cseq)))
	request.AppendHeader(sip.NewHeader("From", "<sip:+15550100001@ims.example.test;user=phone>;tag="+dialogTestRemoteTag))
	to := "<sip:callee@ims.example.test>"
	if toTag != "" {
		to += ";tag=" + toTag
	}
	request.AppendHeader(sip.NewHeader("To", to))
	request.AppendHeader(sip.NewHeader("Call-ID", callID))
	request.AppendHeader(sip.NewHeader("CSeq", fmt.Sprintf("%d %s", cseq, method)))
	request.AppendHeader(sip.NewHeader("Contact", "<"+dialogTestContact+">"))
	for _, header := range headers {
		parts := strings.SplitN(header, ":", 2)
		request.AppendHeader(sip.NewHeader(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])))
	}
	if len(body) > 0 {
		request.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		request.SetBody(body)
	}
	return request
}

// establishIncoming drives INVITE -> answer -> ACK and returns our To tag.
func (h *dialogHarness) establishIncoming(remotePort int, inviteHeaders ...string) string {
	h.t.Helper()
	headers := append([]string{"Record-Route: " + dialogTestRoute1, "Record-Route: " + dialogTestRoute2}, inviteHeaders...)
	invite := dialogRequest(sip.INVITE, dialogTestCallID, 1, "", pcmaSDP("127.0.0.1", remotePort, ""), headers...)
	h.runtime.handleRequest(invite, h.respond)
	if err := h.runtime.answer(context.Background()); err != nil {
		h.t.Fatalf("answer: %v", err)
	}
	ok := h.last()
	if ok == nil || ok.StatusCode != 200 {
		h.t.Fatalf("answer response=%v", ok)
	}
	if ok.GetHeader("Contact") == nil {
		h.t.Fatal("2xx to INVITE has no Contact (RFC 3261 12.1.1)")
	}
	tag, _ := ok.To().Params.Get("tag")
	h.runtime.handleRequest(dialogRequest(sip.ACK, dialogTestCallID, 1, tag, nil), h.respond)
	if state := h.runtime.snapshot().State; state != "active" {
		h.t.Fatalf("state after ACK=%q", state)
	}
	return tag
}

func TestReinviteInsideDialog(t *testing.T) {
	type check func(t *testing.T, h *dialogHarness, response *sip.Response, before CallState)
	wantStatus := func(code int) check {
		return func(t *testing.T, _ *dialogHarness, response *sip.Response, _ CallState) {
			if response == nil || response.StatusCode != code {
				t.Fatalf("response=%v, want %d", response, code)
			}
		}
	}
	bodyContains := func(parts ...string) check {
		return func(t *testing.T, _ *dialogHarness, response *sip.Response, _ CallState) {
			for _, part := range parts {
				if !strings.Contains(string(response.Body()), part) {
					t.Fatalf("answer SDP missing %q:\n%s", part, response.Body())
				}
			}
		}
	}
	stateIs := func(state, hold string) check {
		return func(t *testing.T, h *dialogHarness, _ *sip.Response, _ CallState) {
			got := h.runtime.snapshot()
			if got.State != state || got.Hold != hold {
				t.Fatalf("state=%q hold=%q, want %q/%q", got.State, got.Hold, state, hold)
			}
		}
	}
	mediaKept := func(t *testing.T, h *dialogHarness, _ *sip.Response, _ CallState) {
		h.runtime.mu.Lock()
		defer h.runtime.mu.Unlock()
		if h.runtime.media == nil || h.runtime.audioConn == nil {
			t.Fatal("re-INVITE tore down the media streams")
		}
	}
	toTagIsOurs := func(t *testing.T, h *dialogHarness, response *sip.Response, _ CallState) {
		tag, _ := response.To().Params.Get("tag")
		h.runtime.mu.Lock()
		ours := h.runtime.localTag
		h.runtime.mu.Unlock()
		if tag == "" || tag != ours {
			t.Fatalf("200 To tag=%q, want dialog tag %q", tag, ours)
		}
	}
	remotePort := func(port int) check {
		return func(t *testing.T, h *dialogHarness, _ *sip.Response, _ CallState) {
			h.runtime.mu.Lock()
			defer h.runtime.mu.Unlock()
			if h.runtime.remoteRTP == nil || h.runtime.remoteRTP.Port != port {
				t.Fatalf("remote RTP=%v, want port %d", h.runtime.remoteRTP, port)
			}
		}
	}
	codecUnchanged := func(t *testing.T, h *dialogHarness, _ *sip.Response, before CallState) {
		if got := h.runtime.snapshot().Codec; got != before.Codec {
			t.Fatalf("codec changed after rejected offer: %q -> %q", before.Codec, got)
		}
	}

	tests := []struct {
		name    string
		callID  string
		toTag   string // "" = use our dialog tag
		cseq    uint32
		body    []byte
		headers []string
		checks  []check
	}{
		{name: "session refresh with same SDP", cseq: 2, body: pcmaSDP("127.0.0.1", 40000, ""),
			checks: []check{wantStatus(200), toTagIsOurs, bodyContains("a=sendrecv", "RTP/AVP 8"), stateIs("active", ""), mediaKept}},
		{name: "hold with sendonly", cseq: 2, body: pcmaSDP("127.0.0.1", 40000, "a=sendonly\r\n"),
			checks: []check{wantStatus(200), bodyContains("a=recvonly"), stateIs("active", "remote"), mediaKept}},
		{name: "hold with inactive", cseq: 2, body: pcmaSDP("127.0.0.1", 40000, "a=inactive\r\n"),
			checks: []check{wantStatus(200), bodyContains("a=inactive"), stateIs("active", "inactive"), mediaKept}},
		{name: "legacy hold c=0.0.0.0", cseq: 2, body: pcmaSDP("0.0.0.0", 40000, ""),
			checks: []check{wantStatus(200), stateIs("active", "remote"), mediaKept}},
		{name: "media moved to new port", cseq: 2, body: pcmaSDP("127.0.0.1", 40002, ""),
			checks: []check{wantStatus(200), remotePort(40002), stateIs("active", "")}},
		{name: "unsupported codec is 488 and call continues", cseq: 2,
			body:   []byte("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 40000 RTP/AVP 104\r\na=rtpmap:104 AMR-WB/16000\r\n"),
			checks: []check{wantStatus(488), stateIs("active", ""), codecUnchanged, remotePort(40000), mediaKept}},
		{name: "offerless re-INVITE gets our offer", cseq: 2,
			checks: []check{wantStatus(200), bodyContains("m=audio", "a=sendrecv"), func(t *testing.T, h *dialogHarness, _ *sip.Response, _ CallState) {
				h.runtime.mu.Lock()
				defer h.runtime.mu.Unlock()
				if !h.runtime.reinviteAwaitACK {
					t.Fatal("offerless re-INVITE must expect the answer in ACK")
				}
			}}},
		{name: "unknown dialog tag is 481", cseq: 2, toTag: "not-our-tag", body: pcmaSDP("127.0.0.1", 40000, ""),
			checks: []check{wantStatus(481), stateIs("active", "")}},
		{name: "unknown Call-ID is 481", callID: "other@example.test", cseq: 2, body: pcmaSDP("127.0.0.1", 40000, ""),
			checks: []check{wantStatus(481), stateIs("active", "")}},
		{name: "stale CSeq is 500", cseq: 1, body: pcmaSDP("127.0.0.1", 40000, ""),
			checks: []check{wantStatus(500), stateIs("active", "")}},
		{name: "session interval too small is 422", cseq: 2, body: pcmaSDP("127.0.0.1", 40000, ""), headers: []string{"Session-Expires: 30"},
			checks: []check{wantStatus(422), func(t *testing.T, _ *dialogHarness, response *sip.Response, _ CallState) {
				if h := response.GetHeader("Min-SE"); h == nil || h.Value() != "90" {
					t.Fatalf("422 Min-SE=%v", h)
				}
			}}},
		{name: "session timer echoed with Require", cseq: 2, body: pcmaSDP("127.0.0.1", 40000, ""),
			headers: []string{"Session-Expires: 1800;refresher=uac", "Supported: timer,100rel"},
			checks: []check{wantStatus(200), func(t *testing.T, h *dialogHarness, response *sip.Response, _ CallState) {
				if se := response.GetHeader("Session-Expires"); se == nil || se.Value() != "1800;refresher=uac" {
					t.Fatalf("Session-Expires=%v", se)
				}
				if !headerContainsToken(response.GetHeader("Require"), "timer") {
					t.Fatal("missing Require: timer")
				}
				state := h.runtime.snapshot()
				if state.SessionExpires != 1800 || state.SessionRefresh {
					t.Fatalf("session state=%d refresher=%v", state.SessionExpires, state.SessionRefresh)
				}
			}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newDialogHarness(t)
			ourTag := h.establishIncoming(40000)
			before := h.runtime.snapshot()
			callID := tc.callID
			if callID == "" {
				callID = dialogTestCallID
			}
			tag := tc.toTag
			if tag == "" {
				tag = ourTag
			}
			count := h.count()
			h.runtime.handleRequest(dialogRequest(sip.INVITE, callID, tc.cseq, tag, tc.body, tc.headers...), h.respond)
			if h.count() != count+1 {
				t.Fatalf("re-INVITE produced %d responses, want 1", h.count()-count)
			}
			for _, c := range tc.checks {
				c(t, h, h.last(), before)
			}
		})
	}
}

func TestReinviteRetransmissionResendsSameAnswer(t *testing.T) {
	h := newDialogHarness(t)
	tag := h.establishIncoming(40000)
	reinvite := dialogRequest(sip.INVITE, dialogTestCallID, 2, tag, pcmaSDP("127.0.0.1", 40000, "a=sendonly\r\n"))
	h.runtime.handleRequest(reinvite, h.respond)
	first := h.last()
	h.runtime.handleRequest(reinvite, h.respond)
	second := h.last()
	if first.StatusCode != 200 || second.StatusCode != 200 || string(first.Body()) != string(second.Body()) {
		t.Fatalf("retransmit answered %d/%d, bodies equal=%v", first.StatusCode, second.StatusCode, string(first.Body()) == string(second.Body()))
	}
}

func TestOfferlessReinviteAppliesAnswerFromACK(t *testing.T) {
	h := newDialogHarness(t)
	tag := h.establishIncoming(40000)
	h.runtime.handleRequest(dialogRequest(sip.INVITE, dialogTestCallID, 2, tag, nil), h.respond)
	if h.last().StatusCode != 200 || len(h.last().Body()) == 0 {
		t.Fatalf("offerless re-INVITE response=%v", h.last())
	}
	// A second re-INVITE before the ACK must be refused with 491.
	h.runtime.handleRequest(dialogRequest(sip.INVITE, dialogTestCallID, 3, tag, pcmaSDP("127.0.0.1", 40000, "")), h.respond)
	if h.last().StatusCode != 491 {
		t.Fatalf("overlapping re-INVITE got %d, want 491", h.last().StatusCode)
	}
	h.runtime.handleRequest(dialogRequest(sip.ACK, dialogTestCallID, 2, tag, pcmaSDP("127.0.0.1", 40004, "a=sendonly\r\n")), h.respond)
	h.runtime.mu.Lock()
	port, awaiting := h.runtime.remoteRTP.Port, h.runtime.reinviteAwaitACK
	h.runtime.mu.Unlock()
	if port != 40004 || awaiting {
		t.Fatalf("ACK answer not applied: port=%d awaiting=%v", port, awaiting)
	}
	if got := h.runtime.snapshot(); got.State != "active" || got.Hold != "remote" {
		t.Fatalf("state after ACK answer=%+v", got)
	}
}

func TestUpdateAndPrackInsideDialog(t *testing.T) {
	tests := []struct {
		name       string
		method     sip.RequestMethod
		callID     string
		cseq       uint32
		body       []byte
		headers    []string
		wantStatus int
		wantSDP    bool
		check      func(t *testing.T, h *dialogHarness, response *sip.Response)
	}{
		{name: "UPDATE with SDP is answered with SDP", method: sip.UPDATE, cseq: 2, body: pcmaSDP("127.0.0.1", 40006, ""), wantStatus: 200, wantSDP: true,
			check: func(t *testing.T, h *dialogHarness, response *sip.Response) {
				if response.GetHeader("Contact") == nil {
					t.Fatal("UPDATE 2xx (target refresh) has no Contact")
				}
				h.runtime.mu.Lock()
				defer h.runtime.mu.Unlock()
				if h.runtime.remoteRTP.Port != 40006 {
					t.Fatalf("remote RTP not updated: %v", h.runtime.remoteRTP)
				}
			}},
		{name: "UPDATE without body is bare 200", method: sip.UPDATE, cseq: 2, wantStatus: 200},
		{name: "UPDATE hold", method: sip.UPDATE, cseq: 2, body: pcmaSDP("127.0.0.1", 40000, "a=inactive\r\n"), wantStatus: 200, wantSDP: true,
			check: func(t *testing.T, h *dialogHarness, response *sip.Response) {
				if !strings.Contains(string(response.Body()), "a=inactive") || h.runtime.snapshot().Hold != "inactive" {
					t.Fatalf("hold not reflected: %s / %+v", response.Body(), h.runtime.snapshot())
				}
			}},
		{name: "PRACK with SDP is answered with SDP", method: sip.PRACK, cseq: 2, body: pcmaSDP("127.0.0.1", 40000, ""), wantStatus: 200, wantSDP: true},
		{name: "PRACK without body is bare 200", method: sip.PRACK, cseq: 2, wantStatus: 200},
		{name: "UPDATE unknown Call-ID is 481", method: sip.UPDATE, callID: "other@example.test", cseq: 2, wantStatus: 481},
		{name: "PRACK unknown Call-ID is 481", method: sip.PRACK, callID: "other@example.test", cseq: 2, wantStatus: 481},
		{name: "INFO unknown Call-ID is 481", method: sip.INFO, callID: "other@example.test", cseq: 2, wantStatus: 481},
		{name: "UPDATE stale CSeq is 500", method: sip.UPDATE, cseq: 1, wantStatus: 500},
		{name: "UPDATE unsupported codec is 488", method: sip.UPDATE, cseq: 2,
			body: []byte("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 40000 RTP/AVP 104\r\na=rtpmap:104 AMR-WB/16000\r\n"), wantStatus: 488},
		{name: "UPDATE refresher=uas makes us refresher", method: sip.UPDATE, cseq: 2, headers: []string{"Session-Expires: 600;refresher=uas", "Supported: timer"}, wantStatus: 200,
			check: func(t *testing.T, h *dialogHarness, response *sip.Response) {
				if se := response.GetHeader("Session-Expires"); se == nil || se.Value() != "600;refresher=uas" {
					t.Fatalf("Session-Expires=%v", se)
				}
				if s := h.runtime.snapshot(); s.SessionExpires != 600 || !s.SessionRefresh {
					t.Fatalf("session=%d refresher=%v", s.SessionExpires, s.SessionRefresh)
				}
			}},
		{name: "UPDATE interval too small is 422", method: sip.UPDATE, cseq: 2, headers: []string{"Session-Expires: 60"}, wantStatus: 422},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newDialogHarness(t)
			tag := h.establishIncoming(40000)
			callID := tc.callID
			if callID == "" {
				callID = dialogTestCallID
			}
			h.runtime.handleRequest(dialogRequest(tc.method, callID, tc.cseq, tag, tc.body, tc.headers...), h.respond)
			response := h.last()
			if response.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d, want %d", response.StatusCode, tc.wantStatus)
			}
			if hasSDP := len(response.Body()) > 0; hasSDP != tc.wantSDP {
				t.Fatalf("SDP in response=%v, want %v", hasSDP, tc.wantSDP)
			}
			if tc.wantSDP && !strings.Contains(string(response.Body()), "m=audio") {
				t.Fatalf("answer is not SDP: %q", response.Body())
			}
			if state := h.runtime.snapshot().State; state != "active" {
				t.Fatalf("call state=%q after %s", state, tc.method)
			}
			if tc.check != nil {
				tc.check(t, h, response)
			}
		})
	}
}

func TestSessionTimerParsingAndNegotiation(t *testing.T) {
	parse := []struct {
		in        string
		seconds   int
		refresher string
		ok        bool
	}{
		{"1800;refresher=uac", 1800, "uac", true},
		{"90 ; refresher = UAS", 90, "uas", true},
		{"600", 600, "", true},
		{"600;refresher=bogus", 600, "", true},
		{"abc", 0, "", false},
		{"0", 0, "", false},
	}
	for _, tc := range parse {
		seconds, refresher, ok := parseSessionExpires(tc.in)
		if seconds != tc.seconds || refresher != tc.refresher || ok != tc.ok {
			t.Errorf("parseSessionExpires(%q)=%d,%q,%v", tc.in, seconds, refresher, ok)
		}
	}

	uas := []struct {
		name      string
		headers   []string
		wantOK    bool
		wantNil   bool
		expires   int
		refresher string
		weRefresh bool
		require   bool
	}{
		{name: "no timer", wantOK: true, wantNil: true},
		{name: "UAC chose uac", headers: []string{"Session-Expires: 1800;refresher=uac", "Supported: timer"}, wantOK: true, expires: 1800, refresher: "uac", require: true},
		{name: "UAC supports timer, no refresher", headers: []string{"Session-Expires: 900", "Supported: 100rel, timer"}, wantOK: true, expires: 900, refresher: "uac", require: true},
		{name: "UAC lacks timer support: we refresh", headers: []string{"Session-Expires: 900"}, wantOK: true, expires: 900, refresher: "uas", weRefresh: true},
		{name: "compact header form", headers: []string{"x: 1200;refresher=uas", "k: timer"}, wantOK: true, expires: 1200, refresher: "uas", weRefresh: true},
		{name: "below Min-SE", headers: []string{"Session-Expires: 89"}, wantOK: false, wantNil: true},
	}
	for _, tc := range uas {
		t.Run("uas/"+tc.name, func(t *testing.T) {
			decision, minSE, ok := negotiateUASSessionTimer(dialogRequest(sip.UPDATE, dialogTestCallID, 2, "tag", nil, tc.headers...))
			if ok != tc.wantOK || minSE != localMinSE || (decision == nil) != tc.wantNil {
				t.Fatalf("decision=%+v minSE=%d ok=%v", decision, minSE, ok)
			}
			if decision != nil && (decision.Expires != tc.expires || decision.Refresher != tc.refresher || decision.WeRefresh != tc.weRefresh || decision.RequireTimer != tc.require) {
				t.Fatalf("decision=%+v", decision)
			}
		})
	}

	uac := []struct {
		header    string
		wantNil   bool
		weRefresh bool
	}{
		{"", true, false},
		{"1800;refresher=uac", false, true},
		{"1800;refresher=uas", false, false},
		{"1800", false, true},
	}
	for _, tc := range uac {
		response := sip.NewResponse(200, "OK")
		if tc.header != "" {
			response.AppendHeader(sip.NewHeader("Session-Expires", tc.header))
		}
		decision := negotiateUACSessionTimer(response)
		if (decision == nil) != tc.wantNil || (decision != nil && decision.WeRefresh != tc.weRefresh) {
			t.Errorf("UAC %q decision=%+v", tc.header, decision)
		}
	}
}

func TestSessionRefreshAsRefresher(t *testing.T) {
	tests := []struct {
		name       string
		allow      string
		wantMethod sip.RequestMethod
		reply      int
		replySE    string
		wantState  string
		wantBYE    bool
	}{
		{name: "UPDATE refresh accepted", wantMethod: sip.UPDATE, reply: 200, replySE: "90;refresher=uac", wantState: "active"},
		{name: "re-INVITE refresh when UPDATE not allowed", allow: "INVITE,ACK,BYE,CANCEL", wantMethod: sip.INVITE, reply: 200, replySE: "90;refresher=uac", wantState: "active"},
		{name: "481 ends the call without BYE", wantMethod: sip.UPDATE, reply: 481, wantState: "ended"},
		{name: "408 ends the call with BYE", wantMethod: sip.UPDATE, reply: 408, wantState: "ended", wantBYE: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newDialogHarness(t)
			tag := h.establishIncoming(40000)
			h.runtime.mu.Lock()
			h.runtime.sessionTimerUnit = time.Millisecond
			if tc.allow != "" {
				h.runtime.remoteAllow = tc.allow
			}
			h.runtime.mu.Unlock()
			h.runtime.applySessionTimer(dialogTestCallID, &sessionTimerDecision{Expires: 90, Refresher: "uas", WeRefresh: true})

			refresh := h.nextWrite(2 * time.Second)
			if refresh == nil || refresh.Method != tc.wantMethod {
				t.Fatalf("refresh request=%v, want %s", refresh, tc.wantMethod)
			}
			wire := refresh.String()
			for _, want := range []string{
				"Session-Expires: 90;refresher=uac",
				"tag=" + tag, // our tag in From
				"To: <sip:+15550100001@ims.example.test;user=phone>;tag=" + dialogTestRemoteTag,
				dialogTestContact,            // Request-URI = remote target
				"Route: " + dialogTestRoute1, // UAS route set keeps Record-Route order
			} {
				if !strings.Contains(wire, want) {
					t.Fatalf("refresh missing %q:\n%s", want, wire)
				}
			}
			if tc.wantMethod == sip.INVITE && len(refresh.Body()) == 0 {
				t.Fatal("refresh re-INVITE has no SDP")
			}
			response := sip.NewResponse(tc.reply, "test")
			response.AppendHeader(sip.NewHeader("Call-ID", dialogTestCallID))
			response.AppendHeader(&sip.CSeqHeader{SeqNo: refresh.CSeq().SeqNo, MethodName: tc.wantMethod})
			if tc.replySE != "" {
				response.AppendHeader(sip.NewHeader("Session-Expires", tc.replySE))
			}
			if tc.wantMethod == sip.INVITE {
				response.SetBody(pcmaSDP("127.0.0.1", 40000, ""))
			}
			h.rt.publishResponse(response)
			if tc.wantMethod == sip.INVITE {
				if ack := h.nextWrite(time.Second); ack == nil || ack.Method != sip.ACK {
					t.Fatalf("no ACK for refresh re-INVITE 2xx: %v", ack)
				}
			}
			if tc.wantBYE {
				if bye := h.nextWrite(time.Second); bye == nil || bye.Method != sip.BYE {
					t.Fatalf("expected BYE, got %v", bye)
				}
			}
			deadline := time.Now().Add(time.Second)
			for h.runtime.snapshot().State != tc.wantState && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if got := h.runtime.snapshot().State; got != tc.wantState {
				t.Fatalf("state=%q, want %q", got, tc.wantState)
			}
		})
	}
}

func TestSessionExpiresWhenPeerStopsRefreshing(t *testing.T) {
	h := newDialogHarness(t)
	h.establishIncoming(40000)
	h.runtime.mu.Lock()
	h.runtime.sessionTimerUnit = time.Millisecond
	h.runtime.mu.Unlock()
	h.runtime.applySessionTimer(dialogTestCallID, &sessionTimerDecision{Expires: 90, Refresher: "uac"})
	bye := h.nextWrite(2 * time.Second)
	if bye == nil || bye.Method != sip.BYE {
		t.Fatalf("expected BYE on session expiry, got %v", bye)
	}
	deadline := time.Now().Add(time.Second)
	for h.runtime.snapshot().State != "ended" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := h.runtime.snapshot(); got.State != "ended" || !strings.Contains(got.LastError, "session timer") {
		t.Fatalf("state=%+v", got)
	}
}

func TestPeerRefreshRearmsTimer(t *testing.T) {
	h := newDialogHarness(t)
	tag := h.establishIncoming(40000)
	h.runtime.mu.Lock()
	h.runtime.sessionTimerUnit = 10 * time.Millisecond
	h.runtime.mu.Unlock()
	// Peer is refresher with 90 units: expiry after 60 units (600 ms).
	h.runtime.applySessionTimer(dialogTestCallID, &sessionTimerDecision{Expires: 90, Refresher: "uac"})
	for i := uint32(0); i < 3; i++ {
		time.Sleep(300 * time.Millisecond)
		h.runtime.handleRequest(dialogRequest(sip.UPDATE, dialogTestCallID, 2+i, tag, nil, "Session-Expires: 90;refresher=uac", "Supported: timer"), h.respond)
		if h.last().StatusCode != 200 {
			t.Fatalf("refresh UPDATE got %d", h.last().StatusCode)
		}
	}
	if got := h.runtime.snapshot().State; got != "active" {
		t.Fatalf("call ended despite peer refreshes: %q", got)
	}
	if extra := h.nextWrite(10 * time.Millisecond); extra != nil {
		t.Fatalf("unexpected request while peer refreshes: %s", extra.Method)
	}
}

func TestIncomingCallBYEUsesDialogIdentity(t *testing.T) {
	h := newDialogHarness(t)
	tag := h.establishIncoming(40000)
	if err := h.runtime.hangup(context.Background()); err != nil {
		t.Fatal(err)
	}
	bye := h.nextWrite(time.Second)
	if bye == nil || bye.Method != sip.BYE {
		t.Fatalf("expected BYE, got %v", bye)
	}
	wire := bye.String()
	for _, want := range []string{
		"BYE " + dialogTestContact + " SIP/2.0",
		"From: <sip:callee@ims.example.test>;tag=" + tag,
		"To: <sip:+15550100001@ims.example.test;user=phone>;tag=" + dialogTestRemoteTag,
		"Route: " + dialogTestRoute1 + "\r\nRoute: " + dialogTestRoute2,
		"Call-ID: " + dialogTestCallID,
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("BYE missing %q:\n%s", want, wire)
		}
	}
}

func TestOutgoingInviteRetriesAfter422(t *testing.T) {
	h := newDialogHarness(t)
	c := h.runtime
	if _, err := c.allocateMedia(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.state = CallState{State: "outgoing", Direction: "outgoing", Peer: "+15550100002", CallID: "out-422@example.test", SignalingOK: true}
	c.localTag, c.remoteTag = "our-tag", "tag-from-422"
	c.cseq = 1
	c.mu.Unlock()

	response := sip.NewResponse(422, "Session Interval Too Small")
	response.AppendHeader(sip.NewHeader("Min-SE", "2400"))
	seq, ok := c.retryInviteAfter422(context.Background(), "+15550100002", "out-422@example.test", response)
	if !ok || seq != 2 {
		t.Fatalf("retry ok=%v seq=%d", ok, seq)
	}
	invite := h.nextWrite(time.Second)
	if invite == nil || invite.Method != sip.INVITE {
		t.Fatalf("no retried INVITE: %v", invite)
	}
	wire := invite.String()
	if !strings.Contains(wire, "Session-Expires: 2400;refresher=uac") || !strings.Contains(wire, "Min-SE: 2400") || !strings.Contains(wire, "CSeq: 2 INVITE") {
		t.Fatalf("retried INVITE headers wrong:\n%s", wire)
	}
	if tag, _ := invite.To().Params.Get("tag"); tag != "" {
		t.Fatalf("retried INVITE carries To tag %q from the 422", tag)
	}
	// A second 422 that does not raise the interval must not loop.
	if _, ok := c.retryInviteAfter422(context.Background(), "+15550100002", "out-422@example.test", response); ok {
		t.Fatal("retry repeated for a non-increasing Min-SE")
	}
}

// TestHoldStopsUplinkRTP checks that a remote hold stops our RTP transmission
// without tearing media down, and that resume restarts it.
func TestHoldStopsUplinkRTP(t *testing.T) {
	peerRTP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer peerRTP.Close()
	port := peerRTP.LocalAddr().(*net.UDPAddr).Port
	h := newDialogHarness(t)
	tag := h.establishIncoming(port)

	h.runtime.mu.Lock()
	audioPort, token := h.runtime.state.AudioPort, h.runtime.state.AudioToken
	h.runtime.mu.Unlock()
	mic, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: audioPort})
	if err != nil {
		t.Fatal(err)
	}
	defer mic.Close()
	frame := append([]byte(token+"\x00"), make([]byte, 320)...)
	receives := func() bool {
		_, _ = mic.Write(frame)
		_ = peerRTP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		buf := make([]byte, 2048)
		for {
			n, _, err := peerRTP.ReadFromUDP(buf)
			if err != nil {
				return false
			}
			if n > 12 {
				return true
			}
		}
	}
	if !receives() {
		t.Fatal("no RTP before hold")
	}
	h.runtime.handleRequest(dialogRequest(sip.INVITE, dialogTestCallID, 2, tag, pcmaSDP("127.0.0.1", port, "a=sendonly\r\n")), h.respond)
	if h.last().StatusCode != 200 {
		t.Fatalf("hold re-INVITE: %d", h.last().StatusCode)
	}
	if receives() {
		t.Fatal("RTP still sent while the peer holds the call")
	}
	h.runtime.handleRequest(dialogRequest(sip.INVITE, dialogTestCallID, 3, tag, pcmaSDP("127.0.0.1", port, "a=sendrecv\r\n")), h.respond)
	if h.last().StatusCode != 200 || h.runtime.snapshot().Hold != "" {
		t.Fatalf("resume re-INVITE: %d hold=%q", h.last().StatusCode, h.runtime.snapshot().Hold)
	}
	if !receives() {
		t.Fatal("RTP did not resume after hold")
	}
}
