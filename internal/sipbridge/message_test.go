package sipbridge

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

func TestStage3CPhoneURIMappingAndContentType(t *testing.T) {
	// Replyable international and numeric codes.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"+18005550199", "+18005550199"},
		{"+1 (800) 555-0199", "+18005550199"},
		{"+8613800138000", "+8613800138000"},
		{"10086", "10086"},
	} {
		disp, uri, ok := FormatInboundSMSSender(tc.raw, "127.0.0.1", 5068)
		if !ok || disp != tc.want || uri != "sip:"+tc.want+"@127.0.0.1:5068" {
			t.Fatalf("FormatInboundSMSSender(%q) = (%q, %q, %v)", tc.raw, disp, uri, ok)
		}
		got, errCode, code := ParseOutboundSMSRecipient(tc.want)
		if errCode != "" || code != 0 || got != tc.want {
			t.Fatalf("ParseOutboundSMSRecipient(%q) = (%q, %q, %d)", tc.want, got, errCode, code)
		}
	}

	// Alphanumeric senders map to non-replyable noreply-* URIs and reject replies with 403.
	for _, sender := range []string{"Three", "AT&T", "BankOTP"} {
		disp, uri, ok := FormatInboundSMSSender(sender, "127.0.0.1", 5068)
		if ok || disp == "" || !strings.Contains(uri, "sip:noreply-") {
			t.Fatalf("expected non-replyable sender for %q, got (%q, %q, %v)", sender, disp, uri, ok)
		}
		userPart := strings.TrimPrefix(strings.Split(uri, "@")[0], "sip:")
		if _, errCode, code := ParseOutboundSMSRecipient(userPart); code != sip.StatusForbidden || errCode != "non_replyable_sender" {
			t.Fatalf("reply to %q must return 403 non_replyable_sender, got %d %q", userPart, code, errCode)
		}
		if _, errCode, code := ParseOutboundSMSRecipient(sender); code != sip.StatusForbidden || errCode != "non_replyable_sender" {
			t.Fatalf("reply to raw %q must return 403 non_replyable_sender, got %d %q", sender, code, errCode)
		}
	}

	// Content-Type validation.
	for _, okCT := range []string{"text/plain", "text/plain; charset=utf-8", "TEXT/PLAIN; charset=UTF-8", "text/plain; charset=us-ascii"} {
		if !ValidateMessageContentType(okCT) {
			t.Fatalf("expected Content-Type %q accepted", okCT)
		}
	}
	for _, badCT := range []string{"", "application/json", "text/html", "text/plain; charset=iso-8859-1"} {
		if ValidateMessageContentType(badCT) {
			t.Fatalf("expected Content-Type %q rejected", badCT)
		}
	}
}

type staticMsgHandler struct {
	enabled bool
}

func (h staticMsgHandler) Enabled() bool { return h.enabled }
func (h staticMsgHandler) HandleOutboundSIPMessage(context.Context, InboundSIPMessage) SIPMessageResult {
	return SIPMessageResult{StatusCode: sip.StatusAccepted, DeliveryState: "accepted"}
}

func TestStage3CMessageDisabledAndVoiceUnaffected(t *testing.T) {
	ctrl := &fakeSessionCtrl{}
	srv, err := NewServer(Config{
		ListenIP:           "127.0.0.1",
		ListenPort:         0,
		AllowEphemeralPort: true,
		AdvertiseIP:        "127.0.0.1",
		RTPStart:           25400,
		RTPEnd:             25430,
	}, ctrl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}

	ua, err := sipgo.NewUA(sipgo.WithUserAgent("stage3c-unit-client"))
	if err != nil {
		t.Fatal(err)
	}
	defer ua.Close()
	cli, err := sipgo.NewClient(ua, sipgo.WithClientHostname("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	sendMsg := func() *sip.Response {
		t.Helper()
		req := sip.NewRequest(sip.MESSAGE, sip.Uri{User: "+18005550199", Host: "127.0.0.1", Port: srv.ListenPort()})
		req.SetTransport("UDP")
		req.SetDestination(srv.ListenAddr())
		req.AppendHeader(sip.NewHeader("From", "<sip:1001@127.0.0.1>;tag=t1"))
		req.AppendHeader(sip.NewHeader("To", "<sip:+18005550199@127.0.0.1>"))
		req.AppendHeader(sip.NewHeader("Content-Type", "text/plain; charset=utf-8"))
		req.SetBody([]byte("hello"))
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res, err := cli.Do(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// nil handler (V1 behavior) -> 405 Method Not Allowed.
	if res := sendMsg(); res.StatusCode != sip.StatusMethodNotAllowed {
		t.Fatalf("expected 405 with nil handler, got %d", res.StatusCode)
	}
	// Disabled handler (V2 default OFF) -> 405 Method Not Allowed.
	srv.SetMessageHandler(staticMsgHandler{enabled: false})
	if res := sendMsg(); res.StatusCode != sip.StatusMethodNotAllowed {
		t.Fatalf("expected 405 with disabled handler, got %d", res.StatusCode)
	}
	// OPTIONS omits MESSAGE when disabled, includes MESSAGE when enabled.
	opt := func() string {
		t.Helper()
		req := sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "127.0.0.1", Port: srv.ListenPort()})
		req.SetTransport("UDP")
		req.SetDestination(srv.ListenAddr())
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res, err := cli.Do(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if h := res.GetHeader("Allow"); h != nil {
			return h.Value()
		}
		return ""
	}
	if allow := opt(); strings.Contains(allow, "MESSAGE") {
		t.Fatalf("OPTIONS must not advertise MESSAGE while disabled, got %q", allow)
	}
	srv.SetMessageHandler(staticMsgHandler{enabled: true})
	if allow := opt(); !strings.Contains(allow, "MESSAGE") {
		t.Fatalf("OPTIONS must advertise MESSAGE when enabled, got %q", allow)
	}
	// Enabled handler demands Digest auth (401 without Authorization).
	if res := sendMsg(); res.StatusCode != sip.StatusUnauthorized {
		t.Fatalf("expected 401 Digest challenge when enabled, got %d", res.StatusCode)
	}

	// Voice BYE handling remains completely unaffected.
	bye := sip.NewRequest(sip.BYE, sip.Uri{User: "1001", Host: "127.0.0.1", Port: srv.ListenPort()})
	bye.AppendHeader(sip.NewHeader("Call-ID", "absent-call"))
	srv.handleBye(bye, noopServerTx{})
}
