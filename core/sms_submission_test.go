package mobilecore

import (
	"context"
	"testing"

	"github.com/sfdio/vowifi-gw/core/internal/vowifi/imscore"
	"github.com/sfdio/vowifi-gw/internal/sms"
)

func TestSMSCommandRejectedBeforeTransport(t *testing.T) {
	e := &Engine{}
	check := func(want string) {
		t.Helper()
		_, err := e.Command(`{"action":"sms","recipient":"123","text":"test"}`)
		if !sms.IsNotSubmitted(err) || err.Error() != want {
			t.Fatalf("expected pre-submit error %q, got %v", want, err)
		}
	}
	check("IMS is not ready")
	if _, err := e.Command(`{"action":"dial"}`); err == nil || sms.IsNotSubmitted(err) {
		t.Fatal("non-SMS error marked as unsent SMS")
	}
	e.run = &runningSession{ctx: context.Background(), service: &imscore.Service{}, checking: true}
	check("IMS connection verification is in progress")
	e.run.checking = false
	check("the active SIM did not provide an SMSC address")
}
