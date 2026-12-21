package imscore

import (
	"context"
	"errors"
	"testing"

	"github.com/sfdio/vowifi-gw/internal/sms"
)

func TestSMSRetryBoundary(t *testing.T) {
	s := &Service{}
	if _, err := s.SendSMS(context.Background(), "", "", nil); !sms.IsNotSubmitted(err) {
		t.Fatalf("service not registered: %v", err)
	}
	err := errors.New("could not prepare SMS")
	if got := smsPreparationError(0, err); !sms.IsNotSubmitted(got) || !errors.Is(got, err) {
		t.Fatal("first part preparation must preserve the cause and allow retry")
	}
	if sms.IsNotSubmitted(smsPreparationError(1, err)) {
		t.Fatal("cannot retry after part one was sent")
	}
	if sms.IsNotSubmitted(errors.New("IMS service not ready")) || sms.IsNotSubmitted(context.DeadlineExceeded) {
		t.Fatal("untyped error must never authorize a retry")
	}
}
