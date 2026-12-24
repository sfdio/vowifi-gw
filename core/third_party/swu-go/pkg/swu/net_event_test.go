package swu

import (
	"context"
	"testing"
	"time"

	"github.com/1239t/swu-go/pkg/ikev2"
	"github.com/1239t/swu-go/pkg/ipsec"
	"go.uber.org/zap"
)

type netEventTestTransport struct {
	events chan ipsec.NetEvent
}

func (*netEventTestTransport) Start()                    {}
func (*netEventTestTransport) Stop()                     {}
func (*netEventTestTransport) SendIKE([]byte) error      { return nil }
func (*netEventTestTransport) SendESP([]byte) error      { return nil }
func (*netEventTestTransport) IKEPackets() <-chan []byte { return nil }
func (*netEventTestTransport) ESPPackets() <-chan []byte { return nil }
func (t *netEventTestTransport) NetEventsChan() <-chan ipsec.NetEvent {
	return t.events
}

func TestEncryptAndWrapRejectsUninitializedKeys(t *testing.T) {
	cases := []struct {
		name string
		s    *Session
	}{
		{
			name: "nil_keys",
			s:    &Session{Logger: zap.NewNop()},
		},
		{
			name: "empty_sk_ei",
			s:    &Session{Logger: zap.NewNop(), Keys: &ikev2.IKESAKeys{}},
		},
		{
			name: "nil_enc_alg",
			s: &Session{
				Logger: zap.NewNop(),
				Keys:   &ikev2.IKESAKeys{SK_ei: []byte{1, 2, 3, 4}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.s.encryptAndWrapWithMsgID(nil, ikev2.INFORMATIONAL, 1, false); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestNetEventNetworkDownBeforeAuthCancelsWithoutPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan ipsec.NetEvent, 1)
	s := &Session{
		Logger: zap.NewNop(),
		ctx:    ctx,
		cancel: cancel,
		socket: &netEventTestTransport{events: events},
	}
	s.startNetEventMonitor()
	events <- ipsec.NetEvent{Type: ipsec.EventNetworkDown, Reason: "SOCKS5 relay disconnected"}

	select {
	case <-s.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for pre-auth EventNetworkDown to cancel session context")
	}
}
