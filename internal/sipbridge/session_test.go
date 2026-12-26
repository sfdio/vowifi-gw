package sipbridge

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
)

type fakeSessionCtrl struct {
	mu       sync.Mutex
	dialed   []string
	answered []string
	rejected []string
	hungup   []string
	dtmf     []string
}

func (f *fakeSessionCtrl) LookupSIPAccount(username string) (string, string, bool) {
	return username, "pw", true
}
func (f *fakeSessionCtrl) Dial(context.Context, string, string) (PCMStream, <-chan CallEvent, error) {
	return nil, nil, errors.New("unexpected legacy Dial")
}
func (f *fakeSessionCtrl) Answer(context.Context, string) (PCMStream, error) {
	return nil, errors.New("unexpected legacy Answer")
}
func (f *fakeSessionCtrl) Reject(string) error { return errors.New("unexpected legacy Reject") }
func (f *fakeSessionCtrl) Hangup(context.Context, string) error {
	return errors.New("unexpected legacy Hangup")
}
func (f *fakeSessionCtrl) SendDTMF(context.Context, string, string) error {
	return errors.New("unexpected legacy SendDTMF")
}
func (f *fakeSessionCtrl) DialSession(_ context.Context, accountKey, sipCallID, dest string) (DialResult, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, accountKey+":"+sipCallID+":"+dest)
	f.mu.Unlock()
	ch := make(chan CallEvent, 1)
	return DialResult{SessionID: "sess-B", Stream: &mockPCMStream{}, Events: ch}, nil
}
func (f *fakeSessionCtrl) AnswerSession(_ context.Context, sid string) (PCMStream, error) {
	f.mu.Lock()
	f.answered = append(f.answered, sid)
	f.mu.Unlock()
	return &mockPCMStream{}, nil
}
func (f *fakeSessionCtrl) RejectSession(sid string) error {
	f.mu.Lock()
	f.rejected = append(f.rejected, sid)
	f.mu.Unlock()
	return nil
}
func (f *fakeSessionCtrl) HangupSession(sid string) error {
	f.mu.Lock()
	f.hungup = append(f.hungup, sid)
	f.mu.Unlock()
	return nil
}
func (f *fakeSessionCtrl) SendDTMFSession(sid, digit string) error {
	f.mu.Lock()
	f.dtmf = append(f.dtmf, sid+":"+digit)
	f.mu.Unlock()
	return nil
}

type mockPCMStream struct{}

func (*mockPCMStream) ReadPCM() []byte {
	time.Sleep(10 * time.Millisecond)
	return nil
}
func (*mockPCMStream) WritePCM([]byte) error { return nil }

type noopServerTx struct{}

func (noopServerTx) Respond(*sip.Response) error        { return nil }
func (noopServerTx) Acks() <-chan *sip.Request          { return nil }
func (noopServerTx) Done() <-chan struct{}              { return nil }
func (noopServerTx) Err() error                         { return nil }
func (noopServerTx) OnCancel(sip.FnTxCancel) bool       { return true }
func (noopServerTx) OnTerminate(sip.FnTxTerminate) bool { return true }
func (noopServerTx) Terminate()                         {}

func TestSessionControllerLateByeDoesNotTouchNewSession(t *testing.T) {
	ctrl := &fakeSessionCtrl{}
	srv, err := NewServer(Config{ListenPort: 0, RTPStart: 25100, RTPEnd: 25120}, ctrl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srv.mu.Lock()
	srv.calls["call-B"] = &activeCall{
		callID:    "call-B",
		sessionID: "sess-B",
		lineID:    "ext-1001",
		direction: "out",
	}
	srv.mu.Unlock()

	// Late BYE for old call-A (already cleaned up after card swap).
	byeA := sip.NewRequest(sip.BYE, sip.Uri{User: "1001", Host: "127.0.0.1", Port: 5068})
	byeA.AppendHeader(sip.NewHeader("Call-ID", "call-A"))
	srv.handleBye(byeA, noopServerTx{})

	ctrl.mu.Lock()
	hungA := append([]string(nil), ctrl.hungup...)
	ctrl.mu.Unlock()
	if len(hungA) != 0 {
		t.Fatalf("late BYE for call-A must not hang up any session, got %v", hungA)
	}
	if srv.isCallClosed("call-B") {
		t.Fatal("call-B must stay active after late BYE for call-A")
	}

	// BYE for call-B hangs up strictly sess-B via HangupSession.
	byeB := sip.NewRequest(sip.BYE, sip.Uri{User: "1001", Host: "127.0.0.1", Port: 5068})
	byeB.AppendHeader(sip.NewHeader("Call-ID", "call-B"))
	srv.handleBye(byeB, noopServerTx{})

	ctrl.mu.Lock()
	hungB := append([]string(nil), ctrl.hungup...)
	ctrl.mu.Unlock()
	if len(hungB) != 1 || hungB[0] != "sess-B" {
		t.Fatalf("expected HangupSession(sess-B), got %v", hungB)
	}
}

func TestNotifyIncomingSessionPriorityAndNoReg(t *testing.T) {
	ctrl := &fakeSessionCtrl{}
	srv, err := NewServer(Config{ListenPort: 0, RTPStart: 25130, RTPEnd: 25150}, ctrl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}

	// No registered extensions -> ErrNoSIPRegistration.
	if _, sent, err := srv.NotifyIncomingSession(context.Background(), []string{"ext-1", "ext-2"}, "sess-1", "cid-1", "+1800", nil); !errors.Is(err, ErrNoSIPRegistration) || sent {
		t.Fatalf("expected ErrNoSIPRegistration, got sent=%v err=%v", sent, err)
	}

	// Register ext-2 (lower priority) and listen on loopback UDP.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	now := time.Now().UTC()
	srv.mu.Lock()
	srv.regs["ext-2"] = []Registration{{
		LineID:     "ext-2",
		Username:   "2002",
		Contact:    "sip:2002@" + pc.LocalAddr().String(),
		SourceAddr: pc.LocalAddr().String(),
		Transport:  "udp",
		UpdatedAt:  now,
		ExpiresAt:  now.Add(time.Minute),
	}}
	srv.mu.Unlock()

	done := make(chan struct{})
	defer close(done)
	matched, sent, err := srv.NotifyIncomingSession(context.Background(), []string{"ext-1", "ext-2"}, "sess-in", "cid-in", "+18001234567", done)
	if err != nil || !sent || matched != "ext-2" {
		t.Fatalf("expected ext-2 selected, got matched=%q sent=%v err=%v", matched, sent, err)
	}
	srv.mu.RLock()
	ac := srv.calls["cid-in"]
	srv.mu.RUnlock()
	if ac == nil || ac.sessionID != "sess-in" || ac.lineID != "ext-2" {
		t.Fatalf("expected activeCall pinned to sess-in/ext-2, got %+v", ac)
	}
}

type stage2fDrainStream struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *stage2fDrainStream) ReadPCM() []byte {
	time.Sleep(5 * time.Millisecond)
	return nil
}
func (*stage2fDrainStream) WritePCM([]byte) error { return nil }
func (s *stage2fDrainStream) DrainPCM() {
	s.once.Do(func() { close(s.entered) })
	<-s.release
}

func TestStage2FRTPBridgeCloseBeforeStartAndDuringDrain(t *testing.T) {
	t.Run("close_before_start", func(t *testing.T) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		b := NewRTPBridge(conn, 0, nil, nil, PayloadPCMA, DefaultDTMFPT, &mockPCMStream{}, nil)
		b.Close()
		b.Start()
		b.Start()
		b.mu.RLock()
		closed, ul, dl := b.closed, b.ulJB, b.dlJB
		b.mu.RUnlock()
		if !closed || ul != nil || dl != nil {
			t.Fatalf("expected closed bridge with no jitter buffers, closed=%v ul=%v dl=%v", closed, ul, dl)
		}
	})

	t.Run("close_during_drain", func(t *testing.T) {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		st := &stage2fDrainStream{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		b := NewRTPBridge(conn, 0, nil, nil, PayloadPCMA, DefaultDTMFPT, st, nil)
		started := make(chan struct{})
		go func() {
			defer close(started)
			b.Start()
		}()
		select {
		case <-st.entered:
		case <-time.After(2 * time.Second):
			close(st.release)
			t.Fatal("DrainPCM was not entered")
		}
		b.Close()
		close(st.release)
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("Start did not return after Close during DrainPCM")
		}
		b.Start()
		b.mu.RLock()
		closed, ul, dl := b.closed, b.ulJB, b.dlJB
		b.mu.RUnlock()
		if !closed || ul != nil || dl != nil {
			t.Fatalf("expected closed bridge without workers after Close during drain, closed=%v ul=%v dl=%v", closed, ul, dl)
		}
	})
}
