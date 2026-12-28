package v2runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// c07LoopbackPeer is an independent loopback RFC 3428 peer so tests here never
// edit or collide with the anchors in sip_sms_stage3c_test.go.
type c07LoopbackPeer struct {
	t         *testing.T
	ua        *sipgo.UserAgent
	srv       *sipgo.Server
	cli       *sipgo.Client
	conn      net.PacketConn
	addr      string
	gwAddr    string
	gwPort    int
	username  string
	password  string
	seq       uint32
	mu        sync.Mutex
	received  []string
	callIDs   []string
	failNext  int
	failCode  int
	waitFirst chan struct{}
	firstSeen chan struct{}
	firstDone chan struct{}
}

func newC07LoopbackPeer(t *testing.T, gwSrv *sipbridge.Server, username, password string) *c07LoopbackPeer {
	t.Helper()
	ua, err := sipgo.NewUA(sipgo.WithUserAgent("c07-loopback-peer/" + username))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := sipgo.NewServer(ua)
	if err != nil {
		_ = ua.Close()
		t.Fatal(err)
	}
	cli, err := sipgo.NewClient(ua, sipgo.WithClientHostname("127.0.0.1"))
	if err != nil {
		_ = srv.Close()
		_ = ua.Close()
		t.Fatal(err)
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = cli.Close()
		_ = srv.Close()
		_ = ua.Close()
		t.Fatal(err)
	}
	p := &c07LoopbackPeer{
		t:        t,
		ua:       ua,
		srv:      srv,
		cli:      cli,
		conn:     conn,
		addr:     conn.LocalAddr().String(),
		gwAddr:   gwSrv.ListenAddr(),
		gwPort:   gwSrv.ListenPort(),
		username: username,
		password: password,
		failCode: sip.StatusServiceUnavailable,
	}
	srv.OnMessage(func(req *sip.Request, tx sip.ServerTransaction) {
		p.mu.Lock()
		if p.failNext > 0 {
			p.failNext--
			code := p.failCode
			p.mu.Unlock()
			_ = tx.Respond(sip.NewResponseFromRequest(req, code, "Temporary Failure", nil))
			return
		}
		var msgID string
		if h := req.GetHeader("X-VoWiFi-Message-ID"); h != nil {
			msgID = h.Value()
		}
		callID := ""
		if ch := req.CallID(); ch != nil {
			callID = ch.Value()
		}
		p.received = append(p.received, msgID)
		p.callIDs = append(p.callIDs, callID)
		gate, seen, done := p.waitFirst, p.firstSeen, p.firstDone
		p.waitFirst, p.firstSeen, p.firstDone = nil, nil, nil
		p.mu.Unlock()

		if seen != nil {
			close(seen)
		}
		if gate != nil {
			<-gate
			if done != nil {
				defer close(done)
			}
		}
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	})
	go func() { _ = srv.ServeUDP(conn) }()
	return p
}

func (p *c07LoopbackPeer) close() {
	_ = p.conn.Close()
	_ = p.srv.Close()
	_ = p.cli.Close()
	_ = p.ua.Close()
}

func (p *c07LoopbackPeer) register(expires int) {
	p.t.Helper()
	p.mu.Lock()
	p.seq++
	seq := p.seq
	p.mu.Unlock()
	req := sip.NewRequest(sip.REGISTER, sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: p.gwPort})
	req.SetTransport("UDP")
	req.SetDestination(p.gwAddr)
	req.AppendHeader(sip.NewHeader("From", fmt.Sprintf("<sip:%s@127.0.0.1:%d>;tag=c07-reg-%d", p.username, p.gwPort, seq)))
	req.AppendHeader(sip.NewHeader("To", fmt.Sprintf("<sip:%s@127.0.0.1:%d>", p.username, p.gwPort)))
	req.AppendHeader(sip.NewHeader("Call-ID", fmt.Sprintf("c07-reg-%s-%s@127.0.0.1", p.username, p.addr)))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: sip.REGISTER})
	req.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:%s@%s>", p.username, p.addr)))
	req.AppendHeader(sip.NewHeader("Expires", fmt.Sprintf("%d", expires)))

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	res, err := p.cli.Do(ctx, req)
	if err != nil {
		p.t.Fatalf("REGISTER failed: %v", err)
	}
	if res.StatusCode == sip.StatusUnauthorized {
		www := res.GetHeader("WWW-Authenticate")
		if www == nil {
			p.t.Fatal("401 missing WWW-Authenticate")
		}
		req2 := req.Clone()
		if v := req2.Via(); v != nil {
			v.Params.Add("branch", sip.GenerateBranchN(16))
		}
		req2.SetDestination(p.gwAddr)
		req2.AppendHeader(sip.NewHeader("Authorization", digestAuthHeader(string(req.Method), req.Recipient.String(), p.username, p.password, www.Value())))
		ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		res, err = p.cli.Do(ctx2, req2)
		if err != nil {
			p.t.Fatalf("auth REGISTER failed: %v", err)
		}
	}
	if res.StatusCode != sip.StatusOK {
		p.t.Fatalf("REGISTER status=%d %s", res.StatusCode, res.Reason)
	}
}

func (p *c07LoopbackPeer) stats() (msgs []string, uniqueCalls int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	msgs = make([]string, len(p.received))
	copy(msgs, p.received)
	uniq := make(map[string]bool, len(p.callIDs))
	for _, c := range p.callIDs {
		uniq[c] = true
	}
	return msgs, len(uniq)
}

func TestStage3CC07LateFinalResponseAndControls(t *testing.T) {
	for _, kind := range []string{"default_timeout", "single_attempt", "successful_control", "explicit_503_control"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			stk := newStage3CStack(t, "", SIPSMSEngineOptions{BaseBackoff: time.Second, MaxBackoff: 30 * time.Second})
			defer stk.close()
			stk.cancel()
			stk.engWG.Wait()
			stk.enableSIPSMS()

			if kind == "single_attempt" {
				one := 1
				if _, err := stk.st.SetSIPSMSConfig(nil, nil, &one, time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
			}

			peer := newC07LoopbackPeer(t, stk.sipSrv, "1001", "demo-sip-1001")
			defer peer.close()
			peer.register(120)

			late := kind == "default_timeout" || kind == "single_attempt"
			gate, done := make(chan struct{}), make(chan struct{})
			peer.mu.Lock()
			if late {
				peer.waitFirst = gate
				peer.firstDone = done
			}
			if kind == "explicit_503_control" {
				peer.failNext = 1
				peer.failCode = sip.StatusServiceUnavailable
			}
			peer.mu.Unlock()

			const id = "c07-late-1"
			if _, ok, err := stk.st.SaveMessage(store.V2Message{
				ID: id, CardICCID: simdev.CardAICCID, Direction: "in",
				ReaderID: "rdr-demo-01", Peer: "+18005550123", Body: "ordinary", Status: "received",
			}); err != nil || !ok {
				close(gate)
				t.Fatalf("save message failed: ok=%v err=%v", ok, err)
			}

			firstCtx := ctx
			if kind == "single_attempt" {
				var cancel context.CancelFunc
				firstCtx, cancel = context.WithTimeout(ctx, 800*time.Millisecond)
				defer cancel()
			}
			_, err := stk.engine.SyncAndDispatch(firstCtx)
			close(gate)
			if late {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected context.DeadlineExceeded, got %v", err)
				}
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("test peer never sent delayed 200")
				}
			}

			first, err := stk.st.GetSIPDelivery(id, "ext-demo-1001")
			if err != nil {
				t.Fatal(err)
			}
			firstDisp := BuildSIPSMSDeliverySummaries([]store.SIPDeliveryRecord{first})[0]

			if kind == "default_timeout" || kind == "explicit_503_control" {
				time.Sleep(1150 * time.Millisecond)
			}
			if _, err := stk.engine.SyncAndDispatch(ctx); err != nil {
				t.Fatal(err)
			}
			warmMsgs, _ := peer.stats()
			cold := NewSIPSMSEngine(stk.st, stk.rm, stk.bridge, stk.sipSrv, SIPSMSEngineOptions{Logger: stk.logger})
			if _, err := cold.SyncAndDispatch(ctx); err != nil {
				t.Fatal(err)
			}
			final, err := stk.st.GetSIPDelivery(id, "ext-demo-1001")
			if err != nil {
				t.Fatal(err)
			}
			st, err := cold.Status()
			if err != nil {
				t.Fatal(err)
			}
			msgs, distinctCalls := peer.stats()
			t.Logf("C07_%s first=%s status=%d final=%s warm=%d total=%d calls=%d unknown=%d failed=%d attempts=%d",
				kind, firstDisp.DisplayState, first.LastSIPStatus, final.State, len(warmMsgs), len(msgs), distinctCalls,
				st.Counts["outcome_unknown"], st.Counts["failed"], final.Attempts)

			if late {
				if len(warmMsgs) != 1 || len(msgs) != 1 || distinctCalls != 1 || !firstDisp.NeedsReconciliation ||
					st.Counts["outcome_unknown"] != 1 || st.Counts["failed"] != 0 {
					t.Fatalf("late final response must pause auto-replay as outcome_unknown without duplicate send")
				}
			} else {
				if len(msgs) != 1 || final.State != "delivered" {
					t.Fatalf("control expected single delivery, got msgs=%d state=%s", len(msgs), final.State)
				}
				if kind == "explicit_503_control" && (first.State != "pending" || first.LastSIPStatus != 503 || final.Attempts != 2) {
					t.Fatalf("explicit 503 control mismatch: first=%+v final=%+v", first, final)
				}
			}
		})
	}
}

type c07StubTransport struct {
	mu      sync.Mutex
	calls   int
	results []struct {
		res sipbridge.SIPMessageSendResult
		err error
	}
}

func (s *c07StubTransport) SendSIPMessage(_ context.Context, _, _, _, _, _ string) (sipbridge.SIPMessageSendResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.calls
	s.calls++
	if idx < len(s.results) {
		return s.results[idx].res, s.results[idx].err
	}
	return sipbridge.SIPMessageSendResult{StatusCode: 200}, nil
}

func (s *c07StubTransport) HasActiveRegistration(string) bool { return true }
func (s *c07StubTransport) RegisteredUsernames() []string     { return []string{"1001"} }
func (s *c07StubTransport) ListenAddr() string                { return "127.0.0.1:0" }

func (s *c07StubTransport) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func TestStage3CC07CancelClosedChannelPreTxErrorAndRevokedGuard(t *testing.T) {
	t.Run("cancel_after_tx_start", func(t *testing.T) {
		stk := newStage3CStack(t, "", SIPSMSEngineOptions{BaseBackoff: 10 * time.Millisecond, MaxBackoff: 20 * time.Millisecond})
		defer stk.close()
		stk.cancel()
		stk.engWG.Wait()
		stk.enableSIPSMS()

		peer := newC07LoopbackPeer(t, stk.sipSrv, "1001", "demo-sip-1001")
		defer peer.close()
		peer.register(120)

		gate, seen, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		peer.mu.Lock()
		peer.waitFirst = gate
		peer.firstSeen = seen
		peer.firstDone = done
		peer.mu.Unlock()

		const id = "c07-cancel-1"
		fix1AddInbound(t, stk.st, id, simdev.CardAICCID, "ordinary", time.Now().UTC().Add(5*time.Millisecond))

		sendCtx, cancelSend := context.WithCancel(context.Background())
		go func() {
			<-seen
			cancelSend()
		}()
		_, err := stk.engine.SyncAndDispatch(sendCtx)
		close(gate)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		<-done
		time.Sleep(30 * time.Millisecond)
		if _, err := stk.engine.SyncAndDispatch(context.Background()); err != nil {
			t.Fatal(err)
		}
		cold := NewSIPSMSEngine(stk.st, stk.rm, stk.bridge, stk.sipSrv, SIPSMSEngineOptions{Logger: stk.logger})
		if _, err := cold.SyncAndDispatch(context.Background()); err != nil {
			t.Fatal(err)
		}
		msgs, calls := peer.stats()
		st, err := cold.Status()
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) != 1 || calls != 1 || st.Counts["outcome_unknown"] != 1 || st.Counts["failed"] != 0 {
			t.Fatalf("cancel after tx start must pause replay: msgs=%d calls=%d counts=%+v", len(msgs), calls, st.Counts)
		}
	})

	t.Run("closed_channel_unconfirmed", func(t *testing.T) {
		st, _ := fix1SetupStore(t)
		tr := &c07StubTransport{
			results: []struct {
				res sipbridge.SIPMessageSendResult
				err error
			}{
				{sipbridge.SIPMessageSendResult{Unconfirmed: true}, errors.New("sip: MESSAGE transaction closed without final response")},
			},
		}
		eng := NewSIPSMSEngine(st, nil, nil, tr, SIPSMSEngineOptions{
			BaseBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond,
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		const id = "c07-closed-ch"
		fix1AddInbound(t, st, id, simdev.CardAICCID, "ordinary", time.Now().UTC().Add(5*time.Millisecond))
		_, err := eng.SyncAndDispatch(context.Background())
		if err == nil {
			t.Fatal("expected unconfirmed closed-channel error surfaced")
		}
		time.Sleep(10 * time.Millisecond)
		cold := NewSIPSMSEngine(st, nil, nil, tr, SIPSMSEngineOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if _, err := cold.SyncAndDispatch(context.Background()); err != nil {
			t.Fatal(err)
		}
		counts, _, err := st.SummarizeSIPDeliveries(10)
		if err != nil {
			t.Fatal(err)
		}
		if tr.count() != 1 || counts["outcome_unknown"] != 1 || counts["failed"] != 0 {
			t.Fatalf("closed channel must not replay: sends=%d counts=%+v", tr.count(), counts)
		}
	})

	t.Run("pre_tx_zero_status_still_retries", func(t *testing.T) {
		st, _ := fix1SetupStore(t)
		tr := &c07StubTransport{
			results: []struct {
				res sipbridge.SIPMessageSendResult
				err error
			}{
				{sipbridge.SIPMessageSendResult{Unconfirmed: false, StatusCode: 0}, errors.New("pre-tx encode failed")},
				{sipbridge.SIPMessageSendResult{StatusCode: 200}, nil},
			},
		}
		eng := NewSIPSMSEngine(st, nil, nil, tr, SIPSMSEngineOptions{
			BaseBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond,
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		const id = "c07-pretx-retry"
		fix1AddInbound(t, st, id, simdev.CardAICCID, "ordinary", time.Now().UTC().Add(5*time.Millisecond))
		if _, err := eng.SyncAndDispatch(context.Background()); err == nil {
			t.Fatal("expected pre-tx error surfaced on attempt 1")
		}
		first, err := st.GetSIPDelivery(id, "ext-demo-1001")
		if err != nil || first.State != "pending" || first.Attempts != 1 {
			t.Fatalf("pre-tx error with Unconfirmed=false must stay pending for retry: %+v err=%v", first, err)
		}
		time.Sleep(10 * time.Millisecond)
		if _, err := eng.SyncAndDispatch(context.Background()); err != nil {
			t.Fatal(err)
		}
		final, err := st.GetSIPDelivery(id, "ext-demo-1001")
		if err != nil || final.State != "delivered" || final.Attempts != 2 || tr.count() != 2 {
			t.Fatalf("expected retry delivery attempts=2: final=%+v sends=%d err=%v", final, tr.count(), err)
		}
	})

	t.Run("late_unconfirmed_does_not_revive_revoked", func(t *testing.T) {
		st, _ := fix1SetupStore(t)
		const id = "c07-revoked-guard"
		now := time.Now().UTC().UnixMilli()
		_, err := st.EnqueueSIPDelivery(store.SIPDeliveryRecord{
			MessageID: id, ExtensionID: "ext-demo-1001", ExtensionUsername: "1001",
			CardICCID: simdev.CardAICCID, GrantEpoch: 1, State: "revoked",
			NextAttemptAtMs: now, ExpiresAtMs: now + 60000, LastError: "feature_disabled",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateSIPDeliveryOutcomeChecked(id, "ext-demo-1001", "failed", 1, now, 0, "outcome_unknown", nil, 0, now); err != nil {
			t.Fatal(err)
		}
		rec, err := st.GetSIPDelivery(id, "ext-demo-1001")
		if err != nil || rec.State != "revoked" || rec.LastError != "feature_disabled" {
			t.Fatalf("late unconfirmed update must not overwrite revoked row: %+v err=%v", rec, err)
		}
	})
}
