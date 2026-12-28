package v2runtime

import (
	"bytes"
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
)

type stage3CStack struct {
	t      *testing.T
	dbPath string
	st     *store.V2Store
	h      *simdev.Harness
	rm     *gateway.ReaderManager
	obs    *Observer
	obsCan context.CancelFunc
	obsWG  sync.WaitGroup
	sipSrv *sipbridge.Server
	bridge *SMSBridge
	engine *SIPSMSEngine
	logBuf *syncBuffer
	logger *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc
	engWG  sync.WaitGroup
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newStage3CStack(t *testing.T, existingDB string, opts SIPSMSEngineOptions) *stage3CStack {
	t.Helper()
	dbPath := existingDB
	fresh := dbPath == ""
	if fresh {
		dbPath = filepath.Join(t.TempDir(), "stage3c.db")
	}
	store.SetConcatDecoder(mobilecore.DecodeConcatUserData)
	st, err := store.OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	h := simdev.NewHarness(st)
	if fresh {
		if err := h.SeedDemoStore(); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
	}
	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	rm := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
		EngineFactory: h.EngineFactory(),
		ESIM:          h.ESIM,
		Proxies:       h.Proxies,
		Logger:        logger,
	})
	h.BindManager(rm, nil)

	sipSrv, err := sipbridge.NewServer(sipbridge.Config{
		ListenIP:           "127.0.0.1",
		ListenPort:         0,
		AllowEphemeralPort: true,
		AdvertiseIP:        "127.0.0.1",
		RTPStart:           25500,
		RTPEnd:             25560,
		UserAgent:          "vowifi-gw-stage3c-test",
	}, rm, logger)
	if err != nil {
		_ = rm.Close()
		_ = st.Close()
		t.Fatal(err)
	}
	if err := sipSrv.Start(); err != nil {
		_ = sipSrv.Close()
		_ = rm.Close()
		_ = st.Close()
		t.Fatal(err)
	}
	rm.SetIncomingSessionNotifier(sipSrv)

	opts.Logger = logger
	if opts.PollInterval <= 0 {
		opts.PollInterval = 40 * time.Millisecond
	}
	if opts.BaseBackoff <= 0 {
		opts.BaseBackoff = 40 * time.Millisecond
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = 120 * time.Millisecond
	}
	if opts.OfflineRetryInterval <= 0 {
		opts.OfflineRetryInterval = 2 * time.Second
	}
	bridge := NewSMSBridge(st, rm, nil, SMSBridgeOptions{Logger: logger})
	engine := NewSIPSMSEngine(st, rm, bridge, sipSrv, opts)
	sipSrv.SetMessageHandler(engine)
	sipSrv.SetRegisterHook(engine.OnExtensionRegistered)

	obsCtx, obsCan := context.WithCancel(context.Background())
	obs := NewObserver(h.PCSC, rm, ObserverOptions{Logger: logger})
	ctx, cancel := context.WithCancel(context.Background())

	stk := &stage3CStack{
		t:      t,
		dbPath: dbPath,
		st:     st,
		h:      h,
		rm:     rm,
		obs:    obs,
		obsCan: obsCan,
		sipSrv: sipSrv,
		bridge: bridge,
		engine: engine,
		logBuf: logBuf,
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
	}
	stk.obsWG.Add(1)
	go func() {
		defer stk.obsWG.Done()
		_ = obs.Run(obsCtx)
	}()
	stk.engWG.Add(1)
	go func() {
		defer stk.engWG.Done()
		_ = engine.Run(ctx)
	}()

	waitReadyICCID(t, rm, "rdr-demo-01", simdev.CardAICCID)
	return stk
}

func (s *stage3CStack) close() {
	s.cancel()
	s.engWG.Wait()
	s.obsCan()
	s.obsWG.Wait()
	_ = s.sipSrv.Close()
	_ = s.rm.Close()
	_ = s.st.Close()
}

func (s *stage3CStack) enableSIPSMS() {
	s.t.Helper()
	tTrue := true
	if _, err := s.st.SetSIPSMSConfig(&tTrue, nil, nil, time.Now().UTC()); err != nil {
		s.t.Fatal(err)
	}
	s.engine.NotifyWake()
}

// loopbackSIPClient is a controlled local RFC 3428 test peer (NOT real Linphone).
type loopbackSIPClient struct {
	t         *testing.T
	ua        *sipgo.UserAgent
	srv       *sipgo.Server
	cli       *sipgo.Client
	conn      net.PacketConn
	addr      string
	port      int
	gwAddr    string
	gwPort    int
	username  string
	password  string
	mu        sync.Mutex
	received  []receivedSIPMsg
	failNext  int
	failCode  int
	seq       uint32
	lastNonce string
	lastRealm string
}

type receivedSIPMsg struct {
	From      string
	FromUser  string
	Replyable string
	MsgID     string
	Body      string
}

var challengeRe = regexp.MustCompile(`([a-zA-Z0-9_]+)="([^"]*)"`)

func md5Sum(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func digestAuthHeader(method, uri, username, password, wwwAuth string) string {
	params := map[string]string{}
	for _, m := range challengeRe.FindAllStringSubmatch(wwwAuth, -1) {
		params[strings.ToLower(m[1])] = m[2]
	}
	realm := params["realm"]
	nonce := params["nonce"]
	ha1 := md5Sum(username + ":" + realm + ":" + password)
	ha2 := md5Sum(method + ":" + uri)
	nc := "00000001"
	cnonce := "3c-cnonce"
	resp := md5Sum(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":auth:" + ha2)
	return fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=%s, cnonce="%s"`,
		username, realm, nonce, uri, resp, nc, cnonce)
}

func newLoopbackSIPClient(t *testing.T, gwSrv *sipbridge.Server, username, password string) *loopbackSIPClient {
	t.Helper()
	ua, err := sipgo.NewUA(sipgo.WithUserAgent("loopback-test-peer/" + username))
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
	c := &loopbackSIPClient{
		t:        t,
		ua:       ua,
		srv:      srv,
		cli:      cli,
		conn:     conn,
		addr:     conn.LocalAddr().String(),
		port:     conn.LocalAddr().(*net.UDPAddr).Port,
		gwAddr:   gwSrv.ListenAddr(),
		gwPort:   gwSrv.ListenPort(),
		username: username,
		password: password,
		failCode: sip.StatusServiceUnavailable,
	}
	srv.OnMessage(func(req *sip.Request, tx sip.ServerTransaction) {
		c.mu.Lock()
		if c.failNext > 0 {
			c.failNext--
			code := c.failCode
			c.mu.Unlock()
			_ = tx.Respond(sip.NewResponseFromRequest(req, code, "Temporary Failure", nil))
			return
		}
		var fromVal, fromUser, replyable, msgID string
		if f := req.From(); f != nil {
			fromVal = f.Address.String()
			fromUser = f.Address.User
		}
		if h := req.GetHeader("X-VoWiFi-Sender-Replyable"); h != nil {
			replyable = h.Value()
		}
		if h := req.GetHeader("X-VoWiFi-Message-ID"); h != nil {
			msgID = h.Value()
		}
		c.received = append(c.received, receivedSIPMsg{
			From:      fromVal,
			FromUser:  fromUser,
			Replyable: replyable,
			MsgID:     msgID,
			Body:      string(req.Body()),
		})
		c.mu.Unlock()
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	})
	go func() { _ = srv.ServeUDP(conn) }()
	return c
}

func (c *loopbackSIPClient) close() {
	_ = c.conn.Close()
	_ = c.srv.Close()
	_ = c.cli.Close()
	_ = c.ua.Close()
}

func (c *loopbackSIPClient) snapshot() []receivedSIPMsg {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]receivedSIPMsg, len(c.received))
	copy(out, c.received)
	return out
}

func (c *loopbackSIPClient) waitMessages(want int, timeout time.Duration) []receivedSIPMsg {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		got := c.snapshot()
		if len(got) >= want {
			return got
		}
		time.Sleep(25 * time.Millisecond)
	}
	c.t.Fatalf("client %s timed out waiting for %d SIP messages, got %d: %+v", c.username, want, len(c.snapshot()), c.snapshot())
	return nil
}

func (c *loopbackSIPClient) doWithDigest(req *sip.Request) *sip.Response {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	res, err := c.cli.Do(ctx, req)
	if err != nil {
		c.t.Fatalf("SIP %s failed: %v", req.Method, err)
	}
	if res.StatusCode != sip.StatusUnauthorized {
		return res
	}
	www := res.GetHeader("WWW-Authenticate")
	if www == nil {
		c.t.Fatalf("401 missing WWW-Authenticate")
	}
	req2 := req.Clone()
	// Give the authenticated request a fresh branch while preserving Call-ID and CSeq.
	if v := req2.Via(); v != nil {
		v.Params.Add("branch", sip.GenerateBranchN(16))
	}
	req2.SetDestination(c.gwAddr)
	req2.AppendHeader(sip.NewHeader("Authorization", digestAuthHeader(string(req.Method), req.Recipient.String(), c.username, c.password, www.Value())))
	ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel2()
	res2, err := c.cli.Do(ctx2, req2)
	if err != nil {
		c.t.Fatalf("SIP auth %s failed: %v", req.Method, err)
	}
	return res2
}

func (c *loopbackSIPClient) register(expires int) {
	c.t.Helper()
	c.mu.Lock()
	c.seq++
	seq := c.seq
	c.mu.Unlock()
	req := sip.NewRequest(sip.REGISTER, sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: c.gwPort})
	req.SetTransport("UDP")
	req.SetDestination(c.gwAddr)
	req.AppendHeader(sip.NewHeader("From", fmt.Sprintf("<sip:%s@127.0.0.1:%d>;tag=reg-%d", c.username, c.gwPort, seq)))
	req.AppendHeader(sip.NewHeader("To", fmt.Sprintf("<sip:%s@127.0.0.1:%d>", c.username, c.gwPort)))
	req.AppendHeader(sip.NewHeader("Call-ID", fmt.Sprintf("reg-%s-%d@127.0.0.1", c.username, c.port)))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: sip.REGISTER})
	req.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:%s@%s>", c.username, c.addr)))
	req.AppendHeader(sip.NewHeader("Expires", fmt.Sprintf("%d", expires)))
	res := c.doWithDigest(req)
	if res.StatusCode != sip.StatusOK {
		c.t.Fatalf("REGISTER %s failed: %d %s", c.username, res.StatusCode, res.Reason)
	}
}

func (c *loopbackSIPClient) sendMessage(recipientUser, fromUser, callID string, cseq uint32, body string) *sip.Response {
	c.t.Helper()
	uri := sip.Uri{Scheme: "sip", User: recipientUser, Host: "127.0.0.1", Port: c.gwPort}
	req := sip.NewRequest(sip.MESSAGE, uri)
	req.SetTransport("UDP")
	req.SetDestination(c.gwAddr)
	req.AppendHeader(sip.NewHeader("From", fmt.Sprintf("<sip:%s@127.0.0.1:%d>;tag=m-%s-%d", fromUser, c.gwPort, callID, cseq)))
	req.AppendHeader(sip.NewHeader("To", fmt.Sprintf("<sip:%s@127.0.0.1:%d>", recipientUser, c.gwPort)))
	req.AppendHeader(sip.NewHeader("Call-ID", callID))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: cseq, MethodName: sip.MESSAGE})
	req.AppendHeader(sip.NewHeader("Content-Type", "text/plain; charset=utf-8"))
	req.SetBody([]byte(body))
	return c.doWithDigest(req)
}

func headerVal(res *sip.Response, name string) string {
	if h := res.GetHeader(name); h != nil {
		return h.Value()
	}
	return ""
}

func TestStage3CLoopbackBidirectionalChineseAndSameThreadReply(t *testing.T) {
	stk := newStage3CStack(t, "", SIPSMSEngineOptions{})
	defer stk.close()

	c1001 := newLoopbackSIPClient(t, stk.sipSrv, "1001", "demo-sip-1001")
	defer c1001.close()
	c1001.register(120)

	// Enable SIP SMS -> zero pre-existing demo history replayed!
	stk.enableSIPSMS()
	_, _ = stk.engine.SyncAndDispatch(stk.ctx)
	if got := len(c1001.snapshot()); got != 0 {
		t.Fatalf("enabling SIP SMS replayed %d historical messages", got)
	}

	// 1. Carrier sends Chinese inbound SMS from synthetic +18005550199 -> delivered to 1001.
	const inBody = "你好，3C 双向联调测试"
	if err := stk.h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", inBody, "in-3c-cn-1"); err != nil {
		t.Fatal(err)
	}
	_, _ = stk.engine.SyncAndDispatch(stk.ctx)
	got := c1001.waitMessages(1, 3*time.Second)
	if got[0].Body != inBody || got[0].FromUser != "+18005550199" || got[0].Replyable != "true" {
		t.Fatalf("unexpected inbound Chinese SIP MESSAGE: %+v", got[0])
	}

	// 2. Reply directly in the same thread to the received From URI user part!
	const replyBody = "收到，回复正常。"
	res := c1001.sendMessage(got[0].FromUser, "1001", "reply-thread-1", 1, replyBody)
	if res.StatusCode != sip.StatusAccepted || headerVal(res, "X-VoWiFi-Delivery-State") != "accepted" {
		t.Fatalf("expected 202 accepted reply, got %d state=%q err=%q", res.StatusCode, headerVal(res, "X-VoWiFi-Delivery-State"), headerVal(res, "X-VoWiFi-Error"))
	}
	if n := stk.h.SMSSendCount(simdev.CardAICCID); n != 1 {
		t.Fatalf("expected Card A engine send count=1, got %d", n)
	}
	msgsA, _ := stk.st.ListMessagesFiltered(simdev.CardAICCID, "", 50)
	foundReply := false
	for _, m := range msgsA {
		if m.Direction == "out" && m.Peer == "+18005550199" && m.Body == replyBody && m.Status == "accepted" {
			foundReply = true
		}
	}
	if !foundReply {
		t.Fatalf("reply not persisted under original Card A ICCID: %+v", msgsA)
	}
	t.Logf("SCENARIO=bidirectional_chinese_reply target_ext=1001 from_uri=%s sip_status=%d delivery_state=%s engine_A=%d history_A=%d",
		got[0].From, res.StatusCode, headerVal(res, "X-VoWiFi-Delivery-State"), stk.h.SMSSendCount(simdev.CardAICCID), len(msgsA))

	// 3. Alphanumeric sender ("Three") displayed read-only and forbidden to reply.
	if err := stk.h.InjectIncomingSMS(simdev.CardAICCID, "Three", "UK carrier notice", "in-3c-alpha-1"); err != nil {
		t.Fatal(err)
	}
	_, _ = stk.engine.SyncAndDispatch(stk.ctx)
	got = c1001.waitMessages(2, 3*time.Second)
	if got[1].Replyable != "false" || !strings.HasPrefix(got[1].FromUser, "noreply-") {
		t.Fatalf("expected non-replyable alphanumeric sender, got %+v", got[1])
	}
	rNoReply := c1001.sendMessage(got[1].FromUser, "1001", "alpha-reply-1", 1, "try reply")
	rRawAlpha := c1001.sendMessage("Three", "1001", "alpha-reply-2", 1, "try reply")
	if rNoReply.StatusCode != sip.StatusForbidden || rRawAlpha.StatusCode != sip.StatusForbidden {
		t.Fatalf("expected 403 for alphanumeric replies, got noreply=%d raw=%d", rNoReply.StatusCode, rRawAlpha.StatusCode)
	}
	if n := stk.h.SMSSendCount(simdev.CardAICCID); n != 1 {
		t.Fatalf("alphanumeric reply must not invoke engine, count=%d", n)
	}
	t.Logf("SCENARIO=alphanumeric_readonly target_ext=1001 from_user=%s noreply_status=%d raw_status=%d engine_A=%d",
		got[1].FromUser, rNoReply.StatusCode, rRawAlpha.StatusCode, stk.h.SMSSendCount(simdev.CardAICCID))

	// 4. Same extension 1001 still places/terminates a voice call cleanly via SessionController.
	dialRes, err := stk.rm.DialSession(stk.ctx, "ext-demo-1001", "voice-call-1001", "+18005550123")
	if err != nil || dialRes.SessionID == "" {
		t.Fatalf("voice DialSession on 1001 failed: res=%+v err=%v", dialRes, err)
	}
	if err := stk.rm.HangupSession(dialRes.SessionID); err != nil {
		t.Fatalf("voice HangupSession failed: %v", err)
	}
	t.Logf("SCENARIO=voice_coexistence ext=1001 session_id=%s status=ok", dialRes.SessionID)
}

func TestStage3CUnauthorizedSpoofedFromAndCardSwapIsolation(t *testing.T) {
	stk := newStage3CStack(t, "", SIPSMSEngineOptions{})
	defer stk.close()
	stk.enableSIPSMS()

	// Enable auto_start on Card B so dual-card swap brings B ready on rdr-demo-01.
	cardB, _ := stk.st.GetSimCard(simdev.CardBICCID)
	tTrue := true
	direct := "direct"
	if _, err := stk.st.UpdateSimCardPolicy(cardB.ICCID, cardB.PolicyVersion, store.SimCardPolicyPatch{
		AutoStart: &tTrue, ProxyMode: &direct,
	}); err != nil {
		t.Fatal(err)
	}

	c2001 := newLoopbackSIPClient(t, stk.sipSrv, "2001", "demo-sip-2001")
	defer c2001.close()
	c2001.register(120)

	// Reader-bound 2001 denied (normal AND spoofed From header pretending to be 1001).
	rVoice := c2001.sendMessage("+18005550101", "2001", "unauth-1", 1, "should fail")
	rSpoof := c2001.sendMessage("+18005550101", "1001", "spoof-1", 1, "spoofed from")
	if rVoice.StatusCode != sip.StatusForbidden || rSpoof.StatusCode != sip.StatusForbidden {
		t.Fatalf("expected 403 for voice-only & spoofed From, got voice=%d spoof=%d", rVoice.StatusCode, rSpoof.StatusCode)
	}
	if stk.h.SMSSendCount(simdev.CardAICCID) != 0 || stk.h.SMSSendCount(simdev.CardBICCID) != 0 {
		t.Fatal("unauthorized/spoofed requests must trigger 0 engine calls")
	}

	// Dual-card swap: Card A -> rdr-demo-02, Card B -> rdr-demo-01.
	if err := stk.h.ApplyScenario(stk.ctx, 4); err != nil {
		t.Fatal(err)
	}
	waitReadyICCID(t, stk.rm, "rdr-demo-02", simdev.CardAICCID)
	if err := stk.h.SetDualCardsBIn01AIn02(stk.ctx); err != nil {
		t.Fatal(err)
	}
	waitReadyICCID(t, stk.rm, "rdr-demo-01", simdev.CardBICCID)
	waitReadyICCID(t, stk.rm, "rdr-demo-02", simdev.CardAICCID)

	c1001 := newLoopbackSIPClient(t, stk.sipSrv, "1001", "demo-sip-1001")
	defer c1001.close()
	c1002 := newLoopbackSIPClient(t, stk.sipSrv, "1002", "demo-sip-1002")
	defer c1002.close()
	c1001.register(120)
	c1002.register(120)

	// Outbound strict card isolation.
	if res := c1001.sendMessage("+18005550101", "1001", "swap-a-1", 1, "card A moved"); res.StatusCode != sip.StatusAccepted {
		t.Fatalf("1001 send on moved Card A failed: %d", res.StatusCode)
	}
	if res := c1002.sendMessage("+447700900111", "1002", "swap-b-1", 1, "card B on 01"); res.StatusCode != sip.StatusAccepted {
		t.Fatalf("1002 send on Card B failed: %d", res.StatusCode)
	}
	if stk.h.SMSSendCount(simdev.CardAICCID) != 1 || stk.h.SMSSendCount(simdev.CardBICCID) != 1 {
		t.Fatalf("expected A=1 B=1, got A=%d B=%d", stk.h.SMSSendCount(simdev.CardAICCID), stk.h.SMSSendCount(simdev.CardBICCID))
	}

	// Inbound strict isolation (2001 gets 0).
	_ = stk.h.InjectIncomingSMS(simdev.CardBICCID, "+447700900111", "only B", "iso-in-b")
	_ = stk.h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", "only A", "iso-in-a")
	_, _ = stk.engine.SyncAndDispatch(stk.ctx)
	gA := c1001.waitMessages(1, 3*time.Second)
	gB := c1002.waitMessages(1, 3*time.Second)
	if gA[0].Body != "only A" || gB[0].Body != "only B" || len(c2001.snapshot()) != 0 {
		t.Fatalf("inbound cross-card leak: A=%+v B=%+v 2001=%+v", gA, gB, c2001.snapshot())
	}
	t.Logf("SCENARIO=unauthorized_spoof_dual_swap voice_status=%d spoof_status=%d engine_A=%d engine_B=%d recv_1001=%d recv_1002=%d recv_2001=%d",
		rVoice.StatusCode, rSpoof.StatusCode, stk.h.SMSSendCount(simdev.CardAICCID), stk.h.SMSSendCount(simdev.CardBICCID), len(gA), len(gB), len(c2001.snapshot()))
}

func TestStage3CSIPRetransmissionConflictAndNoCrossCardJump(t *testing.T) {
	stk := newStage3CStack(t, "", SIPSMSEngineOptions{})
	defer stk.close()
	stk.enableSIPSMS()

	cardB, _ := stk.st.GetSimCard(simdev.CardBICCID)
	tTrue := true
	direct := "direct"
	if _, err := stk.st.UpdateSimCardPolicy(cardB.ICCID, cardB.PolicyVersion, store.SimCardPolicyPatch{
		AutoStart: &tTrue, ProxyMode: &direct,
	}); err != nil {
		t.Fatal(err)
	}

	c1001 := newLoopbackSIPClient(t, stk.sipSrv, "1001", "demo-sip-1001")
	defer c1001.close()
	c1001.register(120)

	// 1. Original tx -> 202.
	r1 := c1001.sendMessage("+18005550101", "1001", "tx-retrans-1", 10, "unique-body-X")
	if r1.StatusCode != sip.StatusAccepted || headerVal(r1, "X-VoWiFi-Duplicate") != "" {
		t.Fatalf("unexpected first send: %d dup=%q", r1.StatusCode, headerVal(r1, "X-VoWiFi-Duplicate"))
	}
	// 2. Identical retransmission -> 202 dup=true, engine A still 1.
	r2 := c1001.sendMessage("+18005550101", "1001", "tx-retrans-1", 10, "unique-body-X")
	if r2.StatusCode != sip.StatusAccepted || headerVal(r2, "X-VoWiFi-Duplicate") != "true" {
		t.Fatalf("unexpected replay: %d dup=%q", r2.StatusCode, headerVal(r2, "X-VoWiFi-Duplicate"))
	}
	// 3. Conflict: same (Call-ID, CSeq) with different recipient or body -> 409 sms_id_conflict.
	rDiffTo := c1001.sendMessage("+18005550102", "1001", "tx-retrans-1", 10, "unique-body-X")
	rDiffBody := c1001.sendMessage("+18005550101", "1001", "tx-retrans-1", 10, "different-body-Y")
	if rDiffTo.StatusCode != sip.StatusConflict || headerVal(rDiffTo, "X-VoWiFi-Error") != "sms_id_conflict" || headerVal(rDiffTo, "X-VoWiFi-Message-ID") != "" {
		t.Fatalf("expected 409 sms_id_conflict for diff recipient, got %d err=%q mid=%q", rDiffTo.StatusCode, headerVal(rDiffTo, "X-VoWiFi-Error"), headerVal(rDiffTo, "X-VoWiFi-Message-ID"))
	}
	if rDiffBody.StatusCode != sip.StatusConflict || headerVal(rDiffBody, "X-VoWiFi-Error") != "sms_id_conflict" || headerVal(rDiffBody, "X-VoWiFi-Message-ID") != "" {
		t.Fatalf("expected 409 sms_id_conflict for diff body, got %d err=%q mid=%q", rDiffBody.StatusCode, headerVal(rDiffBody, "X-VoWiFi-Error"), headerVal(rDiffBody, "X-VoWiFi-Message-ID"))
	}
	// 4. Swap Card A out and Card B in, then retransmit tx-retrans-1 -> MUST NOT jump to Card B!
	if err := stk.h.ApplyScenario(stk.ctx, 1); err != nil {
		t.Fatal(err)
	}
	waitReadyICCID(t, stk.rm, "rdr-demo-01", simdev.CardBICCID)
	rSwapReplay := c1001.sendMessage("+18005550101", "1001", "tx-retrans-1", 10, "unique-body-X")
	if rSwapReplay.StatusCode != sip.StatusAccepted || headerVal(rSwapReplay, "X-VoWiFi-Duplicate") != "true" {
		t.Fatalf("post-swap replay must stay duplicate 202, got %d dup=%q", rSwapReplay.StatusCode, headerVal(rSwapReplay, "X-VoWiFi-Duplicate"))
	}
	if stk.h.SMSSendCount(simdev.CardAICCID) != 1 || stk.h.SMSSendCount(simdev.CardBICCID) != 0 {
		t.Fatalf("retransmission jumped card: A=%d B=%d", stk.h.SMSSendCount(simdev.CardAICCID), stk.h.SMSSendCount(simdev.CardBICCID))
	}
	msgsA, _ := stk.st.ListMessagesFiltered(simdev.CardAICCID, "", 20)
	outA := 0
	for _, m := range msgsA {
		if m.Direction == "out" {
			outA++
		}
	}
	if outA != 1 {
		t.Fatalf("expected strictly 1 outbound history row on A, got %d", outA)
	}
	t.Logf("SCENARIO=retransmission_conflict_no_jump orig=%d replay=%d conflict_to=%d conflict_body=%d swap_replay=%d engine_A=%d engine_B=%d history_out_A=%d",
		r1.StatusCode, r2.StatusCode, rDiffTo.StatusCode, rDiffBody.StatusCode, rSwapReplay.StatusCode,
		stk.h.SMSSendCount(simdev.CardAICCID), stk.h.SMSSendCount(simdev.CardBICCID), outA)
}

func TestStage3CChineseConcatFragmentsAndPartialDeliveryRetry(t *testing.T) {
	stk := newStage3CStack(t, "", SIPSMSEngineOptions{BaseBackoff: 30 * time.Millisecond, MaxBackoff: 60 * time.Millisecond})
	defer stk.close()

	// Add second authorized extension 1004 on Card A.
	if _, err := stk.st.CreateSIPExtension(store.SIPExtension{
		ID: "ext-demo-1004", Username: "1004", Password: "demo-sip-1004",
		BindType: "card", CardICCID: simdev.CardAICCID, Priority: 20,
		Enabled: true, SMSSendEnabled: true, SMSReceiveEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	c1001 := newLoopbackSIPClient(t, stk.sipSrv, "1001", "demo-sip-1001")
	defer c1001.close()
	c1004 := newLoopbackSIPClient(t, stk.sipSrv, "1004", "demo-sip-1004")
	defer c1004.close()
	c1001.register(120)
	c1004.register(120)
	// Make 1004 fail once with 503 so partial delivery retry is verified.
	c1004.mu.Lock()
	c1004.failNext = 1
	c1004.failCode = sip.StatusServiceUnavailable
	c1004.mu.Unlock()

	stk.enableSIPSMS()

	part1 := "你好，长短信第一段："
	part2 := "第二段完整合并推送！"
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_ = stk.h.InjectIncomingSMSPart(simdev.CardAICCID, map[string]any{
		"message_id": "c3-seg-1", "sim_id": simdev.CardAICCID, "sender": "+18005550123",
		"sender_kind": "international", "content": part1, "at": nowStr,
		"concat_reference": 77, "concat_ref_bits": 8, "concat_total": 2, "concat_sequence": 1,
		"concat_alphabet": "ucs2", "concat_payload": encodeUCS2Hex(part1),
	})
	_, _ = stk.engine.SyncAndDispatch(stk.ctx)
	time.Sleep(100 * time.Millisecond)
	if len(c1001.snapshot()) != 0 || len(c1004.snapshot()) != 0 {
		t.Fatalf("incomplete fragment must not be delivered: 1001=%d 1004=%d", len(c1001.snapshot()), len(c1004.snapshot()))
	}

	p2 := map[string]any{
		"message_id": "c3-seg-2", "sim_id": simdev.CardAICCID, "sender": "+18005550123",
		"sender_kind": "international", "content": part2, "at": nowStr,
		"concat_reference": 77, "concat_ref_bits": 8, "concat_total": 2, "concat_sequence": 2,
		"concat_alphabet": "ucs2", "concat_payload": encodeUCS2Hex(part2),
	}
	_ = stk.h.InjectIncomingSMSPart(simdev.CardAICCID, p2)
	_ = stk.h.InjectIncomingSMSPart(simdev.CardAICCID, p2) // duplicate fragment replay

	g1 := c1001.waitMessages(1, 3*time.Second)
	g4 := c1004.waitMessages(1, 3*time.Second)
	time.Sleep(150 * time.Millisecond)
	if len(c1001.snapshot()) != 1 || len(c1004.snapshot()) != 1 || g1[0].Body != part1+part2 || g4[0].Body != part1+part2 {
		t.Fatalf("expected strictly 1 assembled delivery per ext: 1001=%+v 1004=%+v", c1001.snapshot(), c1004.snapshot())
	}
	t.Logf("SCENARIO=concat_partial_retry recv_1001=%d recv_1004=%d assembled_len=%d", len(c1001.snapshot()), len(c1004.snapshot()), len([]rune(g1[0].Body)))
}

func TestStage3COfflineReconnectRestartRevokeRebindAndOTPExpiry(t *testing.T) {
	nowMu := sync.Mutex{}
	fakeNow := time.Now().UTC()
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		fakeNow = fakeNow.Add(d)
		nowMu.Unlock()
	}

	findMsgID := func(st *store.V2Store, body string) string {
		t.Helper()
		msgs, err := st.ListMessagesFiltered(simdev.CardAICCID, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range msgs {
			if m.Body == body {
				return m.ID
			}
		}
		t.Fatalf("message with body %q not found in store", body)
		return ""
	}

	stk := newStage3CStack(t, "", SIPSMSEngineOptions{Now: getNow, OTPLiveWindow: 60 * time.Second})
	dbPath := stk.dbPath
	stk.enableSIPSMS()

	// 1. Offline non-OTP -> stays pending; OTP while offline -> immediately expired (not delivered on reconnect).
	if IsSensitiveOTP("+18005550199", "收到，我 1234 点后联系你") {
		t.Fatal("ordinary chat with digits must not be misclassified as OTP")
	}
	if !IsSensitiveOTP("+18005550199", "Your OTP code is 482910") {
		t.Fatal("English OTP message must be classified as sensitive OTP")
	}
	const normalOffline = "离线普通通知消息"
	const otpSecret = "您的验证码是 849201，请勿泄露"
	_ = stk.h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", normalOffline, "off-norm-1")
	_ = stk.h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", otpSecret, "off-otp-1")
	_, _ = stk.engine.SyncAndDispatch(stk.ctx)
	otpMsgID := findMsgID(stk.st, otpSecret)

	c1001 := newLoopbackSIPClient(t, stk.sipSrv, "1001", "demo-sip-1001")
	c1001.register(120)
	got := c1001.waitMessages(1, 3*time.Second)
	if got[0].Body != normalOffline {
		t.Fatalf("expected only normal offline message on reconnect, got %+v", got)
	}
	// Re-REGISTER must NOT duplicate already delivered message.
	c1001.register(120)
	time.Sleep(150 * time.Millisecond)
	if len(c1001.snapshot()) != 1 {
		t.Fatalf("re-REGISTER duplicated message: %+v", c1001.snapshot())
	}
	otpRec, _ := stk.st.GetSIPDelivery(otpMsgID, "ext-demo-1001")
	if otpRec.State != "expired" || otpRec.LastError != "otp_offline_suppressed" {
		t.Fatalf("OTP while offline must be expired(otp_offline_suppressed), got %+v", otpRec)
	}
	// OTP MUST still exist in gateway SQLite message history!
	if m, err := stk.st.GetMessageByID(otpMsgID); err != nil || m.Body != otpSecret {
		t.Fatalf("OTP must remain in gateway history, got err=%v", err)
	}

	// 2. Process restart while another non-OTP message is pending offline.
	c1001.register(0) // unregister
	c1001.close()
	const pendingRestart = "重启后待补发消息"
	_ = stk.h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", pendingRestart, "off-restart-1")
	_, _ = stk.engine.SyncAndDispatch(stk.ctx)
	stk.close()

	stk2 := newStage3CStack(t, dbPath, SIPSMSEngineOptions{Now: getNow, OTPLiveWindow: 60 * time.Second})
	defer stk2.close()
	c1001b := newLoopbackSIPClient(t, stk2.sipSrv, "1001", "demo-sip-1001")
	defer c1001b.close()
	c1001b.register(120)
	got2 := c1001b.waitMessages(1, 3*time.Second)
	time.Sleep(150 * time.Millisecond)
	if len(got2) != 1 || got2[0].Body != pendingRestart {
		t.Fatalf("restart must deliver ONLY pending message (no replay of delivered/history), got %+v", c1001b.snapshot())
	}

	// 3. Revoke permission while pending -> revoked even if later re-enabled.
	c1001b.register(0)
	const revokeBody = "撤权前消息"
	_ = stk2.h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", revokeBody, "off-revoke-1")
	_, _ = stk2.engine.SyncAndDispatch(stk2.ctx)
	revokeMsgID := findMsgID(stk2.st, revokeBody)
	ext1, _ := stk2.st.GetSIPExtension("ext-demo-1001")
	ext1.SMSReceiveEnabled = false
	if _, err := stk2.st.UpdateSIPExtension(ext1); err != nil {
		t.Fatal(err)
	}
	ext1.SMSReceiveEnabled = true
	if _, err := stk2.st.UpdateSIPExtension(ext1); err != nil {
		t.Fatal(err)
	}
	c1001b.register(120)
	time.Sleep(150 * time.Millisecond)
	if len(c1001b.snapshot()) != 1 {
		t.Fatalf("revoked message must never be delivered after re-enable: %+v", c1001b.snapshot())
	}
	revRec, _ := stk2.st.GetSIPDelivery(revokeMsgID, "ext-demo-1001")
	if revRec.State != "revoked" {
		t.Fatalf("expected revoked state, got %+v", revRec)
	}

	// 4. Delete & recreate extension with same username -> old pending message revoked, never sent to new account.
	c1001b.register(0)
	const rebindBody = "重建账号前消息"
	_ = stk2.h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", rebindBody, "off-rebind-1")
	_, _ = stk2.engine.SyncAndDispatch(stk2.ctx)
	rebindMsgID := findMsgID(stk2.st, rebindBody)
	if err := stk2.st.DeleteSIPExtension("ext-demo-1001"); err != nil {
		t.Fatal(err)
	}
	newExt, err := stk2.st.CreateSIPExtension(store.SIPExtension{
		Username: "1001", Password: "new-password-1001",
		BindType: "card", CardICCID: simdev.CardAICCID, Priority: 10,
		Enabled: true, SMSSendEnabled: true, SMSReceiveEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cNew := newLoopbackSIPClient(t, stk2.sipSrv, "1001", "new-password-1001")
	defer cNew.close()
	cNew.register(120)
	time.Sleep(150 * time.Millisecond)
	if len(cNew.snapshot()) != 0 {
		t.Fatalf("new recreated account received old pending message: %+v", cNew.snapshot())
	}
	if oldRec, _ := stk2.st.GetSIPDelivery(rebindMsgID, "ext-demo-1001"); oldRec.State != "revoked" {
		t.Fatalf("expected old extension pending row revoked, got %+v", oldRec)
	}

	// 5. TTL expiry -> expired and 0 delivered.
	cNew.register(0)
	const ttlBody = "过期普通消息"
	_ = stk2.h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", ttlBody, "off-ttl-1")
	_, _ = stk2.engine.SyncAndDispatch(stk2.ctx)
	ttlMsgID := findMsgID(stk2.st, ttlBody)
	advance(25 * time.Hour)
	cNew.register(120)
	_, _ = stk2.engine.SyncAndDispatch(stk2.ctx)
	if len(cNew.snapshot()) != 0 {
		t.Fatalf("TTL-expired message must not be delivered: %+v", cNew.snapshot())
	}
	if ttlRec, _ := stk2.st.GetSIPDelivery(ttlMsgID, newExt.ID); ttlRec.State != "expired" {
		t.Fatalf("expected expired state, got %+v", ttlRec)
	}

	// Privacy verification: NO plaintext bodies, OTP code, or SIP passwords in slog output.
	logs := stk.logBuf.String() + "\n" + stk2.logBuf.String()
	for _, secret := range []string{normalOffline, otpSecret, "849201", pendingRestart, "demo-sip-1001", "new-password-1001"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("privacy leak in logs: found %q", secret)
		}
	}
	t.Logf("SCENARIO=offline_restart_revoke_rebind_otp_ttl otp_state=%s revoke_state=%s new_acct_recv=%d log_privacy=ok",
		otpRec.State, revRec.State, len(cNew.snapshot()))
}

func TestStage3CUnknownOutcomeAndHistorySaveFailureNoAutoRetry(t *testing.T) {
	stk := newStage3CStack(t, "", SIPSMSEngineOptions{})
	defer stk.close()
	stk.enableSIPSMS()

	c1001 := newLoopbackSIPClient(t, stk.sipSrv, "1001", "demo-sip-1001")
	defer c1001.close()
	c1001.register(120)

	// 1. Engine outcome unknown -> 504 unknown; retransmission returns cached 504 dup, engine count stays 1.
	stk.h.SetNextSMSOutcome("unknown")
	r1 := c1001.sendMessage("+18005550101", "1001", "tx-unk-1", 1, "maybe sent")
	r2 := c1001.sendMessage("+18005550101", "1001", "tx-unk-1", 1, "maybe sent")
	if r1.StatusCode != sip.StatusGatewayTimeout || headerVal(r1, "X-VoWiFi-Delivery-State") != "unknown" ||
		r2.StatusCode != sip.StatusGatewayTimeout || headerVal(r2, "X-VoWiFi-Duplicate") != "true" {
		t.Fatalf("unexpected unknown outcome: r1=%d/%s r2=%d/%s", r1.StatusCode, headerVal(r1, "X-VoWiFi-Delivery-State"), r2.StatusCode, headerVal(r2, "X-VoWiFi-Duplicate"))
	}
	if n := stk.h.SMSSendCount(simdev.CardAICCID); n != 1 {
		t.Fatalf("unknown outcome must not auto-retry, engine=%d", n)
	}

	// 2. Engine executed but DB history insert fails -> 500 history_save_failed; retransmission never retries.
	stk.h.SetNextSMSOutcome("accepted")
	rawDB, err := sql.Open("sqlite", stk.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`CREATE TRIGGER stage3c_block_msg BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	defer rawDB.Exec(`DROP TRIGGER IF EXISTS stage3c_block_msg`)

	r3 := c1001.sendMessage("+18005550101", "1001", "tx-hfail-1", 1, "save fails")
	r4 := c1001.sendMessage("+18005550101", "1001", "tx-hfail-1", 1, "save fails")
	if r3.StatusCode != sip.StatusInternalServerError || headerVal(r3, "X-VoWiFi-Delivery-State") != "history_save_failed" ||
		r4.StatusCode != sip.StatusInternalServerError || headerVal(r4, "X-VoWiFi-Duplicate") != "true" {
		t.Fatalf("unexpected history_save_failed: r3=%d/%s r4=%d/%s", r3.StatusCode, headerVal(r3, "X-VoWiFi-Delivery-State"), r4.StatusCode, headerVal(r4, "X-VoWiFi-Duplicate"))
	}
	if n := stk.h.SMSSendCount(simdev.CardAICCID); n != 2 {
		t.Fatalf("history_save_failed must not auto-retry, engine=%d want=2", n)
	}
	t.Logf("SCENARIO=unknown_and_history_fail unk=%d/%s hfail=%d/%s engine_A=%d",
		r1.StatusCode, headerVal(r1, "X-VoWiFi-Delivery-State"), r3.StatusCode, headerVal(r3, "X-VoWiFi-Delivery-State"), stk.h.SMSSendCount(simdev.CardAICCID))
}
