package sipbridge

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

const digestRealm = "vowifi-gw"

var ErrNoSIPRegistration = errors.New("sip: no registered softphone for target extension")

type CallEvent struct {
	State      string // dialing | early | ringing | active | ended | failed
	Reason     string
	EarlyMedia bool
}

type DialResult struct {
	SessionID string
	Stream    PCMStream
	Events    <-chan CallEvent
}

// SessionController is optionally implemented by v2 ReaderManager so every
// in-dialog action (answer, reject, hangup, DTMF) stays pinned to the original
// immutable CallSessionHandle instead of routing by extension or reader ID.
type SessionController interface {
	DialSession(ctx context.Context, accountKey, sipCallID, destination string) (DialResult, error)
	AnswerSession(ctx context.Context, sessionID string) (PCMStream, error)
	RejectSession(sessionID string) error
	HangupSession(sessionID string) error
	SendDTMFSession(sessionID, digit string) error
}

type LineController interface {
	LookupSIPAccount(username string) (lineID string, password string, ok bool)
	Dial(ctx context.Context, lineID, destination string) (PCMStream, <-chan CallEvent, error)
	Answer(ctx context.Context, lineID string) (PCMStream, error)
	Reject(lineID string) error
	Hangup(ctx context.Context, lineID string) error
	SendDTMF(ctx context.Context, lineID, digit string) error
}

type Registration struct {
	LiveSince  time.Time `json:"-"`
	LineID     string    `json:"line_id"`
	Username   string    `json:"username"`
	Contact    string    `json:"contact"`
	SourceAddr string    `json:"source_addr"`
	Transport  string    `json:"transport"`
	UserAgent  string    `json:"user_agent"`
	UpdatedAt  time.Time `json:"updated_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type activeCall struct {
	callID          string
	sessionID       string
	lineID          string
	direction       string // out | in
	localURI        string
	remoteDialogURI string
	remoteTag       string
	localTag        string
	remoteURI       sip.Uri
	remoteAddr      string
	advIP           string
	cseq            uint32
	lastRemoteCSeq  uint32
	transport       string
	rtpConn         *net.UDPConn
	rtpPort         int
	bridge          *RTPBridge
	sdpSessionID    uint32
	sdpVersion      uint32
	codecPT         byte
	dtmfPT          byte
	hasDTMF         bool
	mediaDir        string
	lastAnswerSDP   []byte
	reinviteCSeq    uint32
	reinviteRespSDP []byte
	reinviteAckCh   chan struct{}
	cancel          context.CancelFunc
	ackCh           chan struct{}
	ackOnce         sync.Once
	closed          bool
}

func (ac *activeCall) markAcked() {
	if ac == nil || ac.ackCh == nil {
		return
	}
	ac.ackOnce.Do(func() {
		close(ac.ackCh)
	})
}

func (s *Server) isCallClosed(callID string) bool {
	s.mu.RLock()
	ac, ok := s.calls[callID]
	closed := !ok || ac.closed
	s.mu.RUnlock()
	return closed
}

type Config struct {
	ListenIP           string
	ListenPort         int
	AllowEphemeralPort bool
	AdvertiseIP        string
	RTPStart           int
	RTPEnd             int
	UserAgent          string
	OnLog              func(level, lineID, message string)
}

type Server struct {
	cfg        Config
	controller LineController
	logger     *slog.Logger
	pool       *PortPool
	ua         *sipgo.UserAgent
	srv        *sipgo.Server
	cli        *sipgo.Client

	udpConn net.PacketConn
	tcpLn   net.Listener

	mu            sync.RWMutex
	advIPOverride string
	advIPSet      bool
	msgHandler    SIPMessageHandler
	onRegister    func(lineID, username string)
	regs          map[string][]Registration // lineID -> bindings
	calls         map[string]*activeCall    // sipCallID -> call
	nonces        map[string]time.Time
	seqID         uint32

	ctx    context.Context
	cancel context.CancelFunc
}

func NewServer(cfg Config, controller LineController, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ListenPort <= 0 && !cfg.AllowEphemeralPort {
		cfg.ListenPort = 5068
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "vowifi-gw"
	}
	ua, err := sipgo.NewUA(sipgo.WithUserAgent(cfg.UserAgent))
	if err != nil {
		return nil, err
	}
	srv, err := sipgo.NewServer(ua)
	if err != nil {
		_ = ua.Close()
		return nil, err
	}
	cli, err := sipgo.NewClient(ua)
	if err != nil {
		_ = srv.Close()
		_ = ua.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:           cfg,
		advIPOverride: strings.TrimSpace(cfg.AdvertiseIP),
		advIPSet:      true,
		controller:    controller,
		logger:        logger,
		pool:          NewPortPool(cfg.RTPStart, cfg.RTPEnd),
		ua:            ua,
		srv:           srv,
		cli:           cli,
		regs:          make(map[string][]Registration),
		calls:         make(map[string]*activeCall),
		nonces:        make(map[string]time.Time),
		seqID:         uint32(time.Now().Unix()),
		ctx:           ctx,
		cancel:        cancel,
	}
	srv.OnOptions(s.handleOptions)
	srv.OnRegister(s.handleRegister)
	srv.OnInvite(s.handleInvite)
	srv.OnAck(s.handleAck)
	srv.OnCancel(s.handleCancel)
	srv.OnBye(s.handleBye)
	srv.OnMessage(s.handleMessage)
	return s, nil
}

func (s *Server) Start() error {
	listenIP := strings.TrimSpace(s.cfg.ListenIP)
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	var (
		udpConn net.PacketConn
		tcpLn   net.Listener
		err     error
		addr    string
	)
	if s.cfg.AllowEphemeralPort && s.cfg.ListenPort == 0 {
		for attempt := 0; attempt < 8; attempt++ {
			candAddr := net.JoinHostPort(listenIP, "0")
			udpConn, err = net.ListenPacket("udp", candAddr)
			if err != nil {
				return fmt.Errorf("sip: listen udp %s: %w", candAddr, err)
			}
			port := udpConn.LocalAddr().(*net.UDPAddr).Port
			tcpAddr := net.JoinHostPort(listenIP, strconv.Itoa(port))
			tcpLn, err = net.Listen("tcp", tcpAddr)
			if err == nil {
				addr = tcpAddr
				break
			}
			_ = udpConn.Close()
			udpConn = nil
		}
		if err != nil {
			return fmt.Errorf("sip: listen tcp ephemeral port on %s: %w", listenIP, err)
		}
	} else {
		addr = net.JoinHostPort(listenIP, strconv.Itoa(s.cfg.ListenPort))
		udpConn, err = net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("sip: listen udp %s: %w", addr, err)
		}
		tcpLn, err = net.Listen("tcp", addr)
		if err != nil {
			_ = udpConn.Close()
			return fmt.Errorf("sip: listen tcp %s: %w", addr, err)
		}
	}
	s.udpConn = udpConn
	go func() {
		if err := s.srv.ServeUDP(udpConn); err != nil && s.ctx.Err() == nil {
			s.logger.Warn("SIP UDP server stopped", "error", err)
		}
	}()
	s.tcpLn = tcpLn
	go func() {
		if err := s.srv.ServeTCP(tcpLn); err != nil && s.ctx.Err() == nil {
			s.logger.Warn("SIP TCP server stopped", "error", err)
		}
	}()
	s.logger.Info("SIP server listening", "addr", s.ListenAddr(), "advertise_ip", s.advertiseIP(""))
	return nil
}

func (s *Server) ListenAddr() string {
	if s.udpConn != nil {
		return s.udpConn.LocalAddr().String()
	}
	return fmt.Sprintf("0.0.0.0:%d", s.cfg.ListenPort)
}

func (s *Server) ListenPort() int {
	if s.udpConn != nil {
		if ua, ok := s.udpConn.LocalAddr().(*net.UDPAddr); ok {
			return ua.Port
		}
	}
	return s.cfg.ListenPort
}

func isLocalHostIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var addrIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			addrIP = v.IP
		case *net.IPAddr:
			addrIP = v.IP
		}
		if addrIP != nil && addrIP.Equal(ip) {
			return true
		}
	}
	return false
}

func routeLocalIP(remoteAddr string) string {
	target := strings.TrimSpace(remoteAddr)
	if target == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "5060")
	}
	c, err := net.DialTimeout("udp", target, 200*time.Millisecond)
	if err != nil {
		return ""
	}
	defer func() { _ = c.Close() }()
	if la, ok := c.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && !la.IP.IsUnspecified() {
		return la.IP.String()
	}
	return ""
}

// SetAdvertiseIP updates the SIP advertise IP used for subsequent SDP,
// Contact, and Via headers without restarting the server.
func (s *Server) SetAdvertiseIP(ip string) {
	s.mu.Lock()
	s.advIPOverride = strings.TrimSpace(ip)
	s.advIPSet = true
	s.mu.Unlock()
}

// AdvertiseIP returns the currently configured SIP advertise IP override.
func (s *Server) AdvertiseIP() string {
	s.mu.RLock()
	ip := s.advIPOverride
	if !s.advIPSet {
		ip = strings.TrimSpace(s.cfg.AdvertiseIP)
	}
	s.mu.RUnlock()
	return ip
}

func (s *Server) advertiseIP(remoteAddr string) string {
	cfgIP := strings.TrimSpace(s.AdvertiseIP())
	if remoteAddr != "" && (cfgIP == "" || isLocalHostIP(cfgIP)) {
		if routed := routeLocalIP(remoteAddr); routed != "" {
			return routed
		}
	}
	if cfgIP != "" {
		return cfgIP
	}
	if routed := routeLocalIP("192.168.1.1:5060"); routed != "" {
		return routed
	}
	return "127.0.0.1"
}

func (s *Server) emitLog(level, lineID, msg string) {
	if s.logger != nil {
		switch level {
		case "error":
			s.logger.Error(msg, "line_id", lineID)
		case "warn":
			s.logger.Warn(msg, "line_id", lineID)
		default:
			s.logger.Info(msg, "line_id", lineID)
		}
	}
	if s.cfg.OnLog != nil {
		s.cfg.OnLog(level, lineID, msg)
	}
}

var fakeIPNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("198.18.0.0/15")
	return n
}()

func buildViaHeader(transportUpper, advIP string, port int, branch string) *sip.ViaHeader {
	if transportUpper == "" {
		transportUpper = "UDP"
	}
	params := sip.NewParams()
	params.Add("branch", branch)
	params.Add("rport", "")
	return &sip.ViaHeader{
		ProtocolName:    "SIP",
		ProtocolVersion: "2.0",
		Transport:       transportUpper,
		Host:            advIP,
		Port:            port,
		Params:          params,
	}
}

func sanitizeCallerIdentity(caller string) (display, user string) {
	s := strings.TrimSpace(caller)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "sip:"), "tel:")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "SIP:"), "TEL:")
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	if semi := strings.IndexByte(s, ';'); semi >= 0 {
		s = s[:semi]
	}
	s = strings.ReplaceAll(s, `"`, "")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.TrimSpace(s)
	if s == "" {
		return "anonymous", "anonymous"
	}
	return s, s
}

func rewriteURIAddr(base sip.Uri, sourceAddr string) sip.Uri {
	if sourceAddr != "" {
		if h, pStr, err := net.SplitHostPort(sourceAddr); err == nil {
			base.Host = h
			if p, err := strconv.Atoi(pStr); err == nil {
				base.Port = p
			}
		}
	}
	return base
}

func resolveInitialRTPPeer(sdpIP string, sdpPort int, sourceAddr string) *net.UDPAddr {
	ip := net.ParseIP(strings.TrimSpace(sdpIP))
	if ip == nil || ip.IsUnspecified() || (fakeIPNet != nil && fakeIPNet.Contains(ip)) {
		if sourceAddr != "" {
			if h, _, err := net.SplitHostPort(sourceAddr); err == nil {
				if srcIP := net.ParseIP(h); srcIP != nil {
					ip = srcIP
				}
			}
		}
	}
	return &net.UDPAddr{IP: ip, Port: sdpPort}
}

func (s *Server) Close() error {
	s.cancel()
	s.mu.Lock()
	for id, c := range s.calls {
		if c.cancel != nil {
			c.cancel()
		}
		if c.bridge != nil {
			c.bridge.Close()
		} else if c.rtpConn != nil {
			_ = c.rtpConn.Close()
			if s.pool != nil {
				s.pool.Release(c.rtpPort)
			}
			c.rtpConn = nil
		}
		delete(s.calls, id)
	}
	s.mu.Unlock()
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	_ = s.srv.Close()
	_ = s.cli.Close()
	return s.ua.Close()
}

func (s *Server) Registrations() []Registration {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Registration, 0)
	for lineID, list := range s.regs {
		kept := list[:0]
		for _, r := range list {
			if r.ExpiresAt.After(now) {
				kept = append(kept, r)
				out = append(out, r)
			}
		}
		if len(kept) == 0 {
			delete(s.regs, lineID)
		} else {
			s.regs[lineID] = kept
		}
	}
	return out
}

func (s *Server) newNonce() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	n := hex.EncodeToString(b)
	now := time.Now().UTC()
	s.mu.Lock()
	for k, exp := range s.nonces {
		if now.After(exp) {
			delete(s.nonces, k)
		}
	}
	s.nonces[n] = now.Add(5 * time.Minute)
	s.mu.Unlock()
	return n
}

func (s *Server) validateNonce(n string) bool {
	s.mu.RLock()
	exp, ok := s.nonces[n]
	s.mu.RUnlock()
	return ok && time.Now().UTC().Before(exp)
}

var authParamRe = regexp.MustCompile(`([a-zA-Z0-9_]+)=(?:"([^"]*)"|([^,\s]*))`)

func parseDigestParams(headerVal string) map[string]string {
	out := make(map[string]string)
	idx := strings.Index(strings.ToLower(headerVal), "digest ")
	if idx < 0 {
		return out
	}
	for _, m := range authParamRe.FindAllStringSubmatch(headerVal[idx+7:], -1) {
		k := strings.ToLower(m[1])
		v := m[2]
		if v == "" {
			v = m[3]
		}
		out[k] = v
	}
	return out
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (s *Server) authenticateRequest(req *sip.Request, tx sip.ServerTransaction) (lineID, username string, ok bool) {
	hdr := req.GetHeader("Authorization")
	if hdr == nil {
		s.sendChallenge(req, tx)
		return "", "", false
	}
	params := parseDigestParams(hdr.Value())
	username = strings.TrimSpace(params["username"])
	nonce := params["nonce"]
	resp := strings.ToLower(params["response"])
	uri := params["uri"]
	if username == "" || nonce == "" || resp == "" || uri == "" || !s.validateNonce(nonce) {
		s.sendChallenge(req, tx)
		return "", "", false
	}
	id, password, found := s.controller.LookupSIPAccount(username)
	if !found {
		s.sendChallenge(req, tx)
		return "", "", false
	}
	ha1 := md5Hex(username + ":" + digestRealm + ":" + password)
	ha2 := md5Hex(string(req.Method) + ":" + uri)
	var expected string
	if qop := strings.ToLower(params["qop"]); qop == "auth" {
		expected = md5Hex(ha1 + ":" + nonce + ":" + params["nc"] + ":" + params["cnonce"] + ":" + qop + ":" + ha2)
	} else {
		expected = md5Hex(ha1 + ":" + nonce + ":" + ha2)
	}
	if resp != expected {
		s.sendChallenge(req, tx)
		return "", "", false
	}
	return id, username, true
}

func (s *Server) sendChallenge(req *sip.Request, tx sip.ServerTransaction) {
	res := sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
	nonce := s.newNonce()
	res.AppendHeader(sip.NewHeader("WWW-Authenticate",
		fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"`, digestRealm, nonce)))
	_ = tx.Respond(res)
	if req.IsInvite() {
		go func() {
			for {
				select {
				case <-tx.Acks():
				case <-tx.Done():
					return
				}
			}
		}()
	}
}

func (s *Server) handleOptions(req *sip.Request, tx sip.ServerTransaction) {
	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	if s.isMessageEnabled() {
		res.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, MESSAGE"))
		res.AppendHeader(sip.NewHeader("Accept", "text/plain"))
	} else {
		res.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER"))
	}
	_ = tx.Respond(res)
}

func (s *Server) handleRegister(req *sip.Request, tx sip.ServerTransaction) {
	lineID, username, ok := s.authenticateRequest(req, tx)
	if !ok {
		return
	}
	expires := 300
	if h := req.GetHeader("Expires"); h != nil {
		if n, err := strconv.Atoi(strings.TrimSpace(h.Value())); err == nil && n >= 0 {
			expires = n
		}
	}
	if contact := req.Contact(); contact != nil {
		if v, exists := contact.Params.Get("expires"); exists {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				expires = n
			}
		}
	}
	if expires > 120 {
		expires = 120
	}
	contactURI := ""
	if contact := req.Contact(); contact != nil {
		contactURI = contact.Address.String()
	}
	src := req.Source()
	transport := strings.ToLower(req.Transport())
	if transport == "" {
		transport = "udp"
	}
	ua := ""
	if h := req.GetHeader("User-Agent"); h != nil {
		ua = h.Value()
	}

	s.mu.Lock()
	existing := s.regs[lineID]
	filtered := make([]Registration, 0, len(existing)+1)
	now := time.Now().UTC()
	liveSince := now
	for _, r := range existing {
		if r.ExpiresAt.After(now) && r.SourceAddr == src && r.Contact == contactURI && r.Username == username && r.Transport == transport && !r.LiveSince.IsZero() {
			liveSince = r.LiveSince
		}
		if !r.ExpiresAt.After(now) || r.SourceAddr == src || (contactURI != "" && r.Contact == contactURI) {
			continue
		}
		filtered = append(filtered, r)
	}
	if expires > 0 && contactURI != "" {
		filtered = append(filtered, Registration{
			LiveSince:  liveSince,
			LineID:     lineID,
			Username:   username,
			Contact:    contactURI,
			SourceAddr: src,
			Transport:  transport,
			UserAgent:  ua,
			UpdatedAt:  now,
			ExpiresAt:  now.Add(time.Duration(expires) * time.Second),
		})
	}
	if len(filtered) == 0 {
		delete(s.regs, lineID)
	} else {
		s.regs[lineID] = filtered
	}
	onReg := s.onRegister
	s.mu.Unlock()

	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	if contact := req.Contact(); contact != nil {
		res.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<%s>;expires=%d", contact.Address.String(), expires)))
	}
	res.AppendHeader(sip.NewHeader("Expires", strconv.Itoa(expires)))
	_ = tx.Respond(res)

	if expires > 0 && contactURI != "" && onReg != nil {
		go onReg(lineID, username)
	}
}

func (s *Server) handleInvite(req *sip.Request, tx sip.ServerTransaction) {
	if to := req.To(); to != nil {
		if tag, hasTag := to.Params.Get("tag"); hasTag && strings.TrimSpace(tag) != "" {
			s.handleReinvite(req, tx)
			return
		}
	}
	lineID, _, ok := s.authenticateRequest(req, tx)
	if !ok {
		return
	}
	dest := strings.TrimSpace(req.Recipient.User)
	if dest == "" {
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusBadRequest, "Missing destination", nil))
		return
	}
	remoteSDP, err := ParseSDP(req.Body())
	if err != nil {
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusNotAcceptableHere, err.Error(), nil))
		return
	}
	callID := ""
	if h := req.CallID(); h != nil {
		callID = h.Value()
	}
	_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusTrying, "Trying", nil))

	rtpConn, rtpPort, err := s.pool.AllocateUDP()
	if err != nil {
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusTemporarilyUnavailable, err.Error(), nil))
		return
	}
	callCtx, callCancel := context.WithCancel(s.ctx)
	var (
		stream    PCMStream
		events    <-chan CallEvent
		sessionID string
	)
	sc, hasSessionCtrl := s.controller.(SessionController)
	if hasSessionCtrl {
		res, dErr := sc.DialSession(callCtx, lineID, callID, dest)
		err = dErr
		stream = res.Stream
		events = res.Events
		sessionID = res.SessionID
	} else {
		stream, events, err = s.controller.Dial(callCtx, lineID, dest)
	}
	if err != nil {
		callCancel()
		_ = rtpConn.Close()
		s.pool.Release(rtpPort)
		status := sip.StatusTemporarilyUnavailable
		lowerErr := strings.ToLower(err.Error())
		if strings.Contains(lowerErr, "active call") || strings.Contains(lowerErr, "busy") || strings.Contains(lowerErr, "call in progress") || strings.Contains(lowerErr, "esim") {
			status = sip.StatusBusyHere
		}
		_ = tx.Respond(sip.NewResponseFromRequest(req, status, err.Error(), nil))
		return
	}

	peerAddr := resolveInitialRTPPeer(remoteSDP.IP, remoteSDP.Port, req.Source())
	dtmfPT := DefaultDTMFPT
	if remoteSDP.HasDTMF {
		dtmfPT = remoteSDP.DTMFPT
	}
	bridge := NewRTPBridge(rtpConn, rtpPort, s.pool, peerAddr, remoteSDP.PayloadType, dtmfPT, stream, func(digit string) {
		if hasSessionCtrl {
			_ = sc.SendDTMFSession(sessionID, digit)
			return
		}
		_ = s.controller.SendDTMF(s.ctx, lineID, digit)
	})

	transportLower := strings.ToLower(strings.TrimSpace(req.Transport()))
	if transportLower == "" {
		transportLower = "udp"
	}
	advIP := s.advertiseIP(req.Source())
	listenPort := s.ListenPort()
	contactVal := fmt.Sprintf("<sip:%s@%s:%d;transport=%s>", dest, advIP, listenPort, transportLower)
	ackCh := make(chan struct{})
	s.mu.Lock()
	s.seqID++
	sessID := s.seqID
	var initialCSeq uint32 = 1
	if cseq := req.CSeq(); cseq != nil && cseq.SeqNo > 0 {
		initialCSeq = cseq.SeqNo
	}
	ac := &activeCall{
		callID:     callID,
		sessionID:  sessionID,
		lineID:     lineID,
		direction:  "out",
		advIP:      advIP,
		cseq:       initialCSeq,
		bridge:     bridge,
		cancel:     callCancel,
		ackCh:      ackCh,
		remoteAddr: req.Source(),
		transport:  transportLower,
	}
	if from := req.From(); from != nil {
		ac.remoteDialogURI = from.Address.String()
		ac.remoteURI = rewriteURIAddr(from.Address, req.Source())
		if t, ok := from.Params.Get("tag"); ok {
			ac.remoteTag = t
		}
	}
	if contact := req.Contact(); contact != nil && contact.Address.Host != "" {
		ac.remoteURI = rewriteURIAddr(contact.Address, req.Source())
	}
	if to := req.To(); to != nil {
		ac.localURI = to.Address.String()
	}
	ac.localTag = fmt.Sprintf("vgw-%d", sessID)
	s.calls[callID] = ac
	s.mu.Unlock()

	sdpAnswer := BuildSDPAnswer(advIP, rtpPort, sessID, remoteSDP.PayloadType, dtmfPT, remoteSDP.HasDTMF)
	s.mu.Lock()
	ac.lastRemoteCSeq = initialCSeq
	ac.rtpPort = rtpPort
	ac.sdpSessionID = sessID
	ac.sdpVersion = sessID
	ac.codecPT = remoteSDP.PayloadType
	ac.dtmfPT = dtmfPT
	ac.hasDTMF = remoteSDP.HasDTMF
	ac.mediaDir = "sendrecv"
	ac.lastAnswerSDP = append([]byte(nil), sdpAnswer...)
	s.mu.Unlock()

	s.emitLog("info", lineID, fmt.Sprintf("SIP outbound INVITE -> %s from %s (%s, adv=%s, codec=%s, sdp=%s:%d, initial_peer=%s)",
		dest, req.Source(), strings.ToUpper(transportLower), advIP, remoteSDP.Codec, remoteSDP.IP, remoteSDP.Port, peerAddr.String()))

	tx.OnCancel(func(_ *sip.Request) {
		s.emitLog("info", lineID, "SIP softphone cancelled outbound INVITE")
		go func() {
			s.cleanupCall(callID)
			if hasSessionCtrl {
				_ = sc.HangupSession(sessionID)
				return
			}
			_ = s.controller.Hangup(s.ctx, lineID)
		}()
	})

	earlySent := false
	ringSent := false
	answered := false
	acked := false
	var (
		ok200              *sip.Response
		retransmitTimer    *time.Timer
		retransmitCh       <-chan time.Time
		retransmitInterval = 500 * time.Millisecond
		retransmitDeadline time.Time
	)
	stopRetransmit := func() {
		if retransmitTimer != nil {
			retransmitTimer.Stop()
			retransmitTimer = nil
		}
		retransmitCh = nil
	}
	defer stopRetransmit()
	defer s.cleanupCall(callID)

	var txAcks <-chan *sip.Request = tx.Acks()
	var waitAckCh <-chan struct{} = ackCh

	send180 := func() {
		if ringSent || earlySent || answered {
			return
		}
		ringSent = true
		res := sip.NewResponseFromRequest(req, sip.StatusRinging, "Ringing", nil)
		if to := res.To(); to != nil {
			to.Params.Add("tag", ac.localTag)
		}
		res.AppendHeader(sip.NewHeader("Contact", contactVal))
		_ = tx.Respond(res)
		s.emitLog("info", lineID, "SIP outbound 180 Ringing sent")
	}

	for {
		select {
		case <-callCtx.Done():
			return
		case <-waitAckCh:
			if !acked {
				acked = true
				stopRetransmit()
				s.emitLog("info", lineID, "SIP outbound ACK received")
			}
			waitAckCh = nil
			txAcks = nil
		case <-txAcks:
			if !acked {
				acked = true
				stopRetransmit()
				s.emitLog("info", lineID, "SIP outbound ACK received")
			}
			waitAckCh = nil
			txAcks = nil
		case <-retransmitCh:
			if !answered || acked || ok200 == nil {
				retransmitCh = nil
				continue
			}
			select {
			case <-tx.Done():
				retransmitCh = nil
				continue
			default:
			}
			if !time.Now().Before(retransmitDeadline) {
				retransmitCh = nil
				s.emitLog("warn", lineID, "SIP outbound 200 OK ACK not received within 32s")
				continue
			}
			_ = tx.Respond(ok200)
			retransmitInterval *= 2
			if retransmitInterval > 4*time.Second {
				retransmitInterval = 4 * time.Second
			}
			retransmitTimer.Reset(retransmitInterval)
		case ev, ok := <-events:
			if !ok {
				stopRetransmit()
				if callCtx.Err() == nil && !s.isCallClosed(callID) {
					if !answered {
						_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusTemporarilyUnavailable, "Call ended", nil))
					} else {
						s.emitLog("info", lineID, "carrier ended outbound call -> sending SIP BYE")
						s.sendBye(ac)
					}
				}
				return
			}
			switch ev.State {
			case "early":
				if ev.EarlyMedia {
					if !earlySent && !answered {
						earlySent = true
						res := sip.NewResponseFromRequest(req, sip.StatusSessionInProgress, "Session Progress", sdpAnswer)
						res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
						if to := res.To(); to != nil {
							to.Params.Add("tag", ac.localTag)
						}
						res.AppendHeader(sip.NewHeader("Contact", contactVal))
						_ = tx.Respond(res)
						bridge.Start()
						s.emitLog("info", lineID, "SIP outbound 183 Session Progress sent (early media)")
					}
				} else {
					send180()
				}
			case "ringing":
				send180()
			case "active":
				if !answered {
					answered = true
					ok200 = sip.NewResponseFromRequest(req, sip.StatusOK, "OK", sdpAnswer)
					ok200.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
					if to := ok200.To(); to != nil {
						to.Params.Add("tag", ac.localTag)
					}
					ok200.AppendHeader(sip.NewHeader("Contact", contactVal))
					ok200.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS"))
					if err := tx.Respond(ok200); err != nil {
						s.emitLog("warn", lineID, "SIP outbound 200 OK send failed: "+err.Error())
					} else {
						s.emitLog("info", lineID, "SIP outbound 200 OK sent")
					}
					if !earlySent {
						earlySent = true
						bridge.Start()
					}
					if transportLower == "udp" && !acked {
						retransmitInterval = 500 * time.Millisecond
						retransmitDeadline = time.Now().Add(32 * time.Second)
						retransmitTimer = time.NewTimer(retransmitInterval)
						retransmitCh = retransmitTimer.C
					}
				}
			case "failed", "ended":
				stopRetransmit()
				if callCtx.Err() == nil && !s.isCallClosed(callID) {
					if !answered {
						reason := ev.Reason
						if reason == "" {
							reason = "Call failed"
						}
						_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusTemporarilyUnavailable, reason, nil))
					} else {
						s.emitLog("info", lineID, "carrier ended outbound call -> sending SIP BYE")
						s.sendBye(ac)
					}
				}
				return
			}
		}
	}
}

func (s *Server) handleReinvite(req *sip.Request, tx sip.ServerTransaction) {
	callID := ""
	if h := req.CallID(); h != nil {
		callID = h.Value()
	}
	toTag := ""
	if to := req.To(); to != nil {
		toTag, _ = to.Params.Get("tag")
	}
	fromTag := ""
	if from := req.From(); from != nil {
		fromTag, _ = from.Params.Get("tag")
	}
	var cseq uint32
	if h := req.CSeq(); h != nil {
		cseq = h.SeqNo
	}

	s.mu.Lock()
	ac := s.calls[callID]
	if ac == nil || ac.closed || ac.localTag != toTag || ac.remoteTag != fromTag {
		s.mu.Unlock()
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusCallTransactionDoesNotExists, "Call/Transaction Does Not Exist", nil))
		return
	}
	if cseq > 0 && cseq == ac.reinviteCSeq && ac.reinviteRespSDP != nil {
		cachedSDP := append([]byte(nil), ac.reinviteRespSDP...)
		advIP := ac.advIP
		transportLower := ac.transport
		s.mu.Unlock()
		if advIP == "" {
			advIP = s.advertiseIP(req.Source())
		}
		if transportLower == "" {
			transportLower = strings.ToLower(strings.TrimSpace(req.Transport()))
			if transportLower == "" {
				transportLower = "udp"
			}
		}
		dupOK := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", cachedSDP)
		dupOK.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		dupOK.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:%s@%s:%d;transport=%s>", req.Recipient.User, advIP, s.ListenPort(), transportLower)))
		dupOK.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS"))
		_ = tx.Respond(dupOK)
		return
	}
	if cseq == 0 || cseq <= ac.lastRemoteCSeq {
		s.mu.Unlock()
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusInternalServerError, "Invalid CSeq", nil))
		return
	}
	lineID := ac.lineID
	advIP := ac.advIP
	rtpPort := ac.rtpPort
	sessID := ac.sdpSessionID
	curVer := ac.sdpVersion
	curCodec := ac.codecPT
	curDTMF := ac.dtmfPT
	curHasDTMF := ac.hasDTMF
	lastSDP := append([]byte(nil), ac.lastAnswerSDP...)
	bridge := ac.bridge
	transportLower := ac.transport
	s.mu.Unlock()

	if advIP == "" {
		advIP = s.advertiseIP(req.Source())
	}
	if transportLower == "" {
		transportLower = strings.ToLower(strings.TrimSpace(req.Transport()))
		if transportLower == "" {
			transportLower = "udp"
		}
	}

	body := req.Body()
	var (
		answerSDP []byte
		newVer    = curVer
		chosenPT  = curCodec
		dtmfPT    = curDTMF
		hasDTMF   = curHasDTMF
		answerDir = "sendrecv"
		held      bool
		peer      *net.UDPAddr
		hasPeer   bool
	)
	if len(body) == 0 {
		answerSDP = lastSDP
	} else {
		remoteSDP, err := ParseSDP(body)
		if err != nil {
			s.emitLog("warn", lineID, "SIP re-INVITE SDP rejected (488): "+err.Error())
			s.mu.Lock()
			if !ac.closed && cseq > ac.lastRemoteCSeq {
				ac.lastRemoteCSeq = cseq
			}
			s.mu.Unlock()
			_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusNotAcceptableHere, err.Error(), nil))
			return
		}
		// Keep the previously negotiated codec if still offered; otherwise switch to first supported.
		chosenPT = remoteSDP.PayloadType
		for _, pt := range remoteSDP.OfferedCodecs {
			if pt == curCodec {
				chosenPT = curCodec
				break
			}
		}
		dtmfPT = curDTMF
		hasDTMF = remoteSDP.HasDTMF
		if hasDTMF {
			dtmfPT = remoteSDP.DTMFPT
		}
		parsedIP := net.ParseIP(strings.TrimSpace(remoteSDP.IP))
		unspecified := parsedIP == nil || parsedIP.IsUnspecified()
		switch {
		case unspecified || remoteSDP.Direction == "inactive":
			answerDir = "inactive"
			held = true
		case remoteSDP.Direction == "sendonly":
			answerDir = "recvonly"
			held = true
		case remoteSDP.Direction == "recvonly":
			answerDir = "sendonly"
			held = false
		default:
			answerDir = "sendrecv"
			held = false
		}
		if !unspecified {
			peer = resolveInitialRTPPeer(remoteSDP.IP, remoteSDP.Port, req.Source())
			hasPeer = true
		}
		newVer = curVer + 1
		answerSDP = BuildSDPAnswerWithDir(advIP, rtpPort, sessID, newVer, chosenPT, dtmfPT, hasDTMF, answerDir)
	}

	ok200 := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", answerSDP)
	ok200.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	ok200.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:%s@%s:%d;transport=%s>", req.Recipient.User, advIP, s.ListenPort(), transportLower)))
	ok200.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS"))

	ackCh := make(chan struct{})
	s.mu.Lock()
	if ac.closed {
		s.mu.Unlock()
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusCallTransactionDoesNotExists, "Call ended", nil))
		return
	}
	ac.lastRemoteCSeq = cseq
	ac.reinviteCSeq = cseq
	ac.reinviteRespSDP = append([]byte(nil), answerSDP...)
	ac.reinviteAckCh = ackCh
	if len(body) > 0 {
		ac.sdpVersion = newVer
		ac.codecPT = chosenPT
		ac.dtmfPT = dtmfPT
		ac.hasDTMF = hasDTMF
		ac.mediaDir = answerDir
		ac.lastAnswerSDP = append([]byte(nil), answerSDP...)
	}
	if contact := req.Contact(); contact != nil && contact.Address.Host != "" {
		ac.remoteURI = rewriteURIAddr(contact.Address, req.Source())
	}
	s.mu.Unlock()

	if bridge != nil && len(body) > 0 {
		if hasPeer {
			bridge.SetRemote(peer, chosenPT, dtmfPT)
		}
		bridge.SetHold(held)
	}
	if err := tx.Respond(ok200); err != nil {
		s.emitLog("warn", lineID, "SIP re-INVITE 200 OK send failed: "+err.Error())
		return
	}
	if len(body) > 0 {
		s.emitLog("info", lineID, fmt.Sprintf("SIP re-INVITE accepted (cseq=%d, dir=%s, held=%v, pt=%d)", cseq, answerDir, held, chosenPT))
	} else {
		s.emitLog("info", lineID, fmt.Sprintf("SIP offerless re-INVITE accepted (cseq=%d)", cseq))
	}

	if transportLower != "udp" {
		return
	}
	interval := 500 * time.Millisecond
	deadline := time.Now().Add(32 * time.Second)
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ackCh:
			return
		case <-tx.Acks():
			return
		case <-tx.Done():
			return
		case <-timer.C:
			if s.isCallClosed(callID) || !time.Now().Before(deadline) {
				return
			}
			_ = tx.Respond(ok200)
			interval *= 2
			if interval > 4*time.Second {
				interval = 4 * time.Second
			}
			timer.Reset(interval)
		}
	}
}

func (s *Server) handleAck(req *sip.Request, _ sip.ServerTransaction) {
	if h := req.CallID(); h != nil {
		s.mu.Lock()
		ac := s.calls[h.Value()]
		var reinviteAck chan struct{}
		if ac != nil {
			ac.markAcked()
			if ac.reinviteAckCh != nil {
				reinviteAck = ac.reinviteAckCh
				ac.reinviteAckCh = nil
			}
		}
		s.mu.Unlock()
		if reinviteAck != nil {
			close(reinviteAck)
		}
	}
}

func (s *Server) handleCancel(req *sip.Request, tx sip.ServerTransaction) {
	_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	if h := req.CallID(); h != nil {
		callID := h.Value()
		s.mu.RLock()
		ac := s.calls[callID]
		var lineID, dir, sessionID string
		if ac != nil {
			lineID, dir, sessionID = ac.lineID, ac.direction, ac.sessionID
		}
		s.mu.RUnlock()
		if ac != nil {
			s.emitLog("info", lineID, fmt.Sprintf("SIP softphone sent CANCEL (%s)", dir))
			s.cleanupCall(callID)
			if sc, ok := s.controller.(SessionController); ok {
				if sessionID != "" {
					_ = sc.HangupSession(sessionID)
				}
				return
			}
			_ = s.controller.Hangup(s.ctx, lineID)
		}
	}
}

func (s *Server) handleBye(req *sip.Request, tx sip.ServerTransaction) {
	_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	if h := req.CallID(); h != nil {
		callID := h.Value()
		s.mu.RLock()
		ac := s.calls[callID]
		var lineID, dir, sessionID string
		if ac != nil {
			lineID, dir, sessionID = ac.lineID, ac.direction, ac.sessionID
		}
		s.mu.RUnlock()
		if ac != nil {
			s.emitLog("info", lineID, fmt.Sprintf("SIP softphone sent BYE (%s)", dir))
			s.cleanupCall(callID)
			if sc, ok := s.controller.(SessionController); ok {
				if sessionID != "" {
					_ = sc.HangupSession(sessionID)
				}
				return
			}
			_ = s.controller.Hangup(s.ctx, lineID)
		}
	}
}

// NotifyIncomingCall sends a SIP INVITE to the most recently registered
// softphone client bound to lineID. Returns true if the INVITE was sent.
// Call lifetime is bound to server lifecycle and done, not the caller's ctx.
func (s *Server) NotifyIncomingCall(_ context.Context, lineID, callID, caller string, done <-chan struct{}) (bool, error) {
	regs := s.activeRegsForLine(lineID)
	if len(regs) == 0 {
		return false, errors.New("no SIP softphone registered for line")
	}
	return s.sendIncomingInvite(lineID, "", regs[0], callID, caller, done)
}

// NotifyIncomingSession selects the first accountKey in priority order that has
// an active SIP registration and sends an INVITE pinned to sessionID.
func (s *Server) NotifyIncomingSession(_ context.Context, accountKeys []string, sessionID, callID, caller string, done <-chan struct{}) (string, bool, error) {
	var (
		matchedKey string
		target     Registration
		found      bool
	)
	for _, key := range accountKeys {
		k := strings.TrimSpace(key)
		if k == "" {
			continue
		}
		if regs := s.activeRegsForLine(k); len(regs) > 0 {
			matchedKey = k
			target = regs[0]
			found = true
			break
		}
	}
	if !found {
		return "", false, ErrNoSIPRegistration
	}
	sent, err := s.sendIncomingInvite(matchedKey, sessionID, target, callID, caller, done)
	return matchedKey, sent, err
}

func (s *Server) sendIncomingInvite(lineID, sessionID string, target Registration, callID, caller string, done <-chan struct{}) (bool, error) {
	rtpConn, rtpPort, err := s.pool.AllocateUDP()
	if err != nil {
		return false, err
	}
	advIP := s.advertiseIP(target.SourceAddr)
	listenPort := s.ListenPort()
	s.mu.Lock()
	s.seqID++
	sessID := s.seqID
	s.mu.Unlock()

	if strings.TrimSpace(callID) == "" {
		callID = fmt.Sprintf("vgw-in-%d@%s", sessID, advIP)
	}
	var contactURI sip.Uri
	if err := sip.ParseUri(target.Contact, &contactURI); err != nil {
		_ = rtpConn.Close()
		s.pool.Release(rtpPort)
		return false, err
	}
	contactURI = rewriteURIAddr(contactURI, target.SourceAddr)

	transportLower := strings.ToLower(strings.TrimSpace(target.Transport))
	if transportLower == "" {
		transportLower = "udp"
	}
	transportUpper := strings.ToUpper(transportLower)
	displayCaller, userCaller := sanitizeCallerIdentity(caller)
	localTag := fmt.Sprintf("vgw-in-%d", sessID)
	localURI := fmt.Sprintf("sip:%s@%s:%d", userCaller, advIP, listenPort)
	remoteDialogURI := fmt.Sprintf("sip:%s@%s:%d", target.Username, advIP, listenPort)
	inviteBranch := sip.GenerateBranchN(16)
	fromHeaderVal := fmt.Sprintf(`"%s" <%s>;tag=%s`, displayCaller, localURI, localTag)
	toHeaderVal := fmt.Sprintf("<%s>", remoteDialogURI)

	sdpOffer := BuildSDPOffer(advIP, rtpPort, sessID)
	req := sip.NewRequest(sip.INVITE, contactURI)
	req.SetTransport(transportUpper)
	if target.SourceAddr != "" {
		req.SetDestination(target.SourceAddr)
	}
	req.AppendHeader(buildViaHeader(transportUpper, advIP, listenPort, inviteBranch))
	req.AppendHeader(sip.NewHeader("From", fromHeaderVal))
	req.AppendHeader(sip.NewHeader("To", toHeaderVal))
	req.AppendHeader(sip.NewHeader("Call-ID", callID))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.INVITE})
	maxFwd := sip.MaxForwardsHeader(70)
	req.AppendHeader(&maxFwd)
	req.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:%s@%s:%d;transport=%s>", target.Username, advIP, listenPort, transportLower)))
	req.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS"))
	req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	req.SetBody(sdpOffer)

	invCtx, invCancel := context.WithCancel(s.ctx)
	tx, err := s.cli.TransactionRequest(invCtx, req)
	if err != nil {
		invCancel()
		_ = rtpConn.Close()
		s.pool.Release(rtpPort)
		s.emitLog("warn", lineID, fmt.Sprintf("SIP incoming INVITE to %s failed: %v", target.SourceAddr, err))
		return false, err
	}

	ac := &activeCall{
		callID:          callID,
		sessionID:       sessionID,
		lineID:          lineID,
		direction:       "in",
		localURI:        localURI,
		remoteDialogURI: remoteDialogURI,
		localTag:        localTag,
		remoteURI:       contactURI,
		remoteAddr:      target.SourceAddr,
		advIP:           advIP,
		cseq:            1,
		transport:       transportLower,
		rtpConn:         rtpConn,
		rtpPort:         rtpPort,
		cancel:          invCancel,
	}
	s.mu.Lock()
	s.calls[callID] = ac
	s.mu.Unlock()
	s.emitLog("info", lineID, fmt.Sprintf("SIP incoming INVITE sent to %s (%s, adv=%s)", target.SourceAddr, transportUpper, advIP))

	doneClosed := func() bool {
		if done == nil {
			return false
		}
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	sendCancel := func() {
		cancelReq := sip.NewRequest(sip.CANCEL, contactURI)
		cancelReq.SetTransport(transportUpper)
		if target.SourceAddr != "" {
			cancelReq.SetDestination(target.SourceAddr)
		}
		cancelReq.AppendHeader(buildViaHeader(transportUpper, advIP, listenPort, inviteBranch))
		cancelReq.AppendHeader(sip.NewHeader("From", fromHeaderVal))
		cancelReq.AppendHeader(sip.NewHeader("To", toHeaderVal))
		cancelReq.AppendHeader(sip.NewHeader("Call-ID", callID))
		cancelReq.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.CANCEL})
		mf := sip.MaxForwardsHeader(70)
		cancelReq.AppendHeader(&mf)
		if err := s.cli.WriteRequest(cancelReq); err != nil {
			s.emitLog("warn", lineID, "SIP CANCEL send failed: "+err.Error())
		}
	}
	buildAck := func(res *sip.Response) *sip.Request {
		ackTarget := contactURI
		if c := res.Contact(); c != nil && c.Address.Host != "" {
			ackTarget = rewriteURIAddr(c.Address, target.SourceAddr)
		}
		ack := sip.NewRequest(sip.ACK, ackTarget)
		ack.SetTransport(transportUpper)
		if target.SourceAddr != "" {
			ack.SetDestination(target.SourceAddr)
		}
		ack.AppendHeader(buildViaHeader(transportUpper, advIP, listenPort, sip.GenerateBranchN(16)))
		if f := res.From(); f != nil {
			ack.AppendHeader(sip.NewHeader("From", f.Value()))
		} else {
			ack.AppendHeader(sip.NewHeader("From", fromHeaderVal))
		}
		if t := res.To(); t != nil {
			ack.AppendHeader(sip.NewHeader("To", t.Value()))
		} else {
			ack.AppendHeader(sip.NewHeader("To", toHeaderVal))
		}
		ack.AppendHeader(sip.NewHeader("Call-ID", callID))
		ack.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.ACK})
		mf := sip.MaxForwardsHeader(70)
		ack.AppendHeader(&mf)
		return ack
	}

	sc, hasSessionCtrl := s.controller.(SessionController)
	rejectIncoming := func() {
		if hasSessionCtrl && sessionID != "" {
			_ = sc.RejectSession(sessionID)
			return
		}
		_ = s.controller.Reject(lineID)
	}
	hangupIncoming := func() {
		if hasSessionCtrl && sessionID != "" {
			_ = sc.HangupSession(sessionID)
			return
		}
		_ = s.controller.Hangup(s.ctx, lineID)
	}

	go func() {
		defer tx.Terminate()
		defer s.cleanupCall(callID)
		ringTimer := time.NewTimer(95 * time.Second)
		defer ringTimer.Stop()
		ringTimerCh := ringTimer.C
		responsesCh := tx.Responses()
		answered := false
		var lastAck *sip.Request

		for {
			select {
			case <-invCtx.Done():
				return
			case <-ringTimerCh:
				s.emitLog("warn", lineID, "SIP incoming call ring timeout")
				sendCancel()
				if !doneClosed() {
					rejectIncoming()
				}
				return
			case <-done:
				if invCtx.Err() != nil || s.isCallClosed(callID) {
					return
				}
				if answered {
					s.emitLog("info", lineID, "carrier ended incoming call -> sending SIP BYE")
					s.sendBye(ac)
				} else {
					s.mu.Lock()
					unbridged := ac.rtpConn
					unbridgedPort := ac.rtpPort
					ac.rtpConn = nil
					s.mu.Unlock()
					if unbridged != nil {
						_ = unbridged.Close()
						if s.pool != nil {
							s.pool.Release(unbridgedPort)
						}
					}
					s.emitLog("info", lineID, "carrier cancelled incoming call -> sending SIP CANCEL")
					sendCancel()
					drain := time.NewTimer(2 * time.Second)
				drainLoop:
					for {
						select {
						case <-invCtx.Done():
							break drainLoop
						case <-drain.C:
							break drainLoop
						case r, ok := <-responsesCh:
							if !ok || (r != nil && r.StatusCode >= 200) {
								break drainLoop
							}
						}
					}
					drain.Stop()
				}
				return
			case res, ok := <-responsesCh:
				if !ok {
					if answered {
						responsesCh = nil
						continue
					}
					s.emitLog("warn", lineID, "SIP incoming INVITE transaction closed without answer")
					if !doneClosed() {
						rejectIncoming()
					}
					return
				}
				if res == nil {
					continue
				}
				if answered {
					if res.StatusCode >= 200 && res.StatusCode < 300 && lastAck != nil {
						_ = s.cli.WriteRequest(lastAck)
					}
					continue
				}
				if res.StatusCode >= 100 && res.StatusCode < 200 {
					if res.StatusCode > 100 {
						s.emitLog("info", lineID, fmt.Sprintf("SIP softphone provisional %d %s", res.StatusCode, res.Reason))
					}
					continue
				}
				if res.StatusCode >= 200 && res.StatusCode < 300 {
					if !ringTimer.Stop() {
						select {
						case <-ringTimer.C:
						default:
						}
					}
					ringTimerCh = nil
					s.mu.Lock()
					if to := res.To(); to != nil {
						if t, ok := to.Params.Get("tag"); ok {
							ac.remoteTag = t
						}
					}
					if c := res.Contact(); c != nil && c.Address.Host != "" {
						ac.remoteURI = rewriteURIAddr(c.Address, target.SourceAddr)
					}
					s.mu.Unlock()

					lastAck = buildAck(res)
					if err := s.cli.WriteRequest(lastAck); err != nil {
						s.emitLog("warn", lineID, "SIP ACK send failed: "+err.Error())
					}

					var stream PCMStream
					var err error
					if hasSessionCtrl && sessionID != "" {
						stream, err = sc.AnswerSession(invCtx, sessionID)
					} else {
						stream, err = s.controller.Answer(invCtx, lineID)
					}
					if err != nil {
						s.emitLog("warn", lineID, "IMS answer failed: "+err.Error())
						s.sendBye(ac)
						return
					}
					remoteSDP, err := ParseSDP(res.Body())
					if err != nil {
						s.emitLog("warn", lineID, "SIP answer SDP invalid: "+err.Error())
						s.sendBye(ac)
						hangupIncoming()
						return
					}
					dtmfPT := DefaultDTMFPT
					if remoteSDP.HasDTMF {
						dtmfPT = remoteSDP.DTMFPT
					}
					peer := resolveInitialRTPPeer(remoteSDP.IP, remoteSDP.Port, target.SourceAddr)
					bridge := NewRTPBridge(rtpConn, rtpPort, s.pool, peer, remoteSDP.PayloadType, dtmfPT, stream, func(digit string) {
						if hasSessionCtrl && sessionID != "" {
							_ = sc.SendDTMFSession(sessionID, digit)
							return
						}
						_ = s.controller.SendDTMF(s.ctx, lineID, digit)
					})
					s.mu.Lock()
					// A BYE can win while the IMS answer is in flight.
					if ac.closed || s.calls[callID] != ac || invCtx.Err() != nil {
						s.mu.Unlock()
						bridge.cancel()
						return
					}
					ac.bridge = bridge
					ac.rtpConn = nil
					ac.sdpSessionID = sessID
					ac.sdpVersion = sessID
					ac.codecPT = remoteSDP.PayloadType
					ac.dtmfPT = dtmfPT
					ac.hasDTMF = remoteSDP.HasDTMF
					ac.mediaDir = "sendrecv"
					ac.lastAnswerSDP = append([]byte(nil), sdpOffer...)
					s.mu.Unlock()
					bridge.Start()
					answered = true
					s.emitLog("info", lineID, fmt.Sprintf("SIP incoming call answered (%s, sdp=%s:%d, initial_peer=%s)", remoteSDP.Codec, remoteSDP.IP, remoteSDP.Port, peer.String()))
					continue
				}
				if res.StatusCode >= 300 {
					s.emitLog("info", lineID, fmt.Sprintf("SIP softphone rejected incoming call: %d %s", res.StatusCode, res.Reason))
					if !doneClosed() {
						rejectIncoming()
					}
					return
				}
			}
		}
	}()
	return true, nil
}

func (s *Server) activeRegsForLine(lineID string) []Registration {
	now := time.Now().UTC()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Registration
	for _, r := range s.regs[lineID] {
		if r.ExpiresAt.After(now) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

func (s *Server) sendBye(ac *activeCall) {
	if ac == nil {
		return
	}
	s.mu.Lock()
	if ac.closed || ac.remoteURI.Host == "" {
		s.mu.Unlock()
		return
	}
	ac.cseq++
	seq := ac.cseq
	remoteURI := ac.remoteURI
	remoteAddr := ac.remoteAddr
	transportLower := strings.ToLower(strings.TrimSpace(ac.transport))
	if transportLower == "" {
		transportLower = "udp"
	}
	advIP := ac.advIP
	localURI := ac.localURI
	remoteDialogURI := ac.remoteDialogURI
	localTag := ac.localTag
	remoteTag := ac.remoteTag
	callID := ac.callID
	lineID := ac.lineID
	s.mu.Unlock()

	if advIP == "" {
		advIP = s.advertiseIP(remoteAddr)
	}
	if localURI == "" {
		localURI = fmt.Sprintf("sip:vowifi-gw@%s:%d", advIP, s.ListenPort())
	}
	if remoteDialogURI == "" {
		remoteDialogURI = remoteURI.String()
	}
	transportUpper := strings.ToUpper(transportLower)
	bye := sip.NewRequest(sip.BYE, remoteURI)
	if remoteAddr != "" {
		bye.SetDestination(remoteAddr)
	}
	bye.SetTransport(transportUpper)
	bye.AppendHeader(buildViaHeader(transportUpper, advIP, s.ListenPort(), sip.GenerateBranchN(16)))
	bye.AppendHeader(sip.NewHeader("Call-ID", callID))
	bye.AppendHeader(sip.NewHeader("From", fmt.Sprintf("<%s>;tag=%s", localURI, localTag)))
	toHdr := fmt.Sprintf("<%s>", remoteDialogURI)
	if remoteTag != "" {
		toHdr += ";tag=" + remoteTag
	}
	bye.AppendHeader(sip.NewHeader("To", toHdr))
	bye.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: sip.BYE})
	mf := sip.MaxForwardsHeader(70)
	bye.AppendHeader(&mf)
	if err := s.cli.WriteRequest(bye); err != nil {
		s.emitLog("warn", lineID, "SIP BYE send failed: "+err.Error())
	}
}

func (s *Server) cleanupCall(callID string) {
	s.mu.Lock()
	ac, ok := s.calls[callID]
	if ok {
		delete(s.calls, callID)
	}
	if !ok || ac.closed {
		s.mu.Unlock()
		return
	}
	ac.closed = true
	cancel := ac.cancel
	bridge := ac.bridge
	rtpConn := ac.rtpConn
	rtpPort := ac.rtpPort
	lineID := ac.lineID
	direction := ac.direction
	ac.rtpConn = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if bridge != nil {
		bridge.Close()
		st := bridge.ExtendedStats()
		s.emitLog("info", lineID, fmt.Sprintf(
			"SIP RTP bridge closed (%s): rx=%d(voice=%d,ul_drop=%d,first_rx=%dms) tx=%d(voice=%d,comfort=%d,underflow=%d,dl_drop=%d,first_dl=%dms,dl_max_gap=%dms) peer=%s",
			direction, st.RxPackets, st.RxVoice, st.UlDrops, st.FirstRxMs,
			st.TxPackets, st.TxVoice, st.TxComfort, st.TxUnderflows, st.DlDrops, st.FirstDlMs, st.DlMaxGapMs, st.Peer,
		))
	} else if rtpConn != nil {
		_ = rtpConn.Close()
		if s.pool != nil {
			s.pool.Release(rtpPort)
		}
	}
}
