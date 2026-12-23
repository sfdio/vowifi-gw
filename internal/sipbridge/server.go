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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

const digestRealm = "vowifi-gw"

type CallEvent struct {
	State      string // dialing | early | ringing | active | ended | failed
	Reason     string
	EarlyMedia bool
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
	LineID     string    `json:"line_id"`
	Username   string    `json:"username"`
	Contact    string    `json:"contact"`
	SourceAddr string    `json:"source_addr"`
	Transport  string    `json:"transport"`
	UserAgent  string    `json:"user_agent"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type activeCall struct {
	callID     string
	lineID     string
	direction  string // out | in
	remoteTag  string
	localTag   string
	remoteURI  sip.Uri
	remoteAddr string
	transport  string
	bridge     *RTPBridge
	cancel     context.CancelFunc
	closed     bool
}

type Config struct {
	ListenPort  int
	AdvertiseIP string
	RTPStart    int
	RTPEnd      int
	UserAgent   string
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

	mu     sync.RWMutex
	regs   map[string][]Registration // lineID -> bindings
	calls  map[string]*activeCall    // sipCallID -> call
	nonces map[string]time.Time
	seqID  uint32

	ctx    context.Context
	cancel context.CancelFunc
}

func NewServer(cfg Config, controller LineController, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ListenPort <= 0 {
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
		cfg:        cfg,
		controller: controller,
		logger:     logger,
		pool:       NewPortPool(cfg.RTPStart, cfg.RTPEnd),
		ua:         ua,
		srv:        srv,
		cli:        cli,
		regs:       make(map[string][]Registration),
		calls:      make(map[string]*activeCall),
		nonces:     make(map[string]time.Time),
		seqID:      uint32(time.Now().Unix()),
		ctx:        ctx,
		cancel:     cancel,
	}
	srv.OnOptions(s.handleOptions)
	srv.OnRegister(s.handleRegister)
	srv.OnInvite(s.handleInvite)
	srv.OnAck(s.handleAck)
	srv.OnCancel(s.handleCancel)
	srv.OnBye(s.handleBye)
	return s, nil
}

func (s *Server) Start() error {
	addr := fmt.Sprintf("0.0.0.0:%d", s.cfg.ListenPort)
	udpConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("sip: listen udp %s: %w", addr, err)
	}
	s.udpConn = udpConn
	go func() {
		if err := s.srv.ServeUDP(udpConn); err != nil && s.ctx.Err() == nil {
			s.logger.Warn("SIP UDP server stopped", "error", err)
		}
	}()
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("sip: listen tcp %s: %w", addr, err)
	}
	s.tcpLn = tcpLn
	go func() {
		if err := s.srv.ServeTCP(tcpLn); err != nil && s.ctx.Err() == nil {
			s.logger.Warn("SIP TCP server stopped", "error", err)
		}
	}()
	s.logger.Info("SIP server listening", "addr", addr, "advertise_ip", s.advertiseIP(""))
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

func (s *Server) advertiseIP(remoteAddr string) string {
	if ip := strings.TrimSpace(s.cfg.AdvertiseIP); ip != "" {
		return ip
	}
	target := remoteAddr
	if target == "" {
		target = "192.168.1.1:5060"
	}
	if c, err := net.DialTimeout("udp", target, 200*time.Millisecond); err == nil {
		defer func() { _ = c.Close() }()
		if la, ok := c.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && !la.IP.IsUnspecified() {
			return la.IP.String()
		}
	}
	return "127.0.0.1"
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
}

func (s *Server) handleOptions(req *sip.Request, tx sip.ServerTransaction) {
	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	res.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER"))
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
	if expires > 3600 {
		expires = 3600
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
	for _, r := range existing {
		if !r.ExpiresAt.After(now) || r.SourceAddr == src || (contactURI != "" && r.Contact == contactURI) {
			continue
		}
		filtered = append(filtered, r)
	}
	if expires > 0 && contactURI != "" {
		filtered = append(filtered, Registration{
			LineID:     lineID,
			Username:   username,
			Contact:    contactURI,
			SourceAddr: src,
			Transport:  transport,
			UserAgent:  ua,
			ExpiresAt:  now.Add(time.Duration(expires) * time.Second),
		})
	}
	if len(filtered) == 0 {
		delete(s.regs, lineID)
	} else {
		s.regs[lineID] = filtered
	}
	s.mu.Unlock()

	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	if contact := req.Contact(); contact != nil {
		res.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<%s>;expires=%d", contact.Address.String(), expires)))
	}
	res.AppendHeader(sip.NewHeader("Expires", strconv.Itoa(expires)))
	_ = tx.Respond(res)
}

func (s *Server) handleInvite(req *sip.Request, tx sip.ServerTransaction) {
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
	stream, events, err := s.controller.Dial(callCtx, lineID, dest)
	if err != nil {
		callCancel()
		_ = rtpConn.Close()
		s.pool.Release(rtpPort)
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusTemporarilyUnavailable, err.Error(), nil))
		return
	}

	peerIP := net.ParseIP(remoteSDP.IP)
	peerAddr := &net.UDPAddr{IP: peerIP, Port: remoteSDP.Port}
	dtmfPT := DefaultDTMFPT
	if remoteSDP.HasDTMF {
		dtmfPT = remoteSDP.DTMFPT
	}
	bridge := NewRTPBridge(rtpConn, rtpPort, s.pool, peerAddr, remoteSDP.PayloadType, dtmfPT, stream, func(digit string) {
		_ = s.controller.SendDTMF(s.ctx, lineID, digit)
	})

	s.mu.Lock()
	s.seqID++
	sessID := s.seqID
	ac := &activeCall{
		callID:     callID,
		lineID:     lineID,
		direction:  "out",
		bridge:     bridge,
		cancel:     callCancel,
		remoteAddr: req.Source(),
		transport:  strings.ToLower(req.Transport()),
	}
	if from := req.From(); from != nil {
		ac.remoteURI = from.Address
		if t, ok := from.Params.Get("tag"); ok {
			ac.remoteTag = t
		}
	}
	ac.localTag = fmt.Sprintf("vgw-%d", sessID)
	s.calls[callID] = ac
	s.mu.Unlock()

	advIP := s.advertiseIP(req.Source())
	sdpAnswer := BuildSDPAnswer(advIP, rtpPort, sessID, remoteSDP.PayloadType, dtmfPT, remoteSDP.HasDTMF)

	earlySent := false
	ringSent := false
	answered := false

	go func() {
		defer s.cleanupCall(callID)
		for {
			select {
			case <-callCtx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					if !answered {
						_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusTemporarilyUnavailable, "Call ended", nil))
					}
					return
				}
				switch ev.State {
				case "early":
					if !earlySent && !answered {
						earlySent = true
						res := sip.NewResponseFromRequest(req, sip.StatusSessionInProgress, "Session Progress", sdpAnswer)
						res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
						if to := res.To(); to != nil {
							to.Params.Add("tag", ac.localTag)
						}
						_ = tx.Respond(res)
						bridge.Start()
					}
				case "ringing":
					if !ringSent && !answered {
						ringSent = true
						res := sip.NewResponseFromRequest(req, sip.StatusRinging, "Ringing", nil)
						if to := res.To(); to != nil {
							to.Params.Add("tag", ac.localTag)
						}
						_ = tx.Respond(res)
					}
				case "active":
					if !answered {
						answered = true
						res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", sdpAnswer)
						res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
						if to := res.To(); to != nil {
							to.Params.Add("tag", ac.localTag)
						}
						res.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:%s@%s:%d>", dest, advIP, s.ListenPort())))
						_ = tx.Respond(res)
						if !earlySent {
							earlySent = true
							bridge.Start()
						}
					}
				case "failed", "ended":
					if !answered {
						reason := ev.Reason
						if reason == "" {
							reason = "Call failed"
						}
						_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusTemporarilyUnavailable, reason, nil))
					} else {
						s.sendBye(ac)
					}
					return
				}
			}
		}
	}()
}

func (s *Server) handleAck(_ *sip.Request, _ sip.ServerTransaction) {}

func (s *Server) handleCancel(req *sip.Request, tx sip.ServerTransaction) {
	_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	if h := req.CallID(); h != nil {
		s.mu.RLock()
		ac := s.calls[h.Value()]
		s.mu.RUnlock()
		if ac != nil {
			_ = s.controller.Hangup(s.ctx, ac.lineID)
			s.cleanupCall(ac.callID)
		}
	}
}

func (s *Server) handleBye(req *sip.Request, tx sip.ServerTransaction) {
	_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	if h := req.CallID(); h != nil {
		s.mu.RLock()
		ac := s.calls[h.Value()]
		s.mu.RUnlock()
		if ac != nil {
			_ = s.controller.Hangup(s.ctx, ac.lineID)
			s.cleanupCall(ac.callID)
		}
	}
}

// NotifyIncomingCall sends a SIP INVITE to all currently registered softphone
// clients bound to lineID. Returns true if at least one client was reached.
func (s *Server) NotifyIncomingCall(ctx context.Context, lineID, callID, caller string, done <-chan struct{}) (bool, error) {
	regs := s.activeRegsForLine(lineID)
	if len(regs) == 0 {
		return false, errors.New("no SIP softphone registered for line")
	}
	target := regs[0]
	rtpConn, rtpPort, err := s.pool.AllocateUDP()
	if err != nil {
		return false, err
	}
	advIP := s.advertiseIP(target.SourceAddr)
	s.mu.Lock()
	s.seqID++
	sessID := s.seqID
	s.mu.Unlock()

	var contactURI sip.Uri
	if err := sip.ParseUri(target.Contact, &contactURI); err != nil {
		_ = rtpConn.Close()
		s.pool.Release(rtpPort)
		return false, err
	}
	if target.SourceAddr != "" {
		if h, pStr, err := net.SplitHostPort(target.SourceAddr); err == nil {
			contactURI.Host = h
			if p, err := strconv.Atoi(pStr); err == nil {
				contactURI.Port = p
			}
		}
	}

	sdpOffer := BuildSDPOffer(advIP, rtpPort, sessID)
	req := sip.NewRequest(sip.INVITE, contactURI)
	req.SetTransport(strings.ToUpper(target.Transport))
	if target.SourceAddr != "" {
		req.SetDestination(target.SourceAddr)
	}
	localTag := fmt.Sprintf("vgw-in-%d", sessID)
	req.AppendHeader(sip.NewHeader("From", fmt.Sprintf(`"%s" <sip:%s@%s:%d>;tag=%s`, caller, caller, advIP, s.ListenPort(), localTag)))
	req.AppendHeader(sip.NewHeader("To", fmt.Sprintf("<sip:%s@%s:%d>", target.Username, advIP, s.ListenPort())))
	req.AppendHeader(sip.NewHeader("Call-ID", callID))
	req.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:%s@%s:%d>", target.Username, advIP, s.ListenPort())))
	req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	req.SetBody(sdpOffer)

	invCtx, invCancel := context.WithCancel(ctx)
	tx, err := s.cli.TransactionRequest(invCtx, req)
	if err != nil {
		invCancel()
		_ = rtpConn.Close()
		s.pool.Release(rtpPort)
		return false, err
	}

	ac := &activeCall{
		callID:     callID,
		lineID:     lineID,
		direction:  "in",
		localTag:   localTag,
		remoteURI:  contactURI,
		remoteAddr: target.SourceAddr,
		transport:  target.Transport,
		cancel:     invCancel,
	}
	s.mu.Lock()
	s.calls[callID] = ac
	s.mu.Unlock()

	go func() {
		defer s.cleanupCall(callID)
		answered := false
		for {
			select {
			case <-invCtx.Done():
				return
			case <-done:
				if answered {
					s.sendBye(ac)
				} else {
					cancelReq := sip.NewRequest(sip.CANCEL, contactURI)
					cancelReq.AppendHeader(sip.NewHeader("Call-ID", callID))
					_ = s.cli.WriteRequest(cancelReq)
					_ = s.controller.Reject(lineID)
				}
				return
			case res, ok := <-tx.Responses():
				if !ok {
					if !answered {
						_ = s.controller.Reject(lineID)
					}
					return
				}
				if res.StatusCode >= 200 && res.StatusCode < 300 {
					if to := res.To(); to != nil {
						if t, ok := to.Params.Get("tag"); ok {
							ac.remoteTag = t
						}
					}
					ack := sip.NewRequest(sip.ACK, contactURI)
					if target.SourceAddr != "" {
						ack.SetDestination(target.SourceAddr)
					}
					if f := res.From(); f != nil {
						ack.AppendHeader(f)
					}
					if t := res.To(); t != nil {
						ack.AppendHeader(t)
					}
					ack.AppendHeader(sip.NewHeader("Call-ID", callID))
					_ = s.cli.WriteRequest(ack)

					stream, err := s.controller.Answer(invCtx, lineID)
					if err != nil {
						s.sendBye(ac)
						return
					}
					remoteSDP, err := ParseSDP(res.Body())
					if err != nil {
						s.sendBye(ac)
						return
					}
					dtmfPT := DefaultDTMFPT
					if remoteSDP.HasDTMF {
						dtmfPT = remoteSDP.DTMFPT
					}
					peer := &net.UDPAddr{IP: net.ParseIP(remoteSDP.IP), Port: remoteSDP.Port}
					ac.bridge = NewRTPBridge(rtpConn, rtpPort, s.pool, peer, remoteSDP.PayloadType, dtmfPT, stream, func(digit string) {
						_ = s.controller.SendDTMF(s.ctx, lineID, digit)
					})
					ac.bridge.Start()
					answered = true
					// Keep active until carrier done channel or remote BYE cancels ctx.
					select {
					case <-done:
						s.sendBye(ac)
					case <-invCtx.Done():
					}
					return
				}
				if res.StatusCode >= 300 {
					_ = s.controller.Reject(lineID)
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
	return out
}

func (s *Server) sendBye(ac *activeCall) {
	if ac == nil || ac.remoteURI.Host == "" {
		return
	}
	bye := sip.NewRequest(sip.BYE, ac.remoteURI)
	if ac.remoteAddr != "" {
		bye.SetDestination(ac.remoteAddr)
	}
	if ac.transport != "" {
		bye.SetTransport(strings.ToUpper(ac.transport))
	}
	bye.AppendHeader(sip.NewHeader("Call-ID", ac.callID))
	bye.AppendHeader(sip.NewHeader("From", fmt.Sprintf("<sip:vowifi-gw@127.0.0.1>;tag=%s", ac.localTag)))
	toHdr := fmt.Sprintf("<%s>", ac.remoteURI.String())
	if ac.remoteTag != "" {
		toHdr += ";tag=" + ac.remoteTag
	}
	bye.AppendHeader(sip.NewHeader("To", toHdr))
	_ = s.cli.WriteRequest(bye)
}

func (s *Server) cleanupCall(callID string) {
	s.mu.Lock()
	ac, ok := s.calls[callID]
	if ok {
		delete(s.calls, callID)
	}
	s.mu.Unlock()
	if !ok || ac.closed {
		return
	}
	ac.closed = true
	if ac.cancel != nil {
		ac.cancel()
	}
	if ac.bridge != nil {
		ac.bridge.Close()
	}
}
