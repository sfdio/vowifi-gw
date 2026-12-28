package sipbridge

import (
	"context"
	"fmt"
	"mime"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/emiago/sipgo/sip"
)

const (
	MaxSIPMessageBodyBytes = 4096
	defaultSMSReplyTimeout = 5 * time.Second
)

// InboundSIPMessage represents an authenticated RFC 3428 SIP MESSAGE sent from
// a softphone client toward the gateway (outbound to carrier SMS).
// Identity comes strictly from Digest auth (AuthExtensionID/AuthUsername),
// never from the untrusted From header.
type InboundSIPMessage struct {
	AuthExtensionID string
	AuthUsername    string
	RecipientUser   string
	CallID          string
	CSeq            uint32
	ContentType     string
	Body            string
	SourceAddr      string
	Transport       string
}

// SIPMessageResult describes the honest gateway outcome returned to the SIP peer.
type SIPMessageResult struct {
	StatusCode    int
	Reason        string
	DeliveryState string // accepted | delivered | failed | unknown | history_save_failed
	MessageID     string
	Duplicate     bool
	ErrorCode     string
}

// SIPMessageHandler handles RFC 3428 SIP MESSAGE requests on V2 gateways.
// When nil or Enabled()==false, MESSAGE responds 405 Method Not Allowed.
type SIPMessageHandler interface {
	Enabled() bool
	HandleOutboundSIPMessage(ctx context.Context, msg InboundSIPMessage) SIPMessageResult
}

// SIPMessageSendResult records the SIP protocol response for an inbound carrier
// SMS pushed from the gateway to a registered softphone extension.
type SIPMessageSendResult struct {
	// Unconfirmed means a SIP transaction started on the wire but ended
	// without a final response. The recipient may already have consumed it.
	Unconfirmed bool
	StatusCode  int
	Reason      string
	TargetAddr  string
	Replyable   bool
}

func (s *Server) SetMessageHandler(h SIPMessageHandler) {
	s.mu.Lock()
	s.msgHandler = h
	s.mu.Unlock()
}

func (s *Server) SetRegisterHook(fn func(lineID, username string)) {
	s.mu.Lock()
	s.onRegister = fn
	s.mu.Unlock()
}

func (s *Server) isMessageEnabled() bool {
	s.mu.RLock()
	h := s.msgHandler
	s.mu.RUnlock()
	return h != nil && h.Enabled()
}

func (s *Server) HasActiveRegistration(lineID string) bool {
	return len(s.activeRegsForLine(strings.TrimSpace(lineID))) > 0
}

func (s *Server) RegisteredUsernames() []string {
	now := time.Now().UTC()
	seen := make(map[string]bool)
	s.mu.RLock()
	for _, list := range s.regs {
		for _, r := range list {
			if r.ExpiresAt.After(now) && strings.TrimSpace(r.Username) != "" {
				seen[r.Username] = true
			}
		}
	}
	s.mu.RUnlock()
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

var (
	phoneStripRe = regexp.MustCompile(`[\s\-().]`)
	slugCleanRe  = regexp.MustCompile(`[^a-z0-9]+`)
)

// NormalizeReplyablePhone accepts E.164 international numbers (+7..15 digits)
// or numeric/short codes (3..15 digits). Any string containing letters or
// unrecognized punctuation is rejected as non-replyable.
func NormalizeReplyablePhone(raw string) (string, bool) {
	s := phoneStripRe.ReplaceAllString(strings.TrimSpace(raw), "")
	if s == "" {
		return "", false
	}
	hasPlus := false
	if strings.HasPrefix(s, "+") {
		hasPlus = true
		s = s[1:]
	}
	if hasPlus {
		if len(s) < 7 || len(s) > 15 {
			return "", false
		}
	} else if len(s) < 3 || len(s) > 15 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	if hasPlus {
		return "+" + s, true
	}
	return s, true
}

func IsReplyableSender(sender string) bool {
	_, ok := NormalizeReplyablePhone(sender)
	return ok
}

func sanitizeDisplayText(s string) string {
	s = strings.ReplaceAll(s, `"`, "")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func alphanumericNoReplyUser(sender string) string {
	slug := slugCleanRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(sender)), "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "sender"
	}
	if len(slug) > 32 {
		slug = strings.Trim(slug[:32], "-")
	}
	return "noreply-" + slug
}

// FormatInboundSMSSender maps a carrier SMS sender to a SIP From display name
// and URI. Replyable numbers map directly to sip:<phone>@<ip>:<port> so clients
// can reply in the same thread; alphanumeric senders map to noreply-<slug>.
func FormatInboundSMSSender(sender, advIP string, port int) (displayName, sipURI string, replyable bool) {
	if norm, ok := NormalizeReplyablePhone(sender); ok {
		return norm, fmt.Sprintf("sip:%s@%s:%d", norm, advIP, port), true
	}
	disp := sanitizeDisplayText(sender)
	if disp == "" {
		disp = "Unknown Sender"
	}
	user := alphanumericNoReplyUser(sender)
	return disp, fmt.Sprintf("sip:%s@%s:%d", user, advIP, port), false
}

// ParseOutboundSMSRecipient validates the Request-URI user part of an outbound
// SIP MESSAGE. Alphanumeric or noreply-* targets return 403 Forbidden so they
// are never misrouted as phone numbers.
func ParseOutboundSMSRecipient(rawUser string) (recipient string, errCode string, sipStatus int) {
	u := strings.TrimSpace(rawUser)
	if unesc, err := url.PathUnescape(u); err == nil {
		u = strings.TrimSpace(unesc)
	}
	if u == "" {
		return "", "invalid_recipient", sip.StatusBadRequest
	}
	if strings.HasPrefix(strings.ToLower(u), "noreply-") {
		return "", "non_replyable_sender", sip.StatusForbidden
	}
	for _, r := range u {
		if unicode.IsLetter(r) {
			return "", "non_replyable_sender", sip.StatusForbidden
		}
	}
	norm, ok := NormalizeReplyablePhone(u)
	if !ok {
		return "", "invalid_recipient", sip.StatusBadRequest
	}
	return norm, "", 0
}

// ValidateMessageContentType enforces UTF-8 text/plain for Stage 3C batch 1.
func ValidateMessageContentType(raw string) bool {
	ct := strings.TrimSpace(raw)
	if ct == "" {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mediaType, "text/plain") {
		return false
	}
	if cs := strings.ToLower(strings.TrimSpace(params["charset"])); cs != "" && cs != "utf-8" && cs != "us-ascii" {
		return false
	}
	return true
}

func respondSIPMessage(req *sip.Request, tx sip.ServerTransaction, res SIPMessageResult) {
	code := res.StatusCode
	if code <= 0 {
		code = sip.StatusInternalServerError
	}
	reason := strings.TrimSpace(res.Reason)
	if reason == "" {
		reason = statusReasonFallback(code)
	}
	resp := sip.NewResponseFromRequest(req, code, reason, nil)
	if res.DeliveryState != "" {
		resp.AppendHeader(sip.NewHeader("X-VoWiFi-Delivery-State", res.DeliveryState))
	}
	if res.Duplicate {
		resp.AppendHeader(sip.NewHeader("X-VoWiFi-Duplicate", "true"))
	}
	if res.MessageID != "" {
		resp.AppendHeader(sip.NewHeader("X-VoWiFi-Message-ID", res.MessageID))
	}
	if res.ErrorCode != "" {
		resp.AppendHeader(sip.NewHeader("X-VoWiFi-Error", res.ErrorCode))
	}
	_ = tx.Respond(resp)
}

func statusReasonFallback(code int) string {
	switch code {
	case sip.StatusOK:
		return "OK"
	case sip.StatusAccepted:
		return "Accepted"
	case sip.StatusBadRequest:
		return "Bad Request"
	case sip.StatusForbidden:
		return "Forbidden"
	case sip.StatusMethodNotAllowed:
		return "Method Not Allowed"
	case sip.StatusConflict:
		return "Conflict"
	case sip.StatusRequestEntityTooLarge:
		return "Message Too Large"
	case sip.StatusUnsupportedMediaType:
		return "Unsupported Media Type"
	case sip.StatusTemporarilyUnavailable:
		return "Temporarily Unavailable"
	case sip.StatusBadGateway:
		return "Bad Gateway"
	case sip.StatusGatewayTimeout:
		return "Gateway Timeout"
	default:
		return "Internal Server Error"
	}
}

func (s *Server) handleMessage(req *sip.Request, tx sip.ServerTransaction) {
	s.mu.RLock()
	h := s.msgHandler
	s.mu.RUnlock()
	if h == nil || !h.Enabled() {
		resp := sip.NewResponseFromRequest(req, sip.StatusMethodNotAllowed, "Method Not Allowed", nil)
		resp.AppendHeader(sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER"))
		_ = tx.Respond(resp)
		return
	}

	extID, username, ok := s.authenticateRequest(req, tx)
	if !ok {
		return
	}

	ct := ""
	if hdr := req.GetHeader("Content-Type"); hdr != nil {
		ct = hdr.Value()
	}
	if !ValidateMessageContentType(ct) {
		respondSIPMessage(req, tx, SIPMessageResult{
			StatusCode: sip.StatusUnsupportedMediaType,
			Reason:     "Unsupported Media Type",
			ErrorCode:  "unsupported_media_type",
		})
		return
	}

	body := req.Body()
	if len(body) > MaxSIPMessageBodyBytes {
		respondSIPMessage(req, tx, SIPMessageResult{
			StatusCode: sip.StatusRequestEntityTooLarge,
			Reason:     "Message Too Large",
			ErrorCode:  "message_too_large",
		})
		return
	}
	if len(body) == 0 || !utf8.Valid(body) {
		respondSIPMessage(req, tx, SIPMessageResult{
			StatusCode: sip.StatusBadRequest,
			Reason:     "Invalid UTF-8 body",
			ErrorCode:  "invalid_body",
		})
		return
	}

	callID := ""
	if ch := req.CallID(); ch != nil {
		callID = strings.TrimSpace(ch.Value())
	}
	var cseq uint32
	if csh := req.CSeq(); csh != nil {
		cseq = csh.SeqNo
	}
	if callID == "" || cseq == 0 {
		respondSIPMessage(req, tx, SIPMessageResult{
			StatusCode: sip.StatusBadRequest,
			Reason:     "Missing Call-ID or CSeq",
			ErrorCode:  "missing_transaction_id",
		})
		return
	}

	res := h.HandleOutboundSIPMessage(s.ctx, InboundSIPMessage{
		AuthExtensionID: extID,
		AuthUsername:    username,
		RecipientUser:   req.Recipient.User,
		CallID:          callID,
		CSeq:            cseq,
		ContentType:     ct,
		Body:            string(body),
		SourceAddr:      req.Source(),
		Transport:       strings.ToLower(strings.TrimSpace(req.Transport())),
	})
	// Never log message body or SIP credentials.
	s.emitLog("info", extID, fmt.Sprintf("SIP MESSAGE outbound handled status=%d state=%s dup=%v err=%s",
		res.StatusCode, res.DeliveryState, res.Duplicate, res.ErrorCode))
	respondSIPMessage(req, tx, res)
}

// HasLiveRegistrationSince reports whether the exact registration contact that
// SendLiveSIPMessage would pick has been continuously registered strictly
// before arrival (equal millisecond timestamps conservatively return false).
func (s *Server) HasLiveRegistrationSince(extID, expectedUsername string, arrival time.Time) bool {
	if arrival.IsZero() {
		return false
	}
	regs := s.activeRegsForLine(strings.TrimSpace(extID))
	if len(regs) == 0 {
		return false
	}
	target := regs[0]
	if expectedUsername != "" && target.Username != expectedUsername {
		return false
	}
	return !target.LiveSince.IsZero() && target.LiveSince.UnixMilli() < arrival.UnixMilli()
}

// SendSIPMessage delivers one persisted inbound SMS as RFC 3428 SIP MESSAGE
// to an actively registered extension matching expectedUsername.
// Never logs plaintext message bodies.
func (s *Server) SendSIPMessage(ctx context.Context, extID, expectedUsername, sender, body, msgID string) (SIPMessageSendResult, error) {
	return s.sendForRegistration(ctx, extID, expectedUsername, sender, body, msgID, nil)
}

// SendLiveSIPMessage checks the same selected contact that is used for I/O.
// Equal millisecond timestamps cannot prove that registration came first.
func (s *Server) SendLiveSIPMessage(ctx context.Context, extID, expectedUsername, sender, body, msgID string, arrival time.Time) (SIPMessageSendResult, error) {
	return s.sendForRegistration(ctx, extID, expectedUsername, sender, body, msgID, &arrival)
}

func (s *Server) sendForRegistration(ctx context.Context, extID, expectedUsername, sender, body, msgID string, arrival *time.Time) (SIPMessageSendResult, error) {
	regs := s.activeRegsForLine(strings.TrimSpace(extID))
	if len(regs) == 0 {
		return SIPMessageSendResult{}, ErrNoSIPRegistration
	}
	target := regs[0]
	if arrival != nil && (arrival.IsZero() || target.LiveSince.IsZero() || target.LiveSince.UnixMilli() >= arrival.UnixMilli()) {
		return SIPMessageSendResult{}, ErrNoSIPRegistration
	}
	if expectedUsername != "" && target.Username != expectedUsername {
		return SIPMessageSendResult{}, ErrNoSIPRegistration
	}

	var contactURI sip.Uri
	if err := sip.ParseUri(target.Contact, &contactURI); err != nil {
		return SIPMessageSendResult{}, fmt.Errorf("sip: invalid contact uri: %w", err)
	}
	contactURI = rewriteURIAddr(contactURI, target.SourceAddr)

	advIP := s.advertiseIP(target.SourceAddr)
	listenPort := s.ListenPort()
	transportLower := strings.ToLower(strings.TrimSpace(target.Transport))
	if transportLower == "" {
		transportLower = "udp"
	}
	transportUpper := strings.ToUpper(transportLower)

	disp, fromURI, replyable := FormatInboundSMSSender(sender, advIP, listenPort)
	s.mu.Lock()
	s.seqID++
	seq := s.seqID
	s.mu.Unlock()

	callID := fmt.Sprintf("vgw-sms-%d@%s", seq, advIP)
	fromHdr := fmt.Sprintf(`"%s" <%s>;tag=vgw-sms-%d`, disp, fromURI, seq)
	toHdr := fmt.Sprintf("<sip:%s@%s:%d>", target.Username, advIP, listenPort)

	req := sip.NewRequest(sip.MESSAGE, contactURI)
	req.SetTransport(transportUpper)
	if target.SourceAddr != "" {
		req.SetDestination(target.SourceAddr)
	}
	req.AppendHeader(buildViaHeader(transportUpper, advIP, listenPort, sip.GenerateBranchN(16)))
	req.AppendHeader(sip.NewHeader("From", fromHdr))
	req.AppendHeader(sip.NewHeader("To", toHdr))
	req.AppendHeader(sip.NewHeader("Call-ID", callID))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.MESSAGE})
	mf := sip.MaxForwardsHeader(70)
	req.AppendHeader(&mf)
	req.AppendHeader(sip.NewHeader("Content-Type", "text/plain; charset=utf-8"))
	if strings.TrimSpace(msgID) != "" {
		req.AppendHeader(sip.NewHeader("X-VoWiFi-Message-ID", strings.TrimSpace(msgID)))
	}
	req.AppendHeader(sip.NewHeader("X-VoWiFi-Sender-Replyable", strconv.FormatBool(replyable)))
	req.SetBody([]byte(body))

	sendCtx := ctx
	if sendCtx == nil {
		sendCtx = s.ctx
	}
	var cancel context.CancelFunc
	if _, hasDeadline := sendCtx.Deadline(); !hasDeadline {
		sendCtx, cancel = context.WithTimeout(sendCtx, defaultSMSReplyTimeout)
		defer cancel()
	}

	tx, err := s.cli.TransactionRequest(sendCtx, req)
	if err != nil {
		return SIPMessageSendResult{Replyable: replyable, TargetAddr: target.SourceAddr}, err
	}
	defer tx.Terminate()
	unconfirmed := SIPMessageSendResult{Unconfirmed: true, Replyable: replyable, TargetAddr: target.SourceAddr}

	for {
		select {
		case <-sendCtx.Done():
			return unconfirmed, sendCtx.Err()
		case res, ok := <-tx.Responses():
			if !ok {
				return unconfirmed, fmt.Errorf("sip: MESSAGE transaction closed without final response")
			}
			if res == nil || res.StatusCode < 200 {
				continue
			}
			out := SIPMessageSendResult{
				StatusCode: res.StatusCode,
				Reason:     res.Reason,
				TargetAddr: target.SourceAddr,
				Replyable:  replyable,
			}
			if res.StatusCode >= 200 && res.StatusCode < 300 {
				return out, nil
			}
			return out, fmt.Errorf("sip: MESSAGE rejected with status %d", res.StatusCode)
		}
	}
}
