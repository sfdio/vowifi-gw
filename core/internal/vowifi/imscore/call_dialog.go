package imscore

// In-dialog request handling added for the Linux gateway fork:
//
//   - re-INVITE (session refresh, hold/resume, codec change) is answered as a
//     re-offer inside the confirmed dialog instead of 486 Busy Here;
//   - UPDATE and PRACK carrying SDP are answered with an SDP answer;
//   - in-dialog requests for an unknown dialog get 481;
//   - RFC 4028 session timers: negotiation in 2xx/UPDATE, refresh at half the
//     interval when we are the refresher, BYE before expiry when the peer is
//     the refresher and stops refreshing, and 422 Min-SE handling.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/1239t/swu-go/pkg/logger"
	"github.com/emiago/sipgo/sip"
)

const (
	// localMinSE is the smallest session interval we accept (RFC 4028 Min-SE).
	localMinSE = 90
	// defaultSessionExpires is the interval we request on our own INVITE.
	defaultSessionExpires = 1800
	// sessionRefreshTimeout bounds one refresh transaction (64*T1).
	sessionRefreshTimeout = 32
	callAllowHeader       = "INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,INFO,OPTIONS,MESSAGE"
)

// sessionTimerDecision is the outcome of one RFC 4028 negotiation.
type sessionTimerDecision struct {
	Expires      int
	Refresher    string // "uac" or "uas" relative to the negotiating transaction.
	WeRefresh    bool
	RequireTimer bool
}

type sessionTimerState struct {
	Expires   int
	WeRefresh bool
	gen       uint64
}

func requestToTag(req *sip.Request) string {
	if req == nil {
		return ""
	}
	if to := req.To(); to != nil && to.Params != nil {
		if tag, ok := to.Params.Get("tag"); ok {
			return strings.TrimSpace(tag)
		}
	}
	return ""
}

func requestFromTag(req *sip.Request) string {
	if req == nil {
		return ""
	}
	if from := req.From(); from != nil && from.Params != nil {
		if tag, ok := from.Params.Get("tag"); ok {
			return strings.TrimSpace(tag)
		}
	}
	return ""
}

func requestCSeqNo(req *sip.Request) uint32 {
	if req == nil || req.CSeq() == nil {
		return 0
	}
	return req.CSeq().SeqNo
}

func liveCallState(state string) bool {
	return state != "" && state != "idle" && state != "ended" && state != "failed"
}

// matchesActiveCall reports whether req belongs to the current call dialog:
// same Call-ID, a live call, and both negotiated dialog tags.
func (c *callRuntime) matchesActiveCall(req *sip.Request) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.matchesActiveCallLocked(req)
}

func (c *callRuntime) matchesActiveCallLocked(req *sip.Request) bool {
	if req == nil || c.state.CallID == "" || c.state.CallID != sipCallIDFromRequest(req) || !liveCallState(c.state.State) {
		return false
	}
	return (c.localTag == "" || requestToTag(req) == c.localTag) &&
		(c.remoteTag == "" || requestFromTag(req) == c.remoteTag)
}

// recordIncomingDialogLocked stores the UAS view of a new dialog so requests we
// originate later (BYE, UPDATE, re-INVITE) carry the right tags, URIs, target
// and route set (RFC 3261 12.1.1). Previously an incoming call's BYE was sent
// with a fresh From tag and no To tag, which the network rejects with 481.
func (c *callRuntime) recordIncomingDialogLocked(req *sip.Request, toTag string) {
	c.localTag = toTag
	c.remoteTag = requestFromTag(req)
	if contact := req.GetHeader("Contact"); contact != nil {
		c.remoteTarget = headerAddressURI(contact.Value())
	}
	routes := make([]string, 0)
	for _, header := range req.GetHeaders("Record-Route") {
		if value := strings.TrimSpace(header.Value()); value != "" {
			routes = append(routes, value)
		}
	}
	c.routeSet = routes
	if to := req.GetHeader("To"); to != nil {
		c.dialogLocalURI = headerAddressURI(to.Value())
	}
	if from := req.GetHeader("From"); from != nil {
		c.dialogRemoteURI = headerAddressURI(from.Value())
	}
	c.remoteCSeq = requestCSeqNo(req)
	if allow := req.GetHeader("Allow"); allow != nil {
		c.remoteAllow = allow.Value()
	}
}

// resetDialogExtrasLocked clears all state added by this file. c.mu must be held.
func (c *callRuntime) resetDialogExtrasLocked() {
	c.dialogLocalURI, c.dialogRemoteURI, c.remoteAllow = "", "", ""
	c.remoteCSeq, c.reinviteCSeq = 0, 0
	c.reinviteAnswer = nil
	c.reinviteAwaitACK = false
	c.sdpSessionID, c.sdpVersion = 0, 0
	c.remoteDirection = ""
	c.pendingSession = nil
	c.stopSessionTimerLocked()
	c.session = sessionTimerState{gen: c.session.gen + 1}
	c.requestedSE = 0
	c.state.Hold, c.state.SessionExpires, c.state.SessionRefresh = "", 0, false
}

// nextSDPOriginLocked returns a stable o= session id with an incremented
// version for each new SDP we generate (RFC 3264 8).
func (c *callRuntime) nextSDPOriginLocked() (uint64, uint64) {
	if c.sdpSessionID == 0 {
		var id uint64
		_ = binary.Read(rand.Reader, binary.BigEndian, &id)
		id &= (1 << 62) - 1
		if id == 0 {
			id = 1
		}
		c.sdpSessionID, c.sdpVersion = id, 0
	}
	c.sdpVersion++
	return c.sdpSessionID, c.sdpVersion
}

// sdpDirection returns the effective direction attribute of the first audio
// stream (media-level overrides session-level); default sendrecv.
func sdpDirection(body []byte) string {
	session, media := "", ""
	inAudio, seenAudio := false, false
	for _, raw := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "m=") {
			inAudio = !seenAudio && strings.HasPrefix(line, "m=audio ")
			if inAudio {
				seenAudio = true
			}
			continue
		}
		switch line {
		case "a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive":
			value := strings.TrimPrefix(line, "a=")
			if !seenAudio {
				session = value
			} else if inAudio {
				media = value
			}
		}
	}
	if media != "" {
		return media
	}
	if session != "" {
		return session
	}
	return "sendrecv"
}

// answerDirection is the direction we put in an answer to a peer offer.
func answerDirection(remote string) string {
	switch remote {
	case "sendonly":
		return "recvonly"
	case "recvonly":
		return "sendonly"
	case "inactive":
		return "inactive"
	}
	return "sendrecv"
}

// remoteAcceptsMedia reports whether the peer wants to receive our RTP.
func remoteAcceptsMedia(remote string) bool {
	return remote != "sendonly" && remote != "inactive"
}

func holdLabel(direction string, remote *net.UDPAddr) string {
	switch {
	case direction == "inactive":
		return "inactive"
	case direction == "sendonly", remote != nil && remote.IP.IsUnspecified():
		return "remote"
	}
	return ""
}

// parseSessionExpires parses "1800;refresher=uac".
func parseSessionExpires(value string) (int, string, bool) {
	parts := strings.Split(value, ";")
	seconds, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || seconds <= 0 {
		return 0, "", false
	}
	refresher := ""
	for _, part := range parts[1:] {
		pair := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(pair) == 2 && strings.EqualFold(strings.TrimSpace(pair[0]), "refresher") {
			refresher = strings.ToLower(strings.TrimSpace(pair[1]))
		}
	}
	if refresher != "" && refresher != "uac" && refresher != "uas" {
		refresher = ""
	}
	return seconds, refresher, true
}

func parseMinSE(value string) int {
	value = strings.TrimSpace(strings.Split(value, ";")[0])
	seconds, err := strconv.Atoi(value)
	if err != nil || seconds <= 0 {
		return 0
	}
	return seconds
}

func sessionExpiresHeader(message interface{ GetHeader(string) sip.Header }) sip.Header {
	if header := message.GetHeader("Session-Expires"); header != nil {
		return header
	}
	return message.GetHeader("x") // RFC 4028 compact form.
}

// negotiateUASSessionTimer evaluates Session-Expires on an INVITE/UPDATE we
// receive. ok=false means the interval is below our Min-SE and the request
// must be rejected with 422 carrying minSE.
func negotiateUASSessionTimer(req *sip.Request) (decision *sessionTimerDecision, minSE int, ok bool) {
	if req == nil {
		return nil, localMinSE, true
	}
	header := sessionExpiresHeader(req)
	if header == nil {
		return nil, localMinSE, true
	}
	seconds, refresher, valid := parseSessionExpires(header.Value())
	if !valid {
		return nil, localMinSE, true
	}
	if seconds < localMinSE {
		return nil, localMinSE, false
	}
	supports := headerContainsToken(req.GetHeader("Supported"), "timer") || headerContainsToken(req.GetHeader("Require"), "timer")
	if refresher == "" {
		if supports {
			refresher = "uac"
		} else {
			refresher = "uas"
		}
	}
	return &sessionTimerDecision{Expires: seconds, Refresher: refresher, WeRefresh: refresher == "uas", RequireTimer: supports}, localMinSE, true
}

// negotiateUACSessionTimer reads the interval from a 2xx to a request we sent.
// A 2xx without Session-Expires means no session timer is used.
func negotiateUACSessionTimer(response *sip.Response) *sessionTimerDecision {
	if response == nil {
		return nil
	}
	header := sessionExpiresHeader(response)
	if header == nil {
		return nil
	}
	seconds, refresher, ok := parseSessionExpires(header.Value())
	if !ok {
		return nil
	}
	if refresher == "" {
		refresher = "uac"
	}
	return &sessionTimerDecision{Expires: seconds, Refresher: refresher, WeRefresh: refresher == "uac"}
}

// sessionHeadersLocked returns the Session-Expires/Min-SE values for a request
// we originate. c.mu must be held.
func (c *callRuntime) sessionHeadersLocked(method sip.RequestMethod, reinvite bool) (string, string) {
	minSE := localMinSE
	if c.requestedSE > minSE && !reinvite && method == sip.INVITE {
		minSE = c.requestedSE
	}
	if method == sip.INVITE && !reinvite {
		expires := c.requestedSE
		if expires <= 0 {
			expires = defaultSessionExpires
		}
		return fmt.Sprintf("%d;refresher=uac", expires), strconv.Itoa(minSE)
	}
	if (method == sip.UPDATE || reinvite) && c.session.Expires > 0 {
		return fmt.Sprintf("%d;refresher=uac", c.session.Expires), strconv.Itoa(minSE)
	}
	return "", ""
}

// decorateDialogResponse adds the headers a dialog-creating or target-refresh
// response needs: Contact (RFC 3261 12.1.1 MUST), Allow/Supported, PANI,
// P-Early-Media, User-Agent, and the negotiated session timer.
func (c *callRuntime) decorateDialogResponse(response *sip.Response, decision *sessionTimerDecision) {
	if response == nil {
		return
	}
	if response.GetHeader("Contact") == nil {
		if contact := c.incomingDialogContact(); contact != "" {
			response.AppendHeader(sip.NewHeader("Contact", contact))
		}
	}
	response.AppendHeader(sip.NewHeader("Allow", callAllowHeader))
	response.AppendHeader(sip.NewHeader("Supported", "100rel,timer"))
	if c != nil && c.service != nil {
		if templateIncludesCallPANI(c.service.cfg.Template) {
			response.AppendHeader(sip.NewHeader("P-Access-Network-Info", effectiveCallPANI(c.service.cfg.Template)))
		}
		if c.service.cfg.Template.SupportPEarlyMedia && c.service.cfg.Template.EarlyMediaNeedsHeader &&
			(response.StatusCode == 180 || response.StatusCode == 183 || response.StatusCode == 200) {
			response.AppendHeader(sip.NewHeader("P-Early-Media", "supported"))
		}
		if userAgent := strings.TrimSpace(c.service.cfg.UserAgent); userAgent != "" {
			response.AppendHeader(sip.NewHeader("User-Agent", userAgent))
		}
	}
	if decision != nil && decision.Expires > 0 {
		response.AppendHeader(sip.NewHeader("Session-Expires", fmt.Sprintf("%d;refresher=%s", decision.Expires, decision.Refresher)))
		if decision.RequireTimer {
			appendRequireTokens(response, "timer")
		}
	}
}

func (c *callRuntime) stopSessionTimerLocked() {
	if c.sessionTimer != nil {
		c.sessionTimer.Stop()
		c.sessionTimer = nil
	}
}

func (c *callRuntime) sessionUnit() time.Duration {
	if c.sessionTimerUnit > 0 {
		return c.sessionTimerUnit
	}
	return time.Second
}

// applySessionTimer (re)arms the session timer for callID. A nil decision
// disables it, which is what RFC 4028 requires when a refresh 2xx or a peer
// refresh request no longer carries Session-Expires.
func (c *callRuntime) applySessionTimer(callID string, decision *sessionTimerDecision) {
	c.applySessionTimerForGen(callID, nil, decision)
}

func (c *callRuntime) applySessionTimerForGen(callID string, expectedGen *uint64, decision *sessionTimerDecision) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if callID == "" || c.state.CallID != callID || !liveCallState(c.state.State) {
		return
	}
	if expectedGen != nil && (c.state.State != "active" || c.session.gen != *expectedGen) {
		return
	}
	c.stopSessionTimerLocked()
	c.session.gen++
	gen := c.session.gen
	if decision == nil || decision.Expires <= 0 {
		c.session.Expires, c.session.WeRefresh = 0, false
		c.state.SessionExpires, c.state.SessionRefresh = 0, false
		return
	}
	c.session.Expires, c.session.WeRefresh = decision.Expires, decision.WeRefresh
	c.state.SessionExpires, c.state.SessionRefresh = decision.Expires, decision.WeRefresh
	unit := c.sessionUnit()
	if decision.WeRefresh {
		delay := time.Duration(decision.Expires) * unit / 2
		c.sessionTimer = time.AfterFunc(delay, func() { c.refreshSession(callID, gen, 0) })
		return
	}
	guard := min(32, decision.Expires/3)
	delay := time.Duration(decision.Expires-guard) * unit
	c.sessionTimer = time.AfterFunc(delay, func() { c.sessionExpired(callID, gen) })
}

func (c *callRuntime) sessionCurrent(callID string, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionCurrentLocked(callID, gen)
}

func (c *callRuntime) sessionCurrentLocked(callID string, gen uint64) bool {
	return c.state.CallID == callID && c.state.State == "active" && c.session.gen == gen
}

func (c *callRuntime) operationContext() context.Context {
	if c.service != nil && c.service.lifecycleCtx != nil {
		return c.service.lifecycleCtx
	}
	return context.Background()
}

// sessionExpired fires when the peer is the refresher and no refresh arrived
// before Expires - min(32, Expires/3): send BYE and end the call (RFC 4028 10).
func (c *callRuntime) sessionExpired(callID string, gen uint64) {
	if !c.sessionCurrent(callID, gen) {
		return
	}
	logger.Warn("IMS session timer expired without refresh")
	c.sendInDialogBYEForSession(callID, &gen)
	c.finishForSession(callID, &gen, "ended", fmt.Errorf("imscore: session timer expired without refresh"))
}

func (c *callRuntime) sendInDialogBYE(callID string) {
	c.sendInDialogBYEForSession(callID, nil)
}

func (c *callRuntime) sendInDialogBYEForSession(callID string, gen *uint64) {
	c.mu.Lock()
	if c.state.CallID != callID || c.service == nil || c.service.transportRuntime == nil {
		c.mu.Unlock()
		return
	}
	if gen != nil && !c.sessionCurrentLocked(callID, *gen) {
		c.mu.Unlock()
		return
	}
	peer := c.state.Peer
	c.cseq++
	seq := c.cseq
	c.mu.Unlock()
	payload, err := c.buildRequest(sip.BYE, peer, callID, seq, nil)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.operationContext(), 5*time.Second)
	defer cancel()
	_ = c.service.transportRuntime.enqueueWrite(ctx, payload)
}

// refreshSession sends the periodic refresh when we are the refresher. UPDATE
// without a body is preferred (RFC 4028 7.4); a peer that does not allow
// UPDATE, or answers 405/501, is refreshed with a re-INVITE carrying our
// current SDP.
func (c *callRuntime) refreshSession(callID string, gen uint64, attempt int) {
	if attempt > 3 || !c.sessionCurrent(callID, gen) || c.service == nil || c.service.transportRuntime == nil {
		return
	}
	c.mu.Lock()
	if !c.sessionCurrentLocked(callID, gen) {
		c.mu.Unlock()
		return
	}
	peer := c.state.Peer
	useUpdate := c.remoteAllow == "" || headerValueContainsToken(c.remoteAllow, "UPDATE")
	port := c.mediaLocalPortLocked()
	c.cseq++
	seq := c.cseq
	unit := c.sessionUnit()
	expires := c.session.Expires
	c.mu.Unlock()

	method := sip.UPDATE
	var body []byte
	if !useUpdate {
		method = sip.INVITE
		body = c.negotiatedLocalSDP(port)
	}
	rt := c.service.transportRuntime
	responses, unsubscribe, err := rt.subscribeResponses(callID)
	if err != nil {
		return
	}
	defer unsubscribe()
	payload, err := c.buildRequest(method, peer, callID, seq, body)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.operationContext(), time.Duration(sessionRefreshTimeout)*unit)
	defer cancel()
	if err := rt.enqueueWrite(ctx, payload); err != nil {
		c.failSessionRefresh(callID, gen, fmt.Errorf("imscore: session refresh %s not sent: %w", method, err), true)
		return
	}
	for {
		select {
		case <-ctx.Done():
			c.failSessionRefresh(callID, gen, fmt.Errorf("imscore: session refresh %s timed out", method), true)
			return
		case response, ok := <-responses:
			if !ok {
				return
			}
			if response == nil || response.CSeq() == nil || response.CSeq().MethodName != method || response.CSeq().SeqNo != seq || response.StatusCode < 200 {
				continue
			}
			if method == sip.INVITE {
				// ACK the matching transaction even if an inbound UPDATE rearmed
				// the timer. Keep the generation check below for all state changes.
				ackInfo := &refreshACKInfo{non2xx: response.StatusCode >= 300, gen: gen}
				if ackInfo.non2xx {
					if parsed, parseErr := sip.ParseMessage(payload); parseErr == nil {
						ackInfo.original, _ = parsed.(*sip.Request)
					}
				} else if h := response.GetHeader("Contact"); h != nil {
					ackInfo.contact = headerAddressURI(h.Value())
				}
				if ack, buildErr := c.buildDialogRequest(sip.ACK, peer, callID, seq, nil, ackInfo); buildErr == nil {
					_ = rt.enqueueWrite(ctx, ack)
				}
			}
			if !c.sessionCurrent(callID, gen) {
				return
			}
			switch code := response.StatusCode; {
			case code < 300:
				// RFC 3311 section 5.3: UPDATE is also a target refresh.
				if method == sip.UPDATE {
					if h := response.GetHeader("Contact"); h != nil {
						if target := headerAddressURI(h.Value()); target != "" {
							c.mu.Lock()
							if c.sessionCurrentLocked(callID, gen) {
								c.remoteTarget = target
							}
							c.mu.Unlock()
						}
					}
				}
				if method == sip.INVITE && len(response.Body()) > 0 {
					if err := c.applyRemoteSDPForSession(response.Body(), true, callID, gen); errors.Is(err, ErrCallIDMismatch) {
						return
					}
				}
				c.applySessionTimerForGen(callID, &gen, negotiateUACSessionTimer(response))
			case code == 422:
				minSE := 0
				if header := response.GetHeader("Min-SE"); header != nil {
					minSE = parseMinSE(header.Value())
				}
				c.mu.Lock()
				if !c.sessionCurrentLocked(callID, gen) {
					c.mu.Unlock()
					return
				}
				raised := minSE > c.session.Expires && c.session.gen == gen
				if raised {
					c.session.Expires = minSE
				}
				c.mu.Unlock()
				if raised {
					go c.refreshSession(callID, gen, attempt+1)
				}
			case code == 405 || code == 501:
				if method == sip.UPDATE {
					c.mu.Lock()
					if !c.sessionCurrentLocked(callID, gen) {
						c.mu.Unlock()
						return
					}
					c.remoteAllow = "INVITE,ACK,CANCEL,BYE"
					c.mu.Unlock()
					go c.refreshSession(callID, gen, attempt+1)
				}
			case code == 491:
				c.mu.Lock()
				if !c.sessionCurrentLocked(callID, gen) {
					c.mu.Unlock()
					return
				}
				if c.session.gen == gen {
					c.stopSessionTimerLocked()
					c.sessionTimer = time.AfterFunc(2*unit, func() { c.refreshSession(callID, gen, attempt+1) })
				}
				c.mu.Unlock()
			case code == 408 || code == 481:
				c.failSessionRefresh(callID, gen, fmt.Errorf("imscore: session refresh rejected: SIP %d", code), code == 408)
			default:
				// The session continues; try again at the next half interval.
				c.applySessionTimerForGen(callID, &gen, &sessionTimerDecision{Expires: expires, Refresher: "uac", WeRefresh: true})
			}
			return
		}
	}
}

func (c *callRuntime) failSessionRefresh(callID string, gen uint64, err error, sendBYE bool) {
	if !c.sessionCurrent(callID, gen) {
		return
	}
	if sendBYE {
		c.sendInDialogBYEForSession(callID, &gen)
	}
	c.finishForSession(callID, &gen, "ended", err)
}

func headerValueContainsToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func (c *callRuntime) mediaLocalPortLocked() int {
	if c.media == nil {
		return 0
	}
	if addr, ok := c.media.LocalAddr().(*net.UDPAddr); ok {
		return addr.Port
	}
	return 0
}

// negotiatedLocalSDP renders our current single-codec SDP regardless of call
// direction; used for re-offer answers and offers in offerless re-INVITEs.
func (c *callRuntime) negotiatedLocalSDP(port int) []byte {
	ip := c.service.cfg.LocalIP.String()
	family := "IP4"
	if c.service.cfg.LocalIP.To4() == nil {
		family = "IP6"
	}
	c.mu.Lock()
	sessionID, version := c.nextSDPOriginLocked()
	codec, payloadType, dtmfPayload, dtmfReady, amrOctetAligned, amrMode, remoteHasPrecond := c.state.Codec, c.payloadType, c.dtmfPayload, c.dtmfReady, c.amrOctetAligned, c.amrMode, c.remoteHasPreconditions
	direction := answerDirection(c.remoteDirection)
	c.mu.Unlock()
	return c.negotiatedSDP(port, sessionID, version, family, ip, codec, payloadType, dtmfPayload, dtmfReady, amrOctetAligned, amrMode, direction, remoteHasPrecond)
}

type mediaNegotiationSnapshot struct {
	remoteRTP              *net.UDPAddr
	codec                  string
	mediaReady             bool
	payloadType            byte
	amrOctetAligned        bool
	amrMode                int
	dtmfReady              bool
	dtmfPayload            byte
	remoteDirection        string
	hold                   string
	remoteHasPreconditions bool
	remotePrecondUnmet     bool
}

func (c *callRuntime) snapshotMediaLocked() mediaNegotiationSnapshot {
	return mediaNegotiationSnapshot{c.remoteRTP, c.state.Codec, c.state.MediaReady, c.payloadType, c.amrOctetAligned, c.amrMode, c.dtmfReady, c.dtmfPayload, c.remoteDirection, c.state.Hold, c.remoteHasPreconditions, c.remotePrecondUnmet}
}

func (c *callRuntime) restoreMediaLocked(s mediaNegotiationSnapshot) {
	c.remoteRTP, c.state.Codec, c.state.MediaReady = s.remoteRTP, s.codec, s.mediaReady
	c.payloadType, c.amrOctetAligned, c.amrMode = s.payloadType, s.amrOctetAligned, s.amrMode
	c.dtmfReady, c.dtmfPayload = s.dtmfReady, s.dtmfPayload
	c.remoteDirection, c.state.Hold = s.remoteDirection, s.hold
	c.remoteHasPreconditions, c.remotePrecondUnmet = s.remoteHasPreconditions, s.remotePrecondUnmet
}

// applyReoffer applies a peer offer inside an established (or early) dialog
// and returns our answer. On failure the previous media negotiation is
// restored so a rejected re-offer (488) leaves the running call untouched.
func (c *callRuntime) applyReoffer(body []byte) ([]byte, error) {
	c.mu.Lock()
	port := c.mediaLocalPortLocked()
	before := c.snapshotMediaLocked()
	c.mu.Unlock()
	if port == 0 {
		return nil, fmt.Errorf("imscore: no local media stream for re-offer")
	}
	if err := c.applyRemoteSDP(body, false); err != nil {
		c.mu.Lock()
		c.restoreMediaLocked(before)
		c.mu.Unlock()
		return nil, err
	}
	c.mu.Lock()
	needAMR := c.state.Codec == "AMR" && c.amr == nil
	needAMRWB := c.state.Codec == "AMR-WB" && c.amrWB == nil
	c.mu.Unlock()
	if needAMR {
		amr, err := newAMRNBCodec()
		if err != nil {
			c.mu.Lock()
			c.restoreMediaLocked(before)
			c.mu.Unlock()
			return nil, err
		}
		c.mu.Lock()
		if c.amr == nil {
			c.amr = amr
			amr = nil
		}
		c.mu.Unlock()
		if amr != nil {
			amr.close()
		}
	}
	if needAMRWB {
		wb, err := newAMRWBCodec()
		if err != nil {
			c.mu.Lock()
			c.restoreMediaLocked(before)
			c.mu.Unlock()
			return nil, err
		}
		c.mu.Lock()
		if c.amrWB == nil {
			c.amrWB = wb
			wb = nil
		}
		c.mu.Unlock()
		if wb != nil {
			wb.close()
		}
	}
	c.mu.Lock()
	c.remoteDirection = sdpDirection(body)
	c.state.Hold = holdLabel(c.remoteDirection, c.remoteRTP)
	c.mu.Unlock()
	return c.negotiatedLocalSDP(port), nil
}

// handleReinvite processes an INVITE inside an existing dialog.
func (c *callRuntime) handleReinvite(req *sip.Request, responder SIPResponder) {
	reqCallID := sipCallIDFromRequest(req)
	reqSeq := requestCSeqNo(req)
	sdpLen := len(req.Body())
	offerless := sdpLen == 0
	emitReinvite := func(status int, extra map[string]string) {
		c.mu.Lock()
		direction := c.remoteDirection
		hold := c.state.Hold
		codec := c.state.Codec
		remoteRTP := ""
		if c.remoteRTP != nil {
			remoteRTP = c.remoteRTP.String()
		}
		c.mu.Unlock()
		fields := map[string]string{
			"call_id":    reqCallID,
			"cseq":       strconv.FormatUint(uint64(reqSeq), 10),
			"sdp_len":    strconv.Itoa(sdpLen),
			"offerless":  strconv.FormatBool(offerless),
			"status":     strconv.Itoa(status),
			"direction":  direction,
			"hold":       hold,
			"codec":      codec,
			"remote_rtp": remoteRTP,
		}
		for k, v := range extra {
			fields[k] = v
		}
		c.emitCallSignaling("incoming_reinvite", fields)
	}

	c.incomingFinalMu.Lock()
	defer c.incomingFinalMu.Unlock()
	c.mu.Lock()
	if !c.matchesActiveCallLocked(req) || c.localTag == "" {
		c.mu.Unlock()
		emitReinvite(481, nil)
		_ = responder(newIncomingResponse(req, 481, "Call/Transaction Does Not Exist", nil))
		return
	}
	callID := c.state.CallID
	localTag := c.localTag
	seq := requestCSeqNo(req)
	if seq != 0 && seq == c.reinviteCSeq && c.reinviteAnswer != nil {
		// Retransmission of the re-INVITE we already answered.
		body := append([]byte(nil), c.reinviteAnswer...)
		c.mu.Unlock()
		response := newIncomingDialogResponse(req, 200, "OK", body, localTag)
		response.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		decision, _, _ := negotiateUASSessionTimer(req)
		c.decorateDialogResponse(response, decision)
		emitReinvite(200, map[string]string{"retransmit": "true"})
		_ = responder(response)
		return
	}
	if c.state.State != "active" || c.reinviteAwaitACK {
		// Initial ACK or a previous offer/answer is still outstanding.
		c.mu.Unlock()
		emitReinvite(491, nil)
		_ = responder(newIncomingResponse(req, 491, "Request Pending", nil))
		return
	}
	if c.remoteCSeq != 0 && seq <= c.remoteCSeq {
		c.mu.Unlock()
		emitReinvite(500, nil)
		_ = responder(newIncomingResponse(req, 500, "Server Internal Error", nil))
		return
	}
	c.remoteCSeq = seq
	port := c.mediaLocalPortLocked()
	c.mu.Unlock()

	decision, minSE, ok := negotiateUASSessionTimer(req)
	if !ok {
		response := newIncomingResponse(req, 422, "Session Interval Too Small", nil)
		response.AppendHeader(sip.NewHeader("Min-SE", strconv.Itoa(minSE)))
		emitReinvite(422, nil)
		_ = responder(response)
		return
	}
	var sdp []byte
	awaitACK := false
	if len(req.Body()) > 0 {
		answer, err := c.applyReoffer(req.Body())
		if err != nil {
			logger.Warn("IMS re-INVITE offer rejected", logger.String("error_class", "invalid_sdp"))
			emitReinvite(488, map[string]string{"error": err.Error()})
			_ = responder(newIncomingResponse(req, 488, "Not Acceptable Here", nil))
			return
		}
		sdp = answer
	} else {
		if port == 0 {
			emitReinvite(488, map[string]string{"error": "no local media port"})
			_ = responder(newIncomingResponse(req, 488, "Not Acceptable Here", nil))
			return
		}
		// Offerless re-INVITE: we offer in the 200; the answer is in the ACK.
		sdp = c.negotiatedLocalSDP(port)
		awaitACK = true
	}
	response := newIncomingDialogResponse(req, 200, "OK", sdp, localTag)
	response.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	c.decorateDialogResponse(response, decision)
	c.mu.Lock()
	c.reinviteCSeq = seq
	c.reinviteAnswer = append([]byte(nil), sdp...)
	c.reinviteAwaitACK = awaitACK
	if contact := req.GetHeader("Contact"); contact != nil {
		if target := headerAddressURI(contact.Value()); target != "" {
			c.remoteTarget = target // re-INVITE is a target refresh request.
		}
	}
	c.mu.Unlock()
	if err := responder(response); err != nil {
		emitReinvite(200, map[string]string{"error": err.Error()})
		logger.Warn("IMS re-INVITE response failed", logger.String("error", err.Error()))
		return
	}
	emitReinvite(200, nil)
	c.startMedia()
	c.applySessionTimer(callID, decision)
}

// A delayed ACK for an earlier transaction cannot answer the pending offer.
func (c *callRuntime) pendingOfferACKLocked(req *sip.Request) bool {
	return c.reinviteAwaitACK && c.state.State == "active" && c.matchesActiveCallLocked(req) &&
		req.CSeq() != nil && req.CSeq().MethodName == sip.ACK && requestCSeqNo(req) == c.reinviteCSeq &&
		(c.localTag == "" || requestToTag(req) == c.localTag) &&
		(c.remoteTag == "" || requestFromTag(req) == c.remoteTag)
}

// handleReinviteACK applies the SDP answer carried by the ACK for an
// offerless re-INVITE.
func (c *callRuntime) handleReinviteACK(req *sip.Request) {
	c.mu.Lock()
	if !c.pendingOfferACKLocked(req) {
		c.mu.Unlock()
		return
	}
	c.reinviteAwaitACK = false
	before := c.snapshotMediaLocked()
	c.mu.Unlock()
	if len(req.Body()) == 0 {
		logger.Warn("IMS ACK for offerless re-INVITE carried no SDP answer")
		return
	}
	if err := c.applyRemoteSDP(req.Body(), true); err != nil {
		c.mu.Lock()
		c.restoreMediaLocked(before)
		c.state.LastError = err.Error()
		c.mu.Unlock()
		return
	}
	c.mu.Lock()
	c.remoteDirection = sdpDirection(req.Body())
	c.state.Hold = holdLabel(c.remoteDirection, c.remoteRTP)
	c.mu.Unlock()
	c.startMedia()
}

// handleInDialogUpdate answers UPDATE (RFC 3311) and PRACK (RFC 3262) for both
// early incoming dialogs (183/100rel/precondition) and confirmed dialogs.
func (c *callRuntime) handleInDialogUpdate(req *sip.Request, responder SIPResponder) {
	isUpdate := strings.EqualFold(string(req.Method), "UPDATE")
	reqCallID := sipCallIDFromRequest(req)
	c.incomingFinalMu.Lock()
	defer c.incomingFinalMu.Unlock()
	c.mu.Lock()
	if !c.matchesActiveCallLocked(req) {
		c.mu.Unlock()
		if isUpdate {
			c.emitCallSignaling("incoming_update", map[string]string{
				"call_id": reqCallID,
				"cseq":    strconv.FormatUint(uint64(requestCSeqNo(req)), 10),
				"sdp_len": strconv.Itoa(len(req.Body())),
				"matched": "false",
			})
		} else {
			c.emitCallSignaling("incoming_prack", map[string]string{
				"call_id": reqCallID,
				"rack":    sipHeaderString(req, "RAck"),
				"matched": "false",
			})
		}
		_ = responder(newIncomingResponse(req, 481, "Call/Transaction Does Not Exist", nil))
		return
	}
	callID, state := c.state.CallID, c.state.State
	activeIncoming := state == "incoming" && c.incoming != nil
	reqInv, toTag, waitingPrecond, ringingSent := c.incoming, c.incomingToTag, c.incomingWaitingPrecond, c.incomingRingingSent
	if !isUpdate && activeIncoming {
		c.incomingPracked = true
		c.stopIncomingReliableRetransmitLocked()
	}
	if isUpdate {
		seq := requestCSeqNo(req)
		if c.remoteCSeq != 0 && seq != 0 && seq <= c.remoteCSeq {
			c.mu.Unlock()
			_ = responder(newIncomingResponse(req, 500, "Server Internal Error", nil))
			return
		}
		if seq != 0 {
			c.remoteCSeq = seq
		}
	}
	c.mu.Unlock()

	if isUpdate {
		c.emitCallSignaling("incoming_update", map[string]string{
			"call_id": callID,
			"cseq":    strconv.FormatUint(uint64(requestCSeqNo(req)), 10),
			"sdp_len": strconv.Itoa(len(req.Body())),
			"matched": "true",
			"state":   state,
		})
	} else {
		c.emitCallSignaling("incoming_prack", map[string]string{
			"call_id": callID,
			"rack":    sipHeaderString(req, "RAck"),
			"matched": "true",
			"state":   state,
		})
	}

	var decision *sessionTimerDecision
	if isUpdate {
		d, minSE, ok := negotiateUASSessionTimer(req)
		if !ok {
			response := newIncomingResponse(req, 422, "Session Interval Too Small", nil)
			response.AppendHeader(sip.NewHeader("Min-SE", strconv.Itoa(minSE)))
			_ = responder(response)
			return
		}
		decision = d
	}
	var answer []byte
	if len(req.Body()) > 0 {
		sdp, err := c.applyReoffer(req.Body())
		if err != nil {
			code, reason := 488, "Not Acceptable Here"
			c.mu.Lock()
			noMedia := c.mediaLocalPortLocked() == 0
			c.mu.Unlock()
			if noMedia {
				// No local stream yet (incoming call not answered): ask the
				// peer to retry after the dialog is confirmed.
				code, reason = 491, "Request Pending"
			}
			_ = responder(newIncomingDialogResponse(req, code, reason, nil, toTag))
			return
		}
		answer = sdp
	}
	response := newIncomingDialogResponse(req, 200, "OK", answer, toTag)
	if len(answer) > 0 {
		response.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	}
	if isUpdate {
		c.decorateDialogResponse(response, decision)
		if contact := req.GetHeader("Contact"); contact != nil {
			if target := headerAddressURI(contact.Value()); target != "" {
				c.mu.Lock()
				c.remoteTarget = target
				c.mu.Unlock()
			}
		}
	} else if c.service != nil && templateIncludesCallPANI(c.service.cfg.Template) {
		response.AppendHeader(sip.NewHeader("P-Access-Network-Info", effectiveCallPANI(c.service.cfg.Template)))
	}
	if err := responder(response); err != nil {
		return
	}
	if activeIncoming {
		if !isUpdate {
			if !ringingSent {
				if !waitingPrecond {
					c.sendDeferredIncomingRingingLocked(reqInv, toTag)
				} else {
					c.armIncomingPrecondFallbackLocked(reqInv, toTag)
				}
			}
		} else {
			c.mu.Lock()
			if decision != nil {
				c.pendingSession = decision
			}
			c.incomingWaitingPrecond = false
			c.stopIncomingPrecondTimerLocked()
			c.mu.Unlock()
			if !ringingSent {
				c.sendDeferredIncomingRingingLocked(reqInv, toTag)
			}
		}
		return
	}
	if len(answer) > 0 && state == "active" {
		c.startMedia()
	}
	if isUpdate && (state == "active" || state == "connecting") {
		c.applySessionTimer(callID, decision)
	}
}

// retryInviteAfter422 resends our initial INVITE with Session-Expires raised
// to the Min-SE from a 422 response (RFC 4028 6). It returns the new CSeq.
func (c *callRuntime) retryInviteAfter422(ctx context.Context, peer, callID string, response *sip.Response) (uint32, bool) {
	header := response.GetHeader("Min-SE")
	if header == nil {
		return 0, false
	}
	minSE := parseMinSE(header.Value())
	c.mu.Lock()
	current := c.requestedSE
	if current <= 0 {
		current = defaultSessionExpires
	}
	if c.state.CallID != callID || minSE <= current {
		// A 422 must ask for a larger interval than we offered; anything
		// else would loop.
		c.mu.Unlock()
		return 0, false
	}
	c.requestedSE = minSE
	// The 422 created no dialog: drop its To tag so the retry is a new
	// out-of-dialog INVITE transaction.
	c.remoteTag, c.remoteTarget, c.routeSet, c.lastRSeq = "", "", nil, ""
	c.pracked = make(map[string]bool)
	port := c.mediaLocalPortLocked()
	c.cseq++
	seq := c.cseq
	c.mu.Unlock()
	if port == 0 {
		return 0, false
	}
	payload, err := c.buildRequest(sip.INVITE, peer, callID, seq, c.localSDP(port))
	if err != nil {
		return 0, false
	}
	if err := c.service.transportRuntime.enqueueWrite(ctx, payload); err != nil {
		return 0, false
	}
	c.emitInviteSent(callID, peer, seq, 1)
	return seq, true
}
