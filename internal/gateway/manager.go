package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
)

var ErrLineBusy = errors.New("line already has an active call")

const concatSMSTimeout = 5 * time.Minute

func init() {
	store.SetConcatDecoder(mobilecore.DecodeConcatUserData)
}

func isActiveCallState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "outgoing", "early", "ringing", "incoming", "connecting", "active":
		return true
	default:
		return false
	}
}

type callEventSub struct {
	mu     sync.Mutex
	ch     chan sipbridge.CallEvent
	closed bool
}

func newCallEventSub() *callEventSub {
	return &callEventSub{ch: make(chan sipbridge.CallEvent, 16)}
}

func (s *callEventSub) emit(ev sipbridge.CallEvent) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	select {
	case s.ch <- ev:
		return
	default:
	}
	if ev.State == "ended" || ev.State == "failed" {
		select {
		case <-s.ch:
		default:
		}
		select {
		case s.ch <- ev:
		default:
		}
	}
}

func (s *callEventSub) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	close(s.ch)
}

type LogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	LineID  string    `json:"line_id,omitempty"`
	Message string    `json:"message"`
}

type Event struct {
	Type    string `json:"type"`
	LineID  string `json:"line_id,omitempty"`
	Payload any    `json:"payload,omitempty"`
}

type CallStatus struct {
	State                string `json:"state"`
	Direction            string `json:"direction,omitempty"`
	Peer                 string `json:"peer,omitempty"`
	CallID               string `json:"call_id,omitempty"`
	Codec                string `json:"codec,omitempty"`
	LastError            string `json:"last_error,omitempty"`
	EarlyMedia           bool   `json:"early_media"`
	MediaReady           bool   `json:"media_ready"`
	RTPTransmitted       uint64 `json:"rtp_transmitted"`
	RTPReceived          uint64 `json:"rtp_received"`
	AudioDecodeErrors    uint64 `json:"audio_decode_errors"`
	AudioTransportErrors uint64 `json:"audio_transport_errors"`
}

type LineStatus struct {
	LineID         string     `json:"line_id"`
	Name           string     `json:"name"`
	Enabled        bool       `json:"enabled"`
	Phase          string     `json:"phase"`
	Registered     bool       `json:"registered"`
	MessagingReady bool       `json:"messaging_ready"`
	CallReady      bool       `json:"call_ready"`
	Carrier        string     `json:"carrier"`
	EPDG           string     `json:"epdg"`
	MSISDN         string     `json:"msisdn"`
	MCC            string     `json:"mcc"`
	MNC            string     `json:"mnc"`
	IMEI           string     `json:"imei,omitempty"`
	UserAgent      string     `json:"user_agent,omitempty"`
	ProxyMode      string     `json:"proxy_mode"`
	ProxyResolved  string     `json:"proxy_resolved"`
	ProxyName      string     `json:"proxy_name"`
	LastError      string     `json:"last_error,omitempty"`
	SIPUsername    string     `json:"sip_username"`
	Call           CallStatus `json:"call"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type InboundCallNotifier interface {
	NotifyIncomingCall(ctx context.Context, lineID, callID, caller string, done <-chan struct{}) (bool, error)
}

type Manager struct {
	store    *store.Store
	pcsc     *pcsc.Service
	proxies  *proxy.Manager
	logger   *slog.Logger
	notifier InboundCallNotifier

	mu        sync.RWMutex
	runtimes  map[string]*lineRuntime
	logs      []LogEntry
	subs      map[chan Event]struct{}
	genSeq    atomic.Int64
	closed    bool
	stopSweep chan struct{}
	closeOnce sync.Once
	bgWG      sync.WaitGroup
}

type lineRuntime struct {
	mgr                *Manager
	lineID             string
	engine             *mobilecore.Engine
	generation         int64
	mu                 sync.RWMutex
	line               store.Line
	proxyAddr          string
	status             LineStatus
	lastCallID         string
	lastCallState      string
	lastCallDir        string
	lastCallPeer       string
	lastCallCodec      string
	lastCallEarlyMedia bool
	callSub            *callEventSub
	dialPending        bool
	incomingDone       chan struct{}
	incomingCallID     string
	stopped            bool
}

func (rt *lineRuntime) closeIncomingDoneLocked() {
	if rt.incomingDone != nil {
		close(rt.incomingDone)
		rt.incomingDone = nil
		rt.incomingCallID = ""
	}
}

func NewManager(st *store.Store, pcscSvc *pcsc.Service, pxMgr *proxy.Manager, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	m := &Manager{
		store:     st,
		pcsc:      pcscSvc,
		proxies:   pxMgr,
		logger:    logger,
		runtimes:  make(map[string]*lineRuntime),
		logs:      make([]LogEntry, 0, 200),
		subs:      make(map[chan Event]struct{}),
		stopSweep: make(chan struct{}),
	}
	if st != nil {
		m.bgWG.Add(1)
		go m.sweepLoop()
	}
	return m
}

func (m *Manager) sweepLoop() {
	defer m.bgWG.Done()
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopSweep:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			msgs, err := m.store.SweepAllSMSParts(ctx, time.Now().UTC(), concatSMSTimeout)
			cancel()
			if err != nil {
				continue
			}
			for _, msg := range msgs {
				m.addLog("info", msg.LineID, "concat SMS expired/settled from "+msg.Peer)
				m.publish(Event{Type: "sms", LineID: msg.LineID, Payload: msg})
			}
		}
	}
}

func (m *Manager) SetInboundCallNotifier(n InboundCallNotifier) {
	m.mu.Lock()
	m.notifier = n
	m.mu.Unlock()
}

func (m *Manager) addLog(level, lineID, msg string) {
	entry := LogEntry{Time: time.Now().UTC(), Level: level, LineID: lineID, Message: msg}
	m.mu.Lock()
	m.logs = append(m.logs, entry)
	if len(m.logs) > 300 {
		m.logs = m.logs[len(m.logs)-300:]
	}
	m.mu.Unlock()
	m.publish(Event{Type: "log", LineID: lineID, Payload: entry})
}

func (m *Manager) Logs(limit int) []LogEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > len(m.logs) {
		limit = len(m.logs)
	}
	out := make([]LogEntry, limit)
	copy(out, m.logs[len(m.logs)-limit:])
	return out
}

func (m *Manager) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 32)
	m.mu.Lock()
	m.subs[ch] = struct{}{}
	m.mu.Unlock()
	return ch, func() {
		m.mu.Lock()
		if _, ok := m.subs[ch]; ok {
			delete(m.subs, ch)
			close(ch)
		}
		m.mu.Unlock()
	}
}

func (m *Manager) publish(ev Event) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for ch := range m.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// BuildISIMAutoOverrides emits the strict carrier_overrides YAML recognized by
// core/internal/vowifi/carrier/overrides.go when a SIM exposes complete ISIM
// identity fields and no custom override YAML was configured by the user.
func BuildISIMAutoOverrides(existingYAML, mcc, mnc string, hasISIM bool, impi, impu string) string {
	if strings.TrimSpace(existingYAML) != "" {
		return existingYAML
	}
	if !hasISIM || strings.TrimSpace(impi) == "" || strings.TrimSpace(impu) == "" {
		return ""
	}
	mcc = strings.TrimSpace(mcc)
	mnc = strings.TrimSpace(mnc)
	if len(mcc) != 3 || (len(mnc) != 2 && len(mnc) != 3) {
		return ""
	}
	return fmt.Sprintf("carrier_overrides:\n  %q:\n    ims_identity_source: auto\n", mcc+"/"+mnc)
}

func selectorForLine(l store.Line) pcsc.Selector {
	return pcsc.Selector{USBPath: l.ReaderPort, Name: l.ReaderName}
}

func generateIMEI() string {
	var b [14]byte
	_, _ = rand.Read(b[:])
	// Neutral TAC prefix
	digits := make([]byte, 14)
	digits[0], digits[1], digits[2], digits[3], digits[4], digits[5] = '3', '5', '4', '9', '1', '2'
	for i := 6; i < 14; i++ {
		digits[i] = '0' + (b[i] % 10)
	}
	sum := 0
	for i := 0; i < 14; i++ {
		d := int(digits[i] - '0')
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	check := (10 - (sum % 10)) % 10
	return string(digits) + string(rune('0'+check))
}

func (m *Manager) StartEnabledLines(ctx context.Context) {
	lines, err := m.store.ListLines()
	if err != nil {
		m.logger.Warn("failed to list lines on startup", "error", err)
		return
	}
	for _, l := range lines {
		if l.Enabled {
			if err := m.StartLine(ctx, l.ID); err != nil {
				m.logger.Warn("failed to auto-start line", "line_id", l.ID, "name", l.Name, "error", err)
			}
		}
	}
}

func (m *Manager) StartLine(ctx context.Context, lineID string) error {
	return m.startLineInternal(ctx, lineID, true)
}

func (m *Manager) startLineInternal(ctx context.Context, lineID string, setEnabled bool) error {
	line, err := m.store.GetLine(lineID)
	if err != nil {
		return err
	}
	if !setEnabled && !line.Enabled {
		return nil
	}
	_ = m.StopLine(lineID)

	gen := m.genSeq.Add(1)
	sel := selectorForLine(line)
	boundICCID := strings.TrimSpace(line.ICCID)

	var probed pcsc.ReaderInfo
	if m.pcsc != nil && m.pcsc.Available() && (sel.USBPath != "" || sel.Name != "") {
		pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		pInfo, pErr := m.pcsc.ProbeBoundReader(pCtx, sel, boundICCID, line.PIN)
		cancel()
		if pErr != nil {
			if boundICCID != "" {
				m.addLog("error", line.ID, "card binding check failed: "+pErr.Error())
				return pErr
			}
			m.addLog("warn", line.ID, "reader probe warning: "+pErr.Error())
		} else {
			probed = pInfo
			if boundICCID == "" && strings.TrimSpace(pInfo.ICCID) != "" {
				if allLines, listErr := m.store.ListLines(); listErr == nil {
					for _, other := range allLines {
						if other.ID != line.ID && strings.EqualFold(strings.TrimSpace(other.ICCID), strings.TrimSpace(pInfo.ICCID)) && matchesReader(other, sel.USBPath, sel.Name) {
							err := fmt.Errorf("card ICCID %s is already bound to line %s", pInfo.ICCID, other.Name)
							m.addLog("error", line.ID, err.Error())
							return err
						}
					}
				}
				line.ICCID = pInfo.ICCID
			}
			if pInfo.IMSI != "" {
				line.IMSI = pInfo.IMSI
			}
			if pInfo.MCC != "" {
				line.MCC = pInfo.MCC
			}
			if pInfo.MNC != "" {
				line.MNC = pInfo.MNC
			}
			if pInfo.MSISDN != "" {
				line.MSISDN = pInfo.MSISDN
			}
			if pInfo.SMSC != "" {
				line.SMSC = pInfo.SMSC
			}
		}
	}

	proxyAddr, proxyName, resolvedMode, err := m.proxies.ResolveForLine(line)
	if err != nil {
		m.addLog("error", line.ID, "proxy resolution failed: "+err.Error())
		return err
	}
	// Persist identity only after card-binding check and proxy resolution succeed.
	// Never overwrite an already-bound line's ICCID here.
	persistICCID := ""
	if boundICCID == "" {
		persistICCID = line.ICCID
	}
	if persistICCID != "" || probed.IMSI != "" || probed.MCC != "" || probed.MNC != "" || probed.MSISDN != "" || probed.SMSC != "" {
		_ = m.store.UpdateLineIdentity(line.ID, persistICCID, probed.IMSI, probed.MCC, probed.MNC, probed.MSISDN, probed.SMSC)
	}
	imei := strings.TrimSpace(line.IMEI)
	if imei == "" {
		imei = generateIMEI()
	}
	overridesYAML := BuildISIMAutoOverrides(
		line.CarrierOverridesYAML,
		line.MCC, line.MNC,
		probed.HasISIM, probed.ISIMIMPI, probed.ISIMIMPU,
	)

	rt := &lineRuntime{
		mgr:        m,
		lineID:     line.ID,
		generation: gen,
		line:       line,
		proxyAddr:  proxyAddr,
		status: LineStatus{
			LineID:        line.ID,
			Name:          line.Name,
			Enabled:       true,
			Phase:         "starting",
			MCC:           line.MCC,
			MNC:           line.MNC,
			MSISDN:        line.MSISDN,
			IMEI:          imei,
			UserAgent:     strings.TrimSpace(line.UserAgent),
			ProxyMode:     line.ProxyMode,
			ProxyResolved: resolvedMode,
			ProxyName:     proxyName,
			SIPUsername:   line.SIPUsername,
			UpdatedAt:     time.Now().UTC(),
		},
	}
	rt.engine = mobilecore.NewEngine(rt)

	m.mu.Lock()
	m.runtimes[line.ID] = rt
	m.mu.Unlock()

	if setEnabled {
		_ = m.store.SetLineEnabled(line.ID, true)
	}

	cfg := map[string]any{
		"generation":             gen,
		"imsi":                   line.IMSI,
		"mcc":                    line.MCC,
		"mnc":                    line.MNC,
		"iccid":                  line.ICCID,
		"msisdn":                 line.MSISDN,
		"smsc":                   line.SMSC,
		"private_identity":       probed.ISIMIMPI,
		"public_identity":        probed.ISIMIMPU,
		"home_domain":            probed.ISIMDomain,
		"gid1":                   probed.GID1,
		"gid2":                   probed.GID2,
		"spn":                    probed.SPN,
		"imei":                   imei,
		"user_agent":             strings.TrimSpace(line.UserAgent),
		"epdg":                   line.EPDGOverride,
		"proxy":                  proxyAddr,
		"carrier_overrides_yaml": overridesYAML,
	}
	if line.EPDGSkipCertVerify {
		cfg["validate_remote_certificate"] = false
	}
	rawCfg, _ := json.Marshal(cfg)
	if err := rt.engine.Start(string(rawCfg)); err != nil {
		m.mu.Lock()
		delete(m.runtimes, line.ID)
		m.mu.Unlock()
		m.addLog("error", line.ID, "engine start failed: "+err.Error())
		return err
	}
	m.addLog("info", line.ID, fmt.Sprintf("started line %s (proxy=%s/%s, isim=%v)", line.Name, resolvedMode, proxyName, probed.HasISIM))
	m.publish(Event{Type: "line_status", LineID: line.ID, Payload: rt.snapshot()})
	return nil
}

func (m *Manager) StopLine(lineID string) error {
	m.mu.Lock()
	rt, ok := m.runtimes[lineID]
	if ok {
		delete(m.runtimes, lineID)
	}
	m.mu.Unlock()
	if !ok {
		return nil
	}
	rt.mu.Lock()
	rt.stopped = true
	termSub := rt.callSub
	rt.callSub = nil
	wasActive := isActiveCallState(rt.lastCallState)
	prevCallID := rt.lastCallID
	prevDir := rt.lastCallDir
	prevPeer := rt.lastCallPeer
	prevCodec := rt.lastCallCodec
	rt.lastCallState = "ended"
	rt.lastCallEarlyMedia = false
	rt.closeIncomingDoneLocked()
	rt.mu.Unlock()

	if termSub != nil {
		termSub.emit(sipbridge.CallEvent{State: "ended", Reason: "line stopped"})
		termSub.close()
	}
	if wasActive && prevCallID != "" {
		now := time.Now().UTC()
		rec := store.CallRecord{
			LineID:    lineID,
			CallID:    prevCallID,
			Direction: prevDir,
			Peer:      prevPeer,
			State:     "ended",
			Codec:     prevCodec,
			Reason:    "line stopped",
			StartedAt: now,
			EndedAt:   &now,
		}
		m.bgWG.Add(1)
		go func() {
			defer m.bgWG.Done()
			_, _ = m.store.UpsertCall(rec)
		}()
	}
	err := rt.engine.Stop()
	m.addLog("info", lineID, "stopped line")
	m.publish(Event{Type: "line_status", LineID: lineID, Payload: LineStatus{LineID: lineID, Phase: "stopped", UpdatedAt: time.Now().UTC()}})
	return err
}

func (m *Manager) DisableLine(lineID string) error {
	_ = m.store.SetLineEnabled(lineID, false)
	return m.StopLine(lineID)
}

func matchesReader(l store.Line, usbPath, readerName string) bool {
	port := strings.TrimSpace(usbPath)
	linePort := strings.TrimSpace(l.ReaderPort)
	if port != "" && linePort != "" {
		// Strictly match physical USB path; never fall back to reader name.
		return strings.EqualFold(linePort, port)
	}
	if port != "" || linePort != "" {
		return false
	}
	name := strings.TrimSpace(readerName)
	lineName := strings.TrimSpace(l.ReaderName)
	return name != "" && lineName != "" && lineName == name
}

// ActiveLinesForReader returns IDs of currently running lines bound to the reader.
func (m *Manager) ActiveLinesForReader(usbPath, readerName string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var ids []string
	for id, rt := range m.runtimes {
		rt.mu.RLock()
		l := rt.line
		rt.mu.RUnlock()
		if matchesReader(l, usbPath, readerName) {
			ids = append(ids, id)
		}
	}
	return ids
}

// StopLinesForReader temporarily stops running lines bound to the reader without
// altering their persisted Enabled flag, returning stopped line IDs for resume.
func (m *Manager) StopLinesForReader(usbPath, readerName string) []string {
	ids := m.ActiveLinesForReader(usbPath, readerName)
	for _, id := range ids {
		_ = m.StopLine(id)
	}
	return ids
}

// ResumeLines restarts lines previously paused for an eSIM operation only if
// they are still enabled in the database and not already running.
func (m *Manager) ResumeLines(ctx context.Context, lineIDs []string) {
	for _, id := range lineIDs {
		line, err := m.store.GetLine(id)
		if err != nil || !line.Enabled || m.IsLineRunning(id) {
			continue
		}
		if err := m.startLineInternal(ctx, id, false); err != nil {
			m.addLog("warn", id, "failed to resume line after eSIM op: "+err.Error())
		}
	}
}

// ResumeMatchingLinesForReader activates only enabled lines bound to the reader
// whose bound ICCID matches the card/profile currently active in the reader.
func (m *Manager) ResumeMatchingLinesForReader(ctx context.Context, usbPath, readerName, activeICCID string) []string {
	iccid := strings.TrimSpace(activeICCID)
	if iccid == "" && m.pcsc != nil && m.pcsc.Available() {
		pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		got, err := m.pcsc.ReadICCID(pCtx, pcsc.Selector{USBPath: usbPath, Name: readerName})
		cancel()
		if err != nil {
			m.addLog("warn", "", "failed to read active ICCID after eSIM op: "+err.Error())
			return nil
		}
		iccid = strings.TrimSpace(got)
	}
	if iccid == "" {
		return nil
	}
	lines, err := m.store.ListLines()
	if err != nil {
		return nil
	}
	var resumed []string
	for _, l := range lines {
		if !l.Enabled || !matchesReader(l, usbPath, readerName) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(l.ICCID), iccid) {
			continue
		}
		if m.IsLineRunning(l.ID) {
			continue
		}
		if err := m.startLineInternal(ctx, l.ID, false); err != nil {
			m.addLog("warn", l.ID, "failed to resume matching line after eSIM switch: "+err.Error())
			continue
		}
		resumed = append(resumed, l.ID)
	}
	return resumed
}

func (m *Manager) ReconnectLine(ctx context.Context, lineID string) error {
	return m.startLineInternal(ctx, lineID, false)
}

func (m *Manager) IsLineRunning(lineID string) bool {
	m.mu.RLock()
	_, ok := m.runtimes[lineID]
	m.mu.RUnlock()
	return ok
}

// ReconnectLinesWithChangedProxy restarts any currently running line whose
// resolved proxy address or mode changed after a proxy/country-exit update.
func (m *Manager) ReconnectLinesWithChangedProxy(_ context.Context) []string {
	type snap struct {
		lineID   string
		oldAddr  string
		oldMode  string
		oldLabel string
	}
	m.mu.RLock()
	snaps := make([]snap, 0, len(m.runtimes))
	for id, rt := range m.runtimes {
		rt.mu.RLock()
		snaps = append(snaps, snap{
			lineID:   id,
			oldAddr:  rt.proxyAddr,
			oldMode:  rt.status.ProxyResolved,
			oldLabel: rt.status.ProxyName,
		})
		rt.mu.RUnlock()
	}
	m.mu.RUnlock()

	var changed []string
	for _, s := range snaps {
		line, err := m.store.GetLine(s.lineID)
		if err != nil {
			continue
		}
		newAddr, newName, newMode, err := m.proxies.ResolveForLine(line)
		if err != nil {
			continue
		}
		if newAddr != s.oldAddr || newMode != s.oldMode {
			changed = append(changed, s.lineID)
			m.addLog("info", s.lineID, fmt.Sprintf("proxy exit changed (%s/%s -> %s/%s), reconnecting", s.oldMode, s.oldLabel, newMode, newName))
			go func(id string) {
				_ = m.startLineInternal(context.Background(), id, false)
			}(s.lineID)
		}
	}
	return changed
}

func (m *Manager) LineStatuses() []LineStatus {
	lines, err := m.store.ListLines()
	if err != nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]LineStatus, 0, len(lines))
	for _, l := range lines {
		if rt, ok := m.runtimes[l.ID]; ok {
			st := rt.snapshot()
			st.Name = l.Name
			st.SIPUsername = l.SIPUsername
			st.ProxyMode = l.ProxyMode
			out = append(out, st)
			continue
		}
		_, pxName, resolved, _ := m.proxies.ResolveForLine(l)
		out = append(out, LineStatus{
			LineID:        l.ID,
			Name:          l.Name,
			Enabled:       l.Enabled,
			Phase:         "stopped",
			MCC:           l.MCC,
			MNC:           l.MNC,
			MSISDN:        l.MSISDN,
			IMEI:          l.IMEI,
			UserAgent:     l.UserAgent,
			ProxyMode:     l.ProxyMode,
			ProxyResolved: resolved,
			ProxyName:     pxName,
			SIPUsername:   l.SIPUsername,
			UpdatedAt:     l.UpdatedAt,
		})
	}
	return out
}

func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		if m.stopSweep != nil {
			close(m.stopSweep)
		}
	})
	m.mu.Lock()
	m.closed = true
	ids := make([]string, 0, len(m.runtimes))
	for id := range m.runtimes {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.StopLine(id)
	}
	m.bgWG.Wait()
	return nil
}

// SendSMS sends an MO SMS through mobilecore and records the result in SQLite.
func (m *Manager) SendSMS(ctx context.Context, lineID, recipient, text string) (store.Message, error) {
	rt, err := m.getRuntime(lineID)
	if err != nil {
		return store.Message{}, err
	}
	req, _ := json.Marshal(map[string]any{
		"action":    "sms",
		"recipient": strings.TrimSpace(recipient),
		"text":      text,
	})
	_, sendErr := rt.engine.Command(string(req))
	status := "sent"
	if sendErr != nil {
		status = "failed"
	}
	msg, _, _ := m.store.SaveMessage(store.Message{
		LineID:    lineID,
		Direction: "out",
		Peer:      strings.TrimSpace(recipient),
		Body:      text,
		Status:    status,
		Read:      true,
	})
	m.publish(Event{Type: "sms", LineID: lineID, Payload: msg})
	if sendErr != nil {
		m.addLog("warn", lineID, "SMS send failed: "+sendErr.Error())
		return msg, sendErr
	}
	m.addLog("info", lineID, "SMS sent to "+recipient)
	return msg, nil
}

func (m *Manager) ManualDial(ctx context.Context, lineID, peer string) error {
	rt, err := m.getRuntime(lineID)
	if err != nil {
		return err
	}
	req, _ := json.Marshal(map[string]any{"action": "dial", "peer": strings.TrimSpace(peer)})
	_, err = rt.engine.Command(string(req))
	return err
}

// sipbridge.LineController implementation

func (m *Manager) LookupSIPAccount(username string) (string, string, bool) {
	l, err := m.store.GetLineBySIPUsername(username)
	if err != nil {
		return "", "", false
	}
	return l.ID, l.SIPPassword, true
}

func (m *Manager) Dial(_ context.Context, lineID, destination string) (sipbridge.PCMStream, <-chan sipbridge.CallEvent, error) {
	rt, err := m.getRuntime(lineID)
	if err != nil {
		return nil, nil, err
	}
	// Atomically check busy state and mount the subscription BEFORE releasing
	// rt.mu and calling engine.Command, because Command may emit OnEvent
	// synchronously. Never close an existing active call's subscription.
	rt.mu.Lock()
	if rt.stopped {
		rt.mu.Unlock()
		return nil, nil, errors.New("line is stopped")
	}
	if rt.callSub != nil || rt.dialPending || isActiveCallState(rt.lastCallState) || isActiveCallState(rt.status.Call.State) || rt.incomingDone != nil {
		rt.mu.Unlock()
		return nil, nil, ErrLineBusy
	}
	sub := newCallEventSub()
	rt.callSub = sub
	rt.dialPending = true
	eng := rt.engine
	rt.mu.Unlock()

	req, _ := json.Marshal(map[string]any{"action": "dial", "peer": destination})
	if _, err := eng.Command(string(req)); err != nil {
		rt.mu.Lock()
		rt.dialPending = false
		if rt.callSub == sub {
			rt.callSub = nil
		}
		rt.mu.Unlock()
		sub.close()
		return nil, nil, err
	}
	rt.mu.Lock()
	rt.dialPending = false
	rt.mu.Unlock()
	m.addLog("info", lineID, "SIP outbound dial -> "+destination)
	return eng, sub.ch, nil
}

func (m *Manager) Answer(_ context.Context, lineID string) (sipbridge.PCMStream, error) {
	rt, err := m.getRuntime(lineID)
	if err != nil {
		return nil, err
	}
	req, _ := json.Marshal(map[string]any{"action": "answer"})
	if _, err := rt.engine.Command(string(req)); err != nil {
		return nil, err
	}
	return rt.engine, nil
}

func (m *Manager) Reject(lineID string) error {
	rt, err := m.getRuntime(lineID)
	if err != nil {
		return err
	}
	req, _ := json.Marshal(map[string]any{"action": "reject"})
	_, err = rt.engine.Command(string(req))
	return err
}

func (m *Manager) Hangup(_ context.Context, lineID string) error {
	rt, err := m.getRuntime(lineID)
	if err != nil {
		return err
	}
	req, _ := json.Marshal(map[string]any{"action": "hangup"})
	_, err = rt.engine.Command(string(req))
	return err
}

func (m *Manager) SendDTMF(_ context.Context, lineID, digit string) error {
	rt, err := m.getRuntime(lineID)
	if err != nil {
		return err
	}
	req, _ := json.Marshal(map[string]any{"action": "dtmf", "digit": digit})
	_, err = rt.engine.Command(string(req))
	return err
}

func (m *Manager) AddLog(level, lineID, message string) {
	m.addLog(level, lineID, message)
}

func (m *Manager) getRuntime(lineID string) (*lineRuntime, error) {
	m.mu.RLock()
	rt, ok := m.runtimes[lineID]
	m.mu.RUnlock()
	if !ok {
		return nil, errors.New("line is not running")
	}
	return rt, nil
}

// core.Host implementation on *lineRuntime

func (rt *lineRuntime) ExchangeAPDUs(requestJSON string) (string, error) {
	rt.mu.RLock()
	line := rt.line
	rt.mu.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return rt.mgr.pcsc.BatchExchange(ctx, selectorForLine(line), line.ICCID, requestJSON)
}

func (rt *lineRuntime) StoreSMS(eventJSON string) error {
	var ev struct {
		MessageID       string `json:"message_id"`
		SIMID           string `json:"sim_id"`
		Sender          string `json:"sender"`
		SenderKind      string `json:"sender_kind"`
		Content         string `json:"content"`
		At              string `json:"at"`
		ConcatReference int    `json:"concat_reference"`
		ConcatRefBits   int    `json:"concat_ref_bits"`
		ConcatTotal     int    `json:"concat_total"`
		ConcatSequence  int    `json:"concat_sequence"`
		ConcatAlphabet  string `json:"concat_alphabet"`
		ConcatPayload   string `json:"concat_payload"`
		ConcatLock      *int   `json:"concat_lock"`
		ConcatShift     *int   `json:"concat_shift"`
	}
	if err := json.Unmarshal([]byte(eventJSON), &ev); err != nil {
		return err
	}
	if ev.ConcatTotal > 1 {
		var payload []byte
		if strings.TrimSpace(ev.ConcatPayload) != "" {
			decoded, err := hex.DecodeString(strings.TrimSpace(ev.ConcatPayload))
			if err != nil {
				return fmt.Errorf("invalid concat_payload hex: %w", err)
			}
			payload = decoded
		}
		simID := strings.TrimSpace(ev.SIMID)
		if simID == "" {
			simID = rt.lineID
		}
		lockShift, singleShift := -1, -1
		if ev.ConcatLock != nil {
			lockShift = *ev.ConcatLock
		}
		if ev.ConcatShift != nil {
			singleShift = *ev.ConcatShift
		}
		part := store.SMSPart{
			LineID:       rt.lineID,
			SIM:          simID,
			MessageID:    ev.MessageID,
			Sender:       ev.Sender,
			SenderKind:   ev.SenderKind,
			Content:      ev.Content,
			At:           ev.At,
			RefBits:      ev.ConcatRefBits,
			Ref:          ev.ConcatReference,
			Total:        ev.ConcatTotal,
			Seq:          ev.ConcatSequence,
			Alphabet:     ev.ConcatAlphabet,
			Payload:      payload,
			LockingShift: lockShift,
			SingleShift:  singleShift,
		}
		res, err := rt.mgr.store.SaveSMSPart(context.Background(), part, time.Now().UTC(), nil, store.ConcatTimeout(concatSMSTimeout))
		if err != nil {
			return err
		}
		for _, msg := range res.Messages {
			rt.mgr.addLog("info", rt.lineID, "SMS received from "+msg.Peer)
			rt.mgr.publish(Event{Type: "sms", LineID: rt.lineID, Payload: msg})
		}
		return nil
	}
	ts := time.Now().UTC()
	if parsed, err := time.Parse(time.RFC3339Nano, ev.At); err == nil {
		ts = parsed.UTC()
	}
	msg, inserted, err := rt.mgr.store.SaveMessage(store.Message{
		LineID:    rt.lineID,
		Direction: "in",
		Peer:      ev.Sender,
		Body:      ev.Content,
		Status:    "received",
		DedupKey:  ev.MessageID,
		Read:      false,
		CreatedAt: ts,
	})
	if err != nil {
		return err
	}
	if inserted {
		rt.mgr.addLog("info", rt.lineID, "SMS received from "+ev.Sender)
		rt.mgr.publish(Event{Type: "sms", LineID: rt.lineID, Payload: msg})
	}
	return nil
}

func (rt *lineRuntime) OnEvent(eventJSON string) {
	var raw struct {
		Type           string            `json:"type"`
		Event          string            `json:"event"`
		Fields         map[string]string `json:"fields"`
		Phase          string            `json:"phase"`
		Registered     bool              `json:"registered"`
		MessagingReady bool              `json:"messaging_ready"`
		CallReady      bool              `json:"call_ready"`
		Carrier        string            `json:"carrier"`
		EPDG           string            `json:"epdg"`
		MSISDN         string            `json:"msisdn"`
		MCC            string            `json:"mcc"`
		MNC            string            `json:"mnc"`
		Error          string            `json:"error"`
		IKEAuthDiag    *struct {
			FailureCode        string `json:"failure_code"`
			CertificateFailure string `json:"certificate_failure"`
			CertCount          int    `json:"cert_count"`
		} `json:"ike_auth_diagnostic"`
		Call CallStatus `json:"call"`
	}
	if err := json.Unmarshal([]byte(eventJSON), &raw); err != nil {
		return
	}
	if raw.Type == "call_signaling" {
		keys := make([]string, 0, len(raw.Fields))
		for k, v := range raw.Fields {
			if strings.TrimSpace(v) != "" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+raw.Fields[k])
		}
		rt.mgr.addLog("info", rt.lineID, fmt.Sprintf("call_sig %s: %s", raw.Event, strings.Join(parts, " ")))
		return
	}
	if raw.Type != "status" {
		return
	}
	errText := raw.Error
	if raw.IKEAuthDiag != nil && raw.IKEAuthDiag.CertificateFailure != "" && !strings.Contains(errText, raw.IKEAuthDiag.CertificateFailure) {
		if errText != "" {
			errText += " [" + raw.IKEAuthDiag.CertificateFailure + "]"
		} else {
			errText = raw.IKEAuthDiag.CertificateFailure
		}
	}

	var notifyIncoming *CallStatus
	var incomingDone chan struct{}
	var callEvent *sipbridge.CallEvent
	var targetSub *callEventSub
	var termSub *callEventSub
	var persistRec *store.CallRecord
	terminal := false

	rt.mu.Lock()
	if rt.stopped {
		rt.mu.Unlock()
		return
	}
	prevPhase := rt.status.Phase
	rt.status.Phase = raw.Phase
	rt.status.Registered = raw.Registered
	rt.status.MessagingReady = raw.MessagingReady
	rt.status.CallReady = raw.CallReady
	rt.status.Carrier = raw.Carrier
	rt.status.EPDG = raw.EPDG
	if raw.MSISDN != "" {
		rt.status.MSISDN = raw.MSISDN
	}
	if raw.MCC != "" {
		rt.status.MCC = raw.MCC
	}
	if raw.MNC != "" {
		rt.status.MNC = raw.MNC
	}
	rt.status.LastError = errText
	rt.status.UpdatedAt = time.Now().UTC()

	call := raw.Call
	prevCallID := rt.lastCallID
	prevCallState := rt.lastCallState
	prevCallDir := rt.lastCallDir
	prevCallPeer := rt.lastCallPeer
	prevCallCodec := rt.lastCallCodec
	normState := strings.ToLower(strings.TrimSpace(call.State))
	phaseLower := strings.ToLower(strings.TrimSpace(raw.Phase))
	implicitDisconnect := isActiveCallState(prevCallState) &&
		(phaseLower == "failed" || phaseLower == "stopped" || normState == "" || normState == "idle")
	if implicitDisconnect {
		termState := "ended"
		if phaseLower == "failed" || errText != "" {
			termState = "failed"
		}
		if call.CallID == "" {
			call.CallID = prevCallID
		}
		if call.Direction == "" {
			call.Direction = prevCallDir
		}
		if call.Peer == "" {
			call.Peer = prevCallPeer
		}
		if call.Codec == "" {
			call.Codec = prevCallCodec
		}
		if call.LastError == "" {
			call.LastError = errText
		}
		call.State = termState
		normState = termState
	}
	rt.status.Call = call

	earlyChanged := normState == "early" && call.EarlyMedia != rt.lastCallEarlyMedia
	stateChanged := call.CallID != rt.lastCallID || normState != rt.lastCallState || earlyChanged
	if stateChanged {
		rt.lastCallID = call.CallID
		rt.lastCallState = normState
		rt.lastCallEarlyMedia = call.EarlyMedia
		if call.Direction != "" {
			rt.lastCallDir = call.Direction
		}
		if call.Peer != "" {
			rt.lastCallPeer = call.Peer
		}
		if call.Codec != "" {
			rt.lastCallCodec = call.Codec
		}
		switch normState {
		case "early":
			if rt.callSub != nil {
				targetSub = rt.callSub
				callEvent = &sipbridge.CallEvent{State: "early", EarlyMedia: call.EarlyMedia}
			}
		case "active":
			if rt.callSub != nil {
				targetSub = rt.callSub
				callEvent = &sipbridge.CallEvent{State: "active"}
			}
		case "ended", "idle":
			if isActiveCallState(prevCallState) || normState == "ended" {
				terminal = true
				termSub = rt.callSub
				rt.callSub = nil
				targetSub = termSub
				if termSub != nil {
					callEvent = &sipbridge.CallEvent{State: "ended", Reason: call.LastError}
				}
			}
		case "failed":
			terminal = true
			termSub = rt.callSub
			rt.callSub = nil
			targetSub = termSub
			if termSub != nil {
				callEvent = &sipbridge.CallEvent{State: "failed", Reason: call.LastError}
			}
		}
		if call.Direction == "incoming" && normState == "incoming" && call.CallID != "" && call.CallID != rt.incomingCallID {
			rt.incomingCallID = call.CallID
			incomingDone = make(chan struct{})
			rt.incomingDone = incomingDone
			cp := call
			notifyIncoming = &cp
		}
		if normState == "" || normState == "idle" || normState == "ended" || normState == "failed" {
			rt.closeIncomingDoneLocked()
		}
		if call.CallID != "" {
			now := time.Now().UTC()
			rec := store.CallRecord{
				LineID:    rt.lineID,
				CallID:    call.CallID,
				Direction: call.Direction,
				Peer:      call.Peer,
				State:     call.State,
				Codec:     call.Codec,
				Reason:    call.LastError,
				StartedAt: now,
			}
			if normState == "active" {
				rec.AnsweredAt = &now
			}
			if normState == "ended" || normState == "failed" {
				rec.EndedAt = &now
			}
			persistRec = &rec
		}
	}
	snap := rt.status
	rt.mu.Unlock()

	if prevPhase != raw.Phase {
		lvl := "info"
		if raw.Phase == "failed" {
			lvl = "error"
		}
		msg := fmt.Sprintf("phase: %s -> %s", prevPhase, raw.Phase)
		if errText != "" {
			msg += " (" + errText + ")"
		}
		rt.mgr.addLog(lvl, rt.lineID, msg)
	}
	if raw.MSISDN != "" {
		_ = rt.mgr.store.UpdateLineIdentity(rt.lineID, "", "", raw.MCC, raw.MNC, raw.MSISDN, "")
	}
	if persistRec != nil {
		_, _ = rt.mgr.store.UpsertCall(*persistRec)
		rt.mgr.publish(Event{Type: "call", LineID: rt.lineID, Payload: call})
	}
	if callEvent != nil && targetSub != nil {
		targetSub.emit(*callEvent)
	}
	if terminal && termSub != nil {
		termSub.close()
	}
	if notifyIncoming != nil {
		rt.mgr.mu.RLock()
		notifier := rt.mgr.notifier
		rt.mgr.mu.RUnlock()
		if notifier != nil {
			go func(c CallStatus, done <-chan struct{}) {
				if _, err := notifier.NotifyIncomingCall(context.Background(), rt.lineID, c.CallID, c.Peer, done); err != nil {
					rt.mgr.addLog("warn", rt.lineID, "incoming call not delivered to SIP softphone: "+err.Error())
				} else {
					rt.mgr.addLog("info", rt.lineID, "incoming call from "+c.Peer+" -> notifying SIP softphone")
				}
			}(*notifyIncoming, incomingDone)
		}
	}
	rt.mgr.publish(Event{Type: "line_status", LineID: rt.lineID, Payload: snap})
}

func (rt *lineRuntime) snapshot() LineStatus {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.status
}
