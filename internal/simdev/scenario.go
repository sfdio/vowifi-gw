package simdev

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/store"
)

const (
	CardAICCID = "8901410427960534102"
	CardBICCID = "8944100023456786931"
	ChipEID    = "89049032005008882600012345677814"
	ProfileICC = "8988211000000009901"

	Reader1USB  = "1-9"
	Reader1SN   = "SIM-RDR-01"
	Reader1Name = "Alcor Micro AU9540 00 00"

	Reader2USB  = "1-10"
	Reader2SN   = "SIM-RDR-02"
	Reader2Name = "ACS ACR39U 01 00"

	Reader3USB  = "1-11"
	Reader3SN   = "SIM-RDR-03"
	Reader3Name = "Generic CCID 02 00"
)

var ErrUnknownScenario = errors.New("simdev: unknown simulation scenario")

// ValidateScenario strictly validates VOWIFI_V2_SIM_SCENARIO so invalid names
// fail fast and never fall back to real PC/SC hardware.
func ValidateScenario(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "default", "demo":
		return "default", nil
	default:
		return "", fmt.Errorf("%w: %q (allowed: default, demo)", ErrUnknownScenario, name)
	}
}

type ScenarioMeta struct {
	ID          int    `json:"id"`
	Key         string `json:"key"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Icon        string `json:"icon"`
	Tone        string `json:"tone"`
	Active      bool   `json:"active"`
}

var scenarioDefs = []ScenarioMeta{
	{ID: 0, Key: "daily", Title: "日常运行", Description: "01 使用 RedPocket US，02 已识别芯片，03 离线", Icon: "grid", Tone: "green"},
	{ID: 1, Key: "swap_b", Title: "01 换入 SIM B", Description: "UK Three 进入待机，RedPocket US 离线", Icon: "swap", Tone: "amber"},
	{ID: 2, Key: "remove_01", Title: "01 拔出卡片", Description: "读卡器仍在线，槽位变为空", Icon: "empty", Tone: "gray"},
	{ID: 3, Key: "disconnect_01", Title: "01 断开连接", Description: "仅保留最近一次使用记录", Icon: "unplug", Tone: "gray"},
	{ID: 4, Key: "move_a_to_02", Title: "SIM A 移至 02", Description: "02 换入 RedPocket US，原芯片仅保留缓存", Icon: "sim", Tone: "blue"},
	{ID: 5, Key: "reinsert_a_01", Title: "01 重新插入 SIM A", Description: "RedPocket US 回到 01，02 重新装入芯片", Icon: "plug", Tone: "green"},
}

type HardwareCounters struct {
	ListReadersCount int64 `json:"list_readers_count"`
	OpenCount        int64 `json:"open_count"`
	TransmitCount    int64 `json:"transmit_count"`
	OverviewCount    int64 `json:"overview_count"`
	EngineStartCount int64 `json:"engine_start_count"`
	EngineStopCount  int64 `json:"engine_stop_count"`
}

type mockCardSpec struct {
	iccid  string
	imsi   string
	mcc    string
	mnc    string
	spn    string
	msisdn string
	blank  bool
}

type mockCard struct {
	spec    mockCardSpec
	selEF   uint16
	txCount *atomic.Int64
}

func (c *mockCard) BeginTransaction() error { return nil }
func (c *mockCard) EndTransaction() error   { return nil }
func (c *mockCard) Close() error            { return nil }
func (c *mockCard) Transmit(cmd []byte) ([]byte, error) {
	c.txCount.Add(1)
	if len(cmd) < 4 {
		return []byte{0x67, 0x00}, nil
	}
	usim := "A0000000871002FFFFFFFF8903020000"
	switch cmd[1] {
	case 0xA4:
		if cmd[2] == 0x00 && len(cmd) >= 7 {
			fid := (uint16(cmd[5]) << 8) | uint16(cmd[6])
			c.selEF = fid
			if fid == 0x2F00 {
				b, _ := hex.DecodeString("621a8205422100260383022f008a01058b032f0607800200728801f0")
				return append(b, 0x90, 0x00), nil
			}
		}
		return []byte{0x90, 0x00}, nil
	case 0x20:
		// CHV1 disabled (90 00) so ReadICCID/Probe never sends PIN.
		return []byte{0x90, 0x00}, nil
	case 0xB0:
		switch c.selEF {
		case 0x2FE2:
			if c.spec.blank || c.spec.iccid == "" {
				return []byte{0x6A, 0x82}, nil
			}
			raw := encodeICCIDBCD(c.spec.iccid)
			pad := make([]byte, 10)
			for i := range pad {
				pad[i] = 0xFF
			}
			copy(pad, raw)
			return append(pad, 0x90, 0x00), nil
		case 0x6F07:
			return append(encodeIMSIBCD(c.spec.imsi), 0x90, 0x00), nil
		case 0x6FAD:
			mncLen := byte(len(c.spec.mnc))
			if mncLen != 2 && mncLen != 3 {
				mncLen = 3
			}
			return []byte{0x00, 0x00, 0x00, mncLen, 0x90, 0x00}, nil
		case 0x6F46:
			if c.spec.spn != "" {
				out := append([]byte{0x00}, []byte(c.spec.spn)...)
				return append(out, 0x90, 0x00), nil
			}
		case 0x6F40:
			// Use record EF for MSISDN below.
		}
	case 0xB2:
		if c.selEF == 0x2F00 && cmd[2] == 1 {
			if c.spec.blank {
				return []byte{0x6A, 0x83}, nil
			}
			b, _ := hex.DecodeString(usim)
			return append(append([]byte{0x61, byte(len(b) + 2), 0x4F, byte(len(b))}, b...), 0x90, 0x00), nil
		}
		if c.selEF == 0x6F40 && cmd[2] == 1 && c.spec.msisdn != "" {
			return append(encodeMSISDNRecord(c.spec.msisdn), 0x90, 0x00), nil
		}
	}
	return []byte{0x6A, 0x82}, nil
}

func encodeICCIDBCD(s string) []byte {
	if len(s)%2 == 1 {
		s += "F"
	}
	out := make([]byte, len(s)/2)
	nib := func(c byte) byte {
		if c >= '0' && c <= '9' {
			return c - '0'
		}
		return 0x0F
	}
	for i := 0; i < len(s); i += 2 {
		out[i/2] = (nib(s[i+1]) << 4) | nib(s[i])
	}
	return out
}

func encodeIMSIBCD(imsi string) []byte {
	d := "9" + imsi
	if len(d)%2 == 1 {
		d += "F"
	}
	b := encodeICCIDBCD(d)
	return append([]byte{byte(len(b))}, b...)
}

func encodeMSISDNRecord(msisdn string) []byte {
	rec := make([]byte, 14)
	for i := range rec {
		rec[i] = 0xFF
	}
	ton := byte(0x81)
	digits := msisdn
	if strings.HasPrefix(digits, "+") {
		ton = 0x91
		digits = digits[1:]
	}
	bcd := encodeICCIDBCD(digits)
	if len(bcd) > 10 {
		bcd = bcd[:10]
	}
	rec[0] = byte(1 + len(bcd))
	rec[1] = ton
	copy(rec[2:], bcd)
	return rec
}

var (
	specA = mockCardSpec{
		iccid:  CardAICCID,
		imsi:   "310280123456789",
		mcc:    "310",
		mnc:    "280",
		spn:    "AT&T",
		msisdn: "+14155550102",
	}
	specB = mockCardSpec{
		iccid:  CardBICCID,
		imsi:   "234201234567890",
		mcc:    "234",
		mnc:    "20",
		spn:    "Three UK",
		msisdn: "+447700906931",
	}
	specBlankEUICC = mockCardSpec{blank: true}
)

type Backend struct {
	mu      sync.Mutex
	readers []pcsc.RawReader
	cards   map[string]mockCardSpec
	change  chan struct{}

	listCount atomic.Int64
	openCount atomic.Int64
	txCount   atomic.Int64
}

func newBackend() *Backend {
	return &Backend{
		cards:  make(map[string]mockCardSpec),
		change: make(chan struct{}, 16),
	}
}

func (b *Backend) Available() bool { return true }

func (b *Backend) set(readers []pcsc.RawReader, cards map[string]mockCardSpec) {
	b.mu.Lock()
	b.readers = make([]pcsc.RawReader, len(readers))
	for i, r := range readers {
		cp := r
		if len(r.ATR) > 0 {
			cp.ATR = append([]byte(nil), r.ATR...)
		}
		b.readers[i] = cp
	}
	b.cards = make(map[string]mockCardSpec, len(cards))
	for k, v := range cards {
		b.cards[k] = v
	}
	b.mu.Unlock()
	select {
	case b.change <- struct{}{}:
	default:
	}
}

func (b *Backend) cloneReaders() []pcsc.RawReader {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]pcsc.RawReader, len(b.readers))
	for i, r := range b.readers {
		cp := r
		if len(r.ATR) > 0 {
			cp.ATR = append([]byte(nil), r.ATR...)
		}
		out[i] = cp
	}
	return out
}

func (b *Backend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	b.listCount.Add(1)
	return b.cloneReaders(), nil
}

func (b *Backend) WatchOnce(ctx context.Context, prev []pcsc.RawReader) ([]pcsc.RawReader, error) {
	if prev != nil {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return b.ListReaders(ctx)
			}
			return nil, ctx.Err()
		case <-b.change:
		}
	}
	return b.ListReaders(ctx)
}

func (b *Backend) Open(_ context.Context, name string) (pcsc.Card, error) {
	b.openCount.Add(1)
	b.mu.Lock()
	spec, ok := b.cards[name]
	b.mu.Unlock()
	if !ok {
		return nil, pcsc.ErrNoCard
	}
	return &mockCard{spec: spec, txCount: &b.txCount}, nil
}

// ESIMExecutor simulates read-only blank eUICC overview without invoking lpac.
type ESIMExecutor struct {
	overviewCount atomic.Int64
}

func (e *ESIMExecutor) VerifiedOverview(_ context.Context, sel pcsc.Selector, _ string) (esim.Overview, error) {
	e.overviewCount.Add(1)
	return esim.Overview{
		Reader: pcsc.ReaderInfo{
			Name:        sel.Name,
			USBPath:     sel.USBPath,
			SerialNo:    sel.SerialNo,
			CardPresent: true,
		},
		Chip: esim.ChipInfo{
			EID:             ChipEID,
			DefaultSMDP:     "rsp.example.com",
			RootSMDS:        "lpa.ds.gsma.com",
			FirmwareVersion: "4.2.0",
			ProfileVersion:  "2.3.1",
			FreeNonVolatile: 348160,
			FreeVolatile:    65536,
		},
		Profiles: []esim.Profile{
			{
				ICCID:           ProfileICC,
				State:           "disabled",
				Nickname:        "旅行套餐",
				ServiceProvider: "Global eSIM",
				ProfileName:     "Travel Data",
				ProfileClass:    "operational",
			},
		},
		ProfileListOK:          true,
		EnabledProfileCount:    0,
		HasUnknownProfileState: false,
		BlankConfirmed:         true,
		Notifications:          []esim.Notification{},
	}, nil
}

func (e *ESIMExecutor) VerifiedDownload(context.Context, esim.VerifiedTarget, esim.DownloadRequest) (esim.ActionResult, error) {
	return esim.ActionResult{}, errors.New("simdev: eSIM writes disabled in Stage 3A")
}
func (e *ESIMExecutor) VerifiedEnableProfile(context.Context, esim.VerifiedTarget, string, bool) (esim.ActionResult, error) {
	return esim.ActionResult{}, errors.New("simdev: eSIM writes disabled in Stage 3A")
}
func (e *ESIMExecutor) VerifiedDisableProfile(context.Context, esim.VerifiedTarget, string, bool) (esim.ActionResult, error) {
	return esim.ActionResult{}, errors.New("simdev: eSIM writes disabled in Stage 3A")
}
func (e *ESIMExecutor) VerifiedDeleteProfile(context.Context, esim.VerifiedTarget, string, string, bool) (esim.ActionResult, error) {
	return esim.ActionResult{}, errors.New("simdev: eSIM writes disabled in Stage 3A")
}
func (e *ESIMExecutor) VerifiedSetNickname(context.Context, esim.VerifiedTarget, string, string) (esim.ActionResult, error) {
	return esim.ActionResult{}, errors.New("simdev: eSIM writes disabled in Stage 3A")
}
func (e *ESIMExecutor) VerifiedProcessNotifications(context.Context, esim.VerifiedTarget, *uint64, bool, bool, string) (esim.ActionResult, error) {
	return esim.ActionResult{}, errors.New("simdev: eSIM writes disabled in Stage 3A")
}
func (e *ESIMExecutor) VerifiedRemoveNotifications(context.Context, esim.VerifiedTarget, *uint64, bool) (esim.ActionResult, error) {
	return esim.ActionResult{}, errors.New("simdev: eSIM writes disabled in Stage 3A")
}

// ProxyResolver returns synthetic loopback egress for MCC 310 without running sing-box.
type ProxyResolver struct{}

func (ProxyResolver) ResolveForCard(card store.SimCard) (string, string, string, string, error) {
	mode := strings.ToLower(strings.TrimSpace(card.ProxyMode))
	if mode == "direct" {
		return "", "direct", "direct", "", nil
	}
	if strings.TrimSpace(card.MCC) == "310" {
		return "127.0.0.1:24001", "洛杉矶 01", "country:US", "", nil
	}
	return "", "", "auto", "未配置对应国家代理出口", fmt.Errorf("%w: no simulated exit for MCC %q", proxy.ErrWaitingProxy, card.MCC)
}

type fakeEngine struct {
	mu         sync.Mutex
	host       mobilecore.Host
	harness    *Harness
	startCount *atomic.Int64
	stopCount  *atomic.Int64
	closed     atomic.Bool

	iccid     string
	carrier   string
	epdg      string
	msisdn    string
	mcc       string
	mnc       string
	callState string
	callID    string
	callDir   string
	callPeer  string
}

func (e *fakeEngine) emitStatusLocked() {
	if e.host == nil || e.closed.Load() {
		return
	}
	callObj := map[string]any{
		"state": e.callState,
	}
	if e.callState != "" && e.callState != "idle" {
		if e.callDir != "" {
			callObj["direction"] = e.callDir
		}
		if e.callPeer != "" {
			callObj["peer"] = e.callPeer
		}
		if e.callID != "" {
			callObj["call_id"] = e.callID
		}
		if e.callState == "active" {
			callObj["codec"] = "AMR-WB"
			callObj["media_ready"] = true
		}
	}
	ev, _ := json.Marshal(map[string]any{
		"type":            "status",
		"phase":           "ready",
		"registered":      true,
		"messaging_ready": true,
		"call_ready":      true,
		"carrier":         e.carrier,
		"epdg":            e.epdg,
		"msisdn":          e.msisdn,
		"mcc":             e.mcc,
		"mnc":             e.mnc,
		"call":            callObj,
	})
	e.host.OnEvent(string(ev))
}

func (e *fakeEngine) Start(cfgJSON string) error {
	e.startCount.Add(1)
	var cfg struct {
		ICCID  string `json:"iccid"`
		MCC    string `json:"mcc"`
		MNC    string `json:"mnc"`
		MSISDN string `json:"msisdn"`
	}
	_ = json.Unmarshal([]byte(cfgJSON), &cfg)
	carrier := "AT&T"
	epdg := "epdg.epc.mnc280.mcc310.pub.3gppnetwork.org"
	if cfg.MCC == "234" {
		carrier = "Three UK"
		epdg = "epdg.epc.mnc020.mcc234.pub.3gppnetwork.org"
	}
	msisdn := cfg.MSISDN
	if msisdn == "" && cfg.MCC == "310" {
		msisdn = "+14155550102"
	}
	e.mu.Lock()
	e.iccid = strings.TrimSpace(cfg.ICCID)
	e.carrier = carrier
	e.epdg = epdg
	e.msisdn = msisdn
	e.mcc = cfg.MCC
	e.mnc = cfg.MNC
	e.callState = "idle"
	iccid := e.iccid
	e.mu.Unlock()
	if e.harness != nil && iccid != "" {
		e.harness.registerEngine(iccid, e)
	}
	e.mu.Lock()
	e.emitStatusLocked()
	e.mu.Unlock()
	return nil
}

func (e *fakeEngine) Stop() error {
	if e.closed.CompareAndSwap(false, true) {
		e.stopCount.Add(1)
		e.mu.Lock()
		iccid := e.iccid
		e.mu.Unlock()
		if e.harness != nil && iccid != "" {
			e.harness.unregisterEngine(iccid, e)
		}
	}
	return nil
}

func (e *fakeEngine) Command(raw string) (string, error) {
	var req struct {
		Action    string `json:"action"`
		Peer      string `json:"peer"`
		CallID    string `json:"call_id"`
		Digit     string `json:"digit"`
		Recipient string `json:"recipient"`
		Text      string `json:"text"`
	}
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return `{"ok":false}`, err
	}
	switch req.Action {
	case "sms":
		e.mu.Lock()
		iccid := e.iccid
		e.mu.Unlock()
		outcome := "accepted"
		if e.harness != nil {
			outcome = e.harness.recordSMSSend(iccid, req.Recipient, req.Text)
		}
		switch outcome {
		case "delivered":
			return `{"ok":true,"status":"delivered","delivered":true}`, nil
		case "failed":
			return "", errors.New("ims 500 rejected")
		case "unknown":
			return "", context.DeadlineExceeded
		default:
			return `{"ok":true,"status":"accepted"}`, nil
		}
	case "dial":
		if e.harness != nil {
			e.harness.mu.Lock()
			e.harness.callSeq++
			cid := fmt.Sprintf("sim-call-%d", e.harness.callSeq)
			e.harness.mu.Unlock()
			e.mu.Lock()
			e.callState = "active"
			e.callID = cid
			e.callDir = "out"
			e.callPeer = strings.TrimSpace(req.Peer)
			e.emitStatusLocked()
			e.mu.Unlock()
			out, _ := json.Marshal(map[string]any{"ok": true, "call": map[string]any{"state": "active", "call_id": cid}})
			return string(out), nil
		}
		return `{"ok":true}`, nil
	case "answer":
		e.mu.Lock()
		if req.CallID != "" && e.callID != "" && req.CallID != e.callID {
			e.mu.Unlock()
			return "", errors.New("simdev: call_id mismatch")
		}
		e.callState = "active"
		cid := e.callID
		e.emitStatusLocked()
		e.mu.Unlock()
		out, _ := json.Marshal(map[string]any{"ok": true, "call": map[string]any{"state": "active", "call_id": cid}})
		return string(out), nil
	case "reject", "hangup":
		e.mu.Lock()
		if req.CallID != "" && e.callID != "" && req.CallID != e.callID {
			e.mu.Unlock()
			return "", errors.New("simdev: call_id mismatch")
		}
		e.callState = "ended"
		e.callID = ""
		e.emitStatusLocked()
		e.callState = "idle"
		e.callDir = ""
		e.callPeer = ""
		e.mu.Unlock()
		return `{"ok":true,"call":{"state":"ended"}}`, nil
	case "dtmf":
		e.mu.Lock()
		if req.CallID != "" && e.callID != "" && req.CallID != e.callID {
			e.mu.Unlock()
			return "", errors.New("simdev: call_id mismatch")
		}
		e.mu.Unlock()
		if e.harness != nil {
			e.harness.mu.Lock()
			e.harness.dtmfLog = append(e.harness.dtmfLog, req.Digit)
			e.harness.mu.Unlock()
		}
		return `{"ok":true}`, nil
	default:
		return `{"ok":true}`, nil
	}
}

func (e *fakeEngine) ReadPCM() []byte       { return nil }
func (e *fakeEngine) WritePCM([]byte) error { return nil }
func (e *fakeEngine) Close() error          { return e.Stop() }

// Harness bundles the isolated Stage 3A/3B simulation stack.
type Harness struct {
	Backend *Backend
	PCSC    *pcsc.Service
	ESIM    *ESIMExecutor
	Proxies ProxyResolver
	Store   *store.V2Store

	engineStarts atomic.Int64
	engineStops  atomic.Int64

	mu             sync.Mutex
	sceneID        int
	rdr1Cnt        uint16
	rdr2Cnt        uint16
	callSeq        int
	mgr            *gateway.ReaderManager
	onChange       func()
	enginesByICCID map[string]*fakeEngine
	smsSendCount   map[string]int64
	smsOutcome     string
	dtmfLog        []string
}

func NewHarness(st *store.V2Store) *Harness {
	b := newBackend()
	h := &Harness{
		Backend:        b,
		PCSC:           pcsc.NewWithBackend(b),
		ESIM:           &ESIMExecutor{},
		Store:          st,
		rdr1Cnt:        1,
		rdr2Cnt:        1,
		enginesByICCID: make(map[string]*fakeEngine),
		smsSendCount:   make(map[string]int64),
	}
	h.applyRaw(0)
	return h
}

func (h *Harness) registerEngine(iccid string, e *fakeEngine) {
	h.mu.Lock()
	h.enginesByICCID[iccid] = e
	h.mu.Unlock()
}

func (h *Harness) unregisterEngine(iccid string, e *fakeEngine) {
	h.mu.Lock()
	if h.enginesByICCID[iccid] == e {
		delete(h.enginesByICCID, iccid)
	}
	h.mu.Unlock()
}

func (h *Harness) recordSMSSend(iccid, _, _ string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.smsSendCount[iccid]++
	if h.smsOutcome != "" {
		return h.smsOutcome
	}
	return "accepted"
}

func (h *Harness) SetNextSMSOutcome(mode string) {
	h.mu.Lock()
	h.smsOutcome = strings.ToLower(strings.TrimSpace(mode))
	h.mu.Unlock()
}

func (h *Harness) SMSSendCount(iccid string) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.smsSendCount[strings.TrimSpace(iccid)]
}

func (h *Harness) DTMFLog() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.dtmfLog))
	copy(out, h.dtmfLog)
	return out
}

func (h *Harness) InjectIncomingSMS(iccid, sender, text, msgID string) error {
	h.mu.Lock()
	eng := h.enginesByICCID[strings.TrimSpace(iccid)]
	h.mu.Unlock()
	if eng == nil || eng.host == nil {
		return errors.New("simdev: no active engine for card")
	}
	ev, _ := json.Marshal(map[string]any{
		"type":       "sms",
		"message_id": msgID,
		"sender":     sender,
		"content":    text,
		"at":         time.Now().UTC().Format(time.RFC3339Nano),
	})
	return eng.host.StoreSMS(string(ev))
}

func (h *Harness) InjectIncomingSMSPart(iccid string, part map[string]any) error {
	h.mu.Lock()
	eng := h.enginesByICCID[strings.TrimSpace(iccid)]
	h.mu.Unlock()
	if eng == nil || eng.host == nil {
		return errors.New("simdev: no active engine for card")
	}
	raw, err := json.Marshal(part)
	if err != nil {
		return err
	}
	return eng.host.StoreSMS(string(raw))
}

func (h *Harness) InjectIncomingCall(iccid, callID, peer string) error {
	h.mu.Lock()
	eng := h.enginesByICCID[strings.TrimSpace(iccid)]
	h.mu.Unlock()
	if eng == nil {
		return errors.New("simdev: no active engine for card")
	}
	eng.mu.Lock()
	eng.callState = "incoming"
	eng.callID = callID
	eng.callDir = "in"
	eng.callPeer = peer
	eng.emitStatusLocked()
	eng.mu.Unlock()
	return nil
}

func (h *Harness) BindManager(mgr *gateway.ReaderManager, onChange func()) {
	h.mu.Lock()
	h.mgr = mgr
	h.onChange = onChange
	h.mu.Unlock()
}

func (h *Harness) EngineFactory() gateway.EngineFactory {
	return func(host mobilecore.Host) gateway.VoWiFiEngine {
		return &fakeEngine{
			host:       host,
			harness:    h,
			startCount: &h.engineStarts,
			stopCount:  &h.engineStops,
		}
	}
}

func (h *Harness) Counters() HardwareCounters {
	return HardwareCounters{
		ListReadersCount: h.Backend.listCount.Load(),
		OpenCount:        h.Backend.openCount.Load(),
		TransmitCount:    h.Backend.txCount.Load(),
		OverviewCount:    h.ESIM.overviewCount.Load(),
		EngineStartCount: h.engineStarts.Load(),
		EngineStopCount:  h.engineStops.Load(),
	}
}

func (h *Harness) SeedDemoStore() error {
	if h.Store == nil {
		return nil
	}
	now := time.Now().UTC()
	old := now.Add(-456 * time.Second)
	readers := []store.Reader{
		{
			ID:          "rdr-demo-01",
			ReaderKey:   "usb:1-9#0",
			USBPath:     Reader1USB,
			SerialNo:    Reader1SN,
			SlotNo:      0,
			ReaderName:  Reader1Name,
			DisplayName: "读卡器 01",
			DefaultIMEI: "356938035643809",
			LastSeenAt:  &now,
		},
		{
			ID:          "rdr-demo-02",
			ReaderKey:   "usb:1-10#0",
			USBPath:     Reader2USB,
			SerialNo:    Reader2SN,
			SlotNo:      0,
			ReaderName:  Reader2Name,
			DisplayName: "读卡器 02",
			DefaultIMEI: "356938035643817",
			LastSeenAt:  &now,
		},
		{
			ID:          "rdr-demo-03",
			ReaderKey:   "usb:1-11#0",
			USBPath:     Reader3USB,
			SerialNo:    Reader3SN,
			SlotNo:      0,
			ReaderName:  Reader3Name,
			DisplayName: "读卡器 03",
			DefaultIMEI: "356938035643825",
			LastICCID:   CardBICCID,
			LastSeenAt:  &old,
		},
	}
	for _, r := range readers {
		if _, err := h.Store.UpsertReader(r); err != nil {
			return err
		}
	}
	if _, err := h.Store.UpsertSimCard(store.SimCard{
		ICCID:        CardAICCID,
		Name:         "RedPocket US",
		IMSI:         specA.imsi,
		MCC:          specA.mcc,
		MNC:          specA.mnc,
		MSISDN:       specA.msisdn,
		SPN:          specA.spn,
		ProxyMode:    "auto",
		AutoStart:    true,
		LastReaderID: "rdr-demo-01",
		LastSeenAt:   &now,
	}); err != nil {
		return err
	}
	if _, err := h.Store.UpsertSimCard(store.SimCard{
		ICCID:        CardBICCID,
		Name:         "UK Three",
		IMSI:         specB.imsi,
		MCC:          specB.mcc,
		MNC:          specB.mnc,
		MSISDN:       specB.msisdn,
		SPN:          specB.spn,
		ProxyMode:    "auto",
		AutoStart:    false,
		LastReaderID: "rdr-demo-03",
		LastSeenAt:   &old,
	}); err != nil {
		return err
	}
	// Seed dual-mode demo SIP extensions (card-bound SMS enabled; reader-bound voice-only).
	exts := []store.SIPExtension{
		{
			ID:                "ext-demo-1001",
			Username:          "1001",
			Password:          "demo-sip-1001",
			BindType:          "card",
			CardICCID:         CardAICCID,
			Priority:          10,
			Enabled:           true,
			SMSSendEnabled:    true,
			SMSReceiveEnabled: true,
		},
		{
			ID:                "ext-demo-1002",
			Username:          "1002",
			Password:          "demo-sip-1002",
			BindType:          "card",
			CardICCID:         CardBICCID,
			Priority:          10,
			Enabled:           true,
			SMSSendEnabled:    true,
			SMSReceiveEnabled: true,
		},
		{
			ID:                "ext-demo-2001",
			Username:          "2001",
			Password:          "demo-sip-2001",
			BindType:          "reader",
			ReaderID:          "rdr-demo-01",
			Priority:          100,
			Enabled:           true,
			SMSSendEnabled:    false,
			SMSReceiveEnabled: false,
		},
	}
	for _, ext := range exts {
		if _, err := h.Store.CreateSIPExtension(ext); err != nil {
			return err
		}
	}
	// Seed 2 synthetic demo inbound SMS records so SMS Center is immediately verifiable.
	msgs := []store.V2Message{
		{
			ID:        "msg-demo-a1",
			CardICCID: CardAICCID,
			ReaderID:  "rdr-demo-01",
			Direction: "in",
			Peer:      "+18005550199",
			Body:      "Welcome to AT&T Wi-Fi Calling demo.",
			Status:    "received",
			DedupKey:  "demo:a1",
			Read:      false,
			CreatedAt: now.Add(-12 * time.Minute),
		},
		{
			ID:        "msg-demo-b1",
			CardICCID: CardBICCID,
			ReaderID:  "rdr-demo-03",
			Direction: "in",
			Peer:      "Three",
			Body:      "Three UK demo message (alphanumeric sender).",
			Status:    "received",
			DedupKey:  "demo:b1",
			Read:      true,
			CreatedAt: old.Add(-5 * time.Minute),
		},
	}
	for _, m := range msgs {
		if _, _, err := h.Store.SaveMessage(m); err != nil {
			return err
		}
	}
	return nil
}

func (h *Harness) Scenarios() []ScenarioMeta {
	h.mu.Lock()
	active := h.sceneID
	h.mu.Unlock()
	out := make([]ScenarioMeta, len(scenarioDefs))
	for i, s := range scenarioDefs {
		cp := s
		cp.Active = s.ID == active
		out[i] = cp
	}
	return out
}

func (h *Harness) CurrentScenario() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sceneID
}

func (h *Harness) applyRaw(sceneID int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sceneID = sceneID
	h.rdr1Cnt += 2
	h.rdr2Cnt += 2

	rdr1 := func(present bool, atr byte) pcsc.RawReader {
		return pcsc.RawReader{
			Name:         Reader1Name,
			Index:        0,
			USBPath:      Reader1USB,
			SerialNo:     Reader1SN,
			SlotNo:       0,
			SlotKnown:    true,
			CardPresent:  present,
			EventCounter: h.rdr1Cnt,
			ATR:          []byte{0x3B, atr},
		}
	}
	rdr2 := func(present bool, atr byte) pcsc.RawReader {
		return pcsc.RawReader{
			Name:         Reader2Name,
			Index:        1,
			USBPath:      Reader2USB,
			SerialNo:     Reader2SN,
			SlotNo:       0,
			SlotKnown:    true,
			CardPresent:  present,
			EventCounter: h.rdr2Cnt,
			ATR:          []byte{0x3B, atr},
		}
	}
	var rows []pcsc.RawReader
	cards := make(map[string]mockCardSpec)
	switch sceneID {
	case 0, 5:
		rows = []pcsc.RawReader{rdr1(true, 0xA1), rdr2(true, 0xE2)}
		cards[Reader1Name] = specA
		cards[Reader2Name] = specBlankEUICC
	case 1:
		rows = []pcsc.RawReader{rdr1(true, 0xB1), rdr2(true, 0xE2)}
		cards[Reader1Name] = specB
		cards[Reader2Name] = specBlankEUICC
	case 2:
		rows = []pcsc.RawReader{rdr1(false, 0x00), rdr2(true, 0xE2)}
		cards[Reader2Name] = specBlankEUICC
	case 3:
		rows = []pcsc.RawReader{rdr2(true, 0xE2)}
		cards[Reader2Name] = specBlankEUICC
	case 4:
		rows = []pcsc.RawReader{rdr2(true, 0xA1)}
		cards[Reader2Name] = specA
	}
	h.Backend.set(rows, cards)
}

func (h *Harness) ApplyScenario(ctx context.Context, sceneID int) error {
	if sceneID < 0 || sceneID >= len(scenarioDefs) {
		return fmt.Errorf("%w: id %d", ErrUnknownScenario, sceneID)
	}
	h.applyRaw(sceneID)
	h.waitSettled(ctx, sceneID)
	h.mu.Lock()
	cb := h.onChange
	h.mu.Unlock()
	if cb != nil {
		cb()
	}
	return nil
}

// SetDualCardsBIn01AIn02 mounts Card B in Reader 01 and Card A in Reader 02
// simultaneously for multi-card isolation and SMS routing tests.
func (h *Harness) SetDualCardsBIn01AIn02(ctx context.Context) error {
	h.mu.Lock()
	mgr := h.mgr
	h.mu.Unlock()
	var oldVer2 string
	if mgr != nil {
		for _, s := range mgr.Snapshots() {
			if s.ReaderKey == "usb:1-10#0" {
				oldVer2 = s.SlotVersion
			}
		}
	}
	h.mu.Lock()
	h.rdr1Cnt += 2
	h.rdr2Cnt += 2
	rows := []pcsc.RawReader{
		{
			Name:         Reader1Name,
			Index:        0,
			USBPath:      Reader1USB,
			SerialNo:     Reader1SN,
			SlotNo:       0,
			SlotKnown:    true,
			CardPresent:  true,
			EventCounter: h.rdr1Cnt,
			ATR:          []byte{0x3B, 0xB1},
		},
		{
			Name:         Reader2Name,
			Index:        1,
			USBPath:      Reader2USB,
			SerialNo:     Reader2SN,
			SlotNo:       0,
			SlotKnown:    true,
			CardPresent:  true,
			EventCounter: h.rdr2Cnt,
			ATR:          []byte{0x3B, 0xA1},
		},
	}
	cards := map[string]mockCardSpec{
		Reader1Name: specB,
		Reader2Name: specA,
	}
	h.mu.Unlock()

	h.Backend.set(rows, cards)
	if mgr == nil {
		return nil
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		byKey := make(map[string]gateway.ReaderSnapshot)
		for _, s := range mgr.Snapshots() {
			byKey[s.ReaderKey] = s
		}
		r1 := byKey["usb:1-9#0"]
		r2 := byKey["usb:1-10#0"]
		ver2Settled := oldVer2 == "" || r2.SlotVersion != oldVer2
		if r1.ICCID == CardBICCID && r1.State == gateway.StateReady && r2.ICCID == CardAICCID && r2.State == gateway.StateReady && ver2Settled {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("simdev: timed out waiting for dual cards B in 01 and A in 02")
}

func (h *Harness) waitSettled(ctx context.Context, sceneID int) {
	h.mu.Lock()
	mgr := h.mgr
	h.mu.Unlock()
	if mgr == nil {
		return
	}
	match := func() bool {
		byKey := make(map[string]gateway.ReaderSnapshot)
		for _, s := range mgr.Snapshots() {
			byKey[s.ReaderKey] = s
		}
		r1 := byKey["usb:1-9#0"]
		r2 := byKey["usb:1-10#0"]
		switch sceneID {
		case 0, 5:
			return r1.State == gateway.StateReady && r1.ICCID == CardAICCID && r2.State == gateway.StateEUICCNoProfile && r2.EID == ChipEID
		case 1:
			return r1.State == gateway.StateStandby && r1.ICCID == CardBICCID && r2.State == gateway.StateEUICCNoProfile
		case 2:
			return r1.State == gateway.StateEmpty && !r1.CardPresent && r2.State == gateway.StateEUICCNoProfile
		case 3:
			return r1.State == gateway.StateDisconnected && r2.State == gateway.StateEUICCNoProfile
		case 4:
			return r1.State == gateway.StateDisconnected && r2.State == gateway.StateReady && r2.ICCID == CardAICCID
		}
		return true
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if match() || ctx.Err() != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}
