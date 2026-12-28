package gateway

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/store"
)

// --- Synthetic hardware & engine doubles ---

type rmSimCard struct {
	iccidHex string
	imsi     string
	mcc      string
	mnc      string
	pinSent  atomic.Int32
	selEF    uint16
}

func encodeICCIDSwappedBCD(iccid string) []byte {
	s := iccid
	if len(s)%2 == 1 {
		s += "F"
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		hi := s[i+1]
		lo := s[i]
		nib := func(c byte) byte {
			if c >= '0' && c <= '9' {
				return c - '0'
			}
			return 0x0F
		}
		out[i/2] = (nib(hi) << 4) | nib(lo)
	}
	return out
}

func encodeIMSIBCD(imsi string) []byte {
	digits := "9" + imsi
	if len(digits)%2 == 1 {
		digits += "F"
	}
	body := encodeICCIDSwappedBCD(digits)
	return append([]byte{byte(len(body))}, body...)
}

func (c *rmSimCard) BeginTransaction() error { return nil }
func (c *rmSimCard) EndTransaction() error   { return nil }
func (c *rmSimCard) Close() error            { return nil }
func (c *rmSimCard) Transmit(cmd []byte) ([]byte, error) {
	usim := "A0000000871002FFFFFFFF8903020000"
	switch cmd[1] {
	case 0xA4:
		if cmd[2] == 0x00 {
			fid := (uint16(cmd[5]) << 8) | uint16(cmd[6])
			c.selEF = fid
			if fid == 0x2F00 {
				b, _ := hex.DecodeString("621a8205422100260383022f008a01058b032f0607800200728801f0")
				return append(b, 0x90, 0x00), nil
			}
			return []byte{0x90, 0x00}, nil
		}
		return []byte{0x90, 0x00}, nil
	case 0x20:
		c.pinSent.Add(1)
		return []byte{0x90, 0x00}, nil
	case 0xB0:
		switch c.selEF {
		case 0x2FE2:
			if c.iccidHex == "" {
				return []byte{0x6A, 0x82}, nil
			}
			raw := encodeICCIDSwappedBCD(c.iccidHex)
			if len(raw) < 10 {
				pad := make([]byte, 10)
				for i := range pad {
					pad[i] = 0xFF
				}
				copy(pad, raw)
				raw = pad
			}
			return append(raw[:10], 0x90, 0x00), nil
		case 0x6F07:
			imsi := c.imsi
			if imsi == "" {
				imsi = "310280123456789"
			}
			return append(encodeIMSIBCD(imsi), 0x90, 0x00), nil
		case 0x6FAD:
			mncLen := byte(len(c.mnc))
			if mncLen != 2 && mncLen != 3 {
				mncLen = 3
			}
			return []byte{0x00, 0x00, 0x00, mncLen, 0x90, 0x00}, nil
		}
	case 0xB2:
		if c.selEF == 0x2F00 && cmd[2] == 1 {
			b, _ := hex.DecodeString(usim)
			return append(append([]byte{0x61, byte(len(b) + 2), 0x4F, byte(len(b))}, b...), 0x90, 0x00), nil
		}
	}
	return []byte{0x6A, 0x82}, nil
}

type rmBackend struct {
	mu      sync.Mutex
	readers []pcsc.RawReader
	cards   map[string]*rmSimCard
}

func (b *rmBackend) Available() bool { return true }
func (b *rmBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]pcsc.RawReader, len(b.readers))
	copy(out, b.readers)
	return out, nil
}
func (b *rmBackend) Open(_ context.Context, name string) (pcsc.Card, error) {
	b.mu.Lock()
	c := b.cards[name]
	b.mu.Unlock()
	if c == nil {
		return nil, pcsc.ErrNoCard
	}
	return c, nil
}
func (b *rmBackend) set(readers []pcsc.RawReader, cards map[string]*rmSimCard) {
	b.mu.Lock()
	b.readers = readers
	b.cards = cards
	b.mu.Unlock()
}

type rmFakeEngine struct {
	host      mobilecore.Host
	mu        sync.Mutex
	started   bool
	stopped   bool
	startCfg  string
	commands  []string
	startHook func(string) error
	stopHook  func() error
	cmdHook   func(string) (string, error)
	audioPort int
}

func (e *rmFakeEngine) Start(cfg string) error {
	e.mu.Lock()
	e.startCfg = cfg
	e.started = true
	hook := e.startHook
	e.mu.Unlock()
	if hook != nil {
		if err := hook(cfg); err != nil {
			return err
		}
	}
	e.host.OnEvent(`{"type":"status","phase":"ready","registered":true,"messaging_ready":true,"call_ready":true}`)
	return nil
}
func (e *rmFakeEngine) Stop() error {
	e.mu.Lock()
	hook := e.stopHook
	e.stopped = true
	e.mu.Unlock()
	if hook != nil {
		return hook()
	}
	return nil
}
func (e *rmFakeEngine) Command(cmd string) (string, error) {
	e.mu.Lock()
	e.commands = append(e.commands, cmd)
	hook := e.cmdHook
	e.mu.Unlock()
	if hook != nil {
		return hook(cmd)
	}
	return `{"ok":true}`, nil
}
func (e *rmFakeEngine) ReadPCM() []byte       { return nil }
func (e *rmFakeEngine) WritePCM([]byte) error { return nil }

type rmFakeProxy struct {
	mu      sync.Mutex
	resolve func(store.SimCard) (string, string, string, string, error)
}

func (p *rmFakeProxy) ResolveForCard(card store.SimCard) (string, string, string, string, error) {
	p.mu.Lock()
	fn := p.resolve
	p.mu.Unlock()
	if fn != nil {
		return fn(card)
	}
	return "", "direct", "direct", "", nil
}

type rmFakeESIM struct {
	mu       sync.Mutex
	overview func(context.Context, pcsc.Selector, string) (esim.Overview, error)
	enable   func(context.Context, esim.VerifiedTarget, string, bool) (esim.ActionResult, error)
	del      func(context.Context, esim.VerifiedTarget, string, string, bool) (esim.ActionResult, error)
}

func (e *rmFakeESIM) VerifiedOverview(ctx context.Context, sel pcsc.Selector, aid string) (esim.Overview, error) {
	e.mu.Lock()
	fn := e.overview
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, sel, aid)
	}
	return esim.Overview{}, errors.New("not configured")
}
func (e *rmFakeESIM) VerifiedDownload(context.Context, esim.VerifiedTarget, esim.DownloadRequest) (esim.ActionResult, error) {
	return esim.ActionResult{OK: true, EID: "89049032000000000000000000000001"}, nil
}
func (e *rmFakeESIM) VerifiedEnableProfile(ctx context.Context, vt esim.VerifiedTarget, id string, refresh bool) (esim.ActionResult, error) {
	e.mu.Lock()
	fn := e.enable
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, vt, id, refresh)
	}
	return esim.ActionResult{OK: true, EID: vt.ExpectedEID}, nil
}
func (e *rmFakeESIM) VerifiedDisableProfile(context.Context, esim.VerifiedTarget, string, bool) (esim.ActionResult, error) {
	return esim.ActionResult{OK: true}, nil
}
func (e *rmFakeESIM) VerifiedDeleteProfile(ctx context.Context, vt esim.VerifiedTarget, id, px string, auto bool) (esim.ActionResult, error) {
	e.mu.Lock()
	fn := e.del
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, vt, id, px, auto)
	}
	return esim.ActionResult{OK: true}, nil
}
func (e *rmFakeESIM) VerifiedSetNickname(context.Context, esim.VerifiedTarget, string, string) (esim.ActionResult, error) {
	return esim.ActionResult{OK: true}, nil
}
func (e *rmFakeESIM) VerifiedProcessNotifications(context.Context, esim.VerifiedTarget, *uint64, bool, bool, string) (esim.ActionResult, error) {
	return esim.ActionResult{OK: true}, nil
}
func (e *rmFakeESIM) VerifiedRemoveNotifications(context.Context, esim.VerifiedTarget, *uint64, bool) (esim.ActionResult, error) {
	return esim.ActionResult{OK: true}, nil
}

type rmFakeNotifier struct {
	mu    sync.Mutex
	calls [][]string
	sids  []string
}

func (n *rmFakeNotifier) NotifyIncomingSession(_ context.Context, keys []string, sid, _, _ string, _ <-chan struct{}) (string, bool, error) {
	n.mu.Lock()
	n.calls = append(n.calls, append([]string(nil), keys...))
	n.sids = append(n.sids, sid)
	n.mu.Unlock()
	if len(keys) == 0 {
		return "", false, errors.New("no keys")
	}
	return keys[0], true, nil
}

func newRMTestFixture(t *testing.T, opts ReaderManagerOptions) (*store.V2Store, *rmBackend, *ReaderManager, *sync.Mutex, *[]*rmFakeEngine) {
	t.Helper()
	v2, err := store.OpenV2(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v2.Close() })
	b := &rmBackend{cards: map[string]*rmSimCard{}}
	pcscSvc := pcsc.NewWithBackend(b)
	var engMu sync.Mutex
	var engines []*rmFakeEngine
	if opts.EngineFactory == nil {
		opts.EngineFactory = func(host mobilecore.Host) VoWiFiEngine {
			eng := &rmFakeEngine{host: host}
			engMu.Lock()
			engines = append(engines, eng)
			engMu.Unlock()
			return eng
		}
	}
	if opts.Proxies == nil {
		opts.Proxies = &rmFakeProxy{}
	}
	if opts.TeardownTimeout == 0 {
		opts.TeardownTimeout = 2 * time.Second
	}
	rm := NewReaderManager(v2, pcscSvc, opts)
	t.Cleanup(func() { _ = rm.Close() })
	return v2, b, rm, &engMu, &engines
}

func readerIDByKey(t *testing.T, rm *ReaderManager, key string) string {
	t.Helper()
	for _, s := range rm.Snapshots() {
		if s.ReaderKey == key {
			return s.ReaderID
		}
	}
	t.Fatalf("reader %q not found in snapshots: %+v", key, rm.Snapshots())
	return ""
}

const (
	rmCardA = "89012804332291776571"
	rmCardB = "89012804332291776572"
)

func TestManualStopBeforeRuntimePersistsAndStaysStopped(t *testing.T) {
	px := &rmFakeProxy{resolve: func(store.SimCard) (string, string, string, string, error) {
		return "", "", "auto", "no mapping", proxy.ErrWaitingProxy
	}}
	v2, b, rm, engMu, engines := newRMTestFixture(t, ReaderManagerOptions{Proxies: px})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "auto"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)

	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})

	ctx := context.Background()
	if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	snap, _ := rm.Snapshot(rid)
	if snap.State != StateWaitingProxy {
		t.Fatalf("expected waiting_proxy (no runtime), got %+v", snap)
	}

	// Stop while waiting_proxy (runtime == nil) MUST persist auto_start=false.
	res, err := rm.ManualStop(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedSlotVersion: snap.SlotVersion})
	if err != nil || !res.Persisted {
		t.Fatalf("expected persisted stop, got res=%+v err=%v", res, err)
	}
	card, _ := v2.GetSimCard(rmCardA)
	if card.AutoStart {
		t.Fatal("expected auto_start=false persisted in DB")
	}

	// Proxy recovers + card replugged -> must remain standby!
	px.mu.Lock()
	px.resolve = func(store.SimCard) (string, string, string, string, error) {
		return "127.0.0.1:24001", "US", "country:us", "", nil
	}
	px.mu.Unlock()
	rm.OnProxyConfigChanged(ctx)
	_ = rm.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: b.readers[0]})
	_ = rm.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardInserted, Reader: b.readers[0]})

	snap2, _ := rm.Snapshot(rid)
	engMu.Lock()
	nEng := len(*engines)
	engMu.Unlock()
	if snap2.State != StateStandby || nEng != 0 {
		t.Fatalf("stopped card auto-started after proxy recovery/replug: state=%s engines=%d", snap2.State, nEng)
	}
}

func TestManualStopDuringSlowEngineStartStopsPostStart(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var stopped atomic.Int32
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
		EngineFactory: func(host mobilecore.Host) VoWiFiEngine {
			return &rmFakeEngine{
				host: host,
				startHook: func(string) error {
					close(entered)
					<-release
					return nil
				},
				stopHook: func() error {
					stopped.Add(1)
					return nil
				},
			}
		},
	})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})

	syncDone := make(chan error, 1)
	go func() { syncDone <- rm.SyncSnapshot(context.Background(), b.readers) }()
	<-entered

	rid := readerIDByKey(t, rm, "usb:1-9#0")
	stopDone := make(chan error, 1)
	go func() {
		_, err := rm.ManualStop(context.Background(), rid, ReaderTargetGuard{ExpectedICCID: rmCardA})
		stopDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	_ = <-syncDone
	if err := <-stopDone; err != nil {
		t.Fatal(err)
	}
	if stopped.Load() == 0 {
		t.Fatal("expected engine.Stop called when ManualStop raced Engine.Start")
	}
	card, _ := v2.GetSimCard(rmCardA)
	if card.AutoStart {
		t.Fatal("expected auto_start=false persisted")
	}
}

func TestManualStopDBErrorStillStopsAndReturnsError(t *testing.T) {
	var stopped atomic.Int32
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
		EngineFactory: func(host mobilecore.Host) VoWiFiEngine {
			return &rmFakeEngine{host: host, stopHook: func() error { stopped.Add(1); return nil }}
		},
	})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	// Close DB to force persistence failure during ManualStop.
	_ = v2.Close()
	if _, err := rm.ManualStop(context.Background(), rid, ReaderTargetGuard{ExpectedICCID: rmCardA}); err == nil {
		t.Fatal("expected ManualStop to return explicit DB error")
	}
	if stopped.Load() != 1 {
		t.Fatalf("expected runtime still stopped despite DB error, stopped=%d", stopped.Load())
	}
}

func TestCancelVsHardwareReleaseBarrierAndTeardownPending(t *testing.T) {
	releaseStop := make(chan struct{})
	var slotACount atomic.Int32
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
		TeardownTimeout: 80 * time.Millisecond,
		EngineFactory: func(host mobilecore.Host) VoWiFiEngine {
			return &rmFakeEngine{
				host: host,
				stopHook: func() error {
					if slotACount.Add(1) == 1 {
						<-releaseStop
					}
					return nil
				},
			}
		},
	})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardB, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardB, true, 1)
	b.set([]pcsc.RawReader{
		{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true},
		{Name: "AK 01 00", USBPath: "1-12", SerialNo: "S2", CardPresent: true},
	}, map[string]*rmSimCard{
		"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"},
		"AK 01 00": {iccidHex: rmCardB, mcc: "310", mnc: "280"},
	})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	ridA := readerIDByKey(t, rm, "usb:1-9#0")
	ridB := readerIDByKey(t, rm, "usb:1-12#0")

	if _, err := rm.ManualStop(context.Background(), ridA, ReaderTargetGuard{ExpectedICCID: rmCardA}); !errors.Is(err, ErrTeardownPending) {
		t.Fatalf("expected ErrTeardownPending when Stop hangs, got %v", err)
	}
	snapA, _ := rm.Snapshot(ridA)
	if snapA.State != StateTeardownPending {
		t.Fatalf("expected teardown_pending, got %s", snapA.State)
	}
	// Slot A rejects re-entry while hwDone is unclosed.
	if err := rm.ManualStart(context.Background(), ridA, ReaderTargetGuard{ExpectedICCID: rmCardA}); !errors.Is(err, ErrTeardownPending) {
		t.Fatalf("expected ErrTeardownPending blocking re-entry on slot A, got %v", err)
	}
	// Slot B remains fully operational!
	if _, err := rm.SendSMS(context.Background(), ridB, ReaderTargetGuard{ExpectedICCID: rmCardB}, "123", "hi"); err != nil {
		t.Fatalf("slot B blocked by slot A teardown_pending: %v", err)
	}
	// Release hung Stop -> slot A recovers cleanly.
	close(releaseStop)
	time.Sleep(40 * time.Millisecond)
	snapA2, _ := rm.Snapshot(ridA)
	if snapA2.State != StateStandby {
		t.Fatalf("expected slot A recovered to standby after hwDone closed, got %s", snapA2.State)
	}
}

func TestStaleRuntimeCallbacksAndStalePage409(t *testing.T) {
	esimFake := &rmFakeESIM{}
	v2, b, rm, engMu, engines := newRMTestFixture(t, ReaderManagerOptions{ESIM: esimFake})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	oldSnap, _ := rm.Snapshot(rid)
	engMu.Lock()
	oldHost := (*engines)[0].host
	engMu.Unlock()

	// Swap to Card B.
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardB, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardB, true, 1)
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardB, mcc: "310", mnc: "280"}})
	if err := rm.HandleWatchEvent(context.Background(), pcsc.WatchEvent{Type: pcsc.WatchCardSwapped, Reader: b.readers[0]}); err != nil {
		t.Fatal(err)
	}

	// Old runtime callbacks must be rejected / ignored.
	if _, err := oldHost.ExchangeAPDUs(`{"commands":["00A40004023F0000"]}`); err == nil {
		t.Fatal("stale runtime ExchangeAPDUs succeeded")
	}
	if err := oldHost.StoreSMS(`{"message_id":"stale-1","sender":"999","content":"bad"}`); err == nil {
		t.Fatal("stale runtime StoreSMS succeeded")
	}
	oldHost.OnEvent(`{"type":"status","phase":"failed","error":"stale"}`)
	newSnap, _ := rm.Snapshot(rid)
	if newSnap.State != StateReady || newSnap.ICCID != rmCardB {
		t.Fatalf("stale OnEvent corrupted new card slot: %+v", newSnap)
	}

	// Stale page guard returns ErrTargetConflict (409) / ErrPreconditionFailed (412).
	if _, err := rm.SendSMS(context.Background(), rid, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedSlotVersion: oldSnap.SlotVersion}, "123", "x"); !errors.Is(err, ErrTargetConflict) {
		t.Fatalf("expected ErrTargetConflict on stale SendSMS, got %v", err)
	}
	if _, err := rm.ManualStop(context.Background(), rid, ReaderTargetGuard{ExpectedSlotVersion: oldSnap.SlotVersion, UseIfMatch: true}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("expected ErrPreconditionFailed on stale If-Match, got %v", err)
	}
	if _, err := rm.ESIMEnableProfile(context.Background(), rid, ReaderTargetGuard{ExpectedSlotVersion: oldSnap.SlotVersion}, "", rmCardA, true); !errors.Is(err, ErrTargetConflict) {
		t.Fatalf("expected ErrTargetConflict on stale ESIMEnableProfile, got %v", err)
	}
}

func TestBlankEUICCVsCardIdentityUnknownNoPIN(t *testing.T) {
	esimFake := &rmFakeESIM{}
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{ESIM: esimFake})
	card := &rmSimCard{iccidHex: "", mcc: "310", mnc: "280"}
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": card})

	// 1. Confirmed blank eUICC -> euicc_no_profile.
	esimFake.overview = func(context.Context, pcsc.Selector, string) (esim.Overview, error) {
		return esim.Overview{
			Chip:           esim.ChipInfo{EID: "89049032000000000000000000000001"},
			ProfileListOK:  true,
			BlankConfirmed: true,
		}, nil
	}
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	if s, _ := rm.Snapshot(rid); s.State != StateEUICCNoProfile {
		t.Fatalf("expected euicc_no_profile, got %+v", s)
	}

	// 2. Enabled profile exists while EF.ICCID unreadable -> card_identity_unknown (no PIN!).
	esimFake.overview = func(context.Context, pcsc.Selector, string) (esim.Overview, error) {
		return esim.Overview{
			Chip:                esim.ChipInfo{EID: "89049032000000000000000000000001"},
			ProfileListOK:       true,
			EnabledProfileCount: 1,
			BlankConfirmed:      false,
		}, nil
	}
	if err := rm.Rescan(context.Background(), rid); err != nil {
		t.Fatal(err)
	}
	if s, _ := rm.Snapshot(rid); s.State != StateCardIdentityUnknown || card.pinSent.Load() != 0 {
		t.Fatalf("expected card_identity_unknown with 0 PIN APDUs, got %+v pinSent=%d", s, card.pinSent.Load())
	}
	_ = v2
}

func TestUnknownCardDefaultsStandbyAndNeedsReviewBlocksStart(t *testing.T) {
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	if s, _ := rm.Snapshot(rid); s.State != StateStandby || s.AutoStart {
		t.Fatalf("unknown new card must default to standby, got %+v", s)
	}

	// Mark needs_review -> probe enters needs_review and ManualStart fails.
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardB, MCC: "310", ProxyMode: "direct"})
	yes := true
	if _, err := v2.UpdateSimCardPolicy(rmCardB, 1, store.SimCardPolicyPatch{NeedsReview: &yes}); err != nil {
		t.Fatal(err)
	}
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardB, mcc: "310", mnc: "280"}})
	if err := rm.HandleWatchEvent(context.Background(), pcsc.WatchEvent{Type: pcsc.WatchCardSwapped, Reader: b.readers[0]}); err != nil {
		t.Fatal(err)
	}
	if s, _ := rm.Snapshot(rid); s.State != StateNeedsReview {
		t.Fatalf("expected needs_review, got %+v", s)
	}
	if err := rm.ManualStart(context.Background(), rid, ReaderTargetGuard{ExpectedICCID: rmCardB}); !errors.Is(err, ErrCardNeedsReview) {
		t.Fatalf("expected ErrCardNeedsReview, got %v", err)
	}
}

func TestDuplicateICCIDArbitration(t *testing.T) {
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)
	b.set([]pcsc.RawReader{
		{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true},
		{Name: "AK 01 00", USBPath: "1-12", SerialNo: "S2", CardPresent: true},
	}, map[string]*rmSimCard{
		"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"},
		"AK 01 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"},
	})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	ridA := readerIDByKey(t, rm, "usb:1-9#0")
	ridB := readerIDByKey(t, rm, "usb:1-12#0")
	sA, _ := rm.Snapshot(ridA)
	sB, _ := rm.Snapshot(ridB)
	if sA.State != StateReady || sB.State != StateDuplicateICCIDConflict {
		t.Fatalf("expected A=ready B=duplicate_iccid_conflict, got A=%s B=%s", sA.State, sB.State)
	}
	// Remove card from A -> B takes ownership and comes online!
	if err := rm.HandleWatchEvent(context.Background(), pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1"}}); err != nil {
		t.Fatal(err)
	}
	sB2, _ := rm.Snapshot(ridB)
	if sB2.State != StateReady {
		t.Fatalf("expected B activated after A removed card, got %s", sB2.State)
	}
}

func TestConcurrentLeaseCallVsESIMAndPendingReconnect(t *testing.T) {
	esimFake := &rmFakeESIM{}
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{ESIM: esimFake})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	sid, err := rm.ManualDial(context.Background(), rid, ReaderTargetGuard{ExpectedICCID: rmCardA}, "+18005550100")
	if err != nil {
		t.Fatal(err)
	}
	// eSIM operation MUST fail with ErrCallInProgress while call holds LeaseCall.
	if _, err := rm.ESIMEnableProfile(context.Background(), rid, ReaderTargetGuard{}, "", rmCardA, true); !errors.Is(err, ErrCallInProgress) {
		t.Fatalf("expected ErrCallInProgress during active call, got %v", err)
	}
	// Policy change during call marks pending_reconnect instead of killing the call.
	ua := "NewUA/2.0"
	card, _ := v2.GetSimCard(rmCardA)
	if _, err := rm.UpdateCardPolicy(context.Background(), rmCardA, card.PolicyVersion, store.SimCardPolicyPatch{UserAgent: &ua}); err != nil {
		t.Fatal(err)
	}
	if s, _ := rm.Snapshot(rid); !s.PendingReconnect {
		t.Fatal("expected pending_reconnect set while LeaseCall held")
	}
	// Hangup releases lease and triggers reconnect.
	if err := rm.HangupSession(sid); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	if s, _ := rm.Snapshot(rid); s.PendingReconnect {
		t.Fatal("expected pending_reconnect cleared after call hangup")
	}
}

func TestLateByeAfterCardSwapIsolatedAndDualModeSIPRouting(t *testing.T) {
	notifier := &rmFakeNotifier{}
	v2, b, rm, engMu, engines := newRMTestFixture(t, ReaderManagerOptions{Notifier: notifier})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardB, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardB, true, 1)
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	readerExt, err := v2.GetReaderDefaultSIPExtension(rid)
	if err != nil {
		t.Fatal(err)
	}

	// Card A places outbound call on reader fixed extension.
	dialA, err := rm.DialSession(context.Background(), readerExt.ID, "sip-A", "+18001")
	if err != nil {
		t.Fatal(err)
	}
	// Swap to Card B -> Card B dials on the SAME reader fixed extension.
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardB, mcc: "310", mnc: "280"}})
	if err := rm.HandleWatchEvent(context.Background(), pcsc.WatchEvent{Type: pcsc.WatchCardSwapped, Reader: b.readers[0]}); err != nil {
		t.Fatal(err)
	}
	dialB, err := rm.DialSession(context.Background(), readerExt.ID, "sip-B", "+18002")
	if err != nil {
		t.Fatal(err)
	}

	// Late Hangup/DTMF for Card A's session MUST fail with ErrSessionEnded and never touch Card B!
	if err := rm.HangupSession(dialA.SessionID); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("expected ErrSessionEnded on late HangupSession(A), got %v", err)
	}
	if err := rm.SendDTMFSession(dialA.SessionID, "5"); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("expected ErrSessionEnded on late SendDTMFSession(A), got %v", err)
	}
	engMu.Lock()
	engB := (*engines)[1]
	engMu.Unlock()
	engB.mu.Lock()
	bCmds := append([]string(nil), engB.commands...)
	engB.mu.Unlock()
	for _, c := range bCmds {
		if strings.Contains(c, "hangup") || strings.Contains(c, "dtmf") {
			t.Fatalf("Card B engine received stale command from Card A session: %s", c)
		}
	}
	if err := rm.HangupSession(dialB.SessionID); err != nil {
		t.Fatal(err)
	}

	// Dual-mode incoming routing: card-bound extension disables fallback to reader ext unless opted in.
	extLow, _ := v2.CreateSIPExtension(store.SIPExtension{Username: "3002", Password: "p", BindType: "card", CardICCID: rmCardB, Priority: 20, Enabled: true})
	extHigh, _ := v2.CreateSIPExtension(store.SIPExtension{Username: "3001", Password: "p", BindType: "card", CardICCID: rmCardB, Priority: 10, Enabled: true})
	noFallback := rm.eligibleIncomingExtensions(rid, rmCardB)
	if len(noFallback) != 2 || noFallback[0] != extHigh.ID || noFallback[1] != extLow.ID {
		t.Fatalf("expected only card-bound priority order without fallback, got %v", noFallback)
	}
	yes := true
	cardB, _ := v2.GetSimCard(rmCardB)
	_, _ = v2.UpdateSimCardPolicy(rmCardB, cardB.PolicyVersion, store.SimCardPolicyPatch{FallbackToReaderExt: &yes})
	withFallback := rm.eligibleIncomingExtensions(rid, rmCardB)
	if len(withFallback) != 3 || withFallback[2] != readerExt.ID {
		t.Fatalf("expected reader ext appended only when fallback_to_reader_ext=true, got %v", withFallback)
	}
}

func TestDualReaderHardwareESIMSwitchIsolation(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "lpac")
	logFile := filepath.Join(dir, "lpac.log")
	script := `#!/bin/sh
printf '%s | %s\n' "$LPAC_APDU_PCSC_DRV_NAME" "$*" >> "$DLOG"
case "$1 $2" in
  "version ") echo '{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}' ;;
  "driver apdu") echo '{"type":"lpa","payload":{"code":0,"data":[{"name":"AK 00 00","env":"0"},{"name":"AK 01 00","env":"1"}]}}' ;;
  "chip info") echo '{"type":"lpa","payload":{"code":0,"data":{"eidValue":"89049032000000000000000000000001"}}}' ;;
  "profile list") echo '{"type":"lpa","payload":{"code":0,"data":[{"iccid":"` + rmCardA + `","profileState":"enabled"},{"iccid":"` + rmCardB + `","profileState":"disabled"}]}}' ;;
  "notification list") echo '{"type":"lpa","payload":{"code":0,"data":[]}}' ;;
  "profile enable") echo '{"type":"lpa","payload":{"code":0,"data":null}}' ;;
  *) echo '{"type":"lpa","payload":{"code":0,"data":null}}' ;;
esac
`
	t.Setenv("DLOG", logFile)
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
	esimMgr := esim.NewManager(rm.pcsc, nil, nil, scriptPath, nil)
	rm.esim = esimMgr

	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	_, _ = v2.SetCardAutoStartChecked(rmCardA, true, 1)
	b.set([]pcsc.RawReader{
		{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true},
		{Name: "AK 01 00", USBPath: "1-12", SerialNo: "S2", CardPresent: true},
	}, map[string]*rmSimCard{
		"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"},
		"AK 01 00": {iccidHex: "89012804332291776573", mcc: "310", mnc: "280"},
	})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	ridA := readerIDByKey(t, rm, "usb:1-9#0")
	ridB := readerIDByKey(t, rm, "usb:1-12#0")

	// EID mismatch on 1-9 fails without running mutating enable, leaving 1-12 unaffected.
	if _, err := rm.ESIMEnableProfile(context.Background(), ridA, ReaderTargetGuard{ExpectedEID: "89049032000000000000000000000099"}, "", rmCardB, true); !errors.Is(err, esim.ErrEIDMismatch) {
		t.Fatalf("expected ErrEIDMismatch, got %v", err)
	}
	if sB, _ := rm.Snapshot(ridB); sB.State != StateStandby {
		t.Fatalf("slot B disturbed by slot A eSIM op: %+v", sB)
	}

	// Switch 1-9 to rmCardB (unknown card -> auto_start=false) while 1-12 holds a distinct card.
	b.set([]pcsc.RawReader{
		{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true},
		{Name: "AK 01 00", USBPath: "1-12", SerialNo: "S2", CardPresent: true},
	}, map[string]*rmSimCard{
		"AK 00 00": {iccidHex: rmCardB, mcc: "310", mnc: "280"},
		"AK 01 00": {iccidHex: "89012804332291776573", mcc: "310", mnc: "280"},
	})
	if _, err := rm.ESIMEnableProfile(context.Background(), ridA, ReaderTargetGuard{ExpectedEID: "89049032000000000000000000000001"}, "", rmCardB, true); err != nil {
		t.Fatal(err)
	}
	if sA, _ := rm.Snapshot(ridA); sA.ICCID != rmCardB || sA.State != StateStandby {
		t.Fatalf("expected post-switch slot A on cardB standby, got %+v", sA)
	}
	if sB, _ := rm.Snapshot(ridB); sB.ICCID != "89012804332291776573" || sB.State != StateStandby {
		t.Fatalf("expected slot B untouched on cardC standby, got %+v", sB)
	}
}

func TestReaderSerialToUSBUpgradeMergesInPlace(t *testing.T) {
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", SerialNo: "STABLE1", CardPresent: false}}, map[string]*rmSimCard{})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid1 := readerIDByKey(t, rm, "serial:STABLE1#0")
	ext1, _ := v2.GetReaderDefaultSIPExtension(rid1)

	b.set([]pcsc.RawReader{{Name: "AK 01 00", USBPath: "1-9", SerialNo: "STABLE1", CardPresent: false}}, map[string]*rmSimCard{})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	snaps := rm.Snapshots()
	if len(snaps) != 1 || snaps[0].ReaderID != rid1 || snaps[0].ReaderKey != "usb:1-9#0" {
		t.Fatalf("expected single reader merged in-place, got %+v", snaps)
	}
	if ext2, err := v2.GetReaderDefaultSIPExtension(rid1); err != nil || ext2.ID != ext1.ID {
		t.Fatalf("reader SIP extension changed on serial->USB merge: %+v err=%v", ext2, err)
	}
}

func TestEffectiveConfigPrecedence(t *testing.T) {
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", MNC: "280", ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	ua := "ReaderUA/1.0"
	_, _ = v2.UpdateReaderConfig(rid, store.ReaderConfigPatch{DefaultUserAgent: &ua})
	yamlCfg := "carrier_overrides:\n  \"310/280\":\n    apn: yaml-ims\n    device_identity_imei: \"354912000000008\"\n    ims_user_agent: YAML-UA/1.0\n"
	cardAPN := "card-ims"
	if _, err := v2.UpdateSimCardPolicy(rmCardA, 1, store.SimCardPolicyPatch{CarrierOverridesYAML: &yamlCfg, APNOverride: &cardAPN}); err != nil {
		t.Fatal(err)
	}
	eff, err := rm.EffectiveConfigForSlot(rid)
	if err != nil {
		t.Fatal(err)
	}
	if eff.APN != "card-ims" || eff.APNSource != "card" || eff.IMEI != "354912000000008" || eff.IMEISource != "carrier-override" || eff.UserAgent != "YAML-UA/1.0" || eff.UserAgentSource != "carrier-override" {
		t.Fatalf("unexpected effective config: %+v", eff)
	}
	_ = json.Marshal
}

func TestManualStopRefusedDuringESIMAndESIMOverviewRetainsEID(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var enableCalls atomic.Int32
	fakeESIM := &rmFakeESIM{
		enable: func(context.Context, esim.VerifiedTarget, string, bool) (esim.ActionResult, error) {
			enableCalls.Add(1)
			select {
			case <-entered:
			default:
				close(entered)
			}
			<-release
			return esim.ActionResult{OK: true, EID: "89049032000000000000000000000001"}, nil
		},
		overview: func(context.Context, pcsc.Selector, string) (esim.Overview, error) {
			return esim.Overview{
				Chip:          esim.ChipInfo{EID: "89049032000000000000000000000001"},
				ProfileListOK: true,
				Profiles: []esim.Profile{
					{ICCID: rmCardA, State: "enabled"},
					{ICCID: rmCardB, State: "disabled"},
				},
			}, nil
		},
	}
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{ESIM: fakeESIM})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")

	done := make(chan error, 1)
	go func() {
		_, err := rm.ESIMEnableProfile(context.Background(), rid, ReaderTargetGuard{ExpectedEID: "89049032000000000000000000000001"}, "", rmCardA, true)
		done <- err
	}()
	<-entered

	if _, err := rm.ManualStop(context.Background(), rid, ReaderTargetGuard{}); !errors.Is(err, ErrSlotBusyESIM) {
		t.Fatalf("expected ErrSlotBusyESIM during active eSIM op, got %v", err)
	}
	if s, _ := rm.Snapshot(rid); s.Lease != LeaseESIM {
		t.Fatalf("expected LeaseESIM preserved after refused ManualStop, got %+v", s)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if _, err := rm.ESIMOverview(context.Background(), rid, ReaderTargetGuard{}, ""); err != nil {
		t.Fatal(err)
	}
	// EID must survive post-ESIMOverview ProbeSlot.
	if s, _ := rm.Snapshot(rid); s.EID != "89049032000000000000000000000001" {
		t.Fatalf("expected EID retained after post-ESIMOverview ProbeSlot, got %+v", s)
	}
	// LinkCardEID must NOT insert stub sim_cards rows for disabled profiles.
	if _, err := v2.GetSimCard(rmCardB); err == nil {
		t.Fatalf("expected disabled profile %s not to create stub sim_cards row", rmCardB)
	}
	// Cached EID mismatch must fail immediately with ErrTargetConflict without invoking eSIM.
	before := enableCalls.Load()
	if _, err := rm.ESIMEnableProfile(context.Background(), rid, ReaderTargetGuard{ExpectedEID: "89049032000000000000000000000099"}, "", rmCardA, true); !errors.Is(err, ErrTargetConflict) {
		t.Fatalf("expected ErrTargetConflict on cached EID mismatch, got %v", err)
	}
	if enableCalls.Load() != before {
		t.Fatalf("expected eSIM enable not invoked on cached EID mismatch")
	}
}

func TestManualStartTOCTOUDoesNotClobberESIMOrManualStop(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	fakeESIM := &rmFakeESIM{
		enable: func(context.Context, esim.VerifiedTarget, string, bool) (esim.ActionResult, error) {
			close(entered)
			<-release
			return esim.ActionResult{OK: true, EID: "89049032000000000000000000000001"}, nil
		},
	}
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{ESIM: fakeESIM})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")

	done := make(chan error, 1)
	go func() {
		_, err := rm.ESIMEnableProfile(context.Background(), rid, ReaderTargetGuard{ExpectedEID: "89049032000000000000000000000001"}, "", rmCardA, true)
		done <- err
	}()
	<-entered

	if err := rm.ManualStart(context.Background(), rid, ReaderTargetGuard{}); !errors.Is(err, ErrSlotBusyESIM) {
		t.Fatalf("expected ErrSlotBusyESIM on ManualStart during eSIM op, got %v", err)
	}
	if s, _ := rm.Snapshot(rid); s.Lease != LeaseESIM {
		t.Fatalf("expected LeaseESIM untouched, got %+v", s)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Racing ManualStart + ManualStop must never regress policy_version or leave manualHold inconsistent.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = rm.ManualStart(context.Background(), rid, ReaderTargetGuard{})
	}()
	go func() {
		defer wg.Done()
		_, _ = rm.ManualStop(context.Background(), rid, ReaderTargetGuard{})
	}()
	wg.Wait()
	card, err := v2.GetSimCard(rmCardA)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := rm.Snapshot(rid)
	if !card.AutoStart && (s.State == StateReady || s.State == StateRegistering || s.State == StateStarting) {
		t.Fatalf("slot running despite auto_start=false: card=%+v snap=%+v", card, s)
	}
	if s.PolicyVersion > 0 && s.PolicyVersion != card.PolicyVersion {
		t.Fatalf("slot PolicyVersion %d diverged from DB %d", s.PolicyVersion, card.PolicyVersion)
	}
}

func TestUpdateCardPolicyNoDoubleBumpAndNeedsReviewStopsCall(t *testing.T) {
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	if err := rm.ManualStart(context.Background(), rid, ReaderTargetGuard{}); err != nil {
		t.Fatal(err)
	}
	cardBefore, _ := v2.GetSimCard(rmCardA)
	falseVal := false
	updated, err := rm.UpdateCardPolicy(context.Background(), rmCardA, cardBefore.PolicyVersion, store.SimCardPolicyPatch{AutoStart: &falseVal})
	if err != nil {
		t.Fatal(err)
	}
	cardAfter, _ := v2.GetSimCard(rmCardA)
	if updated.PolicyVersion != cardBefore.PolicyVersion+1 || cardAfter.PolicyVersion != updated.PolicyVersion {
		t.Fatalf("expected single policy_version bump from %d, returned=%d db=%d", cardBefore.PolicyVersion, updated.PolicyVersion, cardAfter.PolicyVersion)
	}
	if s, _ := rm.Snapshot(rid); s.State != StateStandby {
		t.Fatalf("expected standby after UpdateCardPolicy(auto_start=false), got %+v", s)
	}

	// Start again, place call, then mark needs_review=true -> call ends and slot enters needs_review.
	if err := rm.ManualStart(context.Background(), rid, ReaderTargetGuard{}); err != nil {
		t.Fatal(err)
	}
	ext, err := v2.GetReaderDefaultSIPExtension(rid)
	if err != nil {
		t.Fatal(err)
	}
	dialRes, err := rm.DialSession(context.Background(), ext.ID, "sip-nr", "+1800999")
	if err != nil {
		t.Fatal(err)
	}
	cardCur, _ := v2.GetSimCard(rmCardA)
	trueVal := true
	if _, err := rm.UpdateCardPolicy(context.Background(), rmCardA, cardCur.PolicyVersion, store.SimCardPolicyPatch{AutoStart: &falseVal, NeedsReview: &trueVal}); err != nil {
		t.Fatal(err)
	}
	if s, _ := rm.Snapshot(rid); s.State != StateNeedsReview || s.Lease != LeaseNone {
		t.Fatalf("expected needs_review with LeaseNone, got %+v", s)
	}
	if err := rm.HangupSession(dialRes.SessionID); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("expected active call session ended on needs_review, got %v", err)
	}
}

func TestStartRollbackCallsEngineStopAtMostOnce(t *testing.T) {
	startEntered := make(chan struct{})
	releaseStart := make(chan struct{})
	var stopCount atomic.Int32
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
		EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			return &rmFakeEngine{
				host: h,
				startHook: func(string) error {
					close(startEntered)
					<-releaseStart
					return nil
				},
				stopHook: func() error {
					stopCount.Add(1)
					return nil
				},
			}
		},
	})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")

	startDone := make(chan error, 1)
	go func() {
		startDone <- rm.ManualStart(context.Background(), rid, ReaderTargetGuard{})
	}()
	<-startEntered

	stopDone := make(chan error, 1)
	go func() {
		_, err := rm.ManualStop(context.Background(), rid, ReaderTargetGuard{})
		stopDone <- err
	}()
	// Wait until ManualStop flips state to standby and cancels start context.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s, _ := rm.Snapshot(rid); s.State == StateStandby {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(releaseStart)

	if err := <-startDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected ManualStart canceled on rollback, got %v", err)
	}
	if err := <-stopDone; err != nil {
		t.Fatalf("expected ManualStop success, got %v", err)
	}
	if err := rm.Close(); err != nil {
		t.Fatal(err)
	}
	if got := stopCount.Load(); got != 1 {
		t.Fatalf("expected engine.Stop called strictly once, got %d", got)
	}
	if card, err := v2.GetSimCard(rmCardA); err != nil || card.AutoStart {
		t.Fatalf("expected auto_start=false persisted, card=%+v err=%v", card, err)
	}
}

type rmTeardownSignalEngine struct {
	*rmFakeEngine
	done chan struct{}
}

func (e *rmTeardownSignalEngine) TeardownDone() <-chan struct{} { return e.done }

func TestStage2StartRollbackBarrierAndTeardownDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exitCh := make(chan struct{})
	closed := false
	defer func() {
		if !closed {
			close(exitCh)
		}
	}()
	var starts, stops atomic.Int32
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
		TeardownTimeout: 120 * time.Millisecond,
		EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			e := &rmFakeEngine{host: h}
			e.startHook = func(string) error {
				if starts.Add(1) == 1 {
					cancel()
				}
				return nil
			}
			e.stopHook = func() error {
				if stops.Add(1) == 1 {
					return errors.New("VoWiFi teardown is still pending")
				}
				return nil
			}
			return &rmTeardownSignalEngine{rmFakeEngine: e, done: exitCh}
		},
	})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardB, MCC: "310", AutoStart: true, ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderAdded, Reader: b.readers[0]}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled first start, got %v", err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 3}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardB, mcc: "310", mnc: "280"}})
	if err := rm.HandleWatchEvent(context.Background(), pcsc.WatchEvent{Type: pcsc.WatchCardSwapped, Reader: b.readers[0]}); !errors.Is(err, ErrTeardownPending) {
		t.Fatalf("expected ErrTeardownPending before TeardownDone, got %v", err)
	}
	if snap, _ := rm.Snapshot(rid); snap.Registered || starts.Load() != 1 || stops.Load() != 1 {
		t.Fatalf("expected B blocked before TeardownDone: snap=%+v starts=%d stops=%d", snap, starts.Load(), stops.Load())
	}
	close(exitCh)
	closed = true
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if snap, _ := rm.Snapshot(rid); snap.Registered && snap.ICCID == rmCardB && starts.Load() == 2 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("expected card B to start once after TeardownDone closed")
}

func TestStage2ManualStopLeaseReconfigBlocksESIM(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "reconfig.db")
	v2, err := store.OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	lockDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer lockDB.Close()
	lockDB.SetMaxOpenConns(1)

	var stops, submits, tooEarly atomic.Int32
	b := &rmBackend{}
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	esimFake := &rmFakeESIM{enable: func(context.Context, esim.VerifiedTarget, string, bool) (esim.ActionResult, error) {
		submits.Add(1)
		if stops.Load() == 0 {
			tooEarly.Add(1)
		}
		return esim.ActionResult{OK: true, EID: "89049032000000000000000000000001"}, nil
	}}
	rm := NewReaderManager(v2, pcsc.NewWithBackend(b), ReaderManagerOptions{
		Proxies:         &rmFakeProxy{},
		ESIM:            esimFake,
		TeardownTimeout: 2 * time.Second,
		EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			return &rmFakeEngine{host: h, stopHook: func() error { stops.Add(1); return nil }}
		},
	})
	defer rm.Close()
	ctx := context.Background()
	if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	slot, err := rm.getSlot(rid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockDB.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			_, _ = lockDB.Exec("ROLLBACK")
		}
	}()
	stopDone := make(chan error, 1)
	go func() { _, e := rm.ManualStop(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA}); stopDone <- e }()
	var ver string
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		slot.stateMu.Lock()
		if slot.runtime == nil {
			ver = slot.slotVersionLocked()
		}
		slot.stateMu.Unlock()
		if ver != "" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if ver == "" {
		t.Fatal("expected ManualStop to reserve reconfig lease while DB locked")
	}
	_, esimErr := rm.ESIMEnableProfile(ctx, rid, ReaderTargetGuard{ExpectedSlotVersion: ver, ExpectedEID: "89049032000000000000000000000001", ExpectedProfileID: rmCardB}, "", rmCardB, true)
	if !errors.Is(esimErr, ErrSlotBusy) {
		t.Fatalf("expected ErrSlotBusy during ManualStop DB write, got %v", esimErr)
	}
	_, _ = lockDB.Exec("ROLLBACK")
	locked = false
	if err := <-stopDone; err != nil {
		t.Fatal(err)
	}
	if tooEarly.Load() != 0 || submits.Load() != 0 || stops.Load() != 1 {
		t.Fatalf("unexpected counts tooEarly=%d submits=%d stops=%d", tooEarly.Load(), submits.Load(), stops.Load())
	}
}

func TestStage2MissedTerminalSupersedesSessionAndCDRs(t *testing.T) {
	v2, b, rm, engMu, engines := newRMTestFixture(t, ReaderManagerOptions{})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	engMu.Lock()
	eng := (*engines)[0]
	engMu.Unlock()
	sidA, err := rm.ManualDial(context.Background(), rid, ReaderTargetGuard{ExpectedICCID: rmCardA}, "100")
	if err != nil {
		t.Fatal(err)
	}
	eng.host.OnEvent(`{"type":"status","phase":"ready","registered":true,"call_ready":true,"call":{"direction":"outgoing","state":"active","call_id":"call-1","peer":"100"}}`)
	// Next snapshot jumps directly to incoming call-2 without terminal event for call-1.
	eng.host.OnEvent(`{"type":"status","phase":"ready","registered":true,"call_ready":true,"call":{"direction":"incoming","state":"incoming","call_id":"call-2","peer":"200"}}`)
	if err := rm.HangupSession(sidA); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("expected old session rejected after supersede, got %v", err)
	}
	eng.host.OnEvent(`{"type":"status","phase":"ready","registered":true,"call_ready":true,"call":{"direction":"incoming","state":"ended","call_id":"call-2","peer":"200"}}`)
	if snap, _ := rm.Snapshot(rid); snap.Lease != LeaseNone {
		t.Fatalf("expected LeaseNone after call-2 ended, got %+v", snap)
	}
	calls, err := v2.ListCalls(rmCardA, 5)
	if err != nil {
		t.Fatal(err)
	}
	ended := 0
	for _, c := range calls {
		if c.EndedAt != nil {
			ended++
		}
	}
	if ended != 2 {
		t.Fatalf("expected 2 finished CDRs, got %+v", calls)
	}
}

func TestStage2DuplicateOwnerCannotMutateOrStart(t *testing.T) {
	v2, b, rm, engMu, engines := newRMTestFixture(t, ReaderManagerOptions{})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
	r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true}
	r2 := pcsc.RawReader{Name: "AK 01 00", USBPath: "1-12", SerialNo: "S2", CardPresent: true}
	b.set([]pcsc.RawReader{r1, r2}, map[string]*rmSimCard{
		r1.Name: {iccidHex: rmCardA, mcc: "310", mnc: "280"},
		r2.Name: {iccidHex: rmCardA, mcc: "310", mnc: "280"},
	})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	ridSec := readerIDByKey(t, rm, "usb:1-12#0")
	if _, err := rm.ManualStop(context.Background(), ridSec, ReaderTargetGuard{ExpectedICCID: rmCardA}); !errors.Is(err, ErrDuplicateICCID) {
		t.Fatalf("expected ErrDuplicateICCID on secondary ManualStop, got %v", err)
	}
	if err := rm.ManualStart(context.Background(), ridSec, ReaderTargetGuard{ExpectedICCID: rmCardA}); !errors.Is(err, ErrDuplicateICCID) {
		t.Fatalf("expected ErrDuplicateICCID on secondary ManualStart, got %v", err)
	}
	card, err := v2.GetSimCard(rmCardA)
	if err != nil || !card.AutoStart {
		t.Fatalf("owner auto_start modified by secondary slot: card=%+v err=%v", card, err)
	}
	engMu.Lock()
	nEng := len(*engines)
	engMu.Unlock()
	if nEng != 1 {
		t.Fatalf("expected single engine for owner slot only, got %d", nEng)
	}
}

func TestStage2CanceledOverviewRecoversOnlineCard(t *testing.T) {
	entered := make(chan struct{})
	fakeESIM := &rmFakeESIM{overview: func(ctx context.Context, _ pcsc.Selector, _ string) (esim.Overview, error) {
		close(entered)
		<-ctx.Done()
		return esim.Overview{}, ctx.Err()
	}}
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{ESIM: fakeESIM})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA}, "")
		done <- err
	}()
	<-entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from canceled overview, got %v", err)
	}
	snap, _ := rm.Snapshot(rid)
	if !snap.Registered || snap.ICCID != rmCardA || !snap.AutoStart {
		t.Fatalf("expected online card recovered after canceled overview, got %+v", snap)
	}
}

func TestStage2ClearedNeedsReviewAllowsManualStart(t *testing.T) {
	v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
	b.set([]pcsc.RawReader{{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}},
		map[string]*rmSimCard{"AK 00 00": {iccidHex: rmCardA, mcc: "310", mnc: "280"}})
	if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	yes, no := true, false
	c, _ := v2.GetSimCard(rmCardA)
	c, err := rm.UpdateCardPolicy(context.Background(), rmCardA, c.PolicyVersion, store.SimCardPolicyPatch{NeedsReview: &yes, AutoStart: &no})
	if err != nil {
		t.Fatal(err)
	}
	c, err = rm.UpdateCardPolicy(context.Background(), rmCardA, c.PolicyVersion, store.SimCardPolicyPatch{NeedsReview: &no})
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := rm.Snapshot(rid)
	if snap.State != StateStandby {
		t.Fatalf("expected standby after clearing needs_review, got %+v", snap)
	}
	if err := rm.ManualStart(context.Background(), rid, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedSlotVersion: snap.SlotVersion, ExpectedPolicyVersion: &c.PolicyVersion}); err != nil {
		t.Fatalf("expected ManualStart allowed after clearing needs_review, got %v", err)
	}
	if after, _ := rm.Snapshot(rid); !after.Registered {
		t.Fatalf("expected card registered after ManualStart, got %+v", after)
	}
}

type stage2cPendingTeardownEngine struct {
	*rmFakeEngine
	exit <-chan struct{}
}

func (e *stage2cPendingTeardownEngine) TeardownDone() <-chan struct{} { return e.exit }

func stage2cWait(t *testing.T, fn func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fn()
}

func TestStage2CMoveSameCardWaitsForTeardownDone(t *testing.T) {
	for _, same := range []bool{false, true} {
		name := "other_card"
		if same {
			name = "same_card"
		}
		t.Run(name, func(t *testing.T) {
			exit := make(chan struct{})
			released := false
			defer func() {
				if !released {
					close(exit)
				}
			}()
			var starts, stops atomic.Int32
			v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{EngineFactory: func(host mobilecore.Host) VoWiFiEngine {
				e := &rmFakeEngine{host: host}
				e.startHook = func(string) error { starts.Add(1); return nil }
				e.stopHook = func() error {
					if stops.Add(1) == 1 {
						return errors.New("teardown pending")
					}
					return nil
				}
				return &stage2cPendingTeardownEngine{rmFakeEngine: e, exit: exit}
			}})
			ctx := context.Background()
			_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
			_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardB, MCC: "310", AutoStart: true, ProxyMode: "direct"})
			r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
			b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789", mnc: "280"}})
			if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			firstID := readerIDByKey(t, rm, "usb:1-9#0")
			r1Empty := r1
			r1Empty.CardPresent = false
			r1Empty.EventCounter = 2
			b.set([]pcsc.RawReader{r1Empty}, map[string]*rmSimCard{})
			if err := rm.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: r1Empty}); err != nil {
				t.Fatal(err)
			}
			if old, _ := rm.Snapshot(firstID); old.State != StateTeardownPending {
				t.Fatalf("expected StateTeardownPending on first slot, got %+v", old)
			}
			dest := rmCardB
			if same {
				dest = rmCardA
			}
			r2 := pcsc.RawReader{Name: "AK 01 00", Index: 1, USBPath: "1-12", SerialNo: "S2", CardPresent: true, EventCounter: 1}
			b.set([]pcsc.RawReader{r1Empty, r2}, map[string]*rmSimCard{r2.Name: {iccidHex: dest}})
			if err := rm.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderAdded, Reader: r2}); err != nil {
				t.Fatal(err)
			}
			secondID := readerIDByKey(t, rm, "usb:1-12#0")
			next, _ := rm.Snapshot(secondID)
			beforeStarts := starts.Load()
			close(exit)
			released = true
			if same && (beforeStarts != 1 || next.Registered || next.State != StateDuplicateICCIDConflict) {
				t.Fatalf("expected same card held in conflict until TeardownDone, starts=%d snap=%+v", beforeStarts, next)
			}
			if !same && (beforeStarts != 2 || !next.Registered) {
				t.Fatalf("expected independent card started immediately, starts=%d snap=%+v", beforeStarts, next)
			}
			if !stage2cWait(t, func() bool {
				s, _ := rm.Snapshot(secondID)
				return s.Registered && starts.Load() == 2
			}) {
				t.Fatalf("expected second card recovered exactly once, starts=%d", starts.Load())
			}
		})
	}
}

func TestStage2CESIMCancelPreEntryAndDuringStopRecovers(t *testing.T) {
	for _, mode := range []string{"pre", "during"} {
		t.Run(mode, func(t *testing.T) {
			v2, b, rm, _, engines := newRMTestFixture(t, ReaderManagerOptions{ESIM: &rmFakeESIM{}})
			_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
			r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
			b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789", mnc: "280"}})
			if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
				t.Fatal(err)
			}
			rid := readerIDByKey(t, rm, "usb:1-9#0")
			eng := (*engines)[0]

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var stops atomic.Int32
			release := make(chan struct{})
			stopped := make(chan struct{})
			eng.stopHook = func() error {
				stops.Add(1)
				close(stopped)
				<-release
				return nil
			}
			if mode == "pre" {
				cancel()
				close(release)
			}
			done := make(chan error, 1)
			go func() {
				_, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA}, "")
				done <- err
			}()
			if mode == "during" {
				select {
				case <-stopped:
					cancel()
				case <-time.After(2 * time.Second):
					close(release)
					t.Fatal("stopHook not entered")
				}
				select {
				case err := <-done:
					done <- err
				case <-time.After(150 * time.Millisecond):
					close(release)
					t.Fatal("ESIMOverview did not return promptly on cancel during stop")
				}
				close(release)
			}
			err := <-done
			if err == nil {
				t.Fatalf("mode=%s expected non-nil error", mode)
			}
			if mode == "pre" && stops.Load() != 0 {
				t.Fatalf("expected 0 stops for pre-canceled ctx, got %d", stops.Load())
			}
			slot, _ := rm.getSlot(rid)
			if !stage2cWait(t, func() bool {
				slot.stateMu.Lock()
				defer slot.stateMu.Unlock()
				return slot.hwDone == nil
			}) {
				t.Fatal("hwDone remained busy")
			}
			if !stage2cWait(t, func() bool {
				s, _ := rm.Snapshot(rid)
				return s.Registered && s.ICCID == rmCardA && s.AutoStart
			}) {
				s, _ := rm.Snapshot(rid)
				t.Fatalf("mode=%s expected card recovered online, got %+v", mode, s)
			}
		})
	}
}

func TestStage2CClearNeedsReviewDuringReconfigStopTakesEffect(t *testing.T) {
	v2, b, rm, _, engines := newRMTestFixture(t, ReaderManagerOptions{})
	_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
	r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
	b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789", mnc: "280"}})
	ctx := context.Background()
	if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	eng := (*engines)[0]

	card, err := v2.GetSimCard(rmCardA)
	if err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	reached := make(chan struct{})
	release := make(chan struct{})
	eng.stopHook = func() error {
		close(reached)
		<-release
		return nil
	}
	firstDone := make(chan error, 1)
	go func() {
		_, err := rm.UpdateCardPolicy(ctx, rmCardA, card.PolicyVersion, store.SimCardPolicyPatch{NeedsReview: &yes, AutoStart: &no})
		firstDone <- err
	}()
	select {
	case <-reached:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("stopHook not entered")
	}
	cur, err := v2.GetSimCard(rmCardA)
	if err != nil || !cur.NeedsReview {
		close(release)
		t.Fatalf("expected NeedsReview committed first, cur=%+v err=%v", cur, err)
	}
	secondDone := make(chan error, 1)
	go func() {
		_, err := rm.UpdateCardPolicy(ctx, rmCardA, cur.PolicyVersion, store.SimCardPolicyPatch{NeedsReview: &no})
		secondDone <- err
	}()
	if err := <-secondDone; err != nil {
		close(release)
		t.Fatalf("second UpdateCardPolicy failed: %v", err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first UpdateCardPolicy failed: %v", err)
	}
	updated, err := v2.GetSimCard(rmCardA)
	if err != nil || updated.NeedsReview {
		t.Fatalf("expected NeedsReview=false persisted, got %+v err=%v", updated, err)
	}
	snap, _ := rm.Snapshot(rid)
	if snap.State != StateStandby || snap.Lease != LeaseNone {
		t.Fatalf("expected slot reconciled to standby/none, got %+v", snap)
	}
	if err := rm.ManualStart(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedSlotVersion: snap.SlotVersion, ExpectedPolicyVersion: &updated.PolicyVersion}); err != nil {
		t.Fatalf("expected ManualStart allowed after overlapping review clearance, got %v", err)
	}
	if after, _ := rm.Snapshot(rid); !after.Registered {
		t.Fatalf("expected card registered after ManualStart, got %+v", after)
	}
}

func stage2dWriteFakeLPAC(t *testing.T, rm *ReaderManager, dir string) {
	t.Helper()
	t.Setenv("STAGE2D_DIR", dir)
	bin := filepath.Join(dir, "lpac")
	script := `#!/bin/sh
cd "$STAGE2D_DIR" || exit 1
dev=A
if [ -e swapped ]; then dev=B; fi
echo "$dev $*" >> trace.log
case "$1 $2" in
  "version ") data='"2.3.0"' ;;
  "driver apdu") data='[{"name":"AK 00 00","env":"0"}]' ;;
  "chip info")
    if [ "$dev" = A ]; then data='{"eidValue":"89049032000000000000000000000001"}'; else data='{"eidValue":"89049032000000000000000000000002"}'; fi ;;
  "profile list")
    if [ -e profiles.json ]; then data=$(cat profiles.json)
    elif [ "$dev" = A ]; then data='[{"iccid":"89012804332291776571","profileState":"enabled"},{"iccid":"89012804332291776581","isdpAid":"A0000005591010FFFFFFFF8900001000","profileState":"disabled"}]'
    else data='[{"iccid":"89012804332291776572","profileState":"enabled"},{"iccid":"89012804332291776582","isdpAid":"A0000005591010FFFFFFFF8900001000","profileState":"disabled"}]'; fi ;;
  *) data='[]' ;;
esac
printf '{"type":"lpa","payload":{"code":0,"data":%s}}\n' "$data"
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	rm.esim = esim.NewManager(rm.pcsc, nil, nil, bin, nil)
}

type stage2dWaitEngine struct {
	*rmFakeEngine
	done <-chan struct{}
}

func (e *stage2dWaitEngine) TeardownDone() <-chan struct{} { return e.done }

func stage2dWait(t *testing.T, fn func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(900 * time.Millisecond)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fn()
}

func TestStage2DPreLockSwapUsesCachedEIDAndRejectsUnverifiedWrite(t *testing.T) {
	const (
		eidA = "89049032000000000000000000000001"
		aid  = "A0000005591010FFFFFFFF8900001000"
	)
	t.Run("cached_eid_blocks_swapped_delete", func(t *testing.T) {
		_, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
		dir := t.TempDir()
		stage2dWriteFakeLPAC(t, rm, dir)
		r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
		b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
		ctx := context.Background()
		if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
			t.Fatal(err)
		}
		rid := readerIDByKey(t, rm, "usb:1-9#0")
		if _, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedEID: eidA}, ""); err != nil {
			t.Fatal(err)
		}
		snap, _ := rm.Snapshot(rid)
		r1.EventCounter = 3
		b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardB, imsi: "310280123456789"}})
		if err := os.WriteFile(filepath.Join(dir, "swapped"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := rm.ESIMDeleteProfile(ctx, rid, ReaderTargetGuard{
			ExpectedSlotVersion: snap.SlotVersion,
			ExpectedICCID:       rmCardA,
			ExpectedProfileID:   aid,
			UseIfMatch:          true,
		}, "", aid, "", false)
		trace, _ := os.ReadFile(filepath.Join(dir, "trace.log"))
		if !errors.Is(err, esim.ErrEIDMismatch) || res.OK || strings.Contains(string(trace), "profile delete") {
			t.Fatalf("expected ErrEIDMismatch with zero deletes, res=%+v err=%v trace=%s", res, err, string(trace))
		}
	})
	t.Run("missing_eid_refuses_write_without_stop", func(t *testing.T) {
		v2, b, rm, _, engines := newRMTestFixture(t, ReaderManagerOptions{})
		dir := t.TempDir()
		stage2dWriteFakeLPAC(t, rm, dir)
		_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "direct"})
		r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
		b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789", mnc: "280"}})
		ctx := context.Background()
		if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
			t.Fatal(err)
		}
		rid := readerIDByKey(t, rm, "usb:1-9#0")
		var stops atomic.Int32
		(*engines)[0].stopHook = func() error { stops.Add(1); return nil }
		res, err := rm.ESIMDeleteProfile(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedProfileID: aid}, "", aid, "", false)
		snap, _ := rm.Snapshot(rid)
		if !errors.Is(err, ErrTargetConflict) || res.OK || stops.Load() != 0 || !snap.Registered {
			t.Fatalf("expected write refused without stopping online card, res=%+v err=%v stops=%d snap=%+v", res, err, stops.Load(), snap)
		}
	})
}

func TestStage2DPendingRescanRecoversOnceAndRespectsOverrides(t *testing.T) {
	newFixture := func(t *testing.T, exit <-chan struct{}) (*store.V2Store, *rmBackend, *ReaderManager, string, *atomic.Int32, *atomic.Int32) {
		t.Helper()
		var starts, stops atomic.Int32
		v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			e := &rmFakeEngine{host: h}
			e.startHook = func(string) error { starts.Add(1); return nil }
			e.stopHook = func() error {
				if stops.Add(1) == 1 {
					return errors.New("VoWiFi teardown is still pending")
				}
				return nil
			}
			return &stage2dWaitEngine{rmFakeEngine: e, done: exit}
		}})
		_, err := v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, MCC: "310", ProxyMode: "direct"})
		if err != nil {
			t.Fatal(err)
		}
		r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
		b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
		if err := rm.SyncSnapshot(context.Background(), b.readers); err != nil {
			t.Fatal(err)
		}
		rid := readerIDByKey(t, rm, "usb:1-9#0")
		return v2, b, rm, rid, &starts, &stops
	}

	t.Run("pending_rescan_recovers_once", func(t *testing.T) {
		exit := make(chan struct{})
		_, _, rm, rid, starts, stops := newFixture(t, exit)
		if err := rm.Rescan(context.Background(), rid); !errors.Is(err, ErrTeardownPending) || starts.Load() != 1 {
			close(exit)
			t.Fatalf("expected ErrTeardownPending with 1 start, got err=%v starts=%d", err, starts.Load())
		}
		close(exit)
		if !stage2dWait(t, func() bool {
			s, _ := rm.Snapshot(rid)
			return s.Registered && s.ICCID == rmCardA && starts.Load() == 2
		}) {
			s, _ := rm.Snapshot(rid)
			t.Fatalf("expected card recovered once after TeardownDone, starts=%d stops=%d snap=%+v", starts.Load(), stops.Load(), s)
		}
	})

	t.Run("pending_rescan_superseded_by_card_removal", func(t *testing.T) {
		exit := make(chan struct{})
		_, b, rm, rid, starts, _ := newFixture(t, exit)
		if err := rm.Rescan(context.Background(), rid); !errors.Is(err, ErrTeardownPending) {
			close(exit)
			t.Fatalf("expected ErrTeardownPending, got %v", err)
		}
		empty := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: false, EventCounter: 2}
		b.set([]pcsc.RawReader{empty}, map[string]*rmSimCard{})
		if err := rm.HandleWatchEvent(context.Background(), pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: empty}); err != nil {
			close(exit)
			t.Fatal(err)
		}
		close(exit)
		if !stage2dWait(t, func() bool {
			slot, _ := rm.getSlot(rid)
			slot.stateMu.Lock()
			defer slot.stateMu.Unlock()
			return slot.hwDone == nil
		}) {
			t.Fatal("hwDone remained busy")
		}
		s, _ := rm.Snapshot(rid)
		if starts.Load() != 1 || s.Registered || s.State != StateEmpty {
			t.Fatalf("removed slot must not restart after deferred teardown, starts=%d snap=%+v", starts.Load(), s)
		}
	})

	t.Run("pending_rescan_respects_policy_autostart_false", func(t *testing.T) {
		exit := make(chan struct{})
		v2, _, rm, rid, starts, _ := newFixture(t, exit)
		if err := rm.Rescan(context.Background(), rid); !errors.Is(err, ErrTeardownPending) {
			close(exit)
			t.Fatalf("expected ErrTeardownPending, got %v", err)
		}
		card, err := v2.GetSimCard(rmCardA)
		if err != nil {
			close(exit)
			t.Fatal(err)
		}
		no := false
		if _, err := rm.UpdateCardPolicy(context.Background(), rmCardA, card.PolicyVersion, store.SimCardPolicyPatch{AutoStart: &no}); err != nil {
			close(exit)
			t.Fatal(err)
		}
		close(exit)
		if !stage2dWait(t, func() bool {
			s, _ := rm.Snapshot(rid)
			return s.ICCID == rmCardA && s.State == StateStandby && s.Lease == LeaseNone
		}) {
			s, _ := rm.Snapshot(rid)
			t.Fatalf("expected slot re-probed to standby honoring auto_start=false, starts=%d snap=%+v", starts.Load(), s)
		}
		if starts.Load() != 1 {
			t.Fatalf("expected no restart with auto_start=false, got starts=%d", starts.Load())
		}
	})
}

func TestStage2DProfileListValidationAndCommitRollback(t *testing.T) {
	const eidA = "89049032000000000000000000000001"
	t.Run("malformed_and_unknown_preserve_cache", func(t *testing.T) {
		v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
		dir := t.TempDir()
		stage2dWriteFakeLPAC(t, rm, dir)
		r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
		b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
		ctx := context.Background()
		if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
			t.Fatal(err)
		}
		rid := readerIDByKey(t, rm, "usb:1-9#0")
		if _, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedEID: eidA}, ""); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			json string
		}{
			{"unknown", `[{"iccid":"89012804332291776571","profileState":"unrecognized"}]`},
			{"missing", `[{"profileState":"enabled"}]`},
			{"duplicate", `[{"iccid":"89012804332291776571","profileState":"enabled"},{"iccid":"89012804332291776571","profileState":"disabled"}]`},
		} {
			if err := os.WriteFile(filepath.Join(dir, "profiles.json"), []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			ov, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedEID: eidA}, "")
			after, lErr := v2.ListESIMProfiles(eidA)
			if lErr != nil || len(after) != 2 || after[0].State != "enabled" {
				t.Fatalf("%s overwrote cache: after=%+v lErr=%v ov=%+v err=%v", tc.name, after, lErr, ov, err)
			}
			if tc.name == "unknown" && !ov.HasUnknownProfileState {
				t.Fatalf("expected HasUnknownProfileState=true, got %+v", ov)
			}
			if tc.name != "unknown" && err == nil {
				t.Fatalf("%s expected error on invalid profile list, got nil", tc.name)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "profiles.json"), []byte(`[]`), 0o600); err != nil {
			t.Fatal(err)
		}
		if ov, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedEID: eidA}, ""); err != nil || !ov.ProfileListOK {
			t.Fatalf("expected valid [] to succeed, ov=%+v err=%v", ov, err)
		}
		if after, err := v2.ListESIMProfiles(eidA); err != nil || len(after) != 0 {
			t.Fatalf("expected cache cleared after valid [], after=%+v err=%v", after, err)
		}
	})

	t.Run("commit_rollback_surfaces_error_and_recovers", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "rollback.db")
		v2, err := store.OpenV2(path)
		if err != nil {
			t.Fatal(err)
		}
		defer v2.Close()
		b := &rmBackend{}
		r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
		b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
		rm := NewReaderManager(v2, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h}
			},
		})
		defer rm.Close()
		stage2dWriteFakeLPAC(t, rm, t.TempDir())
		_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, MCC: "310", ProxyMode: "direct"})
		ctx := context.Background()
		if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
			t.Fatal(err)
		}
		rid := readerIDByKey(t, rm, "usb:1-9#0")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`CREATE TRIGGER stage2d_abort BEFORE INSERT ON esim_profiles BEGIN SELECT RAISE(ABORT, 'forced rollback'); END`); err != nil {
			t.Fatal(err)
		}
		if _, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedEID: eidA}, ""); err == nil {
			t.Fatal("expected error when SaveEUICCOverview rolls back")
		}
		var chips, profs int
		_ = db.QueryRow(`SELECT count(*) FROM euiccs`).Scan(&chips)
		_ = db.QueryRow(`SELECT count(*) FROM esim_profiles`).Scan(&profs)
		card, _ := v2.GetSimCard(rmCardA)
		if chips != 0 || profs != 0 || card.EID != "" {
			t.Fatalf("expected rolled-back overview, chips=%d profs=%d card.EID=%q", chips, profs, card.EID)
		}
		if !stage2dWait(t, func() bool {
			s, _ := rm.Snapshot(rid)
			return s.Registered && s.ICCID == rmCardA
		}) {
			s, _ := rm.Snapshot(rid)
			t.Fatalf("expected online card recovered after commit rollback, snap=%+v", s)
		}
	})
}

func TestStage2EPendingPolicyAndProxyReconnectRecoverOnce(t *testing.T) {
	for _, tc := range []struct {
		name     string
		trigger  string
		override string
	}{
		{"policy_recovers_once", "policy", ""},
		{"proxy_recovers_once", "proxy", ""},
		{"policy_card_removed_suppressed", "policy", "remove"},
		{"proxy_autostart_false_suppressed", "proxy", "autostart_false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var starts, stops atomic.Int32
			exit := make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(exit) }) }
			defer release()
			px := &rmFakeProxy{}
			v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				Proxies: px,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					e := &rmFakeEngine{host: h}
					e.startHook = func(string) error { starts.Add(1); return nil }
					e.stopHook = func() error {
						if stops.Add(1) == 1 {
							return errors.New("teardown pending")
						}
						return nil
					}
					return &stage2dWaitEngine{rmFakeEngine: e, done: exit}
				},
			})
			ctx := context.Background()
			card, err := v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct", AutoStart: true})
			if err != nil {
				t.Fatal(err)
			}
			r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
			b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
			if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			rid := readerIDByKey(t, rm, "usb:1-9#0")

			if tc.trigger == "policy" {
				ua := "NextClient/1"
				card, err = rm.UpdateCardPolicy(ctx, rmCardA, card.PolicyVersion, store.SimCardPolicyPatch{UserAgent: &ua})
				if err != nil {
					t.Fatal(err)
				}
			} else {
				px.mu.Lock()
				px.resolve = func(store.SimCard) (string, string, string, string, error) {
					return "127.0.0.1:10999", "test", "proxy", "", nil
				}
				px.mu.Unlock()
				if len(rm.OnProxyConfigChanged(ctx)) != 1 {
					t.Fatal("expected one slot touched by proxy change")
				}
			}
			if s, _ := rm.Snapshot(rid); s.State != StateTeardownPending || starts.Load() != 1 || stops.Load() != 1 {
				t.Fatalf("expected teardown_pending with 1 start/stop, snap=%+v starts=%d stops=%d", s, starts.Load(), stops.Load())
			}

			switch tc.override {
			case "remove":
				empty := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: false, EventCounter: 2}
				b.set([]pcsc.RawReader{empty}, map[string]*rmSimCard{})
				if err := rm.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: empty}); err != nil {
					t.Fatal(err)
				}
			case "autostart_false":
				no := false
				if _, err := rm.UpdateCardPolicy(ctx, rmCardA, card.PolicyVersion, store.SimCardPolicyPatch{AutoStart: &no}); err != nil {
					t.Fatal(err)
				}
			}
			release()
			if tc.override == "remove" {
				if !stage2dWait(t, func() bool {
					slot, _ := rm.getSlot(rid)
					slot.stateMu.Lock()
					defer slot.stateMu.Unlock()
					return slot.hwDone == nil
				}) {
					t.Fatal("hwDone remained busy")
				}
				if s, _ := rm.Snapshot(rid); starts.Load() != 1 || s.Registered || s.State != StateEmpty {
					t.Fatalf("removed card restarted after pending teardown: starts=%d snap=%+v", starts.Load(), s)
				}
				return
			}
			if tc.override == "autostart_false" {
				if !stage2dWait(t, func() bool {
					s, _ := rm.Snapshot(rid)
					return s.ICCID == rmCardA && s.State == StateStandby && s.Lease == LeaseNone
				}) {
					s, _ := rm.Snapshot(rid)
					t.Fatalf("expected standby honoring auto_start=false, starts=%d snap=%+v", starts.Load(), s)
				}
				if starts.Load() != 1 {
					t.Fatalf("expected no restart with auto_start=false, starts=%d", starts.Load())
				}
				return
			}
			if !stage2dWait(t, func() bool {
				s, _ := rm.Snapshot(rid)
				return s.Registered && s.ICCID == rmCardA && starts.Load() == 2 && stops.Load() == 1
			}) {
				s, _ := rm.Snapshot(rid)
				t.Fatalf("expected reconnect recovered once, starts=%d stops=%d snap=%+v", starts.Load(), stops.Load(), s)
			}
		})
	}
}

func TestStage2ELateOverviewDoesNotOverwriteCacheOrRestartNewCard(t *testing.T) {
	for _, mode := range []string{"overlap", "swap"} {
		t.Run(mode, func(t *testing.T) {
			reached, resume := make(chan struct{}), make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(resume) }) }
			defer release()
			var paused atomic.Bool
			nowFn := func() time.Time {
				if !paused.Load() {
					var pcs [12]uintptr
					n := runtime.Callers(2, pcs[:])
					frames := runtime.CallersFrames(pcs[:n])
					for {
						frame, more := frames.Next()
						if strings.HasSuffix(frame.Function, ".persistEUICCOverview") && paused.CompareAndSwap(false, true) {
							close(reached)
							select {
							case <-resume:
							case <-time.After(5 * time.Second):
							}
							break
						}
						if !more {
							break
						}
					}
				}
				return time.Now().UTC()
			}
			const eid = "89049032000000000000000000000001"
			var reads, starts, stops atomic.Int32
			fakeESIM := &rmFakeESIM{overview: func(context.Context, pcsc.Selector, string) (esim.Overview, error) {
				nick := "old"
				if reads.Add(1) > 1 {
					nick = "new"
				}
				return esim.Overview{
					Chip:                esim.ChipInfo{EID: eid},
					ProfileListOK:       true,
					EnabledProfileCount: 1,
					Profiles:            []esim.Profile{{ICCID: rmCardA, Nickname: nick, State: "enabled"}},
				}, nil
			}}
			v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				ESIM: fakeESIM,
				Now:  nowFn,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					e := &rmFakeEngine{host: h}
					e.startHook = func(string) error { starts.Add(1); return nil }
					e.stopHook = func() error { stops.Add(1); return nil }
					return e
				},
			})
			ctx := context.Background()
			_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardB, MCC: "310", ProxyMode: "direct", AutoStart: true})
			r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
			b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
			if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			rid := readerIDByKey(t, rm, "usb:1-9#0")
			done := make(chan error, 1)
			go func() {
				_, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedEID: eid}, "")
				done <- err
			}()
			select {
			case <-reached:
			case <-time.After(3 * time.Second):
				t.Fatal("persistEUICCOverview checkpoint not reached")
			}
			if mode == "overlap" {
				if _, err := rm.ESIMOverview(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedEID: eid}, ""); err != nil {
					t.Fatalf("second overview failed: %v", err)
				}
				release()
				_ = <-done
				profs, err := v2.ListESIMProfiles(eid)
				if err != nil || len(profs) != 1 || profs[0].Nickname != "new" {
					t.Fatalf("stale overview overwrote newer cache: profs=%+v err=%v", profs, err)
				}
				return
			}
			r2 := r1
			r2.EventCounter = 3
			b.set([]pcsc.RawReader{r2}, map[string]*rmSimCard{r2.Name: {iccidHex: rmCardB, imsi: "310280123456789"}})
			if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			release()
			_ = <-done
			sn, _ := rm.Snapshot(rid)
			if sn.ICCID != rmCardB || !sn.Registered || starts.Load() != 1 || stops.Load() != 0 {
				t.Fatalf("delayed A recovery disrupted new card B: snap=%+v starts=%d stops=%d", sn, starts.Load(), stops.Load())
			}
		})
	}
}

type stage2fProxy struct {
	fn func(store.SimCard) (string, string, string, string, error)
}

func (p *stage2fProxy) ResolveForCard(card store.SimCard) (string, string, string, string, error) {
	return p.fn(card)
}

func TestStage2FSerialChangeAndEmptyUpgradeInvalidateOldCard(t *testing.T) {
	t.Run("serial_snapshot", func(t *testing.T) {
		r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 0x01}}
		r2 := r1
		r2.SerialNo = "S2"
		evs := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r1}, []pcsc.RawReader{r2})
		if len(evs) != 1 || evs[0].Type != pcsc.WatchCardSwapped {
			t.Fatalf("expected WatchCardSwapped on serial change, got %+v", evs)
		}
		sameCase := r1
		sameCase.SerialNo = "s1"
		if evs := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r1}, []pcsc.RawReader{sameCase}); len(evs) != 0 {
			t.Fatalf("expected no event on case-only serial match, got %+v", evs)
		}
	})

	t.Run("serial_watch", func(t *testing.T) {
		var starts, stops atomic.Int32
		v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				e := &rmFakeEngine{host: h}
				e.startHook = func(string) error { starts.Add(1); return nil }
				e.stopHook = func() error { stops.Add(1); return nil }
				return e
			},
		})
		ctx := context.Background()
		_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct", AutoStart: true})
		r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 0x01}}
		b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
		if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
			t.Fatal(err)
		}
		rid := readerIDByKey(t, rm, "usb:1-9#0")
		if s, _ := rm.Snapshot(rid); s.ICCID != rmCardA || !s.Registered {
			t.Fatalf("expected card A online, got %+v", s)
		}
		r2 := r1
		r2.SerialNo = "S2"
		b.set([]pcsc.RawReader{r2}, map[string]*rmSimCard{r2.Name: {iccidHex: rmCardB, imsi: "310280987654321"}})
		if err := rm.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderAdded, Reader: r2}); err != nil {
			t.Fatal(err)
		}
		if s, _ := rm.Snapshot(rid); s.ICCID != rmCardB || s.State != StateStandby || s.Registered || stops.Load() != 1 || starts.Load() != 1 {
			t.Fatalf("expected card A stopped and card B in standby after serial swap, snap=%+v starts=%d stops=%d", s, starts.Load(), stops.Load())
		}
	})

	t.Run("empty_upgrade", func(t *testing.T) {
		var smsCalls, stops atomic.Int32
		v2, b, rm, _, _ := newRMTestFixture(t, ReaderManagerOptions{
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				e := &rmFakeEngine{host: h}
				e.stopHook = func() error { stops.Add(1); return nil }
				e.cmdHook = func(cmd string) (string, error) {
					if strings.Contains(cmd, `"sms"`) {
						smsCalls.Add(1)
					}
					return "{}", nil
				}
				return e
			},
		})
		ctx := context.Background()
		_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct", AutoStart: true})
		r1 := pcsc.RawReader{Name: "AK 00 00", SerialNo: "S1", CardPresent: true, EventCounter: 1}
		b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
		if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
			t.Fatal(err)
		}
		rid := readerIDByKey(t, rm, "serial:S1#0")
		snBefore, _ := rm.Snapshot(rid)
		if !snBefore.Registered || snBefore.ICCID != rmCardA {
			t.Fatalf("expected card A ready before upgrade, got %+v", snBefore)
		}
		promoted := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: false, EventCounter: 2}
		b.set([]pcsc.RawReader{promoted}, map[string]*rmSimCard{})
		if err := rm.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderAdded, Reader: promoted}); err != nil {
			t.Fatal(err)
		}
		snAfter, _ := rm.Snapshot(rid)
		if snAfter.State != StateEmpty || snAfter.Registered || stops.Load() != 1 {
			t.Fatalf("expected empty slot and stopped runtime after empty upgrade, snap=%+v stops=%d", snAfter, stops.Load())
		}
		if _, err := rm.SendSMS(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA}, "+18005550100", "hi"); !errors.Is(err, ErrNoActiveCard) && !errors.Is(err, ErrTargetConflict) {
			t.Fatalf("expected SendSMS rejected after empty upgrade, got %v", err)
		}
		if smsCalls.Load() != 0 {
			t.Fatalf("expected 0 SMS sent after empty upgrade, got %d", smsCalls.Load())
		}
	})
}

func TestStage2FMetadataEditDuringRestartKeepsOnline(t *testing.T) {
	cases := []struct {
		name      string
		wantReady bool
		wantStops int32
	}{
		{name: "name_before_start", wantReady: true, wantStops: 0},
		{name: "fallback_during_start", wantReady: true, wantStops: 0},
		{name: "proxy_change_stops", wantReady: false, wantStops: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var starts, stops atomic.Int32
			var hookOnce sync.Once
			var v2 *store.V2Store
			var rm *ReaderManager
			var cardVer int64
			inStart, releaseStart := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseStart) }) }
			defer release()

			px := &stage2fProxy{fn: func(c store.SimCard) (string, string, string, string, error) {
				if tc.name == "name_before_start" && c.MCC != "" {
					// Run after probe has populated MCC and before pre-Start check.
					hookOnce.Do(func() {
						name := "Renamed Card"
						if _, err := rm.UpdateCardPolicy(context.Background(), rmCardA, c.PolicyVersion, store.SimCardPolicyPatch{Name: &name}); err != nil {
							t.Errorf("UpdateCardPolicy(name) failed: %v", err)
						}
					})
				}
				return "", "direct", "direct", "", nil
			}}
			var b *rmBackend
			v2, b, rm, _, _ = newRMTestFixture(t, ReaderManagerOptions{
				Proxies: px,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					e := &rmFakeEngine{host: h}
					e.startHook = func(string) error {
						starts.Add(1)
						if tc.name == "fallback_during_start" || tc.name == "proxy_change_stops" {
							hookOnce.Do(func() { close(inStart) })
							<-releaseStart
						}
						return nil
					}
					e.stopHook = func() error { stops.Add(1); return nil }
					return e
				},
			})
			ctx := context.Background()
			card, err := v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct", AutoStart: true})
			if err != nil {
				t.Fatal(err)
			}
			cardVer = card.PolicyVersion
			r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
			b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})

			syncDone := make(chan error, 1)
			go func() {
				syncDone <- rm.SyncSnapshot(ctx, b.readers)
			}()
			if tc.name == "fallback_during_start" || tc.name == "proxy_change_stops" {
				select {
				case <-inStart:
				case <-time.After(3 * time.Second):
					t.Fatal("Engine.Start not reached")
				}
				cur, err := v2.GetSimCard(rmCardA)
				if err != nil {
					t.Fatal(err)
				}
				cardVer = cur.PolicyVersion
				var patch store.SimCardPolicyPatch
				if tc.name == "fallback_during_start" {
					no := false
					patch.FallbackToReaderExt = &no
					if _, err := rm.UpdateCardPolicy(ctx, rmCardA, cardVer, patch); err != nil {
						t.Fatalf("UpdateCardPolicy failed: %v", err)
					}
				} else {
					auto := "auto"
					patch.ProxyMode = &auto
					if _, err := v2.UpdateSimCardPolicy(rmCardA, cardVer, patch); err != nil {
						t.Fatalf("UpdateSimCardPolicy failed: %v", err)
					}
				}
				release()
			}
			_ = <-syncDone
			rid := readerIDByKey(t, rm, "usb:1-9#0")
			sn, _ := rm.Snapshot(rid)
			if tc.wantReady {
				if !sn.Registered || sn.State != StateReady || starts.Load() != 1 || stops.Load() != tc.wantStops {
					t.Fatalf("expected card kept online, snap=%+v starts=%d stops=%d", sn, starts.Load(), stops.Load())
				}
			} else {
				if sn.Registered || sn.State != StateStandby || starts.Load() != 1 || stops.Load() != tc.wantStops {
					t.Fatalf("expected proxy change to stop card, snap=%+v starts=%d stops=%d", sn, starts.Load(), stops.Load())
				}
			}
		})
	}
}

func TestStage2FSendSMSHistoryFailurePreservesSendResult(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sendErr    error
		wantStatus string
	}{
		{name: "sent_history_error", sendErr: nil, wantStatus: "sent"},
		{name: "failed_history_error", sendErr: errors.New("ims 500"), wantStatus: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sms.db")
			v2, err := store.OpenV2(path)
			if err != nil {
				t.Fatal(err)
			}
			defer v2.Close()
			b := &rmBackend{}
			rm := NewReaderManager(v2, pcsc.NewWithBackend(b), ReaderManagerOptions{
				Proxies: &rmFakeProxy{},
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					e := &rmFakeEngine{host: h}
					e.cmdHook = func(cmd string) (string, error) {
						if strings.Contains(cmd, `"sms"`) && tc.sendErr != nil {
							return "", tc.sendErr
						}
						return "{}", nil
					}
					return e
				},
			})
			defer rm.Close()
			ctx := context.Background()
			_, _ = v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct", AutoStart: true})
			r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
			b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
			if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			rid := readerIDByKey(t, rm, "usb:1-9#0")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(`CREATE TRIGGER stage2f_block_msg BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
				t.Fatal(err)
			}
			evCh, unsub := rm.Subscribe()
			defer unsub()

			msg, sendErr := rm.SendSMS(ctx, rid, ReaderTargetGuard{ExpectedICCID: rmCardA}, "+18005550100", "hello")
			if !errors.Is(sendErr, ErrSMSHistory) {
				t.Fatalf("expected ErrSMSHistory, got %v", sendErr)
			}
			if tc.sendErr != nil && !errors.Is(sendErr, tc.sendErr) {
				t.Fatalf("expected wrapped send error %v, got %v", tc.sendErr, sendErr)
			}
			if msg.Status != tc.wantStatus || msg.CardICCID != rmCardA || msg.Body != "hello" {
				t.Fatalf("unexpected returned msg: %+v", msg)
			}
			for {
				select {
				case ev := <-evCh:
					if ev.Type == "sms" {
						t.Fatalf("must not publish sms event when history save fails: %+v", ev)
					}
				default:
					return
				}
			}
		})
	}
}

func stage2gReader() pcsc.RawReader {
	return pcsc.RawReader{Name: "Reader 00 00", USBPath: "1-9", SerialNo: "SN-A", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 0x00}}
}

func stage2gSetCard(b *rmBackend, r pcsc.RawReader, card string) {
	b.set([]pcsc.RawReader{r}, map[string]*rmSimCard{r.Name: {iccidHex: card}})
}

func stage2gUpsertCard(t *testing.T, v *store.V2Store, id string) store.SimCard {
	t.Helper()
	c, err := v.UpsertSimCard(store.SimCard{ICCID: id, MCC: "310", ProxyMode: "direct", AutoStart: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStage2GOccupancyGapInvalidatesOldCardOnConflictingEvidence(t *testing.T) {
	cases := []struct {
		name  string
		watch bool
		atr   bool
		same  bool
	}{
		{name: "serial_gap_watch", watch: true, atr: false, same: false},
		{name: "serial_gap_snapshot", watch: false, atr: false, same: false},
		{name: "atr_gap_watch", watch: true, atr: true, same: false},
		{name: "atr_gap_snapshot", watch: false, atr: true, same: false},
		{name: "serial_gap_same_no_restart", watch: true, atr: false, same: true},
		{name: "atr_gap_same_no_restart", watch: false, atr: true, same: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var calls, stops atomic.Int32
			v, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host:     h,
						cmdHook:  func(string) (string, error) { calls.Add(1); return "{}", nil },
						stopHook: func() error { stops.Add(1); return nil },
					}
				},
			})
			stage2gUpsertCard(t, v, rmCardA)
			var prev []pcsc.RawReader
			apply := func(r pcsc.RawReader, id string) {
				stage2gSetCard(b, r, id)
				next := []pcsc.RawReader{r}
				if !tc.watch {
					if err := m.SyncSnapshot(ctx, next); err != nil {
						t.Fatal(err)
					}
				} else {
					for _, ev := range pcsc.DiffReaderSnapshots(prev, next) {
						if err := m.HandleWatchEvent(ctx, ev); err != nil {
							t.Fatal(err)
						}
					}
				}
				prev = next
			}
			first := stage2gReader()
			if tc.atr {
				first.EventCounterUnsupported = true
			}
			apply(first, rmCardA)
			old := m.Snapshots()[0]
			if !old.Registered || old.ICCID != rmCardA {
				t.Fatalf("expected initial card A ready, got %+v", old)
			}
			mid, last := first, first
			if tc.atr {
				mid.ATR = nil
				if !tc.same {
					last.ATR = []byte{0x3b, 0x01, 0x01}
				}
			} else {
				mid.SerialNo = ""
				if !tc.same {
					last.SerialNo = "SN-B"
				}
			}
			apply(mid, rmCardA)
			nextID := rmCardB
			if tc.same {
				nextID = rmCardA
			}
			apply(last, nextID)
			sn, err := m.Snapshot(old.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.same {
				if !sn.Registered || sn.SlotVersion != old.SlotVersion || stops.Load() != 0 {
					t.Fatalf("observation gap restarted unchanged card: snap=%+v stops=%d", sn, stops.Load())
				}
				return
			}
			_, err = m.SendSMS(ctx, old.ReaderID, ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedSlotVersion: old.SlotVersion}, "+15550123", "local stub")
			if sn.ICCID != rmCardB || sn.SlotVersion == old.SlotVersion || calls.Load() != 0 || err == nil || stops.Load() != 1 {
				t.Fatalf("conflicting recovery did not invalidate old card: snap=%+v oldVer=%s calls=%d stops=%d err=%v", sn, old.SlotVersion, calls.Load(), stops.Load(), err)
			}
		})
	}
}

func TestStage2GCardBoundExtensionRejectsSwappedSlotWhileReaderFollows(t *testing.T) {
	cases := []struct {
		name string
		mode string
	}{
		{name: "card_split_rejected", mode: "split"},
		{name: "reader_split_follows", mode: "reader"},
		{name: "card_unchanged_succeeds", mode: "unchanged"},
		{name: "card_fresh_resolve_rejected", mode: "fresh"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var commandsA, commandsB atomic.Int32
			v, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					var id string
					return &rmFakeEngine{
						host: h,
						startHook: func(raw string) error {
							var cfg struct{ ICCID string }
							if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
								return err
							}
							id = cfg.ICCID
							return nil
						},
						cmdHook: func(string) (string, error) {
							if id == rmCardA {
								commandsA.Add(1)
							} else if id == rmCardB {
								commandsB.Add(1)
							}
							return "{}", nil
						},
					}
				},
			})
			stage2gUpsertCard(t, v, rmCardA)
			stage2gUpsertCard(t, v, rmCardB)
			r := stage2gReader()
			stage2gSetCard(b, r, rmCardA)
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			sn := m.Snapshots()[0]
			ext, err := v.CreateSIPExtension(store.SIPExtension{Username: "3307", Password: "fixture", BindType: "card", CardICCID: rmCardA, Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			if tc.mode == "reader" {
				ext, err = v.GetReaderDefaultSIPExtension(sn.ReaderID)
				if err != nil {
					t.Fatal(err)
				}
			}
			slot, err := m.resolveSlotForExtension(ext.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.mode != "unchanged" {
				r.EventCounter += 2
				stage2gSetCard(b, r, rmCardB)
				if err := m.SyncSnapshot(ctx, b.readers); err != nil {
					t.Fatal(err)
				}
				fresh, err := m.Snapshot(sn.ReaderID)
				if err != nil {
					t.Fatal(err)
				}
				if fresh.ICCID != rmCardB || !fresh.Registered {
					t.Fatalf("card B not ready: %+v", fresh)
				}
			}
			if tc.mode == "fresh" {
				_, err = m.DialSession(ctx, ext.ID, "fresh@example.test", "+15550123")
			} else {
				_, err = m.dialOnSlot(slot, ext.ID, "split@example.test", "+15550123", ReaderTargetGuard{})
			}
			switch tc.mode {
			case "reader":
				if err != nil || commandsB.Load() != 1 || commandsA.Load() != 0 {
					t.Fatalf("reader extension should follow B: cmdA=%d cmdB=%d err=%v", commandsA.Load(), commandsB.Load(), err)
				}
			case "unchanged":
				if err != nil || commandsA.Load() != 1 || commandsB.Load() != 0 {
					t.Fatalf("card extension should reach A: cmdA=%d cmdB=%d err=%v", commandsA.Load(), commandsB.Load(), err)
				}
			default:
				if err == nil || commandsA.Load()+commandsB.Load() != 0 {
					t.Fatalf("card-bound extension dialed after swap: cmdA=%d cmdB=%d err=%v", commandsA.Load(), commandsB.Load(), err)
				}
			}
		})
	}
}

func TestStage2GPolicyEditBeforeEngineStartReconcilesWithoutStranding(t *testing.T) {
	cases := []struct {
		name string
		edit string
	}{
		{name: "ua_change_starts_with_new_ua", edit: "ua"},
		{name: "disable_autostart_lands_standby", edit: "off"},
		{name: "metadata_name_starts_once", edit: "name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var probes, starts atomic.Int32
			var ua atomic.Value
			entered, resume := make(chan struct{}), make(chan struct{})
			px := &rmFakeProxy{resolve: func(c store.SimCard) (string, string, string, string, error) {
				if probes.Add(1) == 2 {
					close(entered)
					select {
					case <-resume:
					case <-time.After(5 * time.Second):
						return "", "", "", "timeout", errors.New("timeout")
					}
				}
				return "", "direct", "direct", "", nil
			}}
			v, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				Proxies: px,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host: h,
						startHook: func(raw string) error {
							var cfg map[string]any
							if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
								return err
							}
							ua.Store(cfg["card_user_agent"].(string))
							starts.Add(1)
							return nil
						},
					}
				},
			})
			c := stage2gUpsertCard(t, v, rmCardA)
			stage2gSetCard(b, stage2gReader(), rmCardA)
			done := make(chan error, 1)
			go func() { done <- m.SyncSnapshot(ctx, b.readers) }()
			select {
			case <-entered:
			case <-time.After(4 * time.Second):
				t.Fatal("second proxy resolution not reached")
			}
			sn := m.Snapshots()[0]
			label, newUA, off := "display", "UA-7", false
			patch := store.SimCardPolicyPatch{}
			switch tc.edit {
			case "name":
				patch.Name = &label
			case "ua":
				patch.UserAgent = &newUA
			case "off":
				patch.AutoStart = &off
			}
			_, err := m.UpdateCardPolicy(ctx, rmCardA, c.PolicyVersion, patch)
			close(resume)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			m.OnProxyConfigChanged(ctx)
			end, err := m.Snapshot(sn.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.edit == "off" {
				if end.State != StateStandby || end.Registered || starts.Load() != 0 {
					t.Fatalf("disable policy stranded slot: snap=%+v starts=%d", end, starts.Load())
				}
				return
			}
			if !end.Registered || starts.Load() != 1 || (tc.edit == "ua" && ua.Load() != newUA) {
				t.Fatalf("policy edit stranded before Engine.Start: snap=%+v starts=%d ua=%v", end, starts.Load(), ua.Load())
			}
		})
	}
}

func stage2hReader() pcsc.RawReader {
	return pcsc.RawReader{Name: "Twin 00 00", SerialNo: "SHARED", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 0}}
}

func stage2hUpsertCard(t *testing.T, v *store.V2Store, id string) store.SimCard {
	t.Helper()
	c, err := v.UpsertSimCard(store.SimCard{ICCID: id, MCC: "310", ProxyMode: "direct", AutoStart: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func stage2hAwait(t *testing.T, entered chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("test barrier not reached")
	}
}

func TestStage2HSharedSerialPromotionKeepsOriginalReaderOffline(t *testing.T) {
	cases := []struct {
		name             string
		watch            bool
		reverse          bool
		shared           bool
		differentCounter bool
	}{
		{name: "unique_watch", watch: true, reverse: true, shared: false},
		{name: "unique_sync", watch: false, reverse: true, shared: false},
		{name: "a_first_watch", watch: true, reverse: false, shared: true},
		{name: "b_first_watch", watch: true, reverse: true, shared: true},
		{name: "b_first_sync", watch: false, reverse: true, shared: true},
		{name: "extension_watch", watch: true, reverse: true, shared: true, differentCounter: true},
		{name: "extension_sync", watch: false, reverse: true, shared: true, differentCounter: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var oldCommands atomic.Int32
			v, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host:    h,
						cmdHook: func(string) (string, error) { oldCommands.Add(1); return "{}", nil },
					}
				},
			})
			stage2hUpsertCard(t, v, rmCardA)
			stage2hUpsertCard(t, v, rmCardB)
			a := stage2hReader()
			other := a
			other.Name = "Twin 01 00"
			other.USBPath = "1-12"
			other.Index = 1
			if !tc.shared {
				other.SerialNo = "UNIQUE"
			}
			if tc.differentCounter {
				other.EventCounter = 3
			}
			var prev []pcsc.RawReader
			apply := func(rows []pcsc.RawReader) {
				b.set(rows, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA}, other.Name: {iccidHex: rmCardB}})
				if tc.watch {
					for _, ev := range pcsc.DiffReaderSnapshots(prev, rows) {
						if err := m.HandleWatchEvent(ctx, ev); err != nil {
							t.Fatal(err)
						}
					}
				} else {
					if err := m.SyncSnapshot(ctx, rows); err != nil {
						t.Fatal(err)
					}
				}
				prev = rows
			}
			apply([]pcsc.RawReader{a})
			old := m.Snapshots()[0]
			if old.ICCID != rmCardA || !old.Registered {
				t.Fatalf("missing original A: %+v", old)
			}
			ext, err := v.GetReaderDefaultSIPExtension(old.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			a.USBPath = "1-9"
			if tc.reverse {
				other.Index = 0
				a.Index = 1
				apply([]pcsc.RawReader{other, a})
			} else {
				apply([]pcsc.RawReader{a, other})
			}
			if !tc.watch {
				apply(prev)
			}
			var aOK, bOK bool
			for _, sn := range m.Snapshots() {
				if sn.USBPath == "1-9" {
					aOK = sn.ICCID == rmCardA && sn.Registered
				}
				if sn.USBPath == "1-12" {
					bOK = sn.ICCID == rmCardB && sn.Registered
				}
			}
			oldNow, err := m.Snapshot(old.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			oldExt, err := v.GetSIPExtension(ext.ID)
			if err != nil {
				t.Fatal(err)
			}
			misbound := oldNow.USBPath == "1-12" && oldExt.ReaderID == oldNow.ReaderID
			if misbound {
				_, _ = m.SendSMS(ctx, old.ReaderID, ReaderTargetGuard{ExpectedSlotVersion: old.SlotVersion, ExpectedICCID: rmCardA}, "+15550123", "mock only")
			}
			if !aOK || !bOK || misbound || oldCommands.Load() != 0 {
				t.Fatalf("ambiguous serial promotion failed: aOK=%v bOK=%v oldKey=%s misbound=%v oldCommands=%d", aOK, bOK, oldNow.ReaderKey, misbound, oldCommands.Load())
			}
			if !tc.shared && oldNow.USBPath != "1-9" {
				t.Fatalf("unambiguous promotion lost original reader: %+v", oldNow)
			}
		})
	}
}

type stage2hCounterCard struct {
	*rmSimCard
	submissions atomic.Int32
	status      chan struct{}
	release     chan struct{}
	paused      atomic.Bool
}

func (c *stage2hCounterCard) Transmit(p []byte) ([]byte, error) {
	if len(p) >= 5 && p[1] == 0x20 {
		if len(p) == 5 {
			if c.status != nil && c.paused.CompareAndSwap(false, true) {
				close(c.status)
				select {
				case <-c.release:
				case <-time.After(6 * time.Second):
					return nil, errors.New("timeout")
				}
			}
			return []byte{0x63, 0xc3}, nil
		}
		c.submissions.Add(1)
		return []byte{0x90, 0}, nil
	}
	return c.rmSimCard.Transmit(p)
}

type stage2hBackend struct {
	*rmBackend
	card *stage2hCounterCard
}

func (b *stage2hBackend) Open(context.Context, string) (pcsc.Card, error) { return b.card, nil }

func TestStage2HPINAndFirstProxyPolicyReconciliation(t *testing.T) {
	cases := []struct {
		name string
		mode string
	}{
		{name: "no_proxy_control", mode: "wait"},
		{name: "keep_policy_control", mode: "label"},
		{name: "locked_card_no_pin", mode: "noPIN"},
		{name: "clear_before_probe", mode: "clear"},
		{name: "clear_inside_probe", mode: "clearInside"},
		{name: "disable_before_probe", mode: "off"},
		{name: "waiting_to_direct", mode: "direct"},
		{name: "waiting_to_disabled", mode: "offWaiting"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			v, err := store.OpenV2(filepath.Join(t.TempDir(), "db"))
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			r := stage2hReader()
			r.USBPath = "1-9"
			card := &stage2hCounterCard{rmSimCard: &rmSimCard{iccidHex: rmCardA}}
			b := &stage2hBackend{rmBackend: &rmBackend{readers: []pcsc.RawReader{r}}, card: card}
			waiting := tc.mode == "direct" || tc.mode == "offWaiting" || tc.mode == "wait"
			during := tc.mode == "clearInside"
			initial := "direct"
			if waiting {
				initial = "auto"
			}
			initialPIN := "0000"
			if tc.mode == "noPIN" {
				initialPIN = ""
			}
			entry, err := v.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, MCC: "310", ProxyMode: initial, PIN: initialPIN})
			if err != nil {
				t.Fatal(err)
			}
			entered, resume := make(chan struct{}), make(chan struct{})
			if during {
				card.status = entered
				card.release = resume
			}
			var lookups, starts atomic.Int32
			px := &rmFakeProxy{resolve: func(c store.SimCard) (string, string, string, string, error) {
				if lookups.Add(1) == 1 && !during {
					close(entered)
					select {
					case <-resume:
					case <-time.After(6 * time.Second):
						return "", "", "", "timeout", errors.New("timeout")
					}
				}
				if c.ProxyMode == "auto" {
					return "", "", "auto", "missing mapping", errors.New("no mapping")
				}
				return "", "direct", "direct", "", nil
			}}
			m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
				Proxies:         px,
				TeardownTimeout: time.Second,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{host: h, startHook: func(string) error { starts.Add(1); return nil }}
				},
			})
			defer m.Close()
			done := make(chan error, 1)
			go func() { done <- m.SyncSnapshot(ctx, b.readers) }()
			stage2hAwait(t, entered)
			patch := store.SimCardPolicyPatch{}
			empty, label, direct, off := "", "display", "direct", false
			switch tc.mode {
			case "clear", "clearInside":
				patch.PIN = &empty
			case "off", "offWaiting":
				patch.AutoStart = &off
			case "direct":
				patch.ProxyMode = &direct
			default:
				patch.Name = &label
			}
			updated, editErr := m.UpdateCardPolicy(ctx, rmCardA, entry.PolicyVersion, patch)
			close(resume)
			if editErr != nil {
				t.Fatal(editErr)
			}
			_ = <-done
			if updated.PolicyVersion != entry.PolicyVersion+1 {
				t.Fatalf("edit not committed: %+v", updated)
			}
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			s := m.Snapshots()[0]
			switch tc.mode {
			case "noPIN":
				if card.submissions.Load() != 0 || starts.Load() != 0 || s.Registered || s.State != StateError {
					t.Fatalf("still PIN-locked card started: snap=%+v starts=%d verify=%d", s, starts.Load(), card.submissions.Load())
				}
			case "clear", "clearInside":
				if card.submissions.Load() != 0 || starts.Load() != 0 || s.State != StateError {
					t.Fatalf("removed PIN was submitted: snap=%+v starts=%d verify=%d", s, starts.Load(), card.submissions.Load())
				}
			case "off", "offWaiting":
				if card.submissions.Load() != 0 || s.State != StateStandby || starts.Load() != 0 {
					t.Fatalf("disabled card not reconciled to standby: snap=%+v starts=%d verify=%d", s, starts.Load(), card.submissions.Load())
				}
			case "direct", "label":
				if starts.Load() != 1 || card.submissions.Load() != 1 || !s.Registered {
					t.Fatalf("latest policy not active: snap=%+v starts=%d verify=%d", s, starts.Load(), card.submissions.Load())
				}
			case "wait":
				if starts.Load() != 0 || card.submissions.Load() != 0 || s.State != StateWaitingProxy {
					t.Fatalf("unmapped card not blocked: snap=%+v starts=%d verify=%d", s, starts.Load(), card.submissions.Load())
				}
			}
		})
	}
}

func TestStage2HCloseBlocksLateFirstObservation(t *testing.T) {
	cases := []struct {
		name    string
		watch   bool
		delayed bool
	}{
		{name: "close_normal", watch: false, delayed: false},
		{name: "close_during_snapshot", watch: false, delayed: true},
		{name: "close_during_watch", watch: true, delayed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			arrived, resume := make(chan struct{}), make(chan struct{})
			var blocked atomic.Bool
			var starts, stops atomic.Int32
			v, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				Now: func() time.Time {
					if tc.delayed && blocked.CompareAndSwap(false, true) {
						close(arrived)
						select {
						case <-resume:
						case <-time.After(6 * time.Second):
						}
					}
					return time.Now().UTC()
				},
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host:      h,
						startHook: func(string) error { starts.Add(1); return nil },
						stopHook:  func() error { stops.Add(1); return nil },
					}
				},
			})
			stage2hUpsertCard(t, v, rmCardA)
			r := stage2hReader()
			r.USBPath = "1-9"
			b.set([]pcsc.RawReader{r}, map[string]*rmSimCard{r.Name: {iccidHex: rmCardA}})
			run := func() error {
				if tc.watch {
					return m.HandleWatchEvent(ctx, pcsc.DiffReaderSnapshots(nil, b.readers)[0])
				}
				return m.SyncSnapshot(ctx, b.readers)
			}
			if tc.delayed {
				done := make(chan error, 1)
				go func() { done <- run() }()
				stage2hAwait(t, arrived)
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
				close(resume)
				<-done
			} else {
				if err := run(); err != nil {
					t.Fatal(err)
				}
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
			}
			live := 0
			for _, s := range m.Snapshots() {
				if s.Registered {
					live++
				}
			}
			if live != 0 || starts.Load() != stops.Load() || (tc.delayed && starts.Load() != 0) {
				t.Fatalf("late observation started engine after Close: live=%d starts=%d stops=%d", live, starts.Load(), stops.Load())
			}
		})
	}
}

func stage2iCard(t *testing.T, v *store.V2Store, id string) {
	t.Helper()
	_, err := v.UpsertSimCard(store.SimCard{ICCID: id, MCC: "310", ProxyMode: "direct", AutoStart: true})
	if err != nil {
		t.Fatal(err)
	}
}

func stage2iReader(port string) pcsc.RawReader {
	return pcsc.RawReader{Name: "Twin 00 00", SerialNo: "TWINS", CardPresent: true, USBPath: port, EventCounter: 1, ATR: []byte{0x3b, 0}}
}

func TestStage2IPersistentSerialConflictIsolatesLegacyExtension(t *testing.T) {
	cases := []struct {
		name     string
		watch    bool
		reopen   bool
		lastPort string
	}{
		{name: "known_port_control", watch: false, reopen: false, lastPort: "1-12"},
		{name: "known_after_restart_control", watch: true, reopen: true, lastPort: "1-12"},
		{name: "weak_again_sync", watch: false, reopen: false, lastPort: ""},
		{name: "weak_again_watch", watch: true, reopen: false, lastPort: ""},
		{name: "weak_after_restart", watch: false, reopen: true, lastPort: ""},
		{name: "new_port_watch", watch: true, reopen: false, lastPort: "1-15"},
		{name: "new_port_after_restart", watch: false, reopen: true, lastPort: "1-15"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "obs.db")
			b := &rmBackend{}
			var mgr *ReaderManager
			var db *store.V2Store
			var dials atomic.Int32
			var onB atomic.Bool
			open := func() {
				var err error
				db, err = store.OpenV2(path)
				if err != nil {
					t.Fatal(err)
				}
				mgr = NewReaderManager(db, pcsc.NewWithBackend(b), ReaderManagerOptions{
					Proxies: &rmFakeProxy{},
					EngineFactory: func(host mobilecore.Host) VoWiFiEngine {
						var which string
						return &rmFakeEngine{
							host: host,
							startHook: func(raw string) error {
								var cfg struct {
									ICCID string `json:"iccid"`
								}
								err := json.Unmarshal([]byte(raw), &cfg)
								which = cfg.ICCID
								return err
							},
							cmdHook: func(raw string) (string, error) {
								var msg struct {
									Action string `json:"action"`
								}
								if err := json.Unmarshal([]byte(raw), &msg); err != nil {
									return "", err
								}
								if msg.Action == "dial" {
									dials.Add(1)
									onB.Store(which == rmCardB)
								}
								return `{"ok":true}`, nil
							},
						}
					},
				})
			}
			closeDB := func() {
				if err := mgr.Close(); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			open()
			defer closeDB()
			stage2iCard(t, db, rmCardA)
			stage2iCard(t, db, rmCardB)
			a := stage2iReader("")
			other := stage2iReader("1-12")
			other.Name = "Twin 01 00"
			other.Index = 1
			var prev []pcsc.RawReader
			apply := func(rows ...pcsc.RawReader) {
				b.set(rows, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA}, other.Name: {iccidHex: rmCardB}})
				if tc.watch {
					for _, ev := range pcsc.DiffReaderSnapshots(prev, rows) {
						if err := mgr.HandleWatchEvent(ctx, ev); err != nil && !errors.Is(err, pcsc.ErrAmbiguousReader) {
							t.Fatal(err)
						}
					}
				} else if err := mgr.SyncSnapshot(ctx, rows); err != nil && !errors.Is(err, pcsc.ErrAmbiguousReader) {
					t.Fatal(err)
				}
				prev = rows
			}
			apply(a)
			first := mgr.Snapshots()[0]
			if !first.Registered || first.ICCID != rmCardA {
				t.Fatalf("control A not online: %+v", first)
			}
			ext, err := db.GetReaderDefaultSIPExtension(first.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			a.USBPath = "1-9"
			apply(a, other)
			old, err := mgr.Snapshot(first.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			if old.Registered || old.State != StateDisconnected {
				t.Fatalf("serial row not isolated: %+v", old)
			}
			if _, err = mgr.DialSession(ctx, ext.ID, "control", "15550123"); err == nil || dials.Load() != 0 {
				t.Fatalf("old reader extension should already be offline: dials=%d err=%v", dials.Load(), err)
			}
			if tc.reopen {
				closeDB()
				prev = nil
				open()
			}
			other.USBPath = tc.lastPort
			other.Index = 0
			apply(other)
			_, err = mgr.DialSession(ctx, ext.ID, "synthetic", "15550123")
			r, rErr := db.GetReader(first.ReaderID)
			if rErr != nil {
				t.Fatal(rErr)
			}
			onlineB := false
			for _, s := range mgr.Snapshots() {
				if s.ICCID == rmCardB && s.Registered {
					onlineB = true
				}
			}
			if err == nil || dials.Load() != 0 || r.ReaderKey != first.ReaderKey || onB.Load() {
				t.Fatalf("previously isolated extension reached other reader: key=%s want=%s dials=%d onB=%v err=%v", r.ReaderKey, first.ReaderKey, dials.Load(), onB.Load(), err)
			}
			if tc.lastPort != "" && !onlineB {
				t.Fatalf("unambiguous USB port lost service: port=%s snaps=%+v", tc.lastPort, mgr.Snapshots())
			}
		})
	}
}

func TestStage2IProxyConfigChangeRevalidatesInFlightLookups(t *testing.T) {
	cases := []struct {
		name    string
		pause   int32
		initial bool
		after   bool
	}{
		{name: "proxy_absent_control", pause: 1, initial: false, after: false},
		{name: "proxy_present_control", pause: 2, initial: true, after: true},
		{name: "proxy_wake", pause: 1, initial: false, after: true},
		{name: "proxy_withdrawn", pause: 2, initial: true, after: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var available atomic.Bool
			available.Store(tc.initial)
			var lookups, starts atomic.Int32
			var usedProxy atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			px := &rmFakeProxy{resolve: func(store.SimCard) (string, string, string, string, error) {
				ok := available.Load()
				if lookups.Add(1) == tc.pause {
					close(entered)
					select {
					case <-release:
					case <-time.After(8 * time.Second):
						return "", "", "", "timeout", errors.New("timeout")
					}
				}
				if !ok {
					return "", "", "auto", "mapping absent", errors.New("offline")
				}
				return "127.0.0.1:20013", "example", "auto", "", nil
			}}
			v, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				Proxies: px,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host: h,
						startHook: func(raw string) error {
							var cfg struct {
								Proxy string `json:"proxy"`
							}
							if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
								return err
							}
							usedProxy.Store(cfg.Proxy == "127.0.0.1:20013")
							starts.Add(1)
							return nil
						},
					}
				},
			})
			if _, err := v.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "auto", AutoStart: true}); err != nil {
				t.Fatal(err)
			}
			r := stage2iReader("1-9")
			b.set([]pcsc.RawReader{r}, map[string]*rmSimCard{r.Name: {iccidHex: rmCardA}})
			done := make(chan error, 1)
			go func() { done <- m.SyncSnapshot(ctx, b.readers) }()
			select {
			case <-entered:
			case <-time.After(6 * time.Second):
				t.Fatal("lookup not reached")
			}
			available.Store(tc.after)
			m.OnProxyConfigChanged(ctx)
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			sn := m.Snapshots()[0]
			if tc.after {
				if !sn.Registered || starts.Load() != 1 || !usedProxy.Load() {
					t.Fatalf("missed proxy wake while probing: snap=%+v starts=%d usedProxy=%v", sn, starts.Load(), usedProxy.Load())
				}
			} else if sn.Registered || starts.Load() != 0 || sn.State != StateWaitingProxy {
				t.Fatalf("used withdrawn proxy result: snap=%+v starts=%d", sn, starts.Load())
			}
		})
	}
}

func TestStage2IPreCanceledRescanAndProbeKeepSlotOnline(t *testing.T) {
	cases := []struct {
		name string
		mode string
	}{
		{name: "normal_rescan_control", mode: "normal"},
		{name: "canceled_rescan", mode: "rescan"},
		{name: "canceled_probe", mode: "probe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var starts, stops atomic.Int32
			v, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host:      h,
						startHook: func(string) error { starts.Add(1); return nil },
						stopHook:  func() error { stops.Add(1); return nil },
					}
				},
			})
			stage2iCard(t, v, rmCardA)
			r := stage2iReader("1-9")
			b.set([]pcsc.RawReader{r}, map[string]*rmSimCard{r.Name: {iccidHex: rmCardA}})
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			pre := m.Snapshots()[0]
			if !pre.Registered {
				t.Fatalf("not running: %+v", pre)
			}
			op, cancel := context.WithCancel(ctx)
			defer cancel()
			if tc.mode != "normal" {
				cancel()
			}
			var err error
			if tc.mode == "probe" {
				err = m.ProbeSlot(op, pre.ReaderID)
			} else {
				err = m.Rescan(op, pre.ReaderID)
			}
			if sErr := m.SyncSnapshot(ctx, b.readers); sErr != nil {
				t.Fatal(sErr)
			}
			sn := m.Snapshots()[0]
			if tc.mode == "normal" {
				if err != nil || starts.Load() != 2 || stops.Load() != 1 || !sn.Registered {
					t.Fatalf("normal rescan failed: snap=%+v starts=%d stops=%d err=%v", sn, starts.Load(), stops.Load(), err)
				}
				return
			}
			if !errors.Is(err, context.Canceled) || sn.SlotVersion != pre.SlotVersion || !sn.Registered || starts.Load() != 1 || stops.Load() != 0 {
				t.Fatalf("pre-cancel detached online slot: snap=%+v preVer=%s starts=%d stops=%d err=%v", sn, pre.SlotVersion, starts.Load(), stops.Load(), err)
			}
		})
	}
}

type stage2iSim struct {
	*rmSimCard
	blocked bool
}

func (c *stage2iSim) Transmit(p []byte) ([]byte, error) {
	if c.blocked && len(p) == 5 && p[1] == 0x20 {
		return []byte{0x69, 0x83}, nil
	}
	if c.blocked && len(p) > 1 && p[1] == 0xb0 && c.selEF == 0x6f07 {
		return []byte{0x69, 0x82}, nil
	}
	return c.rmSimCard.Transmit(p)
}

type stage2iBackend struct {
	*rmBackend
	sim *stage2iSim
}

func (b *stage2iBackend) Open(context.Context, string) (pcsc.Card, error) { return b.sim, nil }

func TestStage2IBlockedCardRejectsStartAndProbeBoundReader(t *testing.T) {
	t.Run("readable_control", func(t *testing.T) {
		v, err := store.OpenV2(filepath.Join(t.TempDir(), "sim.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		const cached = "310280111111111"
		_, err = v.UpsertSimCard(store.SimCard{ICCID: rmCardA, IMSI: cached, MCC: "310", MNC: "280", ProxyMode: "direct", AutoStart: true})
		if err != nil {
			t.Fatal(err)
		}
		b := &stage2iBackend{&rmBackend{readers: []pcsc.RawReader{stage2iReader("1-9")}}, &stage2iSim{&rmSimCard{iccidHex: rmCardA}, false}}
		var starts atomic.Int32
		var stale atomic.Bool
		m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{
					host: h,
					startHook: func(raw string) error {
						var cfg struct {
							IMSI string `json:"imsi"`
						}
						err := json.Unmarshal([]byte(raw), &cfg)
						starts.Add(1)
						stale.Store(cfg.IMSI == cached)
						return err
					},
				}
			},
		})
		defer m.Close()
		if err := m.SyncSnapshot(context.Background(), b.readers); err != nil {
			t.Fatal(err)
		}
		sn := m.Snapshots()[0]
		if starts.Load() != 1 || stale.Load() || !sn.Registered {
			t.Fatalf("readable control failed: snap=%+v starts=%d stale=%v", sn, starts.Load(), stale.Load())
		}
	})

	t.Run("blocked_card_v2", func(t *testing.T) {
		v, err := store.OpenV2(filepath.Join(t.TempDir(), "sim.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		const cached = "310280111111111"
		_, err = v.UpsertSimCard(store.SimCard{ICCID: rmCardA, IMSI: cached, MCC: "310", MNC: "280", ProxyMode: "direct", AutoStart: true})
		if err != nil {
			t.Fatal(err)
		}
		b := &stage2iBackend{&rmBackend{readers: []pcsc.RawReader{stage2iReader("1-9")}}, &stage2iSim{&rmSimCard{iccidHex: rmCardA}, true}}
		var starts atomic.Int32
		m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, startHook: func(string) error { starts.Add(1); return nil }}
			},
		})
		defer m.Close()
		_ = m.SyncSnapshot(context.Background(), b.readers)
		sn := m.Snapshots()[0]
		if starts.Load() != 0 || sn.Registered || sn.State != StateError {
			t.Fatalf("blocked card handed to engine: snap=%+v starts=%d", sn, starts.Load())
		}
	})

	t.Run("blocked_card_probe_bound_reader", func(t *testing.T) {
		b := &stage2iBackend{&rmBackend{readers: []pcsc.RawReader{stage2iReader("1-9")}}, &stage2iSim{&rmSimCard{iccidHex: rmCardA}, true}}
		svc := pcsc.NewWithBackend(b)
		info, err := svc.ProbeBoundReader(context.Background(), pcsc.Selector{USBPath: "1-9"}, rmCardA, "")
		if err == nil || !strings.Contains(err.Error(), "pcsc: PIN verification blocked") {
			t.Fatalf("expected PIN verification blocked error, got info=%+v err=%v", info, err)
		}
		if info.PINEnabled == nil || !*info.PINEnabled || info.PINTries == nil || *info.PINTries != 0 {
			t.Fatalf("expected PINEnabled=true and PINTries=0, got %+v", info)
		}
	})
}

type pin63CxSim struct {
	*rmSimCard
	fcpUSIM    []byte
	imsiDenied bool
}

func (c *pin63CxSim) Transmit(p []byte) ([]byte, error) {
	if len(p) >= 4 && p[1] == 0xA4 && p[2] == 0x04 && p[3] == 0x04 {
		if len(c.fcpUSIM) > 0 {
			return append(append([]byte(nil), c.fcpUSIM...), 0x90, 0x00), nil
		}
		return []byte{0x90, 0x00}, nil
	}
	if len(p) == 5 && p[1] == 0x20 {
		return []byte{0x63, 0xC3}, nil
	}
	if c.imsiDenied && len(p) > 1 && p[1] == 0xB0 && c.selEF == 0x6F07 {
		return []byte{0x69, 0x82}, nil
	}
	return c.rmSimCard.Transmit(p)
}

type pin63CxBackend struct {
	*rmBackend
	sim *pin63CxSim
}

func (b *pin63CxBackend) Open(context.Context, string) (pcsc.Card, error) { return b.sim, nil }

func TestStage3DPIN1Disabled63CxOnReaderManager(t *testing.T) {
	fcpDisabled, _ := hex.DecodeString("620ec60c90016083010183018183010a")
	fcpEnabled, _ := hex.DecodeString("620ec60c9001e083010183018183010a")

	t.Run("fcp_c6_disabled_63c3_starts_engine", func(t *testing.T) {
		v, err := store.OpenV2(filepath.Join(t.TempDir(), "sim.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		_, err = v.UpsertSimCard(store.SimCard{ICCID: rmCardA, ProxyMode: "direct", AutoStart: true})
		if err != nil {
			t.Fatal(err)
		}
		b := &pin63CxBackend{&rmBackend{readers: []pcsc.RawReader{stage2iReader("1-9")}}, &pin63CxSim{rmSimCard: &rmSimCard{iccidHex: rmCardA}, fcpUSIM: fcpDisabled}}
		var starts atomic.Int32
		m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, startHook: func(string) error { starts.Add(1); return nil }}
			},
		})
		defer m.Close()
		if err := m.SyncSnapshot(context.Background(), b.readers); err != nil {
			t.Fatal(err)
		}
		sn := m.Snapshots()[0]
		if starts.Load() != 1 || !sn.Registered || sn.State != StateReady {
			t.Fatalf("expected FCP 0xC6 disabled + 63 C3 to start, got snap=%+v starts=%d", sn, starts.Load())
		}
	})

	t.Run("fcp_c6_enabled_63c3_refused_with_pin_error", func(t *testing.T) {
		v, err := store.OpenV2(filepath.Join(t.TempDir(), "sim.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		_, err = v.UpsertSimCard(store.SimCard{ICCID: rmCardA, ProxyMode: "direct", AutoStart: true})
		if err != nil {
			t.Fatal(err)
		}
		b := &pin63CxBackend{&rmBackend{readers: []pcsc.RawReader{stage2iReader("1-9")}}, &pin63CxSim{rmSimCard: &rmSimCard{iccidHex: rmCardA}, fcpUSIM: fcpEnabled, imsiDenied: true}}
		var starts atomic.Int32
		m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, startHook: func(string) error { starts.Add(1); return nil }}
			},
		})
		defer m.Close()
		_ = m.SyncSnapshot(context.Background(), b.readers)
		sn := m.Snapshots()[0]
		if starts.Load() != 0 || sn.Registered || sn.State != StateError || !strings.Contains(sn.LastError, "SIM still requires PIN verification") {
			t.Fatalf("expected FCP 0xC6 enabled + 63 C3 refused with PIN error, got snap=%+v starts=%d", sn, starts.Load())
		}
	})

	t.Run("no_fcp_c6_63c3_refused_with_pin_error", func(t *testing.T) {
		v, err := store.OpenV2(filepath.Join(t.TempDir(), "sim.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		_, err = v.UpsertSimCard(store.SimCard{ICCID: rmCardA, ProxyMode: "direct", AutoStart: true})
		if err != nil {
			t.Fatal(err)
		}
		b := &pin63CxBackend{&rmBackend{readers: []pcsc.RawReader{stage2iReader("1-9")}}, &pin63CxSim{rmSimCard: &rmSimCard{iccidHex: rmCardA}}}
		var starts atomic.Int32
		m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, startHook: func(string) error { starts.Add(1); return nil }}
			},
		})
		defer m.Close()
		_ = m.SyncSnapshot(context.Background(), b.readers)
		sn := m.Snapshots()[0]
		if starts.Load() != 0 || sn.Registered || sn.State != StateError || !strings.Contains(sn.LastError, "SIM still requires PIN verification") {
			t.Fatalf("expected no FCP 0xC6 + 63 C3 refused with PIN error, got snap=%+v starts=%d", sn, starts.Load())
		}
	})
}

func stage2jCard(t *testing.T, v *store.V2Store, id string) {
	t.Helper()
	_, err := v.UpsertSimCard(store.SimCard{ICCID: id, MCC: "310", ProxyMode: "direct", AutoStart: true})
	if err != nil {
		t.Fatal(err)
	}
}

func stage2jReader(port string) pcsc.RawReader {
	return pcsc.RawReader{Name: "Twin 00 00", SerialNo: "TWINS", CardPresent: true, USBPath: port, EventCounter: 1, ATR: []byte{0x3b, 0}}
}

func TestStage2JWeakSerialConflictPersistsWithoutUSBPath(t *testing.T) {
	cases := []struct {
		name     string
		watch    bool
		reopen   bool
		cold     bool
		strong   bool
		lastPort string
	}{
		{name: "weak_sync", watch: false, reopen: false, cold: false, strong: false, lastPort: ""},
		{name: "weak_watch", watch: true, reopen: false, cold: false, strong: false, lastPort: ""},
		{name: "weak_restart", watch: true, reopen: true, cold: false, strong: false, lastPort: ""},
		{name: "new_usb_restart", watch: false, reopen: true, cold: false, strong: false, lastPort: "1-18"},
		{name: "new_usb_watch", watch: true, reopen: false, cold: false, strong: false, lastPort: "1-18"},
		{name: "cold_watch", watch: true, reopen: false, cold: true, strong: false, lastPort: ""},
		{name: "control_both_paths", watch: true, reopen: true, cold: false, strong: true, lastPort: ""},
		{name: "control_fresh_port", watch: false, reopen: false, cold: false, strong: true, lastPort: "1-18"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "obs.db")
			b := &rmBackend{}
			var mgr *ReaderManager
			var db *store.V2Store
			var dials atomic.Int32
			var onB atomic.Bool
			open := func() {
				var err error
				db, err = store.OpenV2(path)
				if err != nil {
					t.Fatal(err)
				}
				mgr = NewReaderManager(db, pcsc.NewWithBackend(b), ReaderManagerOptions{
					Proxies: &rmFakeProxy{},
					EngineFactory: func(host mobilecore.Host) VoWiFiEngine {
						var which string
						return &rmFakeEngine{
							host: host,
							startHook: func(raw string) error {
								var cfg struct {
									ICCID string `json:"iccid"`
								}
								err := json.Unmarshal([]byte(raw), &cfg)
								which = cfg.ICCID
								return err
							},
							cmdHook: func(raw string) (string, error) {
								var msg struct {
									Action string `json:"action"`
								}
								if err := json.Unmarshal([]byte(raw), &msg); err != nil {
									return "", err
								}
								if msg.Action == "dial" {
									dials.Add(1)
									onB.Store(which == rmCardB)
								}
								return `{"ok":true}`, nil
							},
						}
					},
				})
			}
			closeDB := func() {
				if err := mgr.Close(); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			open()
			defer closeDB()
			stage2jCard(t, db, rmCardA)
			stage2jCard(t, db, rmCardB)
			a := stage2jReader("")
			other := stage2jReader("1-12")
			other.Name = "Twin 01 00"
			other.Index = 1
			var prev []pcsc.RawReader
			apply := func(rows ...pcsc.RawReader) {
				b.set(rows, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA}, other.Name: {iccidHex: rmCardB}})
				if tc.watch {
					for _, ev := range pcsc.DiffReaderSnapshots(prev, rows) {
						if err := mgr.HandleWatchEvent(ctx, ev); err != nil && !errors.Is(err, pcsc.ErrAmbiguousReader) {
							t.Fatal(err)
						}
					}
				} else if err := mgr.SyncSnapshot(ctx, rows); err != nil && !errors.Is(err, pcsc.ErrAmbiguousReader) {
					t.Fatal(err)
				}
				prev = rows
			}
			apply(a)
			first := mgr.Snapshots()[0]
			if !first.Registered || first.ICCID != rmCardA {
				t.Fatalf("control A not online: %+v", first)
			}
			ext, err := db.GetReaderDefaultSIPExtension(first.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.strong {
				a.USBPath = "1-9"
			} else {
				other.USBPath = ""
			}
			if tc.cold {
				closeDB()
				prev = nil
				open()
			}
			apply(a, other)
			old, oldErr := mgr.Snapshot(first.ReaderID)
			if !tc.cold {
				if oldErr != nil {
					t.Fatal(oldErr)
				}
				if old.Registered || old.State != StateDisconnected {
					t.Fatalf("serial row not isolated: %+v", old)
				}
			}
			if _, err = mgr.DialSession(ctx, ext.ID, "control", "15550123"); err == nil || dials.Load() != 0 {
				t.Fatalf("old reader extension should already be offline: dials=%d err=%v", dials.Load(), err)
			}
			if tc.reopen {
				closeDB()
				prev = nil
				open()
			}
			other.USBPath = tc.lastPort
			other.Index = 0
			apply(other)
			_, err = mgr.DialSession(ctx, ext.ID, "synthetic", "15550123")
			r, rErr := db.GetReader(first.ReaderID)
			if rErr != nil {
				t.Fatal(rErr)
			}
			onlineB := false
			for _, s := range mgr.Snapshots() {
				if s.ICCID == rmCardB && s.Registered {
					onlineB = true
				}
			}
			if err == nil || dials.Load() != 0 || r.ReaderKey != first.ReaderKey || onB.Load() {
				t.Fatalf("previously isolated extension reached other reader: key=%s want=%s dials=%d onB=%v err=%v", r.ReaderKey, first.ReaderKey, dials.Load(), onB.Load(), err)
			}
			if tc.lastPort != "" && !onlineB {
				t.Fatalf("unambiguous USB port lost service: port=%s snaps=%+v", tc.lastPort, mgr.Snapshots())
			}
		})
	}
}

func TestStage2JProxyChangeRevalidatesCallLeaseAtomically(t *testing.T) {
	cases := []struct {
		name   string
		before bool
		after  bool
	}{
		{name: "call_starts_during_change", before: false, after: true},
		{name: "call_ends_during_change", before: true, after: false},
		{name: "control_call_entire_lookup", before: true, after: true},
		{name: "control_no_call", before: false, after: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var withdrawn, paused atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			px := &rmFakeProxy{resolve: func(store.SimCard) (string, string, string, string, error) {
				if !withdrawn.Load() {
					return "127.0.0.1:20014", "test", "auto", "", nil
				}
				if paused.CompareAndSwap(false, true) {
					close(entered)
					select {
					case <-release:
					case <-time.After(6 * time.Second):
						return "", "", "", "timeout", errors.New("timeout")
					}
				}
				return "", "", "auto", "mapping removed", errors.New("missing")
			}}
			v, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{Proxies: px})
			if _, err := v.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", AutoStart: true, ProxyMode: "auto"}); err != nil {
				t.Fatal(err)
			}
			r := stage2jReader("1-9")
			b.set([]pcsc.RawReader{r}, map[string]*rmSimCard{r.Name: {iccidHex: rmCardA}})
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			sn := m.Snapshots()[0]
			if !sn.Registered {
				t.Fatalf("not online: %+v", sn)
			}
			var sid string
			start := func() {
				var err error
				sid, err = m.ManualDial(ctx, sn.ReaderID, ReaderTargetGuard{ExpectedICCID: rmCardA}, "15550123")
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.before {
				start()
			}
			withdrawn.Store(true)
			done := make(chan struct{})
			go func() { m.OnProxyConfigChanged(ctx); close(done) }()
			select {
			case <-entered:
			case <-time.After(6 * time.Second):
				t.Fatal("lookup not reached")
			}
			if !tc.before && tc.after {
				start()
			}
			if tc.before && !tc.after {
				if err := m.HangupSession(sid); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			<-done
			mid := m.Snapshots()[0]
			if tc.after {
				if mid.Lease != LeaseCall || !mid.Registered || !mid.PendingReconnect {
					t.Fatalf("call must stay up with deferred reconnect: %+v", mid)
				}
				if err := m.HangupSession(sid); err != nil {
					t.Fatal(err)
				}
				stage2cWait(t, func() bool { return m.Snapshots()[0].State == StateWaitingProxy })
			}
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			end := m.Snapshots()[0]
			if end.Registered || end.PendingReconnect || end.State != StateWaitingProxy || end.Lease != LeaseNone {
				t.Fatalf("withdrawn proxy still in service after call: %+v", end)
			}
		})
	}
}

type stage2jRescanBackend struct {
	*rmBackend
	count  atomic.Int32
	stopAt int32
	cancel context.CancelFunc
}

func (b *stage2jRescanBackend) Open(ctx context.Context, name string) (pcsc.Card, error) {
	if b.count.Add(1) == b.stopAt {
		b.cancel()
		return nil, context.Canceled
	}
	return b.rmBackend.Open(ctx, name)
}

type stage2jVerifyCard struct {
	*rmSimCard
	fn     context.CancelFunc
	writes atomic.Int32
}

func (c *stage2jVerifyCard) Transmit(cmd []byte) ([]byte, error) {
	if cmd[1] == 0x20 && c.fn != nil {
		if len(cmd) == 5 {
			return []byte{0x63, 0xc3}, nil
		}
		c.writes.Add(1)
		c.fn()
		return nil, context.Canceled
	}
	return c.rmSimCard.Transmit(cmd)
}

type stage2jVerifyBackend struct {
	*rmBackend
	card *stage2jVerifyCard
}

func (b *stage2jVerifyBackend) Open(context.Context, string) (pcsc.Card, error) { return b.card, nil }

func TestStage2JInterruptedRescanRecoversWithoutReplayingPIN(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   int32
	}{
		{name: "cancel_identity", at: 3},
		{name: "cancel_bound", at: 4},
		{name: "control_before", at: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			op, cancel := context.WithCancel(ctx)
			defer cancel()
			v, err := store.OpenV2(filepath.Join(t.TempDir(), "r.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			stage2jCard(t, v, rmCardA)
			b := &stage2jRescanBackend{rmBackend: &rmBackend{}, cancel: cancel, stopAt: tc.at}
			r := stage2jReader("1-9")
			b.set([]pcsc.RawReader{r}, map[string]*rmSimCard{r.Name: {iccidHex: rmCardA}})
			var starts, stops atomic.Int32
			m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
				Proxies: &rmFakeProxy{},
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host:      h,
						startHook: func(string) error { starts.Add(1); return nil },
						stopHook:  func() error { stops.Add(1); return nil },
					}
				},
			})
			defer m.Close()
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			s := m.Snapshots()[0]
			if !s.Registered || b.count.Load() != 2 {
				t.Fatalf("setup failed: snap=%+v opens=%d", s, b.count.Load())
			}
			if tc.at == 0 {
				cancel()
			}
			if err := m.Rescan(op, s.ReaderID); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v", err)
			}
			for i := 0; i < 3; i++ {
				if err := m.SyncSnapshot(ctx, b.readers); err != nil {
					t.Fatal(err)
				}
			}
			end := m.Snapshots()[0]
			if !end.Registered || end.ICCID != rmCardA || end.State != StateReady {
				t.Fatalf("interrupted probe did not recover: %+v", end)
			}
			if tc.at == 0 && stops.Load() != 0 {
				t.Fatalf("pre-cancel stopped online card: stops=%d", stops.Load())
			}
			if tc.at != 0 && (starts.Load() != 2 || stops.Load() != 1) {
				t.Fatalf("expected single recovery: starts=%d stops=%d", starts.Load(), stops.Load())
			}
		})
	}

	t.Run("no_replay_after_pin_verify", func(t *testing.T) {
		v, err := store.OpenV2(filepath.Join(t.TempDir(), "pin.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		if _, err := v.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, ProxyMode: "direct", MCC: "310", PIN: "1234"}); err != nil {
			t.Fatal(err)
		}
		b := &stage2jVerifyBackend{
			rmBackend: &rmBackend{readers: []pcsc.RawReader{stage2jReader("1-9")}},
			card:      &stage2jVerifyCard{rmSimCard: &rmSimCard{iccidHex: rmCardA}},
		}
		m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies:       &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine { return &rmFakeEngine{host: h} },
		})
		defer m.Close()
		ctx := context.Background()
		if err := m.SyncSnapshot(ctx, b.readers); err != nil {
			t.Fatal(err)
		}
		snap := m.Snapshots()[0]
		if !snap.Registered {
			t.Fatalf("setup failed: %+v", snap)
		}
		op, cancel := context.WithCancel(ctx)
		defer cancel()
		b.card.fn = cancel
		if err := m.Rescan(op, snap.ReaderID); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation missed: %v", err)
		}
		for i := 0; i < 3; i++ {
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
		}
		end := m.Snapshots()[0]
		if b.card.writes.Load() != 1 || end.Registered || end.State != StateCardIdentityUnknown {
			t.Fatalf("unexpected PIN replay or state: writes=%d snap=%+v", b.card.writes.Load(), end)
		}
	})
}

type stage2jSim struct {
	*rmSimCard
	mode string
}

func (c *stage2jSim) Transmit(p []byte) ([]byte, error) {
	if c.mode == "dir" && p[1] == 0xb2 && c.selEF == 0x2f00 {
		return []byte{0x6a, 0x83}, nil
	}
	if c.mode == "aid" && p[1] == 0xa4 && p[2] == 4 {
		return []byte{0x6a, 0x82}, nil
	}
	if c.mode == "imsi" && p[1] == 0xb0 && c.selEF == 0x6f07 {
		return []byte{0x69, 0x82}, nil
	}
	if c.mode == "blocked" && p[1] == 0x20 {
		return []byte{0x69, 0x83}, nil
	}
	return c.rmSimCard.Transmit(p)
}

type stage2jBackend struct {
	*rmBackend
	sim *stage2jSim
}

func (b *stage2jBackend) Open(context.Context, string) (pcsc.Card, error) { return b.sim, nil }

func TestStage2JMissingLiveUSIMIdentityRejectsCachedStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string
	}{
		{name: "no_usim_dir", mode: "dir"},
		{name: "select_usim_failed", mode: "aid"},
		{name: "read_imsi_failed", mode: "imsi"},
		{name: "control_readable", mode: "ok"},
		{name: "control_chv_blocked", mode: "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := store.OpenV2(filepath.Join(t.TempDir(), "id.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			const cached = "310280111111111"
			if _, err := v.UpsertSimCard(store.SimCard{ICCID: rmCardA, IMSI: cached, MCC: "310", MNC: "280", AutoStart: true, ProxyMode: "direct"}); err != nil {
				t.Fatal(err)
			}
			b := &stage2jBackend{&rmBackend{readers: []pcsc.RawReader{stage2jReader("1-9")}}, &stage2jSim{&rmSimCard{iccidHex: rmCardA}, tc.mode}}
			var starts atomic.Int32
			var stale atomic.Bool
			m := NewReaderManager(v, pcsc.NewWithBackend(b), ReaderManagerOptions{
				Proxies: &rmFakeProxy{},
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host: h,
						startHook: func(raw string) error {
							var cfg struct {
								IMSI string `json:"imsi"`
							}
							err := json.Unmarshal([]byte(raw), &cfg)
							starts.Add(1)
							stale.Store(cfg.IMSI == cached)
							return err
						},
					}
				},
			})
			defer m.Close()
			err = m.SyncSnapshot(context.Background(), b.readers)
			s := m.Snapshots()[0]
			if tc.mode == "ok" {
				if err != nil || starts.Load() != 1 || !s.Registered || stale.Load() {
					t.Fatalf("healthy card should start with fresh IMSI: snap=%+v starts=%d stale=%v err=%v", s, starts.Load(), stale.Load(), err)
				}
				return
			}
			if starts.Load() != 0 || s.Registered || s.State == StateProbing || s.LastError == "" {
				t.Fatalf("invalid USIM or missing current identity forwarded: snap=%+v starts=%d err=%v", s, starts.Load(), err)
			}
		})
	}
}

func TestStage2JPreCanceledOutboundCommandsDoNotDispatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kind     string
		canceled bool
	}{
		{name: "canceled_sip_dial", kind: "dial", canceled: true},
		{name: "canceled_manual_dial", kind: "manual", canceled: true},
		{name: "canceled_sms", kind: "sms", canceled: true},
		{name: "control_sip_dial", kind: "dial", canceled: false},
		{name: "control_manual_dial", kind: "manual", canceled: false},
		{name: "control_sms", kind: "sms", canceled: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			v, b, m, mu, engines := newRMTestFixture(t, ReaderManagerOptions{})
			stage2jCard(t, v, rmCardA)
			r := stage2jReader("1-9")
			b.set([]pcsc.RawReader{r}, map[string]*rmSimCard{r.Name: {iccidHex: rmCardA}})
			if err := m.SyncSnapshot(ctx, b.readers); err != nil {
				t.Fatal(err)
			}
			sn := m.Snapshots()[0]
			ext, err := v.GetReaderDefaultSIPExtension(sn.ReaderID)
			if err != nil {
				t.Fatal(err)
			}
			if !sn.Registered {
				t.Fatalf("not online: %+v", sn)
			}
			mu.Lock()
			engine := (*engines)[0]
			mu.Unlock()
			guard := ReaderTargetGuard{ExpectedSlotVersion: sn.SlotVersion, ExpectedICCID: sn.ICCID}
			if tc.canceled {
				cancel()
			}
			status := ""
			switch tc.kind {
			case "dial":
				_, err = m.DialSession(ctx, ext.ID, "synthetic", "15550123")
			case "manual":
				_, err = m.ManualDial(ctx, sn.ReaderID, guard, "15550123")
			case "sms":
				var msg store.V2Message
				msg, err = m.SendSMS(ctx, sn.ReaderID, guard, "15550123", "synthetic")
				status = msg.Status
			}
			engine.mu.Lock()
			n := len(engine.commands)
			engine.mu.Unlock()
			s := m.Snapshots()[0]
			if tc.canceled {
				if !errors.Is(err, context.Canceled) || n != 0 || s.Lease != LeaseNone || status != "" {
					t.Fatalf("pre-cancel reached engine: cmds=%d status=%q lease=%s err=%v", n, status, s.Lease, err)
				}
			} else if err != nil || n != 1 {
				t.Fatalf("valid command rejected: cmds=%d err=%v", n, err)
			}
		})
	}
}

func stage2kCard(t *testing.T, v *store.V2Store, id string) {
	t.Helper()
	_, err := v.UpsertSimCard(store.SimCard{ICCID: id, MCC: "310", ProxyMode: "direct", AutoStart: true})
	if err != nil {
		t.Fatal(err)
	}
}

func stage2kReader(port string) pcsc.RawReader {
	return pcsc.RawReader{Name: "Twin 00 00", SerialNo: "TWINS", CardPresent: true, USBPath: port, EventCounter: 1, ATR: []byte{0x3b, 0}}
}

func TestStage2KPortReusePreservesSerialConflictIsolation(t *testing.T) {
	cases := []struct {
		name     string
		watch    bool
		reopen   bool
		reuse    bool
		lastPort string
	}{
		{name: "port_reuse_sync", watch: false, reopen: false, reuse: true, lastPort: ""},
		{name: "port_reuse_watch", watch: true, reopen: false, reuse: true, lastPort: ""},
		{name: "port_reuse_reopen", watch: false, reopen: true, reuse: true, lastPort: ""},
		{name: "port_reuse_new_usb", watch: true, reopen: true, reuse: true, lastPort: "1-18"},
		{name: "control_two_paths", watch: false, reopen: true, reuse: false, lastPort: ""},
		{name: "control_other_usb", watch: true, reopen: true, reuse: false, lastPort: "1-18"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "obs.db")
			b := &rmBackend{}
			var mgr *ReaderManager
			var db *store.V2Store
			var dials atomic.Int32
			var onB atomic.Bool
			open := func() {
				var err error
				db, err = store.OpenV2(path)
				if err != nil {
					t.Fatal(err)
				}
				mgr = NewReaderManager(db, pcsc.NewWithBackend(b), ReaderManagerOptions{
					Proxies: &rmFakeProxy{},
					EngineFactory: func(host mobilecore.Host) VoWiFiEngine {
						var which string
						return &rmFakeEngine{
							host: host,
							startHook: func(raw string) error {
								var cfg struct {
									ICCID string `json:"iccid"`
								}
								err := json.Unmarshal([]byte(raw), &cfg)
								which = cfg.ICCID
								return err
							},
							cmdHook: func(raw string) (string, error) {
								var msg struct {
									Action string `json:"action"`
								}
								if err := json.Unmarshal([]byte(raw), &msg); err != nil {
									return "", err
								}
								if msg.Action == "dial" {
									dials.Add(1)
									onB.Store(which == rmCardB)
								}
								return `{"ok":true}`, nil
							},
						}
					},
				})
			}
			closeDB := func() {
				if err := mgr.Close(); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			open()
			defer closeDB()
			stage2kCard(t, db, rmCardA)
			stage2kCard(t, db, rmCardB)
			a := stage2kReader("1-9")
			other := stage2kReader("1-12")
			other.Name = "Twin 01 00"
			other.Index = 1
			var prev []pcsc.RawReader
			apply := func(rows ...pcsc.RawReader) {
				b.set(rows, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA}, other.Name: {iccidHex: rmCardB}})
				if tc.watch {
					for _, ev := range pcsc.DiffReaderSnapshots(prev, rows) {
						if err := mgr.HandleWatchEvent(ctx, ev); err != nil && !errors.Is(err, pcsc.ErrAmbiguousReader) {
							t.Fatal(err)
						}
					}
				} else if err := mgr.SyncSnapshot(ctx, rows); err != nil && !errors.Is(err, pcsc.ErrAmbiguousReader) {
					t.Fatal(err)
				}
				prev = rows
			}
			apply(a, other)
			n := 0
			for _, s := range mgr.Snapshots() {
				if s.Registered {
					n++
				}
			}
			if n != 2 {
				t.Fatalf("two isolated USB readers must work, online=%d", n)
			}
			apply()
			if tc.reuse {
				c := other
				c.Name = "Unrelated 00 00"
				c.SerialNo = "ONLY-C"
				c.CardPresent = false
				c.Index = 0
				apply(c)
				x, err := db.GetReaderByKey("usb:1-12#0")
				if err != nil {
					t.Fatal(err)
				}
				if x.SerialNo != c.SerialNo {
					t.Fatalf("port not reused: %+v", x)
				}
				apply()
			}
			if tc.reopen {
				closeDB()
				prev = nil
				open()
			}
			a.USBPath = ""
			apply(a)
			var extID string
			for _, s := range mgr.Snapshots() {
				if s.Registered && s.ICCID == rmCardA {
					ext, err := db.GetReaderDefaultSIPExtension(s.ReaderID)
					if err != nil {
						t.Fatal(err)
					}
					extID = ext.ID
				}
			}
			apply()
			other.Index = 0
			other.USBPath = tc.lastPort
			apply(other)
			accepted := false
			if extID != "" {
				_, err := mgr.DialSession(ctx, extID, "synthetic", "15550123")
				accepted = err == nil
			}
			onlineB := false
			for _, s := range mgr.Snapshots() {
				if s.Registered && s.ICCID == rmCardB {
					onlineB = true
				}
			}
			if extID != "" || dials.Load() != 0 || accepted || onB.Load() {
				t.Fatalf("known shared serial regained usable weak extension: extID=%q dials=%d accepted=%t onB=%t", extID, dials.Load(), accepted, onB.Load())
			}
			if (tc.lastPort != "") != onlineB {
				t.Fatalf("unexpected onlineB=%t for lastPort=%q", onlineB, tc.lastPort)
			}
		})
	}
}

func TestStage2KPreCanceledStartIntentDoesNotPersist(t *testing.T) {
	cases := []struct {
		name     string
		policy   bool
		canceled bool
	}{
		{name: "canceled_manual", policy: false, canceled: true},
		{name: "canceled_policy", policy: true, canceled: true},
		{name: "control_manual_start", policy: false, canceled: false},
		{name: "control_policy", policy: true, canceled: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bg := context.Background()
			db, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{})
			row, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct", AutoStart: false})
			if err != nil {
				t.Fatal(err)
			}
			a := stage2kReader("1-9")
			rr := []pcsc.RawReader{a}
			b.set(rr, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA}})
			if err := m.SyncSnapshot(bg, rr); err != nil {
				t.Fatal(err)
			}
			s := m.Snapshots()[0]
			if s.State != StateStandby || s.Registered {
				t.Fatalf("fixture must be in standby: %+v", s)
			}
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			if tc.canceled {
				cancel()
			}
			if tc.policy {
				yes := true
				_, err = m.UpdateCardPolicy(ctx, rmCardA, row.PolicyVersion, store.SimCardPolicyPatch{AutoStart: &yes})
			} else {
				err = m.ManualStart(ctx, s.ReaderID, ReaderTargetGuard{ExpectedICCID: rmCardA})
			}
			after, gErr := db.GetSimCard(rmCardA)
			if gErr != nil {
				t.Fatal(gErr)
			}
			if sErr := m.SyncSnapshot(bg, nil); sErr != nil {
				t.Fatal(sErr)
			}
			if sErr := m.SyncSnapshot(bg, rr); sErr != nil {
				t.Fatal(sErr)
			}
			reg := m.Snapshots()[0].Registered
			if tc.canceled {
				if !errors.Is(err, context.Canceled) || after.AutoStart || reg || after.PolicyVersion != row.PolicyVersion {
					t.Fatalf("canceled intent survived replug: err=%v ver=%d->%d auto=%t reg=%t", err, row.PolicyVersion, after.PolicyVersion, after.AutoStart, reg)
				}
			} else if err != nil || !after.AutoStart || !reg {
				t.Fatalf("valid enable did not survive replug: err=%v auto=%t reg=%t", err, after.AutoStart, reg)
			}
		})
	}
}

type stage2kBus struct {
	*rmBackend
	once atomic.Bool
	stop context.CancelFunc
	noAD bool
}

func (b *stage2kBus) Open(ctx context.Context, name string) (pcsc.Card, error) {
	if b.stop != nil && b.once.CompareAndSwap(false, true) {
		b.stop()
		return nil, context.Canceled
	}
	c, err := b.rmBackend.Open(ctx, name)
	if err == nil && b.noAD {
		return stage2kAD{c.(*rmSimCard)}, nil
	}
	return c, err
}

type stage2kAD struct{ *rmSimCard }

func (c stage2kAD) Transmit(cmd []byte) ([]byte, error) {
	if cmd[1] == 0xb0 && c.selEF == 0x6fad {
		return []byte{0x6a, 0x82}, nil
	}
	return c.rmSimCard.Transmit(cmd)
}

func stage2kManager(t *testing.T, b *stage2kBus, p *rmFakeProxy, f func(mobilecore.Host) VoWiFiEngine) (*store.V2Store, *ReaderManager) {
	t.Helper()
	db, err := store.OpenV2(filepath.Join(t.TempDir(), "cards.db"))
	if err != nil {
		t.Fatal(err)
	}
	m := NewReaderManager(db, pcsc.NewWithBackend(b), ReaderManagerOptions{Proxies: p, EngineFactory: f})
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	})
	return db, m
}

func TestStage2KFirstBatchOrEventCancelRecoversAllSlotsOnce(t *testing.T) {
	cases := []struct {
		name string
		mode string
	}{
		{name: "batch_interrupted", mode: "batch"},
		{name: "first_sync_interrupted", mode: "sync"},
		{name: "first_watch_interrupted", mode: "watch"},
		{name: "control_batch", mode: "normal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bg := context.Background()
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			b := &stage2kBus{rmBackend: &rmBackend{}}
			if tc.mode == "batch" {
				b.stop = cancel
			} else if tc.mode != "normal" {
				cancel()
			}
			var starts atomic.Int32
			db, m := stage2kManager(t, b, &rmFakeProxy{}, func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, startHook: func(string) error { starts.Add(1); return nil }}
			})
			stage2kCard(t, db, rmCardA)
			stage2kCard(t, db, rmCardB)
			a, c := stage2kReader("1-9"), stage2kReader("1-12")
			c.Name = "Other 01 00"
			c.SerialNo = "OTHER"
			c.Index = 1
			rr := []pcsc.RawReader{a, c}
			b.set(rr, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA}, c.Name: {iccidHex: rmCardB}})
			if tc.mode == "watch" {
				for _, ev := range pcsc.DiffReaderSnapshots(nil, rr) {
					_ = m.HandleWatchEvent(ctx, ev)
				}
			} else {
				_ = m.SyncSnapshot(ctx, rr)
			}
			if tc.mode != "normal" && starts.Load() != 0 {
				t.Fatalf("canceled batch started engine: starts=%d", starts.Load())
			}
			for range 3 {
				if err := m.SyncSnapshot(bg, rr); err != nil {
					t.Fatal(err)
				}
			}
			n := 0
			for _, s := range m.Snapshots() {
				if s.Registered {
					n++
				}
			}
			if n != 2 || starts.Load() != 2 {
				t.Fatalf("fresh identical snapshots did not recover each slot once: online=%d starts=%d", n, starts.Load())
			}
		})
	}
}

func TestStage2KCanceledRestartRecoversAfterOldEngineStop(t *testing.T) {
	cases := []struct {
		name  string
		mode  string
		abort bool
	}{
		{name: "restart_manual", mode: "manual", abort: true},
		{name: "restart_proxy", mode: "proxy", abort: true},
		{name: "restart_policy", mode: "policy", abort: true},
		{name: "control_restart_manual", mode: "manual", abort: false},
		{name: "control_restart_proxy", mode: "proxy", abort: false},
		{name: "control_restart_policy", mode: "policy", abort: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bg := context.Background()
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			var starts, stops atomic.Int32
			var changed, hit atomic.Bool
			px := &rmFakeProxy{resolve: func(store.SimCard) (string, string, string, string, error) {
				if changed.Load() {
					if stops.Load() > 0 && hit.CompareAndSwap(false, true) && tc.abort {
						cancel()
					}
					return "127.0.0.1:20002", "two", "auto", "", nil
				}
				return "127.0.0.1:20001", "one", "auto", "", nil
			}}
			db, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				Proxies: px,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host:      h,
						startHook: func(string) error { starts.Add(1); return nil },
						stopHook:  func() error { stops.Add(1); return nil },
					}
				},
			})
			row, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "auto", AutoStart: true})
			if err != nil {
				t.Fatal(err)
			}
			a := stage2kReader("1-9")
			rr := []pcsc.RawReader{a}
			b.set(rr, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA}})
			if err := m.SyncSnapshot(bg, rr); err != nil {
				t.Fatal(err)
			}
			s := m.Snapshots()[0]
			if !s.Registered || starts.Load() != 1 {
				t.Fatalf("initial registration failed: snap=%+v starts=%d", s, starts.Load())
			}
			changed.Store(true)
			switch tc.mode {
			case "manual":
				err = m.ManualStart(ctx, s.ReaderID, ReaderTargetGuard{ExpectedICCID: rmCardA})
			case "proxy":
				m.OnProxyConfigChanged(ctx)
				err = ctx.Err()
			case "policy":
				v := "ims"
				_, err = m.UpdateCardPolicy(ctx, rmCardA, row.PolicyVersion, store.SimCardPolicyPatch{APNOverride: &v})
			}
			if !hit.Load() || stops.Load() != 1 || tc.abort != (ctx.Err() != nil) {
				t.Fatalf("missing stop-to-resolver transition: hit=%t stops=%d err=%v", hit.Load(), stops.Load(), err)
			}
			for range 3 {
				if err := m.SyncSnapshot(bg, rr); err != nil {
					t.Fatal(err)
				}
			}
			end := m.Snapshots()[0]
			if !end.Registered || starts.Load() != 2 || stops.Load() != 1 {
				t.Fatalf("no recovery after canceled restart: snap=%+v starts=%d stops=%d", end, starts.Load(), stops.Load())
			}
		})
	}
}

func TestStage2KLiveIMSIConflictingWithCachedPLMNBlocksStart(t *testing.T) {
	cases := []struct {
		name    string
		actual  string
		noAD    bool
		allowed bool
	}{
		{name: "mcc_changed", actual: "234150123456789", noAD: true, allowed: false},
		{name: "mnc_changed", actual: "310410123456789", noAD: true, allowed: false},
		{name: "control_readable_ad", actual: "234150123456789", noAD: false, allowed: false},
		{name: "control_same_imsi", actual: "310280123456789", noAD: true, allowed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			b := &stage2kBus{rmBackend: &rmBackend{}, noAD: tc.noAD}
			a := stage2kReader("1-9")
			rr := []pcsc.RawReader{a}
			b.set(rr, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA, imsi: tc.actual, mnc: "15"}})
			var starts atomic.Int32
			var cfg struct{ IMSI, MCC, MNC, Proxy string }
			px := &rmFakeProxy{resolve: func(c store.SimCard) (string, string, string, string, error) {
				if c.MCC == "310" {
					return "127.0.0.1:21001", "US", "auto", "", nil
				}
				return "", "", "auto", "no mapping", errors.New("no mapping")
			}}
			db, m := stage2kManager(t, b, px, func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, startHook: func(raw string) error { starts.Add(1); return json.Unmarshal([]byte(raw), &cfg) }}
			})
			if _, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardA, IMSI: "310280123456789", MCC: "310", MNC: "280", ProxyMode: "auto", AutoStart: true}); err != nil {
				t.Fatal(err)
			}
			_ = m.SyncSnapshot(ctx, rr)
			s := m.Snapshots()[0]
			row, err := db.GetSimCard(rmCardA)
			if err != nil {
				t.Fatal(err)
			}
			if tc.allowed {
				if !s.Registered || starts.Load() != 1 || cfg.IMSI != tc.actual {
					t.Fatalf("consistent cached identity should work: snap=%+v starts=%d cfg=%+v", s, starts.Load(), cfg)
				}
			} else if s.Registered || starts.Load() != 0 || (row.IMSI == tc.actual && row.MCC+row.MNC == "310280") {
				t.Fatalf("inconsistent identity reached engine or DB: snap=%+v starts=%d row=%+v", s, starts.Load(), row)
			}
		})
	}
}

func stage2lCard(t *testing.T, v *store.V2Store, id string) {
	t.Helper()
	if _, err := v.UpsertSimCard(store.SimCard{ICCID: id, MCC: "310", ProxyMode: "direct", AutoStart: true}); err != nil {
		t.Fatal(err)
	}
}

func stage2lReader(port string) pcsc.RawReader {
	return pcsc.RawReader{Name: "Twin 00 00", SerialNo: "TWINS", CardPresent: true, USBPath: port, EventCounter: 1, ATR: []byte{0x3b, 0}}
}

type stage2lErrBackend struct {
	*rmBackend
	failName atomic.Value // string
}

func (b *stage2lErrBackend) Open(ctx context.Context, name string) (pcsc.Card, error) {
	if target, _ := b.failName.Load().(string); target != "" && name == target {
		return nil, errors.New("transient reader reset")
	}
	return b.rmBackend.Open(ctx, name)
}

type stage2lPINCard struct {
	*rmSimCard
	count atomic.Int32
}

func (c *stage2lPINCard) Transmit(cmd []byte) ([]byte, error) {
	if cmd[1] == 0x20 {
		if len(cmd) == 5 {
			return []byte{0x63, 0xc3}, nil
		}
		c.count.Add(1)
		return []byte{0x90, 0}, nil
	}
	return c.rmSimCard.Transmit(cmd)
}

type stage2lPINBus struct {
	*rmBackend
	c *stage2lPINCard
}

func (b *stage2lPINBus) Open(context.Context, string) (pcsc.Card, error) { return b.c, nil }

func TestStage2LLateEmptySlotSerialConflictPersists(t *testing.T) {
	cases := []struct {
		name     string
		watch    bool
		reopen   bool
		initial  bool
		lastPort string
	}{
		{name: "late_serial", watch: true},
		{name: "late_serial_reopen", watch: true, reopen: true},
		{name: "late_serial_new_port", watch: true, reopen: true, lastPort: "1-18"},
		{name: "control_already_shared", watch: true, reopen: true, initial: true},
		{name: "control_full_sync", watch: false, reopen: true, lastPort: "1-18"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "stage2l-obs.db")
			b := &rmBackend{}
			var mgr *ReaderManager
			var db *store.V2Store
			var dials atomic.Int32
			var onB atomic.Bool
			open := func() {
				var err error
				db, err = store.OpenV2(path)
				if err != nil {
					t.Fatal(err)
				}
				mgr = NewReaderManager(db, pcsc.NewWithBackend(b), ReaderManagerOptions{
					Proxies: &rmFakeProxy{},
					EngineFactory: func(host mobilecore.Host) VoWiFiEngine {
						var which string
						return &rmFakeEngine{
							host: host,
							startHook: func(raw string) error {
								var cfg struct {
									ICCID string `json:"iccid"`
								}
								err := json.Unmarshal([]byte(raw), &cfg)
								which = cfg.ICCID
								return err
							},
							cmdHook: func(raw string) (string, error) {
								var msg struct {
									Action string `json:"action"`
								}
								if err := json.Unmarshal([]byte(raw), &msg); err != nil {
									return "", err
								}
								if msg.Action == "dial" {
									dials.Add(1)
									onB.Store(which == rmCardB)
								}
								return `{"ok":true}`, nil
							},
						}
					},
				})
			}
			closeDB := func() {
				if err := mgr.Close(); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			open()
			defer closeDB()
			stage2lCard(t, db, rmCardA)
			stage2lCard(t, db, rmCardB)

			a := stage2lReader("1-9")
			other := stage2lReader("1-12")
			other.Name = "Twin 01 00"
			other.Index = 1
			var prev []pcsc.RawReader
			apply := func(rows ...pcsc.RawReader) {
				b.set(rows, map[string]*rmSimCard{
					a.Name:     {iccidHex: rmCardA},
					other.Name: {iccidHex: rmCardB},
				})
				if tc.watch {
					for _, ev := range pcsc.DiffReaderSnapshots(prev, rows) {
						if err := mgr.HandleWatchEvent(ctx, ev); err != nil && !errors.Is(err, pcsc.ErrAmbiguousReader) {
							t.Fatal(err)
						}
					}
				} else if err := mgr.SyncSnapshot(ctx, rows); err != nil && !errors.Is(err, pcsc.ErrAmbiguousReader) {
					t.Fatal(err)
				}
				prev = rows
			}

			x, y := a, other
			x.CardPresent = false
			y.CardPresent = false
			if !tc.initial {
				u, v := x, y
				u.SerialNo = ""
				v.SerialNo = ""
				apply(u, v)
			}
			obs := pcsc.ReaderObservations([]pcsc.RawReader{x, y})
			if !obs[0].SharedSlotSerial || !obs[1].SharedSlotSerial {
				t.Fatal("shared serial conflict not observable")
			}
			if tc.watch {
				evs := pcsc.DiffReaderSnapshots(prev, []pcsc.RawReader{x, y})
				conflicts := 0
				for _, ev := range evs {
					if ev.Type == pcsc.WatchSerialConflict {
						conflicts++
					}
				}
				if conflicts != 1 {
					t.Fatalf("expected 1 WatchSerialConflict event, got %d (%+v)", conflicts, evs)
				}
			}
			apply(x, y)
			if evs := pcsc.DiffReaderSnapshots(prev, prev); len(evs) != 0 {
				t.Fatalf("expected no repeated events on unchanged snapshot, got %+v", evs)
			}
			apply()
			if tc.reopen {
				closeDB()
				prev = nil
				open()
			}
			a.USBPath = ""
			apply(a)
			var extID string
			for _, s := range mgr.Snapshots() {
				if s.Registered && s.ICCID == rmCardA {
					if s.ReaderKey != "serial:TWINS#0" {
						t.Fatalf("unexpected reader key %s", s.ReaderKey)
					}
					ext, err := db.GetReaderDefaultSIPExtension(s.ReaderID)
					if err != nil {
						t.Fatal(err)
					}
					extID = ext.ID
				}
			}
			apply()
			other.Index = 0
			other.USBPath = tc.lastPort
			apply(other)
			accepted := false
			if extID != "" {
				_, err := mgr.DialSession(ctx, extID, "synthetic", "15550123")
				accepted = err == nil
			}
			onlineB := false
			for _, s := range mgr.Snapshots() {
				if s.Registered && s.ICCID == rmCardB {
					onlineB = true
				}
			}
			if extID != "" || dials.Load() != 0 || accepted || onB.Load() {
				t.Fatalf("known shared serial regained weak extension: extID=%q dials=%d accepted=%t onB=%t", extID, dials.Load(), accepted, onB.Load())
			}
			if (tc.lastPort != "") != onlineB {
				t.Fatalf("expected onlineB=%t for lastPort=%q, got %t", tc.lastPort != "", tc.lastPort, onlineB)
			}
		})
	}
}

func TestStage2LRescanPreservesDuplicateICCIDIncumbentOwner(t *testing.T) {
	cases := []struct {
		name string
		mode string
		move bool
	}{
		{name: "owner_rescan", mode: "rescan", move: false},
		{name: "owner_probe", mode: "probe", move: false},
		{name: "control_owner_steady", mode: "steady", move: false},
		{name: "control_remove", mode: "remove", move: true},
		{name: "control_changed_iccid", mode: "change", move: true},
		{name: "read_error_retains_owner", mode: "read_error", move: false},
		{name: "blank_euicc_releases_owner", mode: "blank_euicc", move: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			baseBus := &rmBackend{}
			errBus := &stage2lErrBackend{rmBackend: baseBus}
			esimFake := &rmFakeESIM{}
			db, err := store.OpenV2(filepath.Join(t.TempDir(), "stage2l-owner.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			m := NewReaderManager(db, pcsc.NewWithBackend(errBus), ReaderManagerOptions{
				Proxies: &rmFakeProxy{},
				ESIM:    esimFake,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{host: h}
				},
			})
			defer m.Close()

			stage2lCard(t, db, rmCardA)
			a, c := stage2lReader("1-9"), stage2lReader("1-12")
			c.Name = "Second 01 00"
			c.Index = 1
			c.SerialNo = "OTHER"
			rr := []pcsc.RawReader{a, c}
			cards := map[string]*rmSimCard{
				a.Name: {iccidHex: rmCardA, imsi: "310280111111111"},
				c.Name: {iccidHex: rmCardA, imsi: "310280222222222"},
			}
			baseBus.set(rr, cards)
			if err := m.SyncSnapshot(ctx, rr); err != nil {
				t.Fatal(err)
			}
			idA := readerIDByKey(t, m, "usb:1-9#0")
			idB := readerIDByKey(t, m, "usb:1-12#0")
			x, _ := m.Snapshot(idA)
			y, _ := m.Snapshot(idB)
			if !x.Registered || y.State != StateDuplicateICCIDConflict {
				t.Fatalf("unexpected initial ownership: A=%+v B=%+v", x, y)
			}
			ext, err := db.CreateSIPExtension(store.SIPExtension{
				Username:  "3112",
				Password:  "test",
				BindType:  "card",
				CardICCID: rmCardA,
				Enabled:   true,
			})
			if err != nil {
				t.Fatal(err)
			}

			switch tc.mode {
			case "rescan":
				if err := m.Rescan(ctx, idA); err != nil {
					t.Fatal(err)
				}
			case "probe":
				if err := m.ProbeSlot(ctx, idA); err != nil {
					t.Fatal(err)
				}
			case "steady":
				if err := m.SyncSnapshot(ctx, rr); err != nil {
					t.Fatal(err)
				}
			case "remove":
				baseBus.set(rr[1:], cards)
				if err := m.SyncSnapshot(ctx, rr[1:]); err != nil {
					t.Fatal(err)
				}
			case "change":
				cards[a.Name] = &rmSimCard{iccidHex: rmCardB}
				baseBus.set(rr, cards)
				if err := m.Rescan(ctx, idA); err != nil {
					t.Fatal(err)
				}
			case "read_error":
				errBus.failName.Store(a.Name)
				if err := m.Rescan(ctx, idA); err != nil {
					t.Fatal(err)
				}
				x, _ = m.Snapshot(idA)
				y, _ = m.Snapshot(idB)
				if x.State != StateCardIdentityUnknown || y.State != StateDuplicateICCIDConflict {
					t.Fatalf("transient read error must retain incumbent owner: A=%s B=%s", x.State, y.State)
				}
				if _, err := m.DialSession(ctx, ext.ID, "synthetic", "15550123"); err == nil {
					t.Fatal("transient read error must not route dial to duplicate slot B")
				}
				errBus.failName.Store("")
				if err := m.Rescan(ctx, idA); err != nil {
					t.Fatal(err)
				}
			case "blank_euicc":
				cards[a.Name] = &rmSimCard{iccidHex: "", mcc: "310", mnc: "280"}
				baseBus.set(rr, cards)
				esimFake.overview = func(context.Context, pcsc.Selector, string) (esim.Overview, error) {
					return esim.Overview{
						Chip:           esim.ChipInfo{EID: "89049032000000000000000000000001"},
						ProfileListOK:  true,
						BlankConfirmed: true,
					}, nil
				}
				if err := m.Rescan(ctx, idA); err != nil {
					t.Fatal(err)
				}
				x, _ = m.Snapshot(idA)
				if x.State != StateEUICCNoProfile {
					t.Fatalf("expected blank eUICC state on A, got %s", x.State)
				}
			}

			if _, err := m.DialSession(ctx, ext.ID, "synthetic", "15550123"); err != nil {
				t.Fatal(err)
			}
			x, _ = m.Snapshot(idA)
			y, _ = m.Snapshot(idB)
			if (y.Lease == LeaseCall) != tc.move || (x.Lease == LeaseCall) == tc.move {
				t.Fatalf("unexpected call lease after mode=%s: A=%s(lease=%s) B=%s(lease=%s)", tc.mode, x.State, x.Lease, y.State, y.Lease)
			}
		})
	}
}

func TestStage2LCancelDuringEngineStartRecoversOnce(t *testing.T) {
	cases := []struct {
		name      string
		mode      string
		interrupt bool
	}{
		{name: "late_first", mode: "first", interrupt: true},
		{name: "late_manual", mode: "manual", interrupt: true},
		{name: "late_rescan", mode: "rescan", interrupt: true},
		{name: "late_policy", mode: "policy", interrupt: true},
		{name: "control_first", mode: "first", interrupt: false},
		{name: "control_manual", mode: "manual", interrupt: false},
		{name: "control_policy", mode: "policy", interrupt: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bg := context.Background()
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			var starts, stops atomic.Int32
			var armed atomic.Bool
			db, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{
						host: h,
						startHook: func(string) error {
							starts.Add(1)
							if armed.Swap(false) && tc.interrupt {
								cancel()
							}
							return nil
						},
						stopHook: func() error {
							stops.Add(1)
							return nil
						},
					}
				},
			})
			stage2lCard(t, db, rmCardA)
			r := stage2lReader("1-9")
			rr := []pcsc.RawReader{r}
			b.set(rr, map[string]*rmSimCard{r.Name: {iccidHex: rmCardA}})
			if tc.mode != "first" {
				if err := m.SyncSnapshot(bg, rr); err != nil {
					t.Fatal(err)
				}
			}
			armed.Store(true)
			switch tc.mode {
			case "first":
				_ = m.SyncSnapshot(ctx, rr)
			case "manual":
				_ = m.ManualStart(ctx, m.Snapshots()[0].ReaderID, ReaderTargetGuard{ExpectedICCID: rmCardA})
			case "rescan":
				_ = m.Rescan(ctx, m.Snapshots()[0].ReaderID)
			case "policy":
				apn := "ims"
				_, _ = m.UpdateCardPolicy(ctx, rmCardA, 1, store.SimCardPolicyPatch{APNOverride: &apn})
			}
			if armed.Load() || tc.interrupt != (ctx.Err() != nil) {
				t.Fatalf("unexpected start cancellation state: armed=%t ctxErr=%v", armed.Load(), ctx.Err())
			}
			before := starts.Load()
			for range 3 {
				if err := m.SyncSnapshot(bg, rr); err != nil {
					t.Fatal(err)
				}
			}
			end := m.Snapshots()[0]
			wantStarts := before
			if tc.interrupt {
				wantStarts++
			}
			if !end.Registered || starts.Load() != wantStarts || starts.Load()-stops.Load() != 1 {
				t.Fatalf("expected single live engine after fresh snapshots: reg=%t starts=%d want=%d stops=%d state=%s", end.Registered, starts.Load(), wantStarts, stops.Load(), end.State)
			}
		})
	}

	t.Run("control_pin_submitted_once", func(t *testing.T) {
		bg := context.Background()
		ctx, cancel := context.WithCancel(bg)
		defer cancel()
		db, err := store.OpenV2(filepath.Join(t.TempDir(), "stage2l-pin-once.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.UpsertSimCard(store.SimCard{
			ICCID: rmCardA, IMSI: "310280123456789", MCC: "310", MNC: "280",
			PIN: "1234", AutoStart: true, ProxyMode: "auto",
		}); err != nil {
			t.Fatal(err)
		}
		rr := []pcsc.RawReader{stage2lReader("1-9")}
		b := &stage2lPINBus{&rmBackend{readers: rr}, &stage2lPINCard{rmSimCard: &rmSimCard{iccidHex: rmCardA}}}
		var starts atomic.Int32
		m := NewReaderManager(db, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, startHook: func(string) error {
					starts.Add(1)
					cancel()
					return nil
				}}
			},
		})
		defer m.Close()
		_ = m.SyncSnapshot(ctx, rr)
		for range 3 {
			if err := m.SyncSnapshot(bg, rr); err != nil {
				t.Fatal(err)
			}
		}
		if starts.Load() != 1 || b.c.count.Load() != 1 || m.Snapshots()[0].Registered {
			t.Fatalf("PIN attempt must not replay: starts=%d pinCount=%d snap=%+v", starts.Load(), b.c.count.Load(), m.Snapshots()[0])
		}
	})
}

func TestStage2LStaleCachedCountryAllowsLiveAutoLookupWithoutPIN(t *testing.T) {
	cases := []struct {
		name    string
		initial string
		mode    string
		live    bool
		allow   bool
	}{
		{name: "country_rescan", initial: "old", mode: "rescan", live: true, allow: true},
		{name: "country_manual", initial: "old", mode: "manual", live: true, allow: true},
		{name: "control_country_cold", initial: "cold", mode: "normal", live: true, allow: true},
		{name: "control_country_both", initial: "both", mode: "normal", live: true, allow: true},
		{name: "control_country_missing", initial: "old", mode: "normal", live: false, allow: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bg := context.Background()
			var starts atomic.Int32
			var cfg struct{ MCC, MNC, Proxy string }
			p := &rmFakeProxy{resolve: func(c store.SimCard) (string, string, string, string, error) {
				if c.MCC == "234" && tc.live {
					return "127.0.0.1:21002", "UK", "auto", "", nil
				}
				if c.MCC == "310" && tc.initial == "both" {
					return "127.0.0.1:21001", "US", "auto", "", nil
				}
				return "", "", "auto", "no country exit", errors.New("no mapping")
			}}
			db, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{
				Proxies: p,
				EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
					return &rmFakeEngine{host: h, startHook: func(raw string) error {
						starts.Add(1)
						return json.Unmarshal([]byte(raw), &cfg)
					}}
				},
			})
			card := store.SimCard{ICCID: rmCardA, MCC: "310", MNC: "280", IMSI: "310280123456789", ProxyMode: "auto", AutoStart: true}
			if tc.initial == "cold" {
				card.MCC = ""
				card.MNC = ""
				card.IMSI = ""
			}
			if _, err := db.UpsertSimCard(card); err != nil {
				t.Fatal(err)
			}
			a := stage2lReader("1-9")
			rr := []pcsc.RawReader{a}
			b.set(rr, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA, imsi: "234150123456789", mnc: "15"}})
			if err := m.SyncSnapshot(bg, rr); err != nil {
				t.Fatal(err)
			}
			id := m.Snapshots()[0].ReaderID
			if tc.mode == "rescan" {
				if err := m.Rescan(bg, id); err != nil {
					t.Fatal(err)
				}
			}
			if tc.mode == "manual" {
				if err := m.ManualStart(bg, id, ReaderTargetGuard{ExpectedICCID: rmCardA}); err != nil {
					t.Fatal(err)
				}
			}
			end := m.Snapshots()[0]
			row, err := db.GetSimCard(rmCardA)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.allow {
				if end.State != StateWaitingProxy || starts.Load() != 0 {
					t.Fatalf("missing live exit must stay waiting_proxy: state=%s starts=%d", end.State, starts.Load())
				}
				return
			}
			if !end.Registered || cfg.Proxy != "127.0.0.1:21002" || cfg.MCC != "234" || cfg.MNC != "15" || row.MCC != "234" {
				t.Fatalf("stale cached exit vetoed live country: snap=%+v cfg=%+v dbMCC=%s", end, cfg, row.MCC)
			}
		})
	}

	t.Run("control_pin_no_exit_no_pin", func(t *testing.T) {
		bg := context.Background()
		db, err := store.OpenV2(filepath.Join(t.TempDir(), "stage2l-pin-no-exit.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.UpsertSimCard(store.SimCard{
			ICCID: rmCardA, IMSI: "310280123456789", MCC: "310", MNC: "280",
			PIN: "1234", AutoStart: true, ProxyMode: "auto",
		}); err != nil {
			t.Fatal(err)
		}
		rr := []pcsc.RawReader{stage2lReader("1-9")}
		b := &stage2lPINBus{&rmBackend{readers: rr}, &stage2lPINCard{rmSimCard: &rmSimCard{iccidHex: rmCardA}}}
		var starts atomic.Int32
		p := &rmFakeProxy{resolve: func(store.SimCard) (string, string, string, string, error) {
			return "", "", "auto", "no mapping", errors.New("no mapping")
		}}
		m := NewReaderManager(db, pcsc.NewWithBackend(b), ReaderManagerOptions{
			Proxies: p,
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, startHook: func(string) error {
					starts.Add(1)
					return nil
				}}
			},
		})
		defer m.Close()
		if err := m.SyncSnapshot(bg, rr); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if err := m.SyncSnapshot(bg, rr); err != nil {
				t.Fatal(err)
			}
		}
		if starts.Load() != 0 || b.c.count.Load() != 0 || m.Snapshots()[0].State != StateWaitingProxy {
			t.Fatalf("PIN card without exit must not probe or submit PIN: starts=%d pinCount=%d snap=%+v", starts.Load(), b.c.count.Load(), m.Snapshots()[0])
		}
	})
}

type stage2mBus struct {
	*rmBackend
	hold   atomic.Bool
	inside chan struct{}
	resume chan struct{}
}

func (b *stage2mBus) Open(ctx context.Context, name string) (pcsc.Card, error) {
	card, err := b.rmBackend.Open(ctx, name)
	if name == "Alpha 00 00" && b.hold.Swap(false) {
		close(b.inside)
		<-b.resume
	}
	return card, err
}

type stage2mRig struct {
	db                  *store.V2Store
	m                   *ReaderManager
	b                   *stage2mBus
	aID, bID, ext, path string
	rows                []pcsc.RawReader
	cards               map[string]*rmSimCard
	done                chan struct{}
	pending             atomic.Bool
	sms, dial, stop     atomic.Int32
}

func stage2mNew(t *testing.T, pair bool) *stage2mRig {
	t.Helper()
	r := &stage2mRig{
		path: filepath.Join(t.TempDir(), "stage2m.db"),
		done: make(chan struct{}),
		b: &stage2mBus{
			rmBackend: &rmBackend{},
			inside:    make(chan struct{}),
			resume:    make(chan struct{}),
		},
	}
	db, err := store.OpenV2(r.path)
	if err != nil {
		t.Fatal(err)
	}
	r.db = db
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
		t.Fatal(err)
	}
	r.m = NewReaderManager(db, pcsc.NewWithBackend(r.b), ReaderManagerOptions{
		Proxies: &rmFakeProxy{},
		EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			f := &rmFakeEngine{host: h}
			f.stopHook = func() error {
				r.stop.Add(1)
				if r.pending.Swap(false) {
					return errors.New("simulated pending teardown")
				}
				return nil
			}
			f.cmdHook = func(raw string) (string, error) {
				if strings.Contains(raw, `"sms"`) {
					r.sms.Add(1)
				}
				if strings.Contains(raw, `"dial"`) {
					r.dial.Add(1)
				}
				return `{"ok":true}`, nil
			}
			return &stage2dWaitEngine{rmFakeEngine: f, done: r.done}
		},
	})
	t.Cleanup(func() { _ = r.m.Close() })
	a := pcsc.RawReader{Name: "Alpha 00 00", USBPath: "1-9", SerialNo: "AA", EventCounter: 1, CardPresent: true, ATR: []byte{0x3b, 1}}
	b := pcsc.RawReader{Name: "Beta 01 00", USBPath: "1-12", SerialNo: "BB", EventCounter: 1, CardPresent: true, Index: 1, ATR: []byte{0x3b, 2}}
	r.rows = []pcsc.RawReader{a}
	r.cards = map[string]*rmSimCard{a.Name: {iccidHex: rmCardA, imsi: "310280111111111"}}
	if pair {
		r.rows = append(r.rows, b)
		r.cards[b.Name] = &rmSimCard{iccidHex: rmCardA, imsi: "310280222222222"}
	}
	r.b.set(r.rows, r.cards)
	if err := r.m.SyncSnapshot(context.Background(), r.rows); err != nil {
		t.Fatal(err)
	}
	r.aID = readerIDByKey(t, r.m, "usb:1-9#0")
	if pair {
		r.bID = readerIDByKey(t, r.m, "usb:1-12#0")
		y, _ := r.m.Snapshot(r.bID)
		if y.State != StateDuplicateICCIDConflict {
			t.Fatalf("expected conflict on B, got %s", y.State)
		}
	}
	x, _ := r.m.Snapshot(r.aID)
	if !x.Registered {
		t.Fatalf("expected A registered, got %s", x.State)
	}
	ext, err := db.CreateSIPExtension(store.SIPExtension{
		Username: "3131", Password: "demo", Enabled: true, BindType: "card", CardICCID: rmCardA,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.ext = ext.ID
	return r
}

func (r *stage2mRig) checkDial(t *testing.T, mode string, toB bool) {
	t.Helper()
	_, err := r.m.DialSession(context.Background(), r.ext, "synthetic", "15550131")
	a, _ := r.m.Snapshot(r.aID)
	b, _ := r.m.Snapshot(r.bID)
	row, getErr := r.m.store.GetSimCard(rmCardA)
	if getErr != nil {
		t.Fatal(getErr)
	}
	if err != nil || (b.Lease == LeaseCall) != toB || (a.Lease == LeaseCall) == toB || r.dial.Load() != 1 || (row.IMSI == "310280222222222") != toB {
		t.Fatalf("mode=%s wantB=%t err=%v leaseA=%s leaseB=%s dial=%d A=%s B=%s imsi=%s",
			mode, toB, err, a.Lease, b.Lease, r.dial.Load(), a.State, b.State, row.IMSI)
	}
}

func (r *stage2mRig) event(t *testing.T, rows []pcsc.RawReader, want pcsc.WatchEventType) error {
	t.Helper()
	evs := pcsc.DiffReaderSnapshots(r.rows, rows)
	if len(evs) != 1 || evs[0].Type != want {
		t.Fatalf("unexpected event set: %+v", evs)
	}
	r.b.set(rows, r.cards)
	return r.m.HandleWatchEvent(context.Background(), evs[0])
}

func (r *stage2mRig) blockUSB19(t *testing.T) func() {
	t.Helper()
	return r.blockSQL(t, `CREATE TRIGGER obs_fail BEFORE UPDATE ON readers WHEN OLD.usb_path='1-9' BEGIN SELECT RAISE(ABORT,'fixture metadata write unavailable'); END`)
}

func (r *stage2mRig) blockSQL(t *testing.T, ddl string) func() {
	t.Helper()
	db, err := sql.Open("sqlite", r.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	return func() {
		if _, err := db.Exec("DROP TRIGGER IF EXISTS obs_fail"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStage2MDuplicateOwnerPreservedOnPendingAndCounterEvents(t *testing.T) {
	cases := []struct {
		name string
		mode string
	}{
		{name: "pending_owner", mode: "pending"},
		{name: "sync_counter", mode: "sync"},
		{name: "watch_counter", mode: "watch"},
		{name: "pending_watch", mode: "pending_watch"},
		{name: "control_normal_owner", mode: "normal"},
		{name: "control_pending_move", mode: "pending_newcard"},
		{name: "control_sync_move", mode: "sync_newcard"},
		{name: "control_watch_move", mode: "watch_newcard"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := stage2mNew(t, true)
			ctx := context.Background()
			move := strings.Contains(tc.mode, "newcard")
			if move {
				r.cards[r.rows[0].Name] = &rmSimCard{iccidHex: rmCardB}
			}
			isPending := strings.HasPrefix(tc.mode, "pending")
			r.pending.Store(isPending)
			var err error
			switch tc.mode {
			case "pending", "pending_newcard", "normal":
				err = r.m.Rescan(ctx, r.aID)
			default:
				next := append([]pcsc.RawReader(nil), r.rows...)
				next[0].EventCounter += 2
				if strings.Contains(tc.mode, "watch") {
					err = r.event(t, next, pcsc.WatchCardSwapped)
				} else {
					r.b.set(next, r.cards)
					err = r.m.SyncSnapshot(ctx, next)
				}
			}
			if isPending {
				if !errors.Is(err, ErrTeardownPending) {
					close(r.done)
					t.Fatalf("expected ErrTeardownPending, got %v", err)
				}
				before, _ := r.m.Snapshot(r.bID)
				close(r.done)
				if before.Registered {
					t.Fatal("B registered before teardown finished")
				}
				if !stage2dWait(t, func() bool {
					a, _ := r.m.Snapshot(r.aID)
					b, _ := r.m.Snapshot(r.bID)
					return (a.Registered && b.State == StateDuplicateICCIDConflict) ||
						(b.Registered && (a.State == StateDuplicateICCIDConflict || (a.State == StateStandby && a.ICCID == rmCardB)))
				}) {
					t.Fatal("reprobe did not settle after teardown")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			r.checkDial(t, tc.mode, move)
		})
	}
}

func TestStage2MMetadataWriteFailureRespectsPhysicalEvidence(t *testing.T) {
	watchCases := []struct {
		name string
		swap bool
		fail bool
		full bool
	}{
		{name: "watch_removal_db_fault", swap: false, fail: true},
		{name: "watch_swap_db_fault", swap: true, fail: true},
		{name: "control_watch_removal", swap: false, fail: false},
		{name: "control_watch_swap", swap: true, fail: false},
		{name: "sync_removed_db_fault", swap: false, fail: true, full: true},
		{name: "sync_swap_db_fault", swap: true, fail: true, full: true},
	}
	for _, tc := range watchCases {
		t.Run(tc.name, func(t *testing.T) {
			r := stage2mNew(t, false)
			old, _ := r.m.Snapshot(r.aID)
			guard := ReaderTargetGuard{ExpectedSlotVersion: old.SlotVersion, ExpectedICCID: rmCardA}
			if tc.fail {
				unblock := r.blockUSB19(t)
				defer unblock()
			}
			next := append([]pcsc.RawReader(nil), r.rows...)
			kind := pcsc.WatchCardRemoved
			if tc.swap {
				kind = pcsc.WatchCardSwapped
				next[0].EventCounter += 2
				r.cards[next[0].Name] = &rmSimCard{iccidHex: rmCardB}
			} else {
				next[0].CardPresent = false
				delete(r.cards, next[0].Name)
			}
			var err error
			if tc.full {
				r.b.set(next, r.cards)
				err = r.m.SyncSnapshot(context.Background(), next)
			} else {
				err = r.event(t, next, kind)
			}
			if tc.fail && (err == nil || !strings.Contains(err.Error(), "fixture metadata")) {
				t.Fatalf("expected metadata fault error, got %v", err)
			}
			if !tc.fail && err != nil {
				t.Fatal(err)
			}
			_, sendErr := r.m.SendSMS(context.Background(), r.aID, guard, "15550131", "synthetic")
			_, dialErr := r.m.DialSession(context.Background(), r.ext, "synthetic", "15550131")
			x, _ := r.m.Snapshot(r.aID)
			if x.Registered || x.SlotVersion == old.SlotVersion || r.stop.Load() == 0 || r.sms.Load() != 0 || r.dial.Load() != 0 || sendErr == nil || dialErr == nil {
				t.Fatalf("stale runtime remained callable: reg=%t sameGen=%t stops=%d sms=%d dial=%d sendErr=%v dialErr=%v",
					x.Registered, x.SlotVersion == old.SlotVersion, r.stop.Load(), r.sms.Load(), r.dial.Load(), sendErr, dialErr)
			}
		})
	}

	syncCases := []struct {
		name string
		pair bool
		fail bool
	}{
		{name: "sync_unchanged_db_call", pair: false, fail: true},
		{name: "sync_unchanged_db_owner", pair: true, fail: true},
		{name: "control_sync_unchanged_call", pair: false, fail: false},
		{name: "control_sync_unchanged_owner", pair: true, fail: false},
	}
	for _, tc := range syncCases {
		t.Run(tc.name, func(t *testing.T) {
			r := stage2mNew(t, tc.pair)
			ctx := context.Background()
			before, _ := r.m.Snapshot(r.aID)
			if !tc.pair {
				if _, err := r.m.DialSession(ctx, r.ext, "synthetic", "15550131"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.fail {
				unblock := r.blockUSB19(t)
				defer unblock()
			}
			err := r.m.SyncSnapshot(ctx, r.rows)
			if tc.fail && (err == nil || !strings.Contains(err.Error(), "fixture metadata")) {
				t.Fatalf("expected metadata fault error, got %v", err)
			}
			if !tc.fail && err != nil {
				t.Fatal(err)
			}
			after, _ := r.m.Snapshot(r.aID)
			if tc.pair {
				r.checkDial(t, tc.name, false)
			}
			if before.SlotVersion != after.SlotVersion || !after.Registered || r.stop.Load() != 0 || (!tc.pair && after.Lease != LeaseCall) {
				t.Fatalf("unchanged hardware disturbed: beforeVer=%s afterVer=%s reg=%t stops=%d lease=%s",
					before.SlotVersion, after.SlotVersion, after.Registered, r.stop.Load(), after.Lease)
			}
		})
	}

	restoreCases := []struct {
		name  string
		watch bool
		auto  bool
	}{
		{name: "restore_watch_auto", watch: true, auto: true},
		{name: "restore_watch_standby", watch: true, auto: false},
		{name: "restore_full_auto", watch: false, auto: true},
		{name: "restore_full_standby", watch: false, auto: false},
	}
	for _, tc := range restoreCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			r := stage2mNew(t, false)
			prev, _ := r.m.Snapshot(r.aID)
			if _, err := r.m.store.UpsertSimCard(store.SimCard{ICCID: rmCardB, AutoStart: tc.auto, ProxyMode: "direct", MCC: "310"}); err != nil {
				t.Fatal(err)
			}
			healthy := r.blockUSB19(t)
			next := append([]pcsc.RawReader(nil), r.rows...)
			next[0].EventCounter += 2
			r.cards[next[0].Name] = &rmSimCard{iccidHex: rmCardB}
			var err error
			if tc.watch {
				err = r.event(t, next, pcsc.WatchCardSwapped)
			} else {
				r.b.set(next, r.cards)
				err = r.m.SyncSnapshot(ctx, next)
			}
			if err == nil || !strings.Contains(err.Error(), "fixture metadata") {
				t.Fatalf("missing fault: %v", err)
			}
			mid, _ := r.m.Snapshot(r.aID)
			if mid.Registered || mid.SlotVersion == prev.SlotVersion {
				t.Fatal("stale session remained active during fault")
			}
			healthy()
			if err := r.m.SyncSnapshot(ctx, next); err != nil {
				t.Fatal(err)
			}
			first, _ := r.m.Snapshot(r.aID)
			if err := r.m.SyncSnapshot(ctx, next); err != nil {
				t.Fatal(err)
			}
			final, _ := r.m.Snapshot(r.aID)
			_, dialErr := r.m.DialSession(ctx, r.ext, "stale", "15550131")
			if final.ICCID != rmCardB || final.Registered != tc.auto || first.SlotVersion != final.SlotVersion || dialErr == nil || r.dial.Load() != 0 || r.stop.Load() != 1 {
				t.Fatalf("bad recovery: final=%+v firstVer=%s finalVer=%s dialErr=%v dial=%d stop=%d",
					final, first.SlotVersion, final.SlotVersion, dialErr, r.dial.Load(), r.stop.Load())
			}
		})
	}
}

func TestStage2MReadOverlapUnplugReleasesOwnershipOnHardwareIdle(t *testing.T) {
	cases := []struct {
		name         string
		removeReader bool
		hold         bool
	}{
		{name: "read_unplug_reader", removeReader: true, hold: true},
		{name: "read_unplug_card", removeReader: false, hold: true},
		{name: "control_unplug_reader", removeReader: true, hold: false},
		{name: "control_unplug_card", removeReader: false, hold: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := stage2mNew(t, true)
			ctx := context.Background()
			resumed := make(chan error, 1)
			if tc.hold {
				r.b.hold.Store(true)
				go func() { resumed <- r.m.Rescan(ctx, r.aID) }()
				select {
				case <-r.b.inside:
				case <-time.After(3 * time.Second):
					close(r.b.resume)
					t.Fatal("rescan did not block in Open")
				}
			}
			next := append([]pcsc.RawReader(nil), r.rows...)
			kind := pcsc.WatchCardRemoved
			if tc.removeReader {
				kind = pcsc.WatchReaderRemoved
				next = next[1:]
			} else {
				next[0].CardPresent = false
			}
			err := r.event(t, next, kind)
			bSnap, _ := r.m.Snapshot(r.bID)
			if tc.hold {
				close(r.b.resume)
				if bSnap.Registered {
					t.Fatal("premature handover before hardware exited")
				}
				if !errors.Is(<-resumed, context.Canceled) {
					t.Fatal("expected canceled rescan")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.hold {
				if !stage2dWait(t, func() bool { x, _ := r.m.Snapshot(r.bID); return x.Registered }) {
					t.Fatal("B did not automatically take over after hardware became idle")
				}
			}
			before, _ := r.m.Snapshot(r.bID)
			if !before.Registered {
				if err := r.m.ProbeSlot(ctx, r.bID); err != nil {
					t.Fatal(err)
				}
			}
			if !before.Registered || r.m.isCardOwner(r.aID, rmCardA) {
				t.Fatalf("expected auto takeover and A released: bReg=%t aStillOwner=%t",
					before.Registered, r.m.isCardOwner(r.aID, rmCardA))
			}
			r.checkDial(t, tc.name, true)
		})
	}
}

func TestStage2MFailedObservationConcurrencyAndEdgeHardening(t *testing.T) {
	for _, evType := range []pcsc.WatchEventType{pcsc.WatchCardRemoved, pcsc.WatchCardSwapped} {
		t.Run("delayed_failed_event_cannot_kill_new_gen_"+string(evType), func(t *testing.T) {
			r := stage2mNew(t, false)
			ctx := context.Background()
			if _, err := r.db.UpsertSimCard(store.SimCard{ICCID: rmCardB, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
				t.Fatal(err)
			}
			extB, err := r.db.CreateSIPExtension(store.SIPExtension{
				Username: "3132", Password: "demo", Enabled: true, BindType: "card", CardICCID: rmCardB,
			})
			if err != nil {
				t.Fatal(err)
			}
			unblock := r.blockUSB19(t)
			paused := make(chan struct{})
			resume := make(chan struct{})
			var once sync.Once
			r.m.mu.Lock()
			r.m.failedObsHook = func(pcsc.RawReader, pcsc.WatchEventType) {
				once.Do(func() {
					close(paused)
					<-resume
				})
			}
			r.m.mu.Unlock()

			stale := append([]pcsc.RawReader(nil), r.rows...)
			if evType == pcsc.WatchCardRemoved {
				stale[0].CardPresent = false
			} else {
				stale[0].EventCounter += 2
			}
			ev := pcsc.WatchEvent{Type: evType, Reader: stale[0]}
			errCh := make(chan error, 1)
			go func() {
				errCh <- r.m.HandleWatchEvent(ctx, ev)
			}()
			select {
			case <-paused:
			case <-time.After(3 * time.Second):
				close(resume)
				t.Fatal("failedObservation did not pause")
			}

			// Recover DB and register a newer generation (card B) on the same slot.
			unblock()
			r.m.mu.Lock()
			r.m.failedObsHook = nil
			r.m.mu.Unlock()
			fresh := append([]pcsc.RawReader(nil), r.rows...)
			fresh[0].EventCounter += 4
			r.cards[fresh[0].Name] = &rmSimCard{iccidHex: rmCardB}
			r.b.set(fresh, r.cards)
			if err := r.m.SyncSnapshot(ctx, fresh); err != nil {
				close(resume)
				t.Fatal(err)
			}
			snapB, _ := r.m.Snapshot(r.aID)
			if !snapB.Registered || snapB.ICCID != rmCardB {
				close(resume)
				t.Fatalf("expected card B registered, got %+v", snapB)
			}
			stopsBefore := r.stop.Load()

			close(resume)
			staleErr := <-errCh
			if staleErr == nil || !strings.Contains(staleErr.Error(), "fixture metadata") {
				t.Fatalf("expected stale metadata error, got %v", staleErr)
			}
			after, _ := r.m.Snapshot(r.aID)
			if !after.Registered || after.ICCID != rmCardB || after.SlotVersion != snapB.SlotVersion || !r.m.isCardOwner(r.aID, rmCardB) || r.stop.Load() != stopsBefore {
				t.Fatalf("delayed failed event disturbed new generation: before=%+v after=%+v stops=%d->%d owner=%t",
					snapB, after, stopsBefore, r.stop.Load(), r.m.isCardOwner(r.aID, rmCardB))
			}
			if _, err := r.m.DialSession(ctx, extB.ID, "new-gen", "15550132"); err != nil {
				t.Fatalf("expected DialSession on card B to succeed: %v", err)
			}
		})
	}

	t.Run("delayed_weak_key_event_cannot_touch_promoted_usb_slot", func(t *testing.T) {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "stage2m-weak.db")
		db, err := store.OpenV2(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardB, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
			t.Fatal(err)
		}
		extB, err := db.CreateSIPExtension(store.SIPExtension{
			Username: "3133", Password: "demo", Enabled: true, BindType: "card", CardICCID: rmCardB,
		})
		if err != nil {
			t.Fatal(err)
		}
		var stops atomic.Int32
		bus := &rmBackend{}
		m := NewReaderManager(db, pcsc.NewWithBackend(bus), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{host: h, stopHook: func() error { stops.Add(1); return nil }}
			},
		})
		defer m.Close()

		weak := pcsc.RawReader{Name: "Weak 00 00", SerialNo: "S1", EventCounter: 1, CardPresent: true, ATR: []byte{0x3b, 1}}
		cards := map[string]*rmSimCard{weak.Name: {iccidHex: rmCardA}}
		bus.set([]pcsc.RawReader{weak}, cards)
		if err := m.SyncSnapshot(ctx, []pcsc.RawReader{weak}); err != nil {
			t.Fatal(err)
		}
		rid := readerIDByKey(t, m, "serial:S1#0")

		sqlDB, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer sqlDB.Close()
		if _, err := sqlDB.Exec(`CREATE TRIGGER weak_fail BEFORE UPDATE ON readers WHEN OLD.serial_no='S1' BEGIN SELECT RAISE(ABORT,'fixture metadata write unavailable'); END`); err != nil {
			t.Fatal(err)
		}
		paused := make(chan struct{})
		resume := make(chan struct{})
		var once sync.Once
		m.mu.Lock()
		m.failedObsHook = func(pcsc.RawReader, pcsc.WatchEventType) {
			once.Do(func() { close(paused); <-resume })
		}
		m.mu.Unlock()
		removedWeak := weak
		removedWeak.CardPresent = false
		errCh := make(chan error, 1)
		go func() {
			errCh <- m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: removedWeak})
		}()
		select {
		case <-paused:
		case <-time.After(3 * time.Second):
			close(resume)
			t.Fatal("weak failedObservation did not pause")
		}
		if _, err := sqlDB.Exec("DROP TRIGGER weak_fail"); err != nil {
			close(resume)
			t.Fatal(err)
		}
		m.mu.Lock()
		m.failedObsHook = nil
		m.mu.Unlock()

		promoted := weak
		promoted.USBPath = "1-9"
		promoted.EventCounter = 3
		cards[promoted.Name] = &rmSimCard{iccidHex: rmCardB}
		bus.set([]pcsc.RawReader{promoted}, cards)
		if err := m.SyncSnapshot(ctx, []pcsc.RawReader{promoted}); err != nil {
			close(resume)
			t.Fatal(err)
		}
		snapB, _ := m.Snapshot(rid)
		if !snapB.Registered || snapB.ReaderKey != "usb:1-9#0" || snapB.ICCID != rmCardB {
			close(resume)
			t.Fatalf("expected promoted slot with card B, got %+v", snapB)
		}
		stopsBefore := stops.Load()
		close(resume)
		if err := <-errCh; err == nil || !strings.Contains(err.Error(), "fixture metadata") {
			t.Fatalf("expected weak metadata error, got %v", err)
		}
		after, _ := m.Snapshot(rid)
		if !after.Registered || after.ReaderKey != "usb:1-9#0" || after.ICCID != rmCardB || after.SlotVersion != snapB.SlotVersion || stops.Load() != stopsBefore {
			t.Fatalf("stale weak event disturbed promoted slot: before=%+v after=%+v stops=%d->%d", snapB, after, stopsBefore, stops.Load())
		}
		if _, err := m.DialSession(ctx, extB.ID, "promoted", "15550133"); err != nil {
			t.Fatalf("expected DialSession on promoted card B to succeed: %v", err)
		}
	})

	t.Run("ambiguous_observation_does_not_affect_existing_slot", func(t *testing.T) {
		r := stage2mNew(t, false)
		before, _ := r.m.Snapshot(r.aID)
		for _, rk := range []string{"", "usb:1-9#0"} {
			amb := r.rows[0]
			amb.CardPresent = false
			amb.IdentityAmbiguous = true
			amb.ReaderKey = rk
			err := r.m.HandleWatchEvent(context.Background(), pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: amb})
			if !errors.Is(err, pcsc.ErrAmbiguousReader) {
				t.Fatalf("expected ErrAmbiguousReader for key=%q, got %v", rk, err)
			}
		}
		after, _ := r.m.Snapshot(r.aID)
		if !after.Registered || after.SlotVersion != before.SlotVersion || r.stop.Load() != 0 {
			t.Fatalf("ambiguous event disturbed existing slot: before=%+v after=%+v stops=%d", before, after, r.stop.Load())
		}
	})

	t.Run("whole_database_unavailable", func(t *testing.T) {
		for _, mode := range []string{"unchanged_sync", "watch_removed", "watch_swapped"} {
			t.Run(mode, func(t *testing.T) {
				r := stage2mNew(t, false)
				ctx := context.Background()
				before, _ := r.m.Snapshot(r.aID)
				guard := ReaderTargetGuard{ExpectedSlotVersion: before.SlotVersion, ExpectedICCID: rmCardA}
				if mode == "unchanged_sync" {
					if _, err := r.m.DialSession(ctx, r.ext, "live", "15550131"); err != nil {
						t.Fatal(err)
					}
				}
				if err := r.db.Close(); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "unchanged_sync":
					err := r.m.SyncSnapshot(ctx, r.rows)
					if err == nil {
						t.Fatal("expected error when DB is closed")
					}
					after, _ := r.m.Snapshot(r.aID)
					if !after.Registered || after.SlotVersion != before.SlotVersion || after.Lease != LeaseCall || r.stop.Load() != 0 {
						t.Fatalf("unchanged sync with closed DB disturbed live call: after=%+v stops=%d", after, r.stop.Load())
					}
				case "watch_removed", "watch_swapped":
					next := append([]pcsc.RawReader(nil), r.rows...)
					kind := pcsc.WatchCardRemoved
					if mode == "watch_swapped" {
						kind = pcsc.WatchCardSwapped
						next[0].EventCounter += 2
					} else {
						next[0].CardPresent = false
					}
					err := r.event(t, next, kind)
					if err == nil {
						t.Fatal("expected error when DB is closed")
					}
					after, _ := r.m.Snapshot(r.aID)
					_, smsErr := r.m.SendSMS(ctx, r.aID, guard, "15550131", "synthetic")
					_, manDialErr := r.m.ManualDial(ctx, r.aID, guard, "15550131")
					_, sipDialErr := r.m.DialSession(ctx, r.ext, "stale", "15550131")
					if after.Registered || after.SlotVersion == before.SlotVersion || r.stop.Load() == 0 ||
						r.sms.Load() != 0 || r.dial.Load() != 0 || smsErr == nil || manDialErr == nil || sipDialErr == nil {
						t.Fatalf("closed DB physical event failed to block stale commands: after=%+v stops=%d sms=%d dial=%d errs=%v/%v/%v",
							after, r.stop.Load(), r.sms.Load(), r.dial.Load(), smsErr, manDialErr, sipDialErr)
					}
					if mode == "watch_removed" && r.m.isCardOwner(r.aID, rmCardA) {
						t.Fatal("removed card ownership should be released even when DB is closed")
					}
				}
			})
		}
	})
}

func stage2nNew(t *testing.T, initial context.Context, a pcsc.RawReader) *stage2mRig {
	t.Helper()
	r := &stage2mRig{
		path: filepath.Join(t.TempDir(), "stage2n.db"),
		done: make(chan struct{}),
		b: &stage2mBus{
			rmBackend: &rmBackend{},
			inside:    make(chan struct{}),
			resume:    make(chan struct{}),
		},
	}
	db, err := store.OpenV2(r.path)
	if err != nil {
		t.Fatal(err)
	}
	r.db = db
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
		t.Fatal(err)
	}
	r.m = NewReaderManager(db, pcsc.NewWithBackend(r.b), ReaderManagerOptions{
		Proxies: &rmFakeProxy{},
		EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			f := &rmFakeEngine{host: h}
			f.stopHook = func() error {
				r.stop.Add(1)
				if r.pending.Swap(false) {
					return errors.New("simulated pending teardown")
				}
				return nil
			}
			f.cmdHook = func(raw string) (string, error) {
				if strings.Contains(raw, `"sms"`) {
					r.sms.Add(1)
				}
				if strings.Contains(raw, `"dial"`) {
					r.dial.Add(1)
				}
				return `{"ok":true}`, nil
			}
			return &stage2dWaitEngine{rmFakeEngine: f, done: r.done}
		},
	})
	t.Cleanup(func() { _ = r.m.Close() })
	r.rows = []pcsc.RawReader{a}
	r.cards = map[string]*rmSimCard{a.Name: {iccidHex: rmCardA, imsi: "310280111111111"}}
	r.b.set(r.rows, r.cards)
	if err := r.m.SyncSnapshot(initial, r.rows); err != nil {
		t.Fatal(err)
	}
	r.aID = r.m.Snapshots()[0].ReaderID
	x, _ := r.m.Snapshot(r.aID)
	if !x.Registered {
		t.Fatalf("expected A registered, got %s", x.State)
	}
	ext, err := db.CreateSIPExtension(store.SIPExtension{
		Username: "3131", Password: "demo", Enabled: true, BindType: "card", CardICCID: rmCardA,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.ext = ext.ID
	return r
}

type stage2nGate struct {
	context.Context
	done, pause, resume chan struct{}
	once                sync.Once
}

func (g *stage2nGate) Done() <-chan struct{} { return g.done }
func (g *stage2nGate) AfterFunc(func()) func() bool {
	var stopped atomic.Bool
	return func() bool {
		if stopped.Swap(true) {
			return false
		}
		g.once.Do(func() { close(g.pause) })
		<-g.resume
		return true
	}
}

func TestStage2NEvidencePreservedAcrossMetadataWriteFailure(t *testing.T) {
	for _, mode := range []string{"serial", "atr", "counter"} {
		for _, via := range []string{"sync", "watch", "gap", "explicit"} {
			for _, kind := range []string{"fault", "healthy", "same"} {
				t.Run(mode+"_"+via+"_"+kind, func(t *testing.T) {
					ctx := context.Background()
					a := pcsc.RawReader{Name: "Alpha 00 00", USBPath: "1-9", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 1}, SerialNo: "AA"}
					start, last := a, a
					switch mode {
					case "serial":
						start.SerialNo = ""
						last.SerialNo = "BB"
					case "atr":
						start.ATR = nil
						last.ATR = []byte{0x3b, 2}
					case "counter":
						start.EventCounterUnsupported = true
						last.EventCounter = 3
					}
					r := stage2nNew(t, ctx, start)
					before, _ := r.m.Snapshot(r.aID)
					restore := func() {}
					if kind != "healthy" {
						restore = r.blockUSB19(t)
					}
					next := []pcsc.RawReader{a}
					r.b.set(next, r.cards)
					var err error
					if via == "sync" {
						err = r.m.SyncSnapshot(ctx, next)
					} else {
						err = r.event(t, next, pcsc.WatchReaderEvidence)
					}
					restore()
					if kind == "healthy" && err != nil || kind != "healthy" && (err == nil || !strings.Contains(err.Error(), "fixture metadata")) {
						t.Fatalf("unexpected evidence err=%v", err)
					}
					mid, _ := r.m.Snapshot(r.aID)
					if !mid.Registered || mid.SlotVersion != before.SlotVersion {
						t.Fatal("evidence alone restarted A")
					}
					if kind == "same" {
						last = a
					} else {
						if !pcsc.CardSwapDetected(a, last) {
							t.Fatal("fixture: missing conflict")
						}
						r.cards[a.Name] = &rmSimCard{iccidHex: rmCardB}
					}
					next = []pcsc.RawReader{last}
					if via == "gap" {
						if evs := pcsc.DiffReaderSnapshots([]pcsc.RawReader{a}, r.rows); len(evs) != 0 {
							t.Fatalf("gap got events: %v", evs)
						}
						if err := r.event(t, next, pcsc.WatchReaderEvidence); err != nil {
							t.Fatal(err)
						}
					} else if via == "explicit" && kind != "same" {
						evs := pcsc.DiffReaderSnapshots([]pcsc.RawReader{a}, next)
						if len(evs) != 1 || evs[0].Type != pcsc.WatchCardSwapped {
							t.Fatalf("explicit event missing: %v", evs)
						}
						r.b.set(next, r.cards)
						if err := r.m.HandleWatchEvent(ctx, evs[0]); err != nil {
							t.Fatal(err)
						}
					}
					r.b.set(next, r.cards)
					for range 2 {
						if err := r.m.SyncSnapshot(ctx, next); err != nil {
							t.Fatal(err)
						}
					}
					after, _ := r.m.Snapshot(r.aID)
					if kind == "same" {
						if after.SlotVersion != before.SlotVersion || !after.Registered || r.stop.Load() != 0 {
							t.Fatal("unchanged hardware stopped")
						}
						return
					}
					guard := ReaderTargetGuard{ExpectedICCID: rmCardA, ExpectedSlotVersion: before.SlotVersion}
					_, smsErr := r.m.SendSMS(ctx, r.aID, guard, "15550131", "synthetic")
					_, dialErr := r.m.DialSession(ctx, r.ext, "synthetic", "15550131")
					if after.ICCID != rmCardB || after.SlotVersion == before.SlotVersion || r.sms.Load() != 0 || r.dial.Load() != 0 || smsErr == nil || dialErr == nil || r.stop.Load() != 1 {
						t.Fatalf("evidence lost: reg=%t sameGen=%t oldCard=%t stop=%d sms=%d dial=%d smsErr=%v dialErr=%v",
							after.Registered, after.SlotVersion == before.SlotVersion, after.ICCID == rmCardA, r.stop.Load(), r.sms.Load(), r.dial.Load(), smsErr, dialErr)
					}
				})
			}
		}
	}
}

func TestStage2NConcurrentSweepPreservesPromotedAndNewSlots(t *testing.T) {
	for _, mode := range []string{"promote", "same_key", "new_slot", "real_absence", "replug_same_key_during_sweep"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			weak := pcsc.RawReader{Name: "Alpha 00 00", SerialNo: "AA", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 1}}
			if mode == "replug_same_key_during_sweep" {
				weak.USBPath = "1-9"
			}
			r := stage2nNew(t, ctx, weak)
			if mode == "real_absence" {
				if err := r.m.SyncSnapshot(ctx, nil); err != nil {
					t.Fatal(err)
				}
				if x, _ := r.m.Snapshot(r.aID); x.Registered || x.State != StateDisconnected {
					t.Fatal("genuine absence ignored")
				}
				return
			}
			if _, err := r.db.UpsertSimCard(store.SimCard{ICCID: rmCardB, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
				t.Fatal(err)
			}
			ddl := "CREATE TRIGGER obs_fail BEFORE UPDATE ON readers WHEN OLD.serial_no='AA' BEGIN SELECT RAISE(ABORT,'fixture metadata write unavailable'); END"
			if mode == "replug_same_key_during_sweep" {
				ddl = "CREATE TRIGGER obs_fail BEFORE UPDATE ON readers WHEN OLD.usb_path='1-9' BEGIN SELECT RAISE(ABORT,'fixture metadata write unavailable'); END"
			}
			restore := r.blockSQL(t, ddl)
			pause, resume := make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-resume:
				default:
					close(resume)
				}
			}()
			r.m.mu.Lock()
			r.m.failedObsHook = func(pcsc.RawReader, pcsc.WatchEventType) { close(pause); <-resume }
			r.m.mu.Unlock()
			done := make(chan error, 1)
			empty := weak
			empty.CardPresent = false
			go func() { done <- r.m.SyncSnapshot(ctx, []pcsc.RawReader{empty}) }()
			select {
			case <-pause:
			case <-time.After(4 * time.Second):
				t.Fatal("sweep did not pause")
			}
			restore()
			r.m.mu.Lock()
			r.m.failedObsHook = nil
			r.m.mu.Unlock()

			fresh := weak
			fresh.EventCounter = 3
			if mode != "same_key" && mode != "replug_same_key_during_sweep" {
				fresh.USBPath = "1-9"
			}
			if mode == "new_slot" {
				fresh.SerialNo = "CC"
				fresh.Name = "Gamma 02 00"
			}
			rows := []pcsc.RawReader{fresh}
			r.cards[fresh.Name] = &rmSimCard{iccidHex: rmCardB, imsi: "310280222222222"}
			r.b.set(rows, r.cards)
			if err := r.m.SyncSnapshot(ctx, rows); err != nil {
				t.Fatal(err)
			}
			id := r.aID
			if mode != "same_key" {
				id = readerIDByKey(t, r.m, "usb:1-9#0")
			}
			if (mode == "new_slot") != (id != r.aID) {
				t.Fatal("unexpected ID mapping")
			}
			x, _ := r.m.Snapshot(id)
			if !x.Registered || x.ICCID != rmCardB {
				t.Fatalf("B setup failed: %+v", x)
			}
			stops := r.stop.Load()
			close(resume)
			if err := <-done; err == nil || !strings.Contains(err.Error(), "fixture metadata") {
				t.Fatalf("expected fault error, got %v", err)
			}
			y, _ := r.m.Snapshot(id)
			owned := r.m.isCardOwner(id, rmCardB)
			if !y.Registered || x.SlotVersion != y.SlotVersion || !owned || stops != r.stop.Load() {
				t.Fatalf("stale sweep disturbed slot: %s -> %s owner=%v stops=%d->%d", x.State, y.State, owned, stops, r.stop.Load())
			}
		})
	}
}

func TestStage2NDetachReservesBarrierBeforeStop(t *testing.T) {
	for _, mode := range []string{"reader", "card", "after_stop"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			pause, resume := make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-resume:
				default:
					close(resume)
				}
			}()
			gate := &stage2nGate{Context: ctx, done: make(chan struct{}), pause: pause, resume: resume}
			a := pcsc.RawReader{Name: "Alpha 00 00", USBPath: "1-9", SerialNo: "AA", EventCounter: 1, CardPresent: true, ATR: []byte{0x3b, 1}}
			r := stage2nNew(t, gate, a)
			bRow := pcsc.RawReader{Name: "Beta 01 00", USBPath: "1-12", SerialNo: "BB", EventCounter: 1, CardPresent: true, Index: 1, ATR: []byte{0x3b, 2}}
			r.rows = append(r.rows, bRow)
			r.cards[bRow.Name] = &rmSimCard{iccidHex: rmCardA, imsi: "310280222222222"}
			r.b.set(r.rows, r.cards)
			if err := r.m.SyncSnapshot(ctx, r.rows); err != nil {
				t.Fatal(err)
			}
			r.bID = readerIDByKey(t, r.m, "usb:1-12#0")
			if b, _ := r.m.Snapshot(r.bID); b.State != StateDuplicateICCIDConflict {
				t.Fatalf("expected conflict on B, got %v", b.State)
			}
			done := make(chan error, 1)
			go func() { done <- r.m.Rescan(ctx, r.aID) }()
			select {
			case <-pause:
			case <-time.After(4 * time.Second):
				t.Fatal("rescan did not detach")
			}
			if mode == "after_stop" {
				close(resume)
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			rows := append([]pcsc.RawReader(nil), r.rows...)
			kind := pcsc.WatchCardRemoved
			if mode == "reader" {
				rows = rows[1:]
				kind = pcsc.WatchReaderRemoved
			} else {
				rows[0].CardPresent = false
			}
			if err := r.event(t, rows, kind); err != nil {
				t.Fatal(err)
			}
			b, _ := r.m.Snapshot(r.bID)
			early := mode != "after_stop" && (b.Registered || !r.m.isCardOwner(r.aID, rmCardA))
			stops := r.stop.Load()
			if mode != "after_stop" {
				close(resume)
				if err := <-done; !errors.Is(err, context.Canceled) && !errors.Is(err, ErrTeardownPending) {
					t.Fatalf("unexpected rescan err=%v", err)
				}
			}
			if early {
				t.Fatalf("premature handover before A.Stop: B registered=%v A.Stop=%d", b.Registered, stops)
			}
			if !stage2dWait(t, func() bool {
				z, _ := r.m.Snapshot(r.bID)
				return z.Registered && r.m.isCardOwner(r.bID, rmCardA) && r.stop.Load() > 0
			}) {
				t.Fatal("B never took over after A.Stop")
			}
		})
	}
}

func TestStage2NBarrierReservationInterleavings(t *testing.T) {
	t.Run("start_overlap_detach_waits_for_start_rollback", func(t *testing.T) {
		ctx := context.Background()
		db, err := store.OpenV2(filepath.Join(t.TempDir(), "stage2n-start.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
			t.Fatal(err)
		}
		inStart, releaseStart := make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-releaseStart:
			default:
				close(releaseStart)
			}
		}()
		var startOnce sync.Once
		var stops atomic.Int32
		bus := &rmBackend{}
		m := NewReaderManager(db, pcsc.NewWithBackend(bus), ReaderManagerOptions{
			Proxies: &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
				return &rmFakeEngine{
					host: h,
					startHook: func(raw string) error {
						first := false
						startOnce.Do(func() {
							first = true
							close(inStart)
						})
						if first {
							<-releaseStart
						}
						return nil
					},
					stopHook: func() error {
						stops.Add(1)
						return nil
					},
				}
			},
		})
		defer m.Close()

		a := pcsc.RawReader{Name: "Alpha 00 00", USBPath: "1-9", SerialNo: "AA", EventCounter: 1, CardPresent: true, ATR: []byte{0x3b, 1}}
		b := pcsc.RawReader{Name: "Beta 01 00", USBPath: "1-12", SerialNo: "BB", EventCounter: 1, CardPresent: true, Index: 1, ATR: []byte{0x3b, 2}}
		cards := map[string]*rmSimCard{
			a.Name: {iccidHex: rmCardA, imsi: "310280111111111"},
			b.Name: {iccidHex: rmCardA, imsi: "310280222222222"},
		}
		bus.set([]pcsc.RawReader{a, b}, cards)
		done := make(chan error, 1)
		go func() { done <- m.SyncSnapshot(ctx, []pcsc.RawReader{a}) }()
		select {
		case <-inStart:
		case <-time.After(4 * time.Second):
			t.Fatal("A did not enter Engine.Start")
		}
		idA := readerIDByKey(t, m, "usb:1-9#0")
		if err := m.SyncSnapshot(ctx, []pcsc.RawReader{a, b}); err != nil {
			t.Fatal(err)
		}
		idB := readerIDByKey(t, m, "usb:1-12#0")
		if snapB, _ := m.Snapshot(idB); snapB.State != StateDuplicateICCIDConflict {
			t.Fatalf("expected B in conflict while A starting, got %s", snapB.State)
		}
		aGone := a
		aGone.CardPresent = false
		if err := m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: aGone}); err != nil {
			t.Fatal(err)
		}
		if snapB, _ := m.Snapshot(idB); snapB.Registered || !m.isCardOwner(idA, rmCardA) {
			t.Fatalf("B took over before A.Start rolled back: B=%+v aOwner=%v", snapB, m.isCardOwner(idA, rmCardA))
		}
		close(releaseStart)
		<-done
		if !stage2dWait(t, func() bool {
			snapB, _ := m.Snapshot(idB)
			return snapB.Registered && m.isCardOwner(idB, rmCardA) && stops.Load() > 0
		}) {
			t.Fatal("B did not take over after A.Start rollback")
		}
	})

	t.Run("stop_pending_teardown_blocks_handover_until_done", func(t *testing.T) {
		ctx := context.Background()
		pause, resume := make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-resume:
			default:
				close(resume)
			}
		}()
		gate := &stage2nGate{Context: ctx, done: make(chan struct{}), pause: pause, resume: resume}
		a := pcsc.RawReader{Name: "Alpha 00 00", USBPath: "1-9", SerialNo: "AA", EventCounter: 1, CardPresent: true, ATR: []byte{0x3b, 1}}
		r := stage2nNew(t, gate, a)
		bRow := pcsc.RawReader{Name: "Beta 01 00", USBPath: "1-12", SerialNo: "BB", EventCounter: 1, CardPresent: true, Index: 1, ATR: []byte{0x3b, 2}}
		r.rows = append(r.rows, bRow)
		r.cards[bRow.Name] = &rmSimCard{iccidHex: rmCardA, imsi: "310280222222222"}
		r.b.set(r.rows, r.cards)
		if err := r.m.SyncSnapshot(ctx, r.rows); err != nil {
			t.Fatal(err)
		}
		r.bID = readerIDByKey(t, r.m, "usb:1-12#0")
		r.pending.Store(true)
		done := make(chan error, 1)
		go func() { done <- r.m.Rescan(ctx, r.aID) }()
		select {
		case <-pause:
		case <-time.After(4 * time.Second):
			t.Fatal("rescan did not detach")
		}
		rows := append([]pcsc.RawReader(nil), r.rows...)
		rows[0].CardPresent = false
		if err := r.event(t, rows, pcsc.WatchCardRemoved); err != nil {
			t.Fatal(err)
		}
		close(resume)
		if err := <-done; !errors.Is(err, ErrTeardownPending) && !errors.Is(err, context.Canceled) {
			t.Fatalf("unexpected rescan err=%v", err)
		}
		if b, _ := r.m.Snapshot(r.bID); b.Registered || !r.m.isCardOwner(r.aID, rmCardA) {
			close(r.done)
			t.Fatalf("B took over while teardown was pending: B=%+v aOwner=%v", b, r.m.isCardOwner(r.aID, rmCardA))
		}
		close(r.done)
		if !stage2dWait(t, func() bool {
			b, _ := r.m.Snapshot(r.bID)
			return b.Registered && r.m.isCardOwner(r.bID, rmCardA)
		}) {
			t.Fatal("B did not take over after TeardownDone closed")
		}
	})

	t.Run("replug_during_reserved_stop_reconciles_new_card", func(t *testing.T) {
		ctx := context.Background()
		pause, resume := make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-resume:
			default:
				close(resume)
			}
		}()
		gate := &stage2nGate{Context: ctx, done: make(chan struct{}), pause: pause, resume: resume}
		a := pcsc.RawReader{Name: "Alpha 00 00", USBPath: "1-9", SerialNo: "AA", EventCounter: 1, CardPresent: true, ATR: []byte{0x3b, 1}}
		r := stage2nNew(t, gate, a)
		if _, err := r.db.UpsertSimCard(store.SimCard{ICCID: rmCardB, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
			t.Fatal(err)
		}
		bRow := pcsc.RawReader{Name: "Beta 01 00", USBPath: "1-12", SerialNo: "BB", EventCounter: 1, CardPresent: true, Index: 1, ATR: []byte{0x3b, 2}}
		r.rows = append(r.rows, bRow)
		r.cards[bRow.Name] = &rmSimCard{iccidHex: rmCardA, imsi: "310280222222222"}
		r.b.set(r.rows, r.cards)
		if err := r.m.SyncSnapshot(ctx, r.rows); err != nil {
			t.Fatal(err)
		}
		r.bID = readerIDByKey(t, r.m, "usb:1-12#0")
		done := make(chan error, 1)
		go func() { done <- r.m.Rescan(ctx, r.aID) }()
		select {
		case <-pause:
		case <-time.After(4 * time.Second):
			t.Fatal("rescan did not detach")
		}
		removed := append([]pcsc.RawReader(nil), r.rows...)
		removed[0].CardPresent = false
		if err := r.event(t, removed, pcsc.WatchCardRemoved); err != nil {
			t.Fatal(err)
		}
		reinserted := append([]pcsc.RawReader(nil), r.rows...)
		reinserted[0].EventCounter = 3
		r.cards[reinserted[0].Name] = &rmSimCard{iccidHex: rmCardB, imsi: "310280333333333"}
		r.b.set(reinserted, r.cards)
		insertDone := make(chan error, 1)
		go func() {
			insertDone <- r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardInserted, Reader: reinserted[0]})
		}()
		time.Sleep(30 * time.Millisecond)
		if b, _ := r.m.Snapshot(r.bID); b.Registered {
			close(resume)
			t.Fatal("B registered before A.Stop finished")
		}
		close(resume)
		<-done
		if err := <-insertDone; err != nil {
			t.Fatalf("reinsert failed: %v", err)
		}
		if !stage2dWait(t, func() bool {
			sa, _ := r.m.Snapshot(r.aID)
			sb, _ := r.m.Snapshot(r.bID)
			return sa.Registered && sa.ICCID == rmCardB && sb.Registered && sb.ICCID == rmCardA &&
				r.m.isCardOwner(r.aID, rmCardB) && r.m.isCardOwner(r.bID, rmCardA) && r.stop.Load() > 0
		}) {
			sa, _ := r.m.Snapshot(r.aID)
			sb, _ := r.m.Snapshot(r.bID)
			t.Fatalf("replug did not reconcile both slots: A=%+v B=%+v stops=%d", sa, sb, r.stop.Load())
		}
	})

	t.Run("esim_exclusive_detach_no_double_barrier", func(t *testing.T) {
		ctx := context.Background()
		eid := "89049032000000000000000000000001"
		esimFake := &rmFakeESIM{
			enable: func(context.Context, esim.VerifiedTarget, string, bool) (esim.ActionResult, error) {
				return esim.ActionResult{OK: true, EID: eid}, nil
			},
		}
		db, b, m, _, _ := newRMTestFixture(t, ReaderManagerOptions{ESIM: esimFake})
		if _, err := db.UpsertSimCard(store.SimCard{ICCID: rmCardA, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
			t.Fatal(err)
		}
		a := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 1}}
		b.set([]pcsc.RawReader{a}, map[string]*rmSimCard{a.Name: {iccidHex: rmCardA}})
		if err := m.SyncSnapshot(ctx, b.readers); err != nil {
			t.Fatal(err)
		}
		idA := readerIDByKey(t, m, "usb:1-9#0")
		if s, _ := m.Snapshot(idA); !s.Registered {
			t.Fatalf("expected A registered before eSIM op, got %+v", s)
		}
		res, err := m.ESIMEnableProfile(ctx, idA, ReaderTargetGuard{ExpectedEID: eid}, "", "prof-1", false)
		if err != nil || !res.OK {
			t.Fatalf("ESIMEnableProfile failed: res=%+v err=%v", res, err)
		}
		if !stage2dWait(t, func() bool { s, _ := m.Snapshot(idA); return s.Registered }) {
			s, _ := m.Snapshot(idA)
			t.Fatalf("slot did not reprobe cleanly after eSIM op: %+v", s)
		}
	})
}

// stage2oCard never accepts a PIN and counts only data-bearing VERIFY commands.
type stage2oCard struct {
	*rmSimCard
	attempts atomic.Int32
}

func (c *stage2oCard) Transmit(cmd []byte) ([]byte, error) {
	if len(cmd) >= 5 && cmd[1] == 0x20 {
		if len(cmd) > 5 {
			c.attempts.Add(1)
		}
		return []byte{0x63, 0xc3 - byte(c.attempts.Load())}, nil
	}
	return c.rmSimCard.Transmit(cmd)
}

type stage2oBus struct {
	*rmBackend
	lockedName string
	locked     *stage2oCard
}

func (b *stage2oBus) Open(ctx context.Context, name string) (pcsc.Card, error) {
	if b.locked != nil && name == b.lockedName {
		return b.locked, nil
	}
	return b.rmBackend.Open(ctx, name)
}

type stage2oRig struct {
	path string
	db   *store.V2Store
	m    *ReaderManager
	bus  *stage2oBus
	a, b pcsc.RawReader
	gate *stage2nGate
	ext  string
}

func (r *stage2oRig) resume() {
	select {
	case <-r.gate.resume:
	default:
		close(r.gate.resume)
	}
}

func (r *stage2oRig) wait(t *testing.T) {
	t.Helper()
	select {
	case <-r.gate.pause:
	case <-time.After(5 * time.Second):
		t.Fatal("did not reach cancellation gate")
	}
}

func (r *stage2oRig) set(rows []pcsc.RawReader, first string) {
	cards := map[string]*rmSimCard{r.b.Name: {iccidHex: rmCardB, imsi: "310280222222222"}}
	if first != "" {
		cards[r.a.Name] = &rmSimCard{iccidHex: first, imsi: "310280111111111"}
	}
	r.bus.set(rows, cards)
}

func (r *stage2oRig) delay(t *testing.T, rows []pcsc.RawReader) chan error {
	t.Helper()
	r.set(rows, "")
	done := make(chan error, 1)
	go func() { done <- r.m.SyncSnapshot(context.Background(), rows) }()
	r.wait(t)
	return done
}

func stage2oNew(t *testing.T, pin bool, timeout time.Duration) *stage2oRig {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "stage2o.db")
	db, err := store.OpenV2(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	r := &stage2oRig{
		path: path,
		db:   db,
		a:    pcsc.RawReader{Name: "Alpha 00 00", USBPath: "1-9", SerialNo: "AA", EventCounter: 1, CardPresent: true, ATR: []byte{0x3b, 1}},
		b:    pcsc.RawReader{Name: "Beta 01 00", USBPath: "1-12", SerialNo: "BB", Index: 1, EventCounter: 1, CardPresent: true, ATR: []byte{0x3b, 2}},
		gate: &stage2nGate{Context: ctx, done: make(chan struct{}), pause: make(chan struct{}), resume: make(chan struct{})},
		bus:  &stage2oBus{rmBackend: &rmBackend{}},
	}
	if pin {
		r.bus.lockedName = r.b.Name
		r.bus.locked = &stage2oCard{rmSimCard: &rmSimCard{iccidHex: rmCardB, imsi: "310280222222222"}}
	}
	for _, id := range []string{rmCardA, rmCardB} {
		card := store.SimCard{ICCID: id, AutoStart: true, ProxyMode: "direct", MCC: "310"}
		if pin && id == rmCardB {
			card.PIN = "1234"
		}
		if _, err := db.UpsertSimCard(card); err != nil {
			t.Fatal(err)
		}
	}
	ext, err := db.CreateSIPExtension(store.SIPExtension{
		Username: "3515", Password: "test", Enabled: true, BindType: "card", CardICCID: rmCardB,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.ext = ext.ID
	r.m = NewReaderManager(db, pcsc.NewWithBackend(r.bus), ReaderManagerOptions{
		TeardownTimeout: timeout,
		Proxies:         &rmFakeProxy{},
		EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			return &rmFakeEngine{host: h}
		},
	})
	t.Cleanup(func() { r.resume(); _ = r.m.Close() })
	start := []pcsc.RawReader{r.a}
	r.set(start, rmCardA)
	if err := r.m.SyncSnapshot(r.gate, start); err != nil {
		t.Fatal(err)
	}
	if !r.m.Snapshots()[0].Registered {
		t.Fatal("initial A registration failed")
	}
	return r
}

func TestStage2OQueuedProbeFencesStaleGeneration(t *testing.T) {
	for _, mode := range []string{"watch", "snapshot", "ordinary", "unchanged", "existing_slot_nonzero_gen"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			r := stage2oNew(t, true, 0)
			defer r.resume()
			emptyA := r.a
			emptyA.CardPresent = false
			if mode == "existing_slot_nonzero_gen" {
				emptyB := r.b
				emptyB.CardPresent = false
				initRows := []pcsc.RawReader{r.a, emptyB}
				r.set(initRows, rmCardA)
				if err := r.m.SyncSnapshot(ctx, initRows); err != nil {
					t.Fatal(err)
				}
				// Bump B's opGen above 0 while keeping it empty.
				if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: emptyB}); err != nil {
					t.Fatal(err)
				}
				idB := readerIDByKey(t, r.m, "usb:1-12#0")
				if snap, _ := r.m.Snapshot(idB); snap.OpGen == 0 {
					t.Fatal("expected nonzero opGen on existing slot B")
				}
			}
			rows := []pcsc.RawReader{r.b, emptyA}
			old := r.delay(t, rows)
			id := readerIDByKey(t, r.m, "usb:1-12#0")
			newer := append([]pcsc.RawReader(nil), rows...)
			superseded := mode == "watch" || mode == "snapshot" || mode == "existing_slot_nonzero_gen"
			if superseded {
				newer[0].EventCounter += 2
				r.set(newer, "")
				var err error
				if mode == "watch" {
					es := pcsc.DiffReaderSnapshots(rows, newer)
					if len(es) != 1 || es[0].Type != pcsc.WatchCardSwapped {
						t.Fatalf("unexpected diff events: %v", es)
					}
					err = r.m.HandleWatchEvent(ctx, es[0])
				} else {
					err = r.m.SyncSnapshot(ctx, newer)
				}
				if err == nil || r.bus.locked.attempts.Load() != 1 {
					t.Fatalf("expected one denied PIN attempt, got err=%v attempts=%d", err, r.bus.locked.attempts.Load())
				}
			} else if mode == "unchanged" {
				if err := r.m.SyncSnapshot(ctx, rows); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := r.m.Snapshot(id)
			r.resume()
			oldErr := <-old
			for range 2 {
				if err := r.m.SyncSnapshot(ctx, newer); err != nil {
					t.Fatal(err)
				}
			}
			after, _ := r.m.Snapshot(id)
			n := r.bus.locked.attempts.Load()
			if n != 1 || after.Registered || (superseded && before.OpGen != after.OpGen) {
				t.Fatalf("stale probe violation: attempts=%d triesLeft=%d opGen=%d->%d oldErr=%v",
					n, 3-n, before.OpGen, after.OpGen, oldErr)
			}
		})
	}

	t.Run("watch_swap_paused_superseded", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, true, 0)
		defer r.resume()
		idA := readerIDByKey(t, r.m, "usb:1-9#0")
		r.bus.lockedName = r.a.Name

		swap1 := r.a
		swap1.EventCounter = 3
		swap1.ATR = []byte{0x3b, 3}
		r.set([]pcsc.RawReader{swap1}, rmCardB)
		swap1Done := make(chan error, 1)
		go func() {
			swap1Done <- r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardSwapped, Reader: swap1})
		}()
		r.wait(t)
		afterSwap1, _ := r.m.Snapshot(idA)

		swap2 := r.a
		swap2.EventCounter = 5
		swap2.ATR = []byte{0x3b, 5}
		r.set([]pcsc.RawReader{swap2}, rmCardB)
		swap2Done := make(chan error, 1)
		go func() {
			swap2Done <- r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardSwapped, Reader: swap2})
		}()
		// swap2 consumes swap1's opGen and bumps opGen once more when entering probeSlotChecked.
		wantGen := afterSwap1.OpGen + 2
		if !stage2dWait(t, func() bool {
			s, _ := r.m.Snapshot(idA)
			return s.OpGen >= wantGen
		}) {
			s, _ := r.m.Snapshot(idA)
			t.Fatalf("swap2 did not enter probeSlotChecked: opGen=%d want=%d", s.OpGen, wantGen)
		}
		r.resume()
		err1 := <-swap1Done
		err2 := <-swap2Done
		after, _ := r.m.Snapshot(idA)
		n := r.bus.locked.attempts.Load()
		if err1 != nil || err2 == nil || n != 1 || after.OpGen != wantGen {
			t.Fatalf("superseded watch swap violation: err1=%v err2=%v attempts=%d opGen=%d want=%d",
				err1, err2, n, after.OpGen, wantGen)
		}
	})
}

func TestStage2OExplicitRowFencesStaleSnapshot(t *testing.T) {
	for _, mode := range []string{"watch", "snapshot", "new_slot", "genuine_empty", "omitted", "metadata_and_selector_preserved", "serial_promoted_to_usb_not_duplicated"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			r := stage2oNew(t, false, 0)
			defer r.resume()
			emptyA, emptyB := r.a, r.b
			emptyA.CardPresent = false
			emptyB.CardPresent = false
			var origSerialBID string
			if mode == "metadata_and_selector_preserved" {
				emptyB.Name = "Beta Old 01 00"
			}
			if mode == "serial_promoted_to_usb_not_duplicated" {
				emptyB.USBPath = ""
				emptyB.Name = "Beta Serial 01 00"
			}
			if mode != "new_slot" {
				initial := []pcsc.RawReader{r.a, emptyB}
				r.set(initial, rmCardA)
				if err := r.m.SyncSnapshot(ctx, initial); err != nil {
					t.Fatal(err)
				}
				if mode == "serial_promoted_to_usb_not_duplicated" {
					origSerialBID = readerIDByKey(t, r.m, "serial:BB#0")
				}
			}
			stale := []pcsc.RawReader{emptyA, emptyB}
			if mode == "omitted" {
				stale = stale[:1]
			}
			old := r.delay(t, stale)
			fresh := []pcsc.RawReader{emptyA, r.b}
			fresh[1].EventCounter = 2
			if mode == "metadata_and_selector_preserved" {
				fresh[1].Name = "Beta Fresh 01 00"
			}
			if mode == "serial_promoted_to_usb_not_duplicated" {
				fresh[1].Name = "Beta USB 01 00"
			}
			r.set(fresh, "")
			if mode == "metadata_and_selector_preserved" || mode == "serial_promoted_to_usb_not_duplicated" {
				r.bus.set(fresh, map[string]*rmSimCard{fresh[1].Name: {iccidHex: rmCardB, imsi: "310280222222222"}})
			}
			if mode == "watch" || mode == "metadata_and_selector_preserved" {
				es := pcsc.DiffReaderSnapshots(stale, fresh)
				if len(es) != 1 || es[0].Type != pcsc.WatchCardInserted {
					t.Fatalf("unexpected diff events: %v", es)
				}
				if err := r.m.HandleWatchEvent(ctx, es[0]); err != nil {
					t.Fatal(err)
				}
			} else if err := r.m.SyncSnapshot(ctx, fresh); err != nil {
				t.Fatal(err)
			}
			id := readerIDByKey(t, r.m, "usb:1-12#0")
			if mode == "serial_promoted_to_usb_not_duplicated" && id != origSerialBID {
				t.Fatalf("expected in-place promotion keeping ID %s, got %s", origSerialBID, id)
			}
			if _, err := r.m.DialSession(ctx, r.ext, "synthetic", "15550132"); err != nil {
				t.Fatal(err)
			}
			before, _ := r.m.Snapshot(id)
			if before.Lease != LeaseCall || !before.Registered {
				t.Fatalf("expected live call on B, got %+v", before)
			}
			r.resume()
			if err := <-old; err != nil {
				t.Fatal(err)
			}
			if mode == "genuine_empty" {
				r.set(stale, "")
				if err := r.m.SyncSnapshot(ctx, stale); err != nil {
					t.Fatal(err)
				}
				after, _ := r.m.Snapshot(id)
				if after.Registered || after.Lease == LeaseCall || r.m.isCardOwner(id, rmCardB) {
					t.Fatalf("genuine empty was ignored: %+v", after)
				}
				return
			}
			after, _ := r.m.Snapshot(id)
			owned := r.m.isCardOwner(id, rmCardB)
			if !after.Registered || before.OpGen != after.OpGen || after.Lease != LeaseCall || !owned {
				t.Fatalf("stale explicit row disturbed B: state=%s->%s opGen=%d->%d lease=%s->%s owner=%v",
					before.State, after.State, before.OpGen, after.OpGen, before.Lease, after.Lease, owned)
			}
			if mode == "metadata_and_selector_preserved" {
				dbReader, err := r.db.GetReader(id)
				if err != nil {
					t.Fatal(err)
				}
				slot, _ := r.m.getSlot(id)
				slot.stateMu.Lock()
				selName := slot.selector.Name
				slot.stateMu.Unlock()
				if after.ReaderName != "Beta Fresh 01 00" || dbReader.ReaderName != "Beta Fresh 01 00" || selName != "Beta Fresh 01 00" {
					t.Fatalf("stale metadata overwrote fresh state: snap=%q db=%q sel=%q", after.ReaderName, dbReader.ReaderName, selName)
				}
			}
			if mode == "serial_promoted_to_usb_not_duplicated" {
				if after.ReaderKey != "usb:1-12#0" {
					t.Fatalf("unexpected reader key after stale row: %s", after.ReaderKey)
				}
				readers, err := r.db.ListReaders()
				if err != nil {
					t.Fatal(err)
				}
				for _, rr := range readers {
					if rr.ReaderKey == "serial:BB#0" {
						t.Fatalf("phantom serial row created by stale snapshot: %+v", rr)
					}
				}
			}
		})
	}

	t.Run("failed_observation_fenced_by_obs_seq", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		defer r.resume()
		idA := readerIDByKey(t, r.m, "usb:1-9#0")
		before, _ := r.m.Snapshot(idA)
		sqlDB, err := sql.Open("sqlite", r.path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sqlDB.Close() })
		if _, err := sqlDB.Exec(`CREATE TRIGGER stage2o_obs_fail BEFORE UPDATE ON readers WHEN OLD.usb_path='1-9' BEGIN SELECT RAISE(ABORT,'fixture metadata write unavailable'); END`); err != nil {
			t.Fatal(err)
		}
		pause, resume := make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-resume:
			default:
				close(resume)
			}
		}()
		r.m.mu.Lock()
		r.m.failedObsHook = func(pcsc.RawReader, pcsc.WatchEventType) {
			close(pause)
			<-resume
		}
		r.m.mu.Unlock()
		emptyA := r.a
		emptyA.CardPresent = false
		done := make(chan error, 1)
		go func() {
			done <- r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: emptyA})
		}()
		select {
		case <-pause:
		case <-time.After(4 * time.Second):
			t.Fatal("failedObservation did not pause")
		}
		if _, err := sqlDB.Exec(`DROP TRIGGER stage2o_obs_fail`); err != nil {
			t.Fatal(err)
		}
		r.m.mu.Lock()
		r.m.failedObsHook = nil
		r.m.mu.Unlock()

		// Advance obsSeq on A without bumping opGen.
		freshA := r.a
		freshA.Name = "Alpha Updated 00 00"
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderEvidence, Reader: freshA}); err != nil {
			t.Fatal(err)
		}
		close(resume)
		err = <-done
		if err == nil || !strings.Contains(err.Error(), "fixture metadata") {
			t.Fatalf("expected fixture metadata error, got %v", err)
		}
		after, _ := r.m.Snapshot(idA)
		if !after.Registered || after.SlotVersion != before.SlotVersion || !r.m.isCardOwner(idA, rmCardA) || after.ReaderName != "Alpha Updated 00 00" {
			t.Fatalf("stalled failedObservation disturbed newer obsSeq: before=%+v after=%+v", before, after)
		}
	})
}

func TestStage2OReplugBarrierWaitRecoversOnFreshSnapshot(t *testing.T) {
	for _, mode := range []string{"cancel_watch", "cancel_sync", "timeout_watch", "timeout_sync", "normal", "removed_again", "pre_expired_ctx_during_hw_busy", "pin_not_replayed_after_recovery"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			usePIN := mode == "pin_not_replayed_after_recovery"
			r := stage2oNew(t, usePIN, 180*time.Millisecond)
			defer r.resume()
			id := r.m.Snapshots()[0].ReaderID
			if usePIN {
				r.bus.lockedName = r.a.Name
			}
			done := make(chan error, 1)
			go func() { done <- r.m.Rescan(ctx, id) }()
			r.wait(t)
			empty := r.a
			empty.CardPresent = false
			gone := []pcsc.RawReader{empty}
			r.set(gone, "")
			if err := r.m.SyncSnapshot(ctx, gone); err != nil {
				t.Fatal(err)
			}
			if mode == "normal" {
				r.resume()
				<-done
			}
			now := r.a
			now.EventCounter = 3
			rows := []pcsc.RawReader{now}
			r.set(rows, rmCardB)
			request := ctx
			switch mode {
			case "cancel_watch", "cancel_sync":
				var cancel context.CancelFunc
				request, cancel = context.WithTimeout(ctx, 70*time.Millisecond)
				defer cancel()
			case "pre_expired_ctx_during_hw_busy":
				var cancel context.CancelFunc
				request, cancel = context.WithCancel(ctx)
				cancel()
			}
			var err error
			if mode == "timeout_sync" || mode == "cancel_sync" || mode == "pre_expired_ctx_during_hw_busy" || mode == "pin_not_replayed_after_recovery" {
				err = r.m.SyncSnapshot(request, rows)
			} else {
				evs := pcsc.DiffReaderSnapshots(gone, rows)
				if len(evs) != 1 || evs[0].Type != pcsc.WatchCardInserted {
					t.Fatalf("unexpected diff events: %v", evs)
				}
				err = r.m.HandleWatchEvent(request, evs[0])
			}
			if mode != "normal" {
				switch mode {
				case "cancel_watch", "cancel_sync":
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("expected deadline exceeded, got %v", err)
					}
				case "pre_expired_ctx_during_hw_busy":
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("expected context canceled, got %v", err)
					}
				default:
					if !errors.Is(err, ErrTeardownPending) {
						t.Fatalf("expected ErrTeardownPending, got %v", err)
					}
				}
				if usePIN && r.bus.locked.attempts.Load() != 0 {
					t.Fatalf("PIN must not be sent before hardware barrier acquired: attempts=%d", r.bus.locked.attempts.Load())
				}
				if mode == "removed_again" {
					rows = gone
					r.set(rows, "")
					if e := r.m.SyncSnapshot(ctx, rows); e != nil {
						t.Fatal(e)
					}
				}
				r.resume()
				<-done
			} else if err != nil {
				t.Fatal(err)
			}
			slot, _ := r.m.getSlot(id)
			deadline := time.Now().Add(2 * time.Second)
			for {
				slot.stateMu.Lock()
				idle := slot.hwDone == nil
				slot.stateMu.Unlock()
				if idle {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("hardware barrier did not clear")
				}
				time.Sleep(time.Millisecond)
			}
			for range 3 {
				e := r.m.SyncSnapshot(ctx, rows)
				if usePIN {
					continue
				}
				if e != nil {
					t.Fatal(e)
				}
			}
			if mode == "removed_again" {
				if s, _ := r.m.Snapshot(id); s.Registered || s.CardPresent || r.m.isCardOwner(id, rmCardA) {
					t.Fatalf("final removal ignored: %+v", s)
				}
				return
			}
			if usePIN {
				s, _ := r.m.Snapshot(id)
				if r.bus.locked.attempts.Load() != 1 || s.Registered || s.ICCID != rmCardB || r.m.isCardOwner(id, rmCardA) {
					t.Fatalf("PIN recovery violation: attempts=%d snap=%+v oldOwner=%v",
						r.bus.locked.attempts.Load(), s, r.m.isCardOwner(id, rmCardA))
				}
				return
			}
			deadline = time.Now().Add(300 * time.Millisecond)
			for time.Now().Before(deadline) {
				s, _ := r.m.Snapshot(id)
				if s.Registered && s.ICCID == rmCardB && r.m.isCardOwner(id, rmCardB) && !r.m.isCardOwner(id, rmCardA) {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			s, _ := r.m.Snapshot(id)
			t.Fatalf("replug recovery failed: state=%s present=%v registered=%v iccid=%q oldOwner=%v cause=%v",
				s.State, s.CardPresent, s.Registered, s.ICCID, r.m.isCardOwner(id, rmCardA), err)
		})
	}
}

func stage2pAwait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not reach scheduling gate")
	}
}

func stage2pFinish(t *testing.T, ch <-chan error) {
	t.Helper()
	select {
	case err := <-ch:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("scan did not finish")
	}
}

func TestStage2PScanOrderAndHighFreqProgress(t *testing.T) {
	const iccidC = "89012804332291776573"
	const iccidSwap = "89012804332291776574"

	for _, kind := range []string{"card", "reader", "swap", "same"} {
		for _, order := range []string{"old_first", "new_first"} {
			t.Run(kind+"_"+order, func(t *testing.T) {
				ctx := context.Background()
				r := stage2oNew(t, false, 0)
				defer r.resume()
				c := pcsc.RawReader{Name: "Gamma 02 00", SerialNo: "CC", Index: 2, USBPath: "1-15", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 3}}
				if _, err := r.db.UpsertSimCard(store.SimCard{ICCID: iccidC, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
					t.Fatal(err)
				}
				gate := &stage2nGate{Context: ctx, done: make(chan struct{}), pause: make(chan struct{}), resume: make(chan struct{})}
				unblock := func() {
					select {
					case <-gate.resume:
					default:
						close(gate.resume)
					}
				}
				defer unblock()
				cards := map[string]*rmSimCard{
					r.a.Name: {iccidHex: rmCardA, imsi: "310280111111111"},
					r.b.Name: {iccidHex: rmCardB, imsi: "310280222222222"},
					c.Name:   {iccidHex: iccidC, imsi: "310280333333333"},
				}
				start := []pcsc.RawReader{r.a, c}
				r.bus.set(start, cards)
				if err := r.m.SyncSnapshot(gate, start); err != nil {
					t.Fatal(err)
				}
				start = append(start, r.b)
				r.bus.set(start, cards)
				if err := r.m.SyncSnapshot(ctx, start); err != nil {
					t.Fatal(err)
				}
				for _, s := range r.m.Snapshots() {
					if !s.Registered {
						t.Fatalf("fixture not registered: %+v", s)
					}
				}
				id := readerIDByKey(t, r.m, "usb:1-12#0")
				initial, _ := r.m.Snapshot(id)
				slot, _ := r.m.getSlot(id)
				slot.stateMu.Lock()
				eng := slot.runtime.engine.(*rmFakeEngine)
				slot.stateMu.Unlock()

				older := append([]pcsc.RawReader(nil), start...)
				older[0].CardPresent = false
				r.bus.set(older, cards)
				oldDone := make(chan error, 1)
				go func() { oldDone <- r.m.SyncSnapshot(ctx, older) }()
				stage2pAwait(t, r.gate.pause)

				newer := append([]pcsc.RawReader(nil), older...)
				newer[1].CardPresent = false
				switch kind {
				case "card":
					newer[2].CardPresent = false
					delete(cards, r.b.Name)
				case "reader":
					newer = newer[:2]
					delete(cards, r.b.Name)
				case "swap":
					newer[2].EventCounter += 2
					cards[r.b.Name] = &rmSimCard{iccidHex: iccidSwap}
				}
				r.bus.set(newer, cards)
				newDone := make(chan error, 1)
				go func() { newDone <- r.m.SyncSnapshot(ctx, newer) }()
				stage2pAwait(t, gate.pause)

				if order == "new_first" {
					unblock()
					stage2pFinish(t, newDone)
					r.resume()
					stage2pFinish(t, oldDone)
				} else {
					r.resume()
					stage2pFinish(t, oldDone)
					unblock()
					stage2pFinish(t, newDone)
				}
				after, _ := r.m.Snapshot(id)
				guard := ReaderTargetGuard{ExpectedSlotVersion: initial.SlotVersion, ExpectedICCID: rmCardB}
				_, sms := r.m.SendSMS(ctx, id, guard, "15550132", "synthetic")
				_, dial := r.m.DialSession(ctx, r.ext, "synthetic", "15550132")
				eng.mu.Lock()
				cmds := strings.Join(eng.commands, " ")
				eng.mu.Unlock()
				sent := strings.Contains(cmds, `"sms"`)
				called := strings.Contains(cmds, `"dial"`)
				if kind == "same" {
					if !after.Registered || initial.OpGen != after.OpGen || sms != nil || dial != nil || !sent || !called {
						t.Fatalf("unchanged B disturbed: %+v sms=%v dial=%v sent=%v called=%v", after, sms, dial, sent, called)
					}
					return
				}
				if after.Registered || initial.OpGen == after.OpGen || sms == nil || dial == nil || sent || called || r.m.isCardOwner(id, rmCardB) {
					t.Fatalf("stale B survived: state=%s sameGen=%t oldSMS=%v oldDial=%v smsErr=%v dialErr=%v",
						after.State, initial.OpGen == after.OpGen, sent, called, sms, dial)
				}
				if kind == "swap" && after.ICCID != iccidSwap {
					t.Fatalf("new B identity missing: %+v", after)
				}
			})
		}
	}

	for _, kind := range []string{"card", "reader", "swap", "unchanged"} {
		t.Run("dual_"+kind, func(t *testing.T) {
			ctx := context.Background()
			r := stage2oNew(t, false, 0)
			defer r.resume()
			initial := []pcsc.RawReader{r.a, r.b}
			r.set(initial, rmCardA)
			if err := r.m.SyncSnapshot(ctx, initial); err != nil {
				t.Fatal(err)
			}
			id := readerIDByKey(t, r.m, "usb:1-12#0")
			before, _ := r.m.Snapshot(id)
			if !before.Registered {
				t.Fatal("B is not active")
			}
			slot, _ := r.m.getSlot(id)
			slot.stateMu.Lock()
			engine := slot.runtime.engine.(*rmFakeEngine)
			slot.stateMu.Unlock()
			db, err := sql.Open("sqlite", r.path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec("CREATE TRIGGER stage2p_pause BEFORE UPDATE ON readers WHEN OLD.usb_path='1-9' BEGIN SELECT RAISE(ABORT,'A update failed'); END"); err != nil {
				t.Fatal(err)
			}
			paused, resume := make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-resume:
				default:
					close(resume)
				}
			}()
			r.m.mu.Lock()
			r.m.failedObsHook = func(pcsc.RawReader, pcsc.WatchEventType) { close(paused); <-resume }
			r.m.mu.Unlock()
			old := make(chan error, 1)
			go func() { old <- r.m.SyncSnapshot(ctx, initial) }()
			stage2pAwait(t, paused)
			r.m.mu.Lock()
			r.m.failedObsHook = nil
			r.m.mu.Unlock()
			if _, err := db.Exec("DROP TRIGGER stage2p_pause"); err != nil {
				t.Fatal(err)
			}
			latest := append([]pcsc.RawReader(nil), initial...)
			latest[0].CardPresent = false
			cards := map[string]*rmSimCard{}
			switch kind {
			case "card":
				latest[1].CardPresent = false
			case "reader":
				latest = latest[:1]
			case "swap":
				latest[1].EventCounter += 2
				cards[r.b.Name] = &rmSimCard{iccidHex: iccidSwap}
			case "unchanged":
				cards[r.b.Name] = &rmSimCard{iccidHex: rmCardB, imsi: "310280222222222"}
			}
			r.bus.set(latest, cards)
			fresh := make(chan error, 1)
			go func() { fresh <- r.m.SyncSnapshot(ctx, latest) }()
			r.wait(t)
			close(resume)
			if err := <-old; err == nil || !strings.Contains(err.Error(), "A update failed") {
				t.Fatalf("expected A failure, got %v", err)
			}
			r.resume()
			stage2pFinish(t, fresh)
			after, _ := r.m.Snapshot(id)
			guard := ReaderTargetGuard{ExpectedSlotVersion: before.SlotVersion, ExpectedICCID: rmCardB}
			_, sms := r.m.SendSMS(ctx, id, guard, "15550132", "synthetic")
			_, dial := r.m.DialSession(ctx, r.ext, "synthetic", "15550132")
			engine.mu.Lock()
			cmds := strings.Join(engine.commands, " ")
			engine.mu.Unlock()
			sent := strings.Contains(cmds, `"sms"`)
			called := strings.Contains(cmds, `"dial"`)
			if kind == "unchanged" {
				if !after.Registered || after.OpGen != before.OpGen || sms != nil || dial != nil || !sent || !called {
					t.Fatalf("stable reader interrupted: %+v", after)
				}
				return
			}
			if after.Registered || before.OpGen == after.OpGen || sms == nil || dial == nil || sent || called || r.m.isCardOwner(id, rmCardB) {
				t.Fatalf("dual scan order violation: oldSMS=%v oldDial=%v sameGen=%v", sent, called, before.OpGen == after.OpGen)
			}
		})
	}

	t.Run("older_scan_progresses_tail_while_newer_paused", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		defer r.resume()
		c := pcsc.RawReader{Name: "Gamma 02 00", SerialNo: "CC", Index: 2, USBPath: "1-15", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 3}}
		if _, err := r.db.UpsertSimCard(store.SimCard{ICCID: iccidC, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
			t.Fatal(err)
		}
		gateC := &stage2nGate{Context: ctx, done: make(chan struct{}), pause: make(chan struct{}), resume: make(chan struct{})}
		unblockC := func() {
			select {
			case <-gateC.resume:
			default:
				close(gateC.resume)
			}
		}
		defer unblockC()
		cards := map[string]*rmSimCard{
			r.a.Name: {iccidHex: rmCardA, imsi: "310280111111111"},
			r.b.Name: {iccidHex: rmCardB, imsi: "310280222222222"},
			c.Name:   {iccidHex: iccidC, imsi: "310280333333333"},
		}
		r.bus.set([]pcsc.RawReader{r.a, c}, cards)
		if err := r.m.SyncSnapshot(gateC, []pcsc.RawReader{r.a, c}); err != nil {
			t.Fatal(err)
		}
		r.bus.set([]pcsc.RawReader{r.a, c, r.b}, cards)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{r.a, c, r.b}); err != nil {
			t.Fatal(err)
		}
		idB := readerIDByKey(t, r.m, "usb:1-12#0")
		idC := readerIDByKey(t, r.m, "usb:1-15#0")
		emptyA, emptyB, emptyC := r.a, r.b, c
		emptyA.CardPresent, emptyB.CardPresent, emptyC.CardPresent = false, false, false

		// Scan 1 pauses on A, with untouched B at the tail.
		scan1Done := make(chan error, 1)
		go func() { scan1Done <- r.m.SyncSnapshot(ctx, []pcsc.RawReader{emptyA, emptyB}) }()
		stage2pAwait(t, r.gate.pause)

		// Scan 2 starts after Scan 1 and pauses on C before reaching B.
		scan2Done := make(chan error, 1)
		go func() { scan2Done <- r.m.SyncSnapshot(ctx, []pcsc.RawReader{emptyA, emptyC, emptyB}) }()
		stage2pAwait(t, gateC.pause)

		// Resume Scan 1 while Scan 2 is still paused on C: per-slot epoch lets B finish.
		r.resume()
		stage2pFinish(t, scan1Done)
		midB, _ := r.m.Snapshot(idB)
		midC, _ := r.m.Snapshot(idC)
		if midB.State != StateEmpty || midB.CardPresent || r.m.isCardOwner(idB, rmCardB) {
			t.Fatalf("tail slot B starved while newer scan paused on C: %+v", midB)
		}
		if midC.CardPresent || midC.Registered {
			t.Fatalf("C should remain detached by newer scan: %+v", midC)
		}
		unblockC()
		stage2pFinish(t, scan2Done)
		endB, _ := r.m.Snapshot(idB)
		if endB.State != StateEmpty || endB.CardPresent || r.m.isCardOwner(idB, rmCardB) {
			t.Fatalf("B did not stay empty after newer scan completed: %+v", endB)
		}
	})

	t.Run("high_frequency_burst_progress", func(t *testing.T) {
		ctx := context.Background()
		db, err := store.OpenV2(filepath.Join(t.TempDir(), "stage2p-burst.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		bus := &rmBackend{}
		m := NewReaderManager(db, pcsc.NewWithBackend(bus), ReaderManagerOptions{
			Proxies:       &rmFakeProxy{},
			EngineFactory: func(h mobilecore.Host) VoWiFiEngine { return &rmFakeEngine{host: h} },
		})
		defer m.Close()

		const total = 6
		rows := make([]pcsc.RawReader, total)
		cards := make(map[string]*rmSimCard, total)
		iccids := make([]string, total)
		for i := range total {
			iccids[i] = "8901280433229177658" + string(rune('0'+i))
			if _, err := db.UpsertSimCard(store.SimCard{ICCID: iccids[i], AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
				t.Fatal(err)
			}
			rows[i] = pcsc.RawReader{
				Name:         "Reader " + string(rune('0'+i)),
				USBPath:      "1-1" + string(rune('0'+i)),
				SerialNo:     "SN" + string(rune('0'+i)),
				Index:        i,
				CardPresent:  true,
				EventCounter: 1,
				ATR:          []byte{0x3b, byte(i + 1)},
			}
			cards[rows[i].Name] = &rmSimCard{iccidHex: iccids[i], imsi: "31028011111111" + string(rune('0'+i))}
		}
		const newICCID4 = "89012804332291776599"
		if _, err := db.UpsertSimCard(store.SimCard{ICCID: newICCID4, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
			t.Fatal(err)
		}
		bus.set(rows, cards)
		if err := m.SyncSnapshot(ctx, rows); err != nil {
			t.Fatal(err)
		}
		ids := make([]string, total)
		origGen := make([]uint64, total)
		for i := range total {
			ids[i] = readerIDByKey(t, m, "usb:1-1"+string(rune('0'+i))+"#0")
			s, _ := m.Snapshot(ids[i])
			if !s.Registered {
				t.Fatalf("slot %d failed initial registration: %+v", i, s)
			}
			origGen[i] = s.OpGen
		}

		// Apply three distinct mutations: omit R3, swap R4, remove card from R5.
		latest := make([]pcsc.RawReader, 0, total-1)
		latestCards := make(map[string]*rmSimCard, total-2)
		for i := range total {
			if i == 3 {
				continue
			}
			rCopy := rows[i]
			if i == 4 {
				rCopy.EventCounter += 2
				rCopy.ATR = []byte{0x3b, 0x44}
				latestCards[rCopy.Name] = &rmSimCard{iccidHex: newICCID4, imsi: "310280444444444"}
			} else if i == 5 {
				rCopy.CardPresent = false
			} else {
				latestCards[rCopy.Name] = cards[rCopy.Name]
			}
			latest = append(latest, rCopy)
		}
		bus.set(latest, latestCards)

		const workers = 20
		errs := make(chan error, workers)
		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				errs <- m.SyncSnapshot(ctx, latest)
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("burst SyncSnapshot error: %v", err)
			}
		}
		for i := range 3 {
			s, _ := m.Snapshot(ids[i])
			if !s.Registered || s.OpGen != origGen[i] {
				t.Fatalf("unchanged slot %d disturbed: %+v origGen=%d", i, s, origGen[i])
			}
		}
		if s3, _ := m.Snapshot(ids[3]); s3.State != StateDisconnected || m.isCardOwner(ids[3], iccids[3]) {
			t.Fatalf("omitted R3 not disconnected: %+v", s3)
		}
		if s4, _ := m.Snapshot(ids[4]); !s4.Registered || s4.ICCID != newICCID4 || !m.isCardOwner(ids[4], newICCID4) || m.isCardOwner(ids[4], iccids[4]) {
			t.Fatalf("swapped R4 did not converge to new card: %+v", s4)
		}
		if s5, _ := m.Snapshot(ids[5]); s5.State != StateEmpty || s5.CardPresent || m.isCardOwner(ids[5], iccids[5]) {
			t.Fatalf("removed R5 not empty: %+v", s5)
		}
	})
}

func TestStage2PSwapDeliveryBoundaries(t *testing.T) {
	coreModes := []string{"counter", "atr", "serial", "watch_first", "sync_only", "later_swap", "no_prev", "call", "call_watch_first"}
	for _, mode := range coreModes {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			call := strings.HasPrefix(mode, "call")
			r := stage2oNew(t, !call, 0)
			r.resume()
			if !call {
				r.bus.lockedName = r.a.Name
			}
			id := r.m.Snapshots()[0].ReaderID
			before := []pcsc.RawReader{r.a}
			fresh := r.a
			switch mode {
			case "serial":
				fresh.SerialNo = "AA-new"
			case "atr":
				fresh.ATR = []byte{0x3b, 4}
			default:
				fresh.EventCounter += 2
			}
			next := []pcsc.RawReader{fresh}
			r.set(next, rmCardB)
			diff := pcsc.DiffReaderSnapshots(before, next)
			if len(diff) != 1 || diff[0].Type != pcsc.WatchCardSwapped || diff[0].Prev == nil {
				t.Fatalf("expected real swap event with Prev, got %+v", diff)
			}
			firstWatch := strings.HasSuffix(mode, "watch_first")
			var err error
			if firstWatch {
				err = r.m.HandleWatchEvent(ctx, diff[0])
			} else {
				err = r.m.SyncSnapshot(ctx, next)
			}
			if call {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.m.DialSession(ctx, r.ext, "synthetic", "15550132"); err != nil {
					t.Fatal(err)
				}
			} else if err == nil || r.bus.locked.attempts.Load() != 1 {
				t.Fatalf("first attempt=%d err=%v", r.bus.locked.attempts.Load(), err)
			}
			x, _ := r.m.Snapshot(id)
			if x.ICCID != rmCardB || (call && x.Lease != LeaseCall) {
				t.Fatalf("initial swap did not reach B: %+v", x)
			}
			switch mode {
			case "watch_first", "call_watch_first", "sync_only":
				err = r.m.SyncSnapshot(ctx, next)
			case "later_swap", "no_prev":
				later := fresh
				later.EventCounter += 2
				rows := []pcsc.RawReader{later}
				r.set(rows, rmCardB)
				ev := pcsc.DiffReaderSnapshots(next, rows)[0]
				if mode == "no_prev" {
					ev.Prev = nil
				}
				err = r.m.HandleWatchEvent(ctx, ev)
			default:
				err = r.m.HandleWatchEvent(ctx, diff[0])
			}
			y, _ := r.m.Snapshot(id)
			if call {
				if err != nil || y.OpGen != x.OpGen || y.Lease != LeaseCall || !y.Registered {
					t.Fatalf("call interrupted by duplicate swap: lease=%s->%s sameGen=%v err=%v", x.Lease, y.Lease, x.OpGen == y.OpGen, err)
				}
				return
			}
			n := r.bus.locked.attempts.Load()
			if mode == "later_swap" || mode == "no_prev" {
				if err == nil || x.OpGen == y.OpGen || n != 2 {
					t.Fatalf("distinct swap ignored: attempts=%d opGen=%d->%d err=%v", n, x.OpGen, y.OpGen, err)
				}
				return
			}
			if n != 1 || x.OpGen != y.OpGen || err != nil {
				t.Fatalf("duplicate swap violated single attempt: attempts=%d sameGen=%v err=%v", n, x.OpGen == y.OpGen, err)
			}
		})
	}

	t.Run("counter_wraparound", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, true, 0)
		r.resume()
		id := r.m.Snapshots()[0].ReaderID
		base := r.a
		base.EventCounter = 65535
		r.set([]pcsc.RawReader{base}, rmCardA)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{base}); err != nil {
			t.Fatal(err)
		}
		r.bus.lockedName = r.a.Name
		wrapped := base
		wrapped.EventCounter = 0
		r.set([]pcsc.RawReader{wrapped}, rmCardB)
		diff := pcsc.DiffReaderSnapshots([]pcsc.RawReader{base}, []pcsc.RawReader{wrapped})
		if len(diff) != 1 || diff[0].Type != pcsc.WatchCardSwapped {
			t.Fatalf("expected wraparound swap event, got %+v", diff)
		}
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{wrapped}); err == nil || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("expected one denied PIN attempt on wraparound, got err=%v attempts=%d", err, r.bus.locked.attempts.Load())
		}
		x, _ := r.m.Snapshot(id)
		if err := r.m.HandleWatchEvent(ctx, diff[0]); err != nil {
			t.Fatalf("duplicate wraparound swap failed: %v", err)
		}
		y, _ := r.m.Snapshot(id)
		if y.OpGen != x.OpGen || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("duplicate wraparound swap replayed PIN: opGen=%d->%d attempts=%d", x.OpGen, y.OpGen, r.bus.locked.attempts.Load())
		}
		nextSwap := pcsc.DiffReaderSnapshots([]pcsc.RawReader{wrapped}, []pcsc.RawReader{base})[0]
		if err := r.m.HandleWatchEvent(ctx, nextSwap); err == nil {
			t.Fatal("expected second PIN denial on reverse wraparound swap")
		}
		z, _ := r.m.Snapshot(id)
		if z.OpGen == y.OpGen || r.bus.locked.attempts.Load() != 2 {
			t.Fatalf("reverse wraparound swap was suppressed: opGen=%d->%d attempts=%d", y.OpGen, z.OpGen, r.bus.locked.attempts.Load())
		}
	})

	t.Run("second_duplicate_not_suppressed", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, true, 0)
		r.resume()
		r.bus.lockedName = r.a.Name
		id := r.m.Snapshots()[0].ReaderID
		fresh := r.a
		fresh.EventCounter += 2
		r.set([]pcsc.RawReader{fresh}, rmCardB)
		ev := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r.a}, []pcsc.RawReader{fresh})[0]
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{fresh}); err == nil || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("initial swap attempts=%d err=%v", r.bus.locked.attempts.Load(), err)
		}
		x, _ := r.m.Snapshot(id)
		if err := r.m.HandleWatchEvent(ctx, ev); err != nil {
			t.Fatalf("first duplicate should be consumed: %v", err)
		}
		if y, _ := r.m.Snapshot(id); y.OpGen != x.OpGen || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("first duplicate was not suppressed: opGen=%d->%d attempts=%d", x.OpGen, y.OpGen, r.bus.locked.attempts.Load())
		}
		if err := r.m.HandleWatchEvent(ctx, ev); err == nil {
			t.Fatal("second identical swap event must not be suppressed")
		}
		if z, _ := r.m.Snapshot(id); z.OpGen == x.OpGen || r.bus.locked.attempts.Load() != 2 {
			t.Fatalf("second duplicate did not advance generation/probe: opGen=%d->%d attempts=%d", x.OpGen, z.OpGen, r.bus.locked.attempts.Load())
		}
	})

	t.Run("evidence_reuse_after_remove_reinsert", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, true, 0)
		r.resume()
		r.bus.lockedName = r.a.Name
		id := r.m.Snapshots()[0].ReaderID
		fresh := r.a
		fresh.EventCounter += 2
		fresh.ATR = []byte{0x3b, 4}
		r.set([]pcsc.RawReader{fresh}, rmCardB)
		ev := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r.a}, []pcsc.RawReader{fresh})[0]
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{fresh}); err == nil || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("initial swap attempts=%d err=%v", r.bus.locked.attempts.Load(), err)
		}
		empty := fresh
		empty.CardPresent = false
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardRemoved, Reader: empty}); err != nil {
			t.Fatal(err)
		}
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardInserted, Reader: fresh}); err == nil || r.bus.locked.attempts.Load() != 2 {
			t.Fatalf("reinsert probe attempts=%d err=%v", r.bus.locked.attempts.Load(), err)
		}
		// Simulate a second physical card reusing the same counter/ATR so it
		// starts with full mock retries (avoiding pcsc's tries>=2 guard).
		card2 := &stage2oCard{rmSimCard: &rmSimCard{iccidHex: rmCardB, imsi: "310280222222222"}}
		r.bus.locked = card2
		x, _ := r.m.Snapshot(id)
		if err := r.m.HandleWatchEvent(ctx, ev); err == nil {
			t.Fatal("stale-looking swap after remove/reinsert must not be suppressed")
		}
		if y, _ := r.m.Snapshot(id); y.OpGen == x.OpGen || card2.attempts.Load() != 1 {
			t.Fatalf("swap after remove/reinsert was suppressed: opGen=%d->%d card2Attempts=%d", x.OpGen, y.OpGen, card2.attempts.Load())
		}
	})

	t.Run("forced_swap_no_prev_on_active_call", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		r.resume()
		id := r.m.Snapshots()[0].ReaderID
		fresh := r.a
		fresh.EventCounter += 2
		r.set([]pcsc.RawReader{fresh}, rmCardB)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{fresh}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.m.DialSession(ctx, r.ext, "synthetic", "15550132"); err != nil {
			t.Fatal(err)
		}
		x, _ := r.m.Snapshot(id)
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardSwapped, Reader: fresh}); err != nil {
			t.Fatal(err)
		}
		y, _ := r.m.Snapshot(id)
		if y.OpGen == x.OpGen || y.Lease == LeaseCall {
			t.Fatalf("forced swap without Prev did not revoke active call: opGen=%d->%d lease=%s", x.OpGen, y.OpGen, y.Lease)
		}
	})

	t.Run("duplicate_swap_with_db_error_preserves_call", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		r.resume()
		id := r.m.Snapshots()[0].ReaderID
		fresh := r.a
		fresh.EventCounter += 2
		r.set([]pcsc.RawReader{fresh}, rmCardB)
		ev := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r.a}, []pcsc.RawReader{fresh})[0]
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{fresh}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.m.DialSession(ctx, r.ext, "synthetic", "15550132"); err != nil {
			t.Fatal(err)
		}
		x, _ := r.m.Snapshot(id)
		sqlDB, err := sql.Open("sqlite", r.path)
		if err != nil {
			t.Fatal(err)
		}
		defer sqlDB.Close()
		if _, err := sqlDB.Exec("CREATE TRIGGER stage2p_swap_err BEFORE UPDATE ON readers WHEN OLD.usb_path='1-9' BEGIN SELECT RAISE(ABORT,'fixture swap metadata unavailable'); END"); err != nil {
			t.Fatal(err)
		}
		err = r.m.HandleWatchEvent(ctx, ev)
		if err == nil || !strings.Contains(err.Error(), "fixture swap metadata") {
			t.Fatalf("expected DB error from duplicate swap upsert, got %v", err)
		}
		y, _ := r.m.Snapshot(id)
		if !y.Registered || y.OpGen != x.OpGen || y.Lease != LeaseCall {
			t.Fatalf("duplicate swap with DB error disturbed active call: opGen=%d->%d lease=%s reg=%v", x.OpGen, y.OpGen, y.Lease, y.Registered)
		}
	})

	t.Run("duplicate_swap_after_unchanged_sync", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, true, 0)
		r.resume()
		r.bus.lockedName = r.a.Name
		id := r.m.Snapshots()[0].ReaderID
		fresh := r.a
		fresh.EventCounter += 2
		r.set([]pcsc.RawReader{fresh}, rmCardB)
		ev := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r.a}, []pcsc.RawReader{fresh})[0]
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{fresh}); err == nil || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("initial swap attempts=%d err=%v", r.bus.locked.attempts.Load(), err)
		}
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{fresh}); err != nil {
			t.Fatalf("unchanged sync failed: %v", err)
		}
		x, _ := r.m.Snapshot(id)
		if err := r.m.HandleWatchEvent(ctx, ev); err != nil {
			t.Fatalf("delayed duplicate swap failed: %v", err)
		}
		y, _ := r.m.Snapshot(id)
		if y.OpGen != x.OpGen || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("duplicate swap after unchanged sync replayed PIN: opGen=%d->%d attempts=%d", x.OpGen, y.OpGen, r.bus.locked.attempts.Load())
		}
	})
}

func TestStage2QPromotionScanOverlap(t *testing.T) {
	const iccidC = "89012804332291776573"
	const iccidSwap = "89012804332291776574"

	for _, kind := range []string{"card", "reader", "weak_empty", "swap", "same"} {
		for _, order := range []string{"old_first", "new_first"} {
			t.Run(kind+"_"+order, func(t *testing.T) {
				ctx := context.Background()
				r := stage2oNew(t, false, 0)
				defer r.resume()
				c := pcsc.RawReader{Name: "Gamma 02 00", SerialNo: "CC", Index: 2, USBPath: "1-15", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 3}}
				if _, err := r.db.UpsertSimCard(store.SimCard{ICCID: iccidC, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
					t.Fatal(err)
				}
				gate := &stage2nGate{Context: ctx, done: make(chan struct{}), pause: make(chan struct{}), resume: make(chan struct{})}
				unblock := func() {
					select {
					case <-gate.resume:
					default:
						close(gate.resume)
					}
				}
				defer unblock()
				cards := map[string]*rmSimCard{
					r.a.Name: {iccidHex: rmCardA, imsi: "310280111111111"},
					r.b.Name: {iccidHex: rmCardB, imsi: "310280222222222"},
					c.Name:   {iccidHex: iccidC, imsi: "310280333333333"},
				}
				start := []pcsc.RawReader{r.a, c}
				r.bus.set(start, cards)
				if err := r.m.SyncSnapshot(gate, start); err != nil {
					t.Fatal(err)
				}
				weak := r.b
				weak.USBPath = ""
				start = append(start, weak)
				r.bus.set(start, cards)
				if err := r.m.SyncSnapshot(ctx, start); err != nil {
					t.Fatal(err)
				}
				for _, s := range r.m.Snapshots() {
					if !s.Registered {
						t.Fatalf("fixture not registered: %+v", s)
					}
				}
				id := readerIDByKey(t, r.m, "serial:BB#0")
				initial, _ := r.m.Snapshot(id)
				slot, _ := r.m.getSlot(id)
				slot.stateMu.Lock()
				eng := slot.runtime.engine.(*rmFakeEngine)
				slot.stateMu.Unlock()
				older := append([]pcsc.RawReader(nil), start...)
				older[0].CardPresent = false
				older[2] = r.b
				r.bus.set(older, cards)
				oldDone := make(chan error, 1)
				go func() { oldDone <- r.m.SyncSnapshot(ctx, older) }()
				stage2pAwait(t, r.gate.pause)
				newer := append([]pcsc.RawReader(nil), older...)
				newer[1].CardPresent = false
				switch kind {
				case "weak_empty":
					newer[2] = weak
					newer[2].CardPresent = false
					delete(cards, r.b.Name)
				case "card":
					newer[2].CardPresent = false
					delete(cards, r.b.Name)
				case "reader":
					newer = newer[:2]
					delete(cards, r.b.Name)
				case "swap":
					newer[2].EventCounter += 2
					cards[r.b.Name] = &rmSimCard{iccidHex: iccidSwap}
				}
				r.bus.set(newer, cards)
				newDone := make(chan error, 1)
				go func() { newDone <- r.m.SyncSnapshot(ctx, newer) }()
				stage2pAwait(t, gate.pause)
				if order == "new_first" {
					unblock()
					stage2pFinish(t, newDone)
					r.resume()
					stage2pFinish(t, oldDone)
				} else {
					r.resume()
					stage2pFinish(t, oldDone)
					unblock()
					stage2pFinish(t, newDone)
				}
				after, _ := r.m.Snapshot(id)
				guard := ReaderTargetGuard{ExpectedSlotVersion: initial.SlotVersion, ExpectedICCID: rmCardB}
				_, sms := r.m.SendSMS(ctx, id, guard, "15550132", "synthetic")
				_, dial := r.m.DialSession(ctx, r.ext, "synthetic", "15550132")
				eng.mu.Lock()
				cmds := strings.Join(eng.commands, " ")
				eng.mu.Unlock()
				sent := strings.Contains(cmds, `"sms"`)
				called := strings.Contains(cmds, `"dial"`)
				if kind == "same" {
					if !after.Registered || initial.OpGen != after.OpGen || sms != nil || dial != nil || !sent || !called {
						t.Fatalf("unchanged B disturbed: %+v sms=%v dial=%v sent=%v called=%v", after, sms, dial, sent, called)
					}
					return
				}
				if after.Registered || initial.OpGen == after.OpGen || sms == nil || dial == nil || sent || called || r.m.isCardOwner(id, rmCardB) {
					t.Fatalf("promoted B survived removal/swap: state=%s sameGen=%t oldSMS=%v oldDial=%v smsErr=%v dialErr=%v",
						after.State, initial.OpGen == after.OpGen, sent, called, sms, dial)
				}
				if kind == "swap" && after.ICCID != iccidSwap {
					t.Fatalf("new B identity missing: %+v", after)
				}
			})
		}
	}

	for _, kind := range []string{"card", "reader", "weak_empty", "swap", "unchanged"} {
		t.Run("dual_"+kind, func(t *testing.T) {
			ctx := context.Background()
			r := stage2oNew(t, false, 0)
			defer r.resume()
			weak := r.b
			weak.USBPath = ""
			initial := []pcsc.RawReader{r.a, weak}
			r.set(initial, rmCardA)
			if err := r.m.SyncSnapshot(ctx, initial); err != nil {
				t.Fatal(err)
			}
			id := readerIDByKey(t, r.m, "serial:BB#0")
			before, _ := r.m.Snapshot(id)
			if !before.Registered {
				t.Fatal("B is not active")
			}
			slot, _ := r.m.getSlot(id)
			slot.stateMu.Lock()
			engine := slot.runtime.engine.(*rmFakeEngine)
			slot.stateMu.Unlock()
			db, err := sql.Open("sqlite", r.path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec("CREATE TRIGGER stage2q_pause BEFORE UPDATE ON readers WHEN OLD.usb_path='1-9' BEGIN SELECT RAISE(ABORT,'A update failed'); END"); err != nil {
				t.Fatal(err)
			}
			paused, resume := make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-resume:
				default:
					close(resume)
				}
			}()
			r.m.mu.Lock()
			r.m.failedObsHook = func(pcsc.RawReader, pcsc.WatchEventType) { close(paused); <-resume }
			r.m.mu.Unlock()
			initial[1] = r.b
			r.set(initial, rmCardA)
			old := make(chan error, 1)
			go func() { old <- r.m.SyncSnapshot(ctx, initial) }()
			stage2pAwait(t, paused)
			r.m.mu.Lock()
			r.m.failedObsHook = nil
			r.m.mu.Unlock()
			if _, err := db.Exec("DROP TRIGGER stage2q_pause"); err != nil {
				t.Fatal(err)
			}
			latest := append([]pcsc.RawReader(nil), initial...)
			latest[0].CardPresent = false
			cards := map[string]*rmSimCard{}
			switch kind {
			case "card":
				latest[1].CardPresent = false
			case "weak_empty":
				latest[1] = weak
				latest[1].CardPresent = false
			case "reader":
				latest = latest[:1]
			case "swap":
				latest[1].EventCounter += 2
				cards[r.b.Name] = &rmSimCard{iccidHex: iccidSwap}
			case "unchanged":
				cards[r.b.Name] = &rmSimCard{iccidHex: rmCardB, imsi: "310280222222222"}
			}
			r.bus.set(latest, cards)
			fresh := make(chan error, 1)
			go func() { fresh <- r.m.SyncSnapshot(ctx, latest) }()
			r.wait(t)
			close(resume)
			if err := <-old; err == nil || !strings.Contains(err.Error(), "A update failed") {
				t.Fatalf("expected A failure, got %v", err)
			}
			r.resume()
			stage2pFinish(t, fresh)
			after, _ := r.m.Snapshot(id)
			guard := ReaderTargetGuard{ExpectedSlotVersion: before.SlotVersion, ExpectedICCID: rmCardB}
			_, sms := r.m.SendSMS(ctx, id, guard, "15550132", "synthetic")
			_, dial := r.m.DialSession(ctx, r.ext, "synthetic", "15550132")
			engine.mu.Lock()
			cmds := strings.Join(engine.commands, " ")
			engine.mu.Unlock()
			sent := strings.Contains(cmds, `"sms"`)
			called := strings.Contains(cmds, `"dial"`)
			if kind == "unchanged" {
				if !after.Registered || after.OpGen != before.OpGen || sms != nil || dial != nil || !sent || !called {
					t.Fatalf("stable reader interrupted: %+v", after)
				}
				return
			}
			if after.Registered || before.OpGen == after.OpGen || sms == nil || dial == nil || sent || called || r.m.isCardOwner(id, rmCardB) {
				t.Fatalf("dual promoted B survived: oldSMS=%v oldDial=%v sameGen=%v", sent, called, before.OpGen == after.OpGen)
			}
		})
	}

	t.Run("weak_empty_reidentifies_on_next_usb_scan", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		defer r.resume()
		c := pcsc.RawReader{Name: "Gamma 02 00", SerialNo: "CC", Index: 2, USBPath: "1-15", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 3}}
		if _, err := r.db.UpsertSimCard(store.SimCard{ICCID: iccidC, AutoStart: true, ProxyMode: "direct", MCC: "310"}); err != nil {
			t.Fatal(err)
		}
		gate := &stage2nGate{Context: ctx, done: make(chan struct{}), pause: make(chan struct{}), resume: make(chan struct{})}
		unblock := func() {
			select {
			case <-gate.resume:
			default:
				close(gate.resume)
			}
		}
		defer unblock()
		cards := map[string]*rmSimCard{
			r.a.Name: {iccidHex: rmCardA, imsi: "310280111111111"},
			r.b.Name: {iccidHex: rmCardB, imsi: "310280222222222"},
			c.Name:   {iccidHex: iccidC, imsi: "310280333333333"},
		}
		r.bus.set([]pcsc.RawReader{r.a, c}, cards)
		if err := r.m.SyncSnapshot(gate, []pcsc.RawReader{r.a, c}); err != nil {
			t.Fatal(err)
		}
		weak := r.b
		weak.USBPath = ""
		start := []pcsc.RawReader{r.a, c, weak}
		r.bus.set(start, cards)
		if err := r.m.SyncSnapshot(ctx, start); err != nil {
			t.Fatal(err)
		}
		id := readerIDByKey(t, r.m, "serial:BB#0")
		older := append([]pcsc.RawReader(nil), start...)
		older[0].CardPresent = false
		older[2] = r.b
		r.bus.set(older, cards)
		oldDone := make(chan error, 1)
		go func() { oldDone <- r.m.SyncSnapshot(ctx, older) }()
		stage2pAwait(t, r.gate.pause)

		weakEmpty := weak
		weakEmpty.CardPresent = false
		newer := []pcsc.RawReader{older[0], c, weakEmpty}
		newer[1].CardPresent = false
		r.bus.set(newer, map[string]*rmSimCard{})
		newDone := make(chan error, 1)
		go func() { newDone <- r.m.SyncSnapshot(ctx, newer) }()
		stage2pAwait(t, gate.pause)

		r.resume()
		stage2pFinish(t, oldDone)
		unblock()
		stage2pFinish(t, newDone)

		mid, _ := r.m.Snapshot(id)
		if mid.State != StateDisconnected || r.m.isCardOwner(id, rmCardB) {
			t.Fatalf("expected conservative disconnect after weak empty, got %+v", mid)
		}
		recovered := r.b
		recovered.EventCounter = 3
		r.bus.set([]pcsc.RawReader{recovered}, map[string]*rmSimCard{r.b.Name: {iccidHex: rmCardB, imsi: "310280222222222"}})
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{recovered}); err != nil {
			t.Fatal(err)
		}
		after, _ := r.m.Snapshot(id)
		if !after.Registered || after.ICCID != rmCardB || after.ReaderKey != "usb:1-12#0" || !r.m.isCardOwner(id, rmCardB) {
			t.Fatalf("slot did not re-identify in place on next USB scan: %+v", after)
		}
		readers, err := r.db.ListReaders()
		if err != nil {
			t.Fatal(err)
		}
		for _, rr := range readers {
			if rr.ReaderKey == "serial:BB#0" {
				t.Fatalf("phantom weak serial row created: %+v", rr)
			}
		}
	})

	t.Run("watch_removed_exact_key_after_promotion", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		r.resume()
		weak := r.b
		weak.USBPath = ""
		r.set([]pcsc.RawReader{weak}, "")
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{weak}); err != nil {
			t.Fatal(err)
		}
		id := readerIDByKey(t, r.m, "serial:BB#0")
		r.set([]pcsc.RawReader{r.b}, "")
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{r.b}); err != nil {
			t.Fatal(err)
		}
		// Stale WatchReaderRemoved with pre-promotion serial key must be ignored.
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderRemoved, Reader: weak}); err != nil {
			t.Fatal(err)
		}
		if s, _ := r.m.Snapshot(id); !s.Registered || s.ReaderKey != "usb:1-12#0" || !r.m.isCardOwner(id, rmCardB) {
			t.Fatalf("stale weak WatchReaderRemoved disturbed promoted slot: %+v", s)
		}
		// Exact USB key WatchReaderRemoved must disconnect the slot.
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderRemoved, Reader: r.b}); err != nil {
			t.Fatal(err)
		}
		if s, _ := r.m.Snapshot(id); s.State != StateDisconnected || r.m.isCardOwner(id, rmCardB) {
			t.Fatalf("exact USB WatchReaderRemoved did not disconnect slot: %+v", s)
		}
	})
}

func TestStage2QRawSwapEndpoints(t *testing.T) {
	for _, phase := range []string{"before", "after"} {
		for _, signal := range []string{"serial", "atr", "counter", "complete"} {
			for _, mode := range []string{"pin", "call"} {
				t.Run(phase+"_"+signal+"_"+mode, func(t *testing.T) {
					ctx := context.Background()
					call := mode == "call"
					r := stage2oNew(t, !call, 0)
					r.resume()
					id := r.m.Snapshots()[0].ReaderID
					before, after := r.a, r.a
					if signal == "counter" {
						after.ATR = []byte{0x3b, 4}
					} else {
						after.EventCounter += 2
					}
					weak := &before
					if phase == "after" {
						weak = &after
					}
					strong := after
					switch signal {
					case "atr":
						weak.ATR = nil
					case "serial":
						weak.SerialNo = ""
					case "counter":
						weak.EventCounterUnsupported = true
						weak.EventCounter = 0
					}
					first, second := []pcsc.RawReader{before}, []pcsc.RawReader{after}
					if d := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r.a}, first); len(d) != 0 {
						t.Fatalf("unexpected first change: %+v", d)
					}
					r.set(first, rmCardA)
					if err := r.m.SyncSnapshot(ctx, first); err != nil {
						t.Fatal(err)
					}
					d := pcsc.DiffReaderSnapshots(first, second)
					if len(d) != 1 || d[0].Type != pcsc.WatchCardSwapped || d[0].Prev == nil {
						t.Fatalf("expected swap event with Prev, got %+v", d)
					}
					if !call {
						r.bus.lockedName = r.a.Name
					}
					r.set(second, rmCardB)
					err := r.m.SyncSnapshot(ctx, second)
					if call {
						if err != nil {
							t.Fatal(err)
						}
						if _, err := r.m.DialSession(ctx, r.ext, "synthetic", "15550132"); err != nil {
							t.Fatal(err)
						}
					} else if err == nil || r.bus.locked.attempts.Load() != 1 {
						t.Fatalf("expected one denied PIN, err=%v attempts=%d", err, r.bus.locked.attempts.Load())
					}
					x, _ := r.m.Snapshot(id)
					if x.ICCID != rmCardB || (call && x.Lease != LeaseCall) {
						t.Fatalf("B fixture failed: %+v", x)
					}
					if phase == "after" {
						rows := []pcsc.RawReader{strong}
						if pcsc.CardSwapDetected(after, strong) {
							t.Fatal("fixture: not enrichment")
						}
						r.set(rows, rmCardB)
						if err := r.m.SyncSnapshot(ctx, rows); err != nil {
							t.Fatal(err)
						}
					}
					mid, _ := r.m.Snapshot(id)
					if mid.OpGen != x.OpGen || (!call && r.bus.locked.attempts.Load() != 1) {
						t.Fatalf("fixture disturbed prior to delivery: opGen=%d->%d", x.OpGen, mid.OpGen)
					}
					err = r.m.HandleWatchEvent(ctx, d[0])
					y, _ := r.m.Snapshot(id)
					if call {
						if err != nil || y.OpGen != x.OpGen || y.Lease != LeaseCall || !y.Registered {
							t.Fatalf("duplicate swap dropped call: lease=%s->%s sameGen=%v err=%v", x.Lease, y.Lease, x.OpGen == y.OpGen, err)
						}
					} else if n := r.bus.locked.attempts.Load(); n != 1 || y.OpGen != x.OpGen || err != nil {
						t.Fatalf("duplicate swap replayed PIN: attempts=%d sameGen=%v err=%v", n, x.OpGen == y.OpGen, err)
					}
					if phase == "after" && signal == "serial" {
						slot, _ := r.m.getSlot(id)
						slot.stateMu.Lock()
						selSerial := slot.selector.SerialNo
						slot.stateMu.Unlock()
						dbRdr, gErr := r.db.GetReader(id)
						if gErr != nil {
							t.Fatal(gErr)
						}
						if selSerial != "AA" || dbRdr.SerialNo != "AA" {
							t.Fatalf("duplicate swap rolled back enriched serial: sel=%q db=%q", selSerial, dbRdr.SerialNo)
						}
					}
				})
			}
		}
	}

	t.Run("after_enrichment_then_real_swap", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, true, 0)
		r.resume()
		id := r.m.Snapshots()[0].ReaderID
		after := r.a
		after.EventCounter += 2
		after.ATR = nil
		strong := after
		strong.ATR = r.a.ATR
		diff := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r.a}, []pcsc.RawReader{after})
		if len(diff) != 1 || diff[0].Type != pcsc.WatchCardSwapped {
			t.Fatalf("expected swap event, got %+v", diff)
		}
		r.bus.lockedName = r.a.Name
		r.set([]pcsc.RawReader{after}, rmCardB)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{after}); err == nil || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("initial swap err=%v attempts=%d", err, r.bus.locked.attempts.Load())
		}
		r.set([]pcsc.RawReader{strong}, rmCardB)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{strong}); err != nil {
			t.Fatal(err)
		}
		x, _ := r.m.Snapshot(id)
		if err := r.m.HandleWatchEvent(ctx, diff[0]); err != nil {
			t.Fatalf("duplicate should be consumed: %v", err)
		}
		if y, _ := r.m.Snapshot(id); y.OpGen != x.OpGen || r.bus.locked.attempts.Load() != 1 {
			t.Fatalf("duplicate was not suppressed: opGen=%d->%d attempts=%d", x.OpGen, y.OpGen, r.bus.locked.attempts.Load())
		}
		later := strong
		later.EventCounter += 2
		laterEv := pcsc.DiffReaderSnapshots([]pcsc.RawReader{strong}, []pcsc.RawReader{later})[0]
		r.set([]pcsc.RawReader{later}, rmCardB)
		if err := r.m.HandleWatchEvent(ctx, laterEv); err == nil {
			t.Fatal("real subsequent swap must not be suppressed")
		}
		if z, _ := r.m.Snapshot(id); z.OpGen == x.OpGen || r.bus.locked.attempts.Load() != 2 {
			t.Fatalf("real subsequent swap ignored: opGen=%d->%d attempts=%d", x.OpGen, z.OpGen, r.bus.locked.attempts.Load())
		}
	})
}

func TestStage2QDuplicateNotificationPreservesEpoch(t *testing.T) {
	const iccidSwap = "89012804332291776574"

	for _, kind := range []string{"reader", "card", "swap", "same"} {
		for _, delivery := range []string{"during", "prior", "none"} {
			t.Run(kind+"_"+delivery, func(t *testing.T) {
				ctx := context.Background()
				r := stage2oNew(t, false, 0)
				defer r.resume()
				first := []pcsc.RawReader{r.a, r.b}
				r.bus.set(first, map[string]*rmSimCard{
					r.a.Name: {iccidHex: rmCardA, imsi: "310280111111111"},
					r.b.Name: {iccidHex: "89012804332291776573"},
				})
				if err := r.m.SyncSnapshot(ctx, first); err != nil {
					t.Fatal(err)
				}
				second := append([]pcsc.RawReader(nil), first...)
				second[1].EventCounter += 2
				r.set(second, rmCardA)
				diff := pcsc.DiffReaderSnapshots(first, second)
				if len(diff) != 1 || diff[0].Type != pcsc.WatchCardSwapped || diff[0].Prev == nil {
					t.Fatalf("expected swap event, got %+v", diff)
				}
				if err := r.m.SyncSnapshot(ctx, second); err != nil {
					t.Fatal(err)
				}
				id := readerIDByKey(t, r.m, "usb:1-12#0")
				before, _ := r.m.Snapshot(id)
				if !before.Registered || before.ICCID != rmCardB {
					t.Fatalf("B not ready: %+v", before)
				}
				slot, _ := r.m.getSlot(id)
				slot.stateMu.Lock()
				eng := slot.runtime.engine.(*rmFakeEngine)
				slot.stateMu.Unlock()
				deliver := func() {
					if err := r.m.HandleWatchEvent(ctx, diff[0]); err != nil {
						t.Fatal(err)
					}
					mid, _ := r.m.Snapshot(id)
					if mid.OpGen != before.OpGen || !mid.Registered {
						t.Fatalf("event was not recognized as duplicate: %+v", mid)
					}
				}
				if delivery == "prior" {
					deliver()
				}
				latest := append([]pcsc.RawReader(nil), second...)
				latest[0].CardPresent = false
				cards := map[string]*rmSimCard{}
				switch kind {
				case "reader":
					latest = latest[:1]
				case "card":
					latest[1].CardPresent = false
				case "swap":
					latest[1].EventCounter += 2
					cards[r.b.Name] = &rmSimCard{iccidHex: iccidSwap}
				case "same":
					cards[r.b.Name] = &rmSimCard{iccidHex: rmCardB, imsi: "310280222222222"}
				}
				r.bus.set(latest, cards)
				done := make(chan error, 1)
				go func() { done <- r.m.SyncSnapshot(ctx, latest) }()
				r.wait(t)
				if delivery == "during" {
					deliver()
				}
				r.resume()
				stage2pFinish(t, done)
				after, _ := r.m.Snapshot(id)
				guard := ReaderTargetGuard{ExpectedSlotVersion: before.SlotVersion, ExpectedICCID: rmCardB}
				_, sms := r.m.SendSMS(ctx, id, guard, "15550132", "synthetic")
				_, dial := r.m.DialSession(ctx, r.ext, "synthetic", "15550132")
				eng.mu.Lock()
				cmds := strings.Join(eng.commands, " ")
				eng.mu.Unlock()
				sent, called := strings.Contains(cmds, `"sms"`), strings.Contains(cmds, `"dial"`)
				if kind == "same" {
					if !after.Registered || after.OpGen != before.OpGen || sms != nil || dial != nil || !sent || !called {
						t.Fatalf("unchanged reader disturbed: %+v", after)
					}
					return
				}
				if after.Registered || after.OpGen == before.OpGen || sms == nil || dial == nil || sent || called || r.m.isCardOwner(id, rmCardB) {
					t.Fatalf("delayed duplicate fenced new change: state=%s sameGen=%v oldSMS=%v oldDial=%v oldOwner=%v",
						after.State, before.OpGen == after.OpGen, sent, called, r.m.isCardOwner(id, rmCardB))
				}
				if kind == "swap" && after.ICCID != iccidSwap {
					t.Fatalf("new ICCID missing: %+v", after)
				}
			})
		}
	}

	t.Run("duplicate_insert_during_paused_sync", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		defer r.resume()
		first := []pcsc.RawReader{r.a, r.b}
		r.set(first, rmCardA)
		if err := r.m.SyncSnapshot(ctx, first); err != nil {
			t.Fatal(err)
		}
		id := readerIDByKey(t, r.m, "usb:1-12#0")
		before, _ := r.m.Snapshot(id)
		slot, _ := r.m.getSlot(id)
		slot.stateMu.Lock()
		eng := slot.runtime.engine.(*rmFakeEngine)
		slot.stateMu.Unlock()

		latest := []pcsc.RawReader{r.a, r.b}
		latest[0].CardPresent = false
		latest[1].CardPresent = false
		r.bus.set(latest, map[string]*rmSimCard{})
		done := make(chan error, 1)
		go func() { done <- r.m.SyncSnapshot(ctx, latest) }()
		r.wait(t)
		// Deliver an exact duplicate card_inserted during the paused scan.
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardInserted, Reader: r.b}); err != nil {
			t.Fatal(err)
		}
		if mid, _ := r.m.Snapshot(id); mid.OpGen != before.OpGen || !mid.Registered {
			t.Fatalf("duplicate insert disturbed B: %+v", mid)
		}
		r.resume()
		stage2pFinish(t, done)
		after, _ := r.m.Snapshot(id)
		guard := ReaderTargetGuard{ExpectedSlotVersion: before.SlotVersion, ExpectedICCID: rmCardB}
		_, sms := r.m.SendSMS(ctx, id, guard, "15550132", "synthetic")
		_, dial := r.m.DialSession(ctx, r.ext, "synthetic", "15550132")
		eng.mu.Lock()
		cmds := strings.Join(eng.commands, " ")
		eng.mu.Unlock()
		if after.State != StateEmpty || after.Registered || sms == nil || dial == nil ||
			strings.Contains(cmds, `"sms"`) || strings.Contains(cmds, `"dial"`) || r.m.isCardOwner(id, rmCardB) {
			t.Fatalf("duplicate insert fenced newer removal: %+v sms=%v dial=%v cmds=%q", after, sms, dial, cmds)
		}
	})

	t.Run("genuine_new_watch_swap_still_fences_old_sync", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		defer r.resume()
		first := []pcsc.RawReader{r.a, r.b}
		r.set(first, rmCardA)
		if err := r.m.SyncSnapshot(ctx, first); err != nil {
			t.Fatal(err)
		}
		id := readerIDByKey(t, r.m, "usb:1-12#0")
		older := []pcsc.RawReader{r.a, r.b}
		older[0].CardPresent = false
		done := make(chan error, 1)
		go func() { done <- r.m.SyncSnapshot(ctx, older) }()
		r.wait(t)

		swapped := r.b
		swapped.EventCounter += 2
		r.bus.set([]pcsc.RawReader{older[0], swapped}, map[string]*rmSimCard{r.b.Name: {iccidHex: iccidSwap}})
		ev := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r.b}, []pcsc.RawReader{swapped})[0]
		if err := r.m.HandleWatchEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
		mid, _ := r.m.Snapshot(id)
		if mid.ICCID != iccidSwap {
			t.Fatalf("new watch swap did not apply: %+v", mid)
		}
		r.resume()
		stage2pFinish(t, done)
		after, _ := r.m.Snapshot(id)
		if after.ICCID != iccidSwap || after.OpGen != mid.OpGen {
			t.Fatalf("older sync overwrote newer watch swap: mid=%+v after=%+v", mid, after)
		}
	})
}

func TestStage2RWatchBatchDuplicatePreservesEpoch(t *testing.T) {
	const iccidSwap = "89012804332291776574"

	for _, kind := range []string{"reader", "card", "swap", "same"} {
		for _, delivery := range []string{"pair_during", "pair_prior", "evidence_during", "evidence_prior", "insert_during"} {
			t.Run(kind+"_"+delivery, func(t *testing.T) {
				ctx := context.Background()
				r := stage2oNew(t, false, 0)
				defer r.resume()
				first := []pcsc.RawReader{r.a}
				second := []pcsc.RawReader{r.a, r.b}
				want := pcsc.WatchReaderAdded
				if strings.HasPrefix(delivery, "evidence") {
					partial := r.b
					partial.SerialNo = ""
					first = append(first, partial)
					want = pcsc.WatchReaderEvidence
				}
				if strings.HasPrefix(delivery, "insert") {
					empty := r.b
					empty.CardPresent = false
					first = append(first, empty)
					want = pcsc.WatchCardInserted
				}
				r.set(first, rmCardA)
				if err := r.m.SyncSnapshot(ctx, first); err != nil {
					t.Fatal(err)
				}
				diff := pcsc.DiffReaderSnapshots(first, second)
				if len(diff) == 0 || diff[0].Type != want {
					t.Fatalf("unexpected diff: %+v", diff)
				}
				if want == pcsc.WatchReaderAdded && (len(diff) != 2 || diff[1].Type != pcsc.WatchCardInserted) {
					t.Fatalf("expected reader_added + card_inserted pair, got %+v", diff)
				}
				r.set(second, rmCardA)
				if err := r.m.SyncSnapshot(ctx, second); err != nil {
					t.Fatal(err)
				}
				id := readerIDByKey(t, r.m, "usb:1-12#0")
				before, _ := r.m.Snapshot(id)
				if !before.Registered || before.ICCID != rmCardB {
					t.Fatalf("B not ready: %+v", before)
				}
				slot, _ := r.m.getSlot(id)
				slot.stateMu.Lock()
				eng := slot.runtime.engine.(*rmFakeEngine)
				slot.stateMu.Unlock()
				deliver := func() {
					for _, ev := range diff {
						if err := r.m.HandleWatchEvent(ctx, ev); err != nil {
							t.Fatal(err)
						}
					}
					mid, _ := r.m.Snapshot(id)
					if mid.OpGen != before.OpGen || !mid.Registered {
						t.Fatalf("event was not recognized as duplicate: %+v", mid)
					}
				}
				if strings.HasSuffix(delivery, "prior") {
					deliver()
				}
				latest := append([]pcsc.RawReader(nil), second...)
				latest[0].CardPresent = false
				cards := map[string]*rmSimCard{}
				switch kind {
				case "reader":
					latest = latest[:1]
				case "card":
					latest[1].CardPresent = false
				case "swap":
					latest[1].EventCounter += 2
					cards[r.b.Name] = &rmSimCard{iccidHex: iccidSwap}
				case "same":
					cards[r.b.Name] = &rmSimCard{iccidHex: rmCardB, imsi: "310280222222222"}
				}
				r.bus.set(latest, cards)
				done := make(chan error, 1)
				go func() { done <- r.m.SyncSnapshot(ctx, latest) }()
				r.wait(t)
				if strings.HasSuffix(delivery, "during") {
					deliver()
				}
				r.resume()
				stage2pFinish(t, done)
				after, _ := r.m.Snapshot(id)
				guard := ReaderTargetGuard{ExpectedSlotVersion: before.SlotVersion, ExpectedICCID: rmCardB}
				_, sms := r.m.SendSMS(ctx, id, guard, "15550132", "synthetic")
				_, dial := r.m.DialSession(ctx, r.ext, "synthetic", "15550132")
				eng.mu.Lock()
				cmds := strings.Join(eng.commands, " ")
				eng.mu.Unlock()
				sent, called := strings.Contains(cmds, `"sms"`), strings.Contains(cmds, `"dial"`)
				if kind == "same" {
					if !after.Registered || after.OpGen != before.OpGen || sms != nil || dial != nil || !sent || !called {
						t.Fatalf("unchanged reader disturbed: %+v", after)
					}
					return
				}
				if after.Registered || after.OpGen == before.OpGen || sms == nil || dial == nil || sent || called || r.m.isCardOwner(id, rmCardB) {
					t.Fatalf("duplicate watch batch fenced new change: state=%s sameGen=%v oldSMS=%v oldDial=%v oldOwner=%v",
						after.State, before.OpGen == after.OpGen, sent, called, r.m.isCardOwner(id, rmCardB))
				}
				if kind == "swap" && after.ICCID != iccidSwap {
					t.Fatalf("new ICCID missing: %+v", after)
				}
			})
		}
	}

	t.Run("empty_reader_added_during_paused_insert", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		defer r.resume()
		emptyB := r.b
		emptyB.CardPresent = false
		diff := pcsc.DiffReaderSnapshots([]pcsc.RawReader{r.a}, []pcsc.RawReader{r.a, emptyB})
		if len(diff) != 1 || diff[0].Type != pcsc.WatchReaderAdded {
			t.Fatalf("expected single empty reader_added, got %+v", diff)
		}
		r.set([]pcsc.RawReader{r.a, emptyB}, rmCardA)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{r.a, emptyB}); err != nil {
			t.Fatal(err)
		}
		id := readerIDByKey(t, r.m, "usb:1-12#0")
		emptyA := r.a
		emptyA.CardPresent = false
		next := []pcsc.RawReader{emptyA, r.b}
		r.set(next, "")
		done := make(chan error, 1)
		go func() { done <- r.m.SyncSnapshot(ctx, next) }()
		r.wait(t)
		if err := r.m.HandleWatchEvent(ctx, diff[0]); err != nil {
			t.Fatal(err)
		}
		r.resume()
		stage2pFinish(t, done)
		if after, _ := r.m.Snapshot(id); !after.Registered || after.ICCID != rmCardB || !r.m.isCardOwner(id, rmCardB) {
			t.Fatalf("duplicate empty reader_added fenced card insert: %+v", after)
		}
	})

	t.Run("card_removed_duplicate_during_paused_reinsert", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		defer r.resume()
		initRows := []pcsc.RawReader{r.a, r.b}
		r.set(initRows, rmCardA)
		if err := r.m.SyncSnapshot(ctx, initRows); err != nil {
			t.Fatal(err)
		}
		emptyB := r.b
		emptyB.CardPresent = false
		remDiff := pcsc.DiffReaderSnapshots(initRows, []pcsc.RawReader{r.a, emptyB})
		if len(remDiff) != 1 || remDiff[0].Type != pcsc.WatchCardRemoved || remDiff[0].Prev == nil {
			t.Fatalf("expected card_removed with Prev, got %+v", remDiff)
		}
		r.set([]pcsc.RawReader{r.a, emptyB}, rmCardA)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{r.a, emptyB}); err != nil {
			t.Fatal(err)
		}
		id := readerIDByKey(t, r.m, "usb:1-12#0")
		emptyA := r.a
		emptyA.CardPresent = false
		next := []pcsc.RawReader{emptyA, r.b}
		r.set(next, "")
		done := make(chan error, 1)
		go func() { done <- r.m.SyncSnapshot(ctx, next) }()
		r.wait(t)
		if err := r.m.HandleWatchEvent(ctx, remDiff[0]); err != nil {
			t.Fatal(err)
		}
		r.resume()
		stage2pFinish(t, done)
		if after, _ := r.m.Snapshot(id); !after.Registered || after.ICCID != rmCardB || !r.m.isCardOwner(id, rmCardB) {
			t.Fatalf("duplicate card_removed fenced card reinsert: %+v", after)
		}
	})

	t.Run("reader_removed_duplicate_during_paused_replug", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		defer r.resume()
		initRows := []pcsc.RawReader{r.a, r.b}
		r.set(initRows, rmCardA)
		if err := r.m.SyncSnapshot(ctx, initRows); err != nil {
			t.Fatal(err)
		}
		id := readerIDByKey(t, r.m, "usb:1-12#0")
		r.set([]pcsc.RawReader{r.a}, rmCardA)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{r.a}); err != nil {
			t.Fatal(err)
		}
		emptyA := r.a
		emptyA.CardPresent = false
		next := []pcsc.RawReader{emptyA, r.b}
		r.set(next, "")
		done := make(chan error, 1)
		go func() { done <- r.m.SyncSnapshot(ctx, next) }()
		r.wait(t)
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderRemoved, Reader: r.b}); err != nil {
			t.Fatal(err)
		}
		r.resume()
		stage2pFinish(t, done)
		if after, _ := r.m.Snapshot(id); !after.Registered || after.ICCID != rmCardB || !r.m.isCardOwner(id, rmCardB) {
			t.Fatalf("duplicate reader_removed fenced replug: %+v", after)
		}
	})

	t.Run("shared_serial_flag_change_not_suppressed", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		r.resume()
		r.set([]pcsc.RawReader{r.b}, "")
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{r.b}); err != nil {
			t.Fatal(err)
		}
		id := readerIDByKey(t, r.m, "usb:1-12#0")
		slot, _ := r.m.getSlot(id)
		slot.stateMu.Lock()
		beforeSeq := slot.obsSeq
		slot.stateMu.Unlock()
		evB := r.b
		evB.SharedSlotSerial = true
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchReaderEvidence, Reader: evB}); err != nil {
			t.Fatal(err)
		}
		slot.stateMu.Lock()
		afterSeq := slot.obsSeq
		shared := slot.lastSample != nil && slot.lastSample.SharedSlotSerial
		slot.stateMu.Unlock()
		if afterSeq <= beforeSeq || !shared {
			t.Fatalf("SharedSlotSerial change was suppressed: seq=%d->%d shared=%v", beforeSeq, afterSeq, shared)
		}
	})
}

func TestStage2RRecoveryAndSplitPair(t *testing.T) {
	for _, scenario := range []string{"split", "together", "db_sync", "db_watch", "healthy"} {
		for _, business := range []string{"pin", "call"} {
			t.Run(scenario+"_"+business, func(t *testing.T) {
				ctx := context.Background()
				pin := business == "pin"
				r := stage2oNew(t, pin, 0)
				r.resume()
				before := []pcsc.RawReader{r.a}
				id := r.m.Snapshots()[0].ReaderID
				pair := pcsc.DiffReaderSnapshots(nil, before)
				if len(pair) != 2 || pair[0].Type != pcsc.WatchReaderAdded || pair[1].Type != pcsc.WatchCardInserted {
					t.Fatalf("expected event pair, got %+v", pair)
				}
				if scenario == "split" || scenario == "together" {
					r.bus.set(nil, nil)
					if err := r.m.SyncSnapshot(ctx, nil); err != nil {
						t.Fatal(err)
					}
					r.set(before, rmCardA)
					if err := r.m.HandleWatchEvent(ctx, pair[0]); err != nil {
						t.Fatal(err)
					}
					if scenario == "together" {
						if err := r.m.HandleWatchEvent(ctx, pair[1]); err != nil {
							t.Fatal(err)
						}
					}
				}
				if pin {
					r.bus.lockedName = r.a.Name
				}
				newCard := r.a
				newCard.EventCounter += 2
				next := []pcsc.RawReader{newCard}
				r.set(next, rmCardB)
				swap := pcsc.DiffReaderSnapshots(before, next)
				if len(swap) != 1 || swap[0].Type != pcsc.WatchCardSwapped || swap[0].Prev == nil {
					t.Fatalf("missing swap event: %+v", swap)
				}
				if strings.HasPrefix(scenario, "db_") {
					db, e := sql.Open("sqlite", r.path)
					if e != nil {
						t.Fatal(e)
					}
					defer db.Close()
					if _, e = db.Exec("CREATE TRIGGER stage2r_fault BEFORE UPDATE ON readers WHEN OLD.usb_path='1-9' BEGIN SELECT RAISE(ABORT,'stage2r temporary metadata failure'); END"); e != nil {
						t.Fatal(e)
					}
					e = r.m.SyncSnapshot(ctx, next)
					if e == nil || !strings.Contains(e.Error(), "stage2r temporary") {
						t.Fatalf("missing expected metadata error: %v", e)
					}
					x, _ := r.m.Snapshot(id)
					if x.Registered || (pin && r.bus.locked.attempts.Load() != 0) {
						t.Fatalf("fault did not revoke old identity: %+v", x)
					}
					if _, e = db.Exec("DROP TRIGGER stage2r_fault"); e != nil {
						t.Fatal(e)
					}
				}
				var err error
				if scenario == "db_watch" {
					err = r.m.HandleWatchEvent(ctx, swap[0])
				} else {
					err = r.m.SyncSnapshot(ctx, next)
				}
				if pin {
					if err == nil || r.bus.locked.attempts.Load() != 1 {
						t.Fatalf("expected one rejected PIN attempt: err=%v attempts=%d", err, r.bus.locked.attempts.Load())
					}
				} else {
					if err != nil {
						t.Fatal(err)
					}
					if _, err := r.m.DialSession(ctx, r.ext, "synthetic", "15550132"); err != nil {
						t.Fatal(err)
					}
				}
				x, _ := r.m.Snapshot(id)
				if x.ICCID != rmCardB || (!pin && x.Lease != LeaseCall) {
					t.Fatalf("wrong baseline: %+v", x)
				}
				switch scenario {
				case "split":
					err = r.m.HandleWatchEvent(ctx, pair[1])
				case "db_watch", "together":
					err = r.m.SyncSnapshot(ctx, next)
				default:
					err = r.m.HandleWatchEvent(ctx, swap[0])
				}
				y, _ := r.m.Snapshot(id)
				if pin {
					if n := r.bus.locked.attempts.Load(); err != nil || x.OpGen != y.OpGen || n != 1 {
						t.Fatalf("repeat verification: dataVERIFY=%d generationChanged=%v err=%v", n, x.OpGen != y.OpGen, err)
					}
				} else if err != nil || y.Lease != LeaseCall || x.OpGen != y.OpGen || !y.Registered {
					t.Fatalf("call lost: lease=%s->%s generationChanged=%v err=%v", x.Lease, y.Lease, x.OpGen != y.OpGen, err)
				}
			})
		}
	}

	t.Run("split_pair_after_removal_does_not_resurrect", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		r.resume()
		id := r.m.Snapshots()[0].ReaderID
		pair := pcsc.DiffReaderSnapshots(nil, []pcsc.RawReader{r.a})
		r.bus.set(nil, nil)
		if err := r.m.SyncSnapshot(ctx, nil); err != nil {
			t.Fatal(err)
		}
		r.set([]pcsc.RawReader{r.a}, rmCardA)
		if err := r.m.HandleWatchEvent(ctx, pair[0]); err != nil {
			t.Fatal(err)
		}
		emptyA := r.a
		emptyA.CardPresent = false
		r.set([]pcsc.RawReader{emptyA}, "")
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{emptyA}); err != nil {
			t.Fatal(err)
		}
		// Stale companion card_inserted (Prev == nil) must not resurrect the card.
		r.set([]pcsc.RawReader{r.a}, rmCardA)
		if err := r.m.HandleWatchEvent(ctx, pair[1]); err != nil {
			t.Fatal(err)
		}
		if s, _ := r.m.Snapshot(id); s.State != StateEmpty || s.CardPresent {
			t.Fatalf("stale companion resurrected removed card: %+v", s)
		}
		// A real subsequent card_inserted (with Prev != nil) must still register.
		if err := r.m.HandleWatchEvent(ctx, pcsc.WatchEvent{Type: pcsc.WatchCardInserted, Reader: r.a, Prev: &emptyA}); err != nil {
			t.Fatal(err)
		}
		if s, _ := r.m.Snapshot(id); !s.Registered || s.ICCID != rmCardA {
			t.Fatalf("subsequent real card_inserted ignored: %+v", s)
		}
	})

	t.Run("split_pair_after_duplicate_reader_added_and_swap", func(t *testing.T) {
		ctx := context.Background()
		r := stage2oNew(t, false, 0)
		r.resume()
		id := r.m.Snapshots()[0].ReaderID
		pair := pcsc.DiffReaderSnapshots(nil, []pcsc.RawReader{r.a})
		// Duplicate reader_added on already-present slot A records pending pair.
		if err := r.m.HandleWatchEvent(ctx, pair[0]); err != nil {
			t.Fatal(err)
		}
		newCard := r.a
		newCard.EventCounter += 2
		r.set([]pcsc.RawReader{newCard}, rmCardB)
		if err := r.m.SyncSnapshot(ctx, []pcsc.RawReader{newCard}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.m.DialSession(ctx, r.ext, "synthetic", "15550132"); err != nil {
			t.Fatal(err)
		}
		x, _ := r.m.Snapshot(id)
		if err := r.m.HandleWatchEvent(ctx, pair[1]); err != nil {
			t.Fatal(err)
		}
		y, _ := r.m.Snapshot(id)
		if !y.Registered || y.OpGen != x.OpGen || y.Lease != LeaseCall {
			t.Fatalf("stale companion after duplicate reader_added disturbed call: %+v -> %+v", x, y)
		}
	})
}
