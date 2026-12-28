package pcsc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type fakeCard struct {
	queue  [][]byte
	cmds   [][]byte
	txOpen int
	txEnd  int
}

func (f *fakeCard) BeginTransaction() error { f.txOpen++; return nil }
func (f *fakeCard) EndTransaction() error   { f.txEnd++; return nil }
func (f *fakeCard) Close() error            { return nil }
func (f *fakeCard) Transmit(cmd []byte) ([]byte, error) {
	f.cmds = append(f.cmds, append([]byte(nil), cmd...))
	if len(f.queue) == 0 {
		return []byte{0x6A, 0x82}, nil
	}
	resp := f.queue[0]
	f.queue = f.queue[1:]
	return resp, nil
}

type fakeBackend struct {
	readers []RawReader
	card    Card
}

func (b *fakeBackend) Available() bool                                    { return true }
func (b *fakeBackend) ListReaders(_ context.Context) ([]RawReader, error) { return b.readers, nil }
func (b *fakeBackend) Open(_ context.Context, _ string) (Card, error)     { return b.card, nil }

func TestTransmitNormalized(t *testing.T) {
	// 61xx GET RESPONSE
	c1 := &fakeCard{queue: [][]byte{
		{0x61, 0x03},
		{0xAA, 0xBB, 0xCC, 0x90, 0x00},
	}}
	data, sw1, sw2, err := TransmitNormalized(c1, []byte{0x00, 0xA4, 0x04, 0x04, 0x02, 0x01, 0x02})
	if err != nil || sw1 != 0x90 || sw2 != 0x00 || hex.EncodeToString(data) != "aabbcc" {
		t.Fatalf("61xx failed: data=%x sw=%02x%02x err=%v", data, sw1, sw2, err)
	}
	// 6Cxx wrong Le preserving Case 4 Lc + data
	c2 := &fakeCard{queue: [][]byte{
		{0x6C, 0x04},
		{0x01, 0x02, 0x03, 0x04, 0x90, 0x00},
	}}
	data, sw1, sw2, err = TransmitNormalized(c2, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x6F, 0x07, 0x00})
	if err != nil || sw1 != 0x90 || sw2 != 0x00 || len(data) != 4 {
		t.Fatalf("6Cxx failed: len=%d sw=%02x%02x err=%v", len(data), sw1, sw2, err)
	}
	if len(c2.cmds[1]) != 8 || c2.cmds[1][7] != 0x04 || c2.cmds[1][5] != 0x6F {
		t.Fatalf("6Cxx retry malformed: %x", c2.cmds[1])
	}
}

func TestResolveUSBPortReadOnly(t *testing.T) {
	root := t.TempDir()
	dev := filepath.Join(root, "bus", "usb", "devices", "1-9")
	if err := os.MkdirAll(dev, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dev, "busnum"), []byte("1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dev, "devnum"), []byte("14\n"), 0o644)
	if got := ResolveUSBPort(root, 1, 14); got != "1-9" {
		t.Fatalf("expected 1-9, got %q", got)
	}
	if got := ResolveUSBPort(root, 2, 14); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestBatchExchangeAndICCIDGuard(t *testing.T) {
	// ICCID 89012804332291776577 in swapped BCD
	iccidBytes, _ := hex.DecodeString("98108240332219775677")
	c := &fakeCard{queue: [][]byte{
		{0x90, 0x00}, // SELECT MF
		{0x90, 0x00}, // SELECT 2FE2
		append(append([]byte(nil), iccidBytes...), 0x90, 0x00), // READ ICCID
		{0xDB, 0x01, 0xAA, 0x90, 0x00},
	}}
	svc := NewWithBackend(&fakeBackend{
		readers: []RawReader{{Name: "Reader 0", Index: 0, USBPath: "1-9", CardPresent: true}},
		card:    c,
	})
	idx := 0
	resp, err := svc.BatchExchange(context.Background(), Selector{Index: &idx}, "89012804332291776577", `{"commands":["0088008100"],"generation":1}`)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Responses []string `json:"responses"`
	}
	if err := json.Unmarshal([]byte(resp), &parsed); err != nil || len(parsed.Responses) != 1 || parsed.Responses[0] != "DB01AA9000" {
		t.Fatalf("unexpected BatchExchange resp: %s err=%v", resp, err)
	}
	if c.txOpen != 1 || c.txEnd != 1 {
		t.Fatalf("expected single transaction, got open=%d end=%d", c.txOpen, c.txEnd)
	}

	// Mismatch ICCID
	c2 := &fakeCard{queue: [][]byte{
		{0x90, 0x00},
		{0x90, 0x00},
		append(append([]byte(nil), iccidBytes...), 0x90, 0x00),
	}}
	svc2 := NewWithBackend(&fakeBackend{
		readers: []RawReader{{Name: "Reader 0", Index: 0, USBPath: "1-9", CardPresent: true}},
		card:    c2,
	})
	if _, err := svc2.BatchExchange(context.Background(), Selector{USBPath: "1-9"}, "89441600001002992396", `{"commands":["0088008100"]}`); !errors.Is(err, ErrCardChanged) {
		t.Fatalf("expected ErrCardChanged, got %v", err)
	}
}

type simMockCard struct {
	selectedADF string
	selectedEF  uint16
}

func (m *simMockCard) BeginTransaction() error { return nil }
func (m *simMockCard) EndTransaction() error   { return nil }
func (m *simMockCard) Close() error            { return nil }
func (m *simMockCard) Transmit(cmd []byte) ([]byte, error) {
	usim := "A0000000871002FFFFFFFF8903020000"
	isim := "A0000000871004FFFFFFFF8903020000"
	switch cmd[1] {
	case 0xA4:
		if cmd[2] == 0x00 {
			fid := (uint16(cmd[5]) << 8) | uint16(cmd[6])
			m.selectedEF = fid
			if fid == 0x3F00 {
				m.selectedADF = ""
				return []byte{0x90, 0x00}, nil
			}
			if fid == 0x2F00 {
				return append(mustHex("621a8205422100260383022f008a01058b032f0607800200728801f0"), 0x90, 0x00), nil
			}
			return []byte{0x90, 0x00}, nil
		}
		aid := hex.EncodeToString(cmd[5 : 5+int(cmd[4])])
		if aid == "a0000000871002ffffffff8903020000" {
			m.selectedADF = usim
			return []byte{0x90, 0x00}, nil
		}
		if aid == "a0000000871004ffffffff8903020000" {
			m.selectedADF = isim
			return []byte{0x90, 0x00}, nil
		}
	case 0x20:
		return []byte{0x90, 0x00}, nil
	case 0xB0:
		switch m.selectedEF {
		case 0x2FE2:
			return append(mustHex("98108240332219775677"), 0x90, 0x00), nil
		case 0x6F07:
			// IMSI 310280229159884 -> length 8, parity 09, 31 02 80 22 91 59 88 4f
			return append(mustHex("083901822092518948"), 0x90, 0x00), nil
		case 0x6FAD:
			return []byte{0x00, 0x00, 0x00, 0x03, 0x90, 0x00}, nil
		case 0x6F02:
			return append(tlvText("310280229159884@private.att.net"), 0x90, 0x00), nil
		case 0x6F03:
			return append(tlvText("one.att.net"), 0x90, 0x00), nil
		}
	case 0xB2:
		rec := cmd[2]
		if m.selectedEF == 0x2F00 {
			if rec == 1 {
				b := mustHex(usim)
				return append(append([]byte{0x61, byte(len(b) + 2), 0x4F, byte(len(b))}, b...), 0x90, 0x00), nil
			}
			if rec == 2 {
				b := mustHex(isim)
				return append(append([]byte{0x61, byte(len(b) + 2), 0x4F, byte(len(b))}, b...), 0x90, 0x00), nil
			}
		}
		if m.selectedEF == 0x6F04 && rec == 1 {
			return append(tlvText("sip:310280229159884@one.att.net"), 0x90, 0x00), nil
		}
	}
	return []byte{0x6A, 0x82}, nil
}

func mustHex(s string) []byte { b, _ := hex.DecodeString(s); return b }
func tlvText(s string) []byte {
	raw := []byte(s)
	return append([]byte{0x80, byte(len(raw))}, raw...)
}

func TestProbeReaderUSIMAndISIM(t *testing.T) {
	mock := &simMockCard{}
	svc := NewWithBackend(&fakeBackend{
		readers: []RawReader{{Name: "Alcor", Index: 0, USBPath: "1-9", CardPresent: true}},
		card:    mock,
	})
	info, err := svc.ProbeReader(context.Background(), Selector{USBPath: "1-9"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if info.ICCID != "89012804332291776577" || info.MCC != "310" || info.MNC != "280" || !info.HasISIM ||
		info.ISIMDomain != "one.att.net" || info.ISIMIMPI != "310280229159884@private.att.net" || info.ISIMIMPU != "sip:310280229159884@one.att.net" {
		t.Fatalf("unexpected probe info: %+v", info)
	}
	if mock.selectedADF != "A0000000871002FFFFFFFF8903020000" {
		t.Fatalf("expected ADF.USIM restored, got %s", mock.selectedADF)
	}
}

func TestBatchExchangeRejectsUnreadableBoundCard(t *testing.T) {
	c := &fakeCard{}
	svc := NewWithBackend(&fakeBackend{
		readers: []RawReader{{Name: "reader", CardPresent: true}},
		card:    c,
	})
	if _, err := svc.BatchExchange(context.Background(), Selector{Name: "reader"}, "89000000000000000001", `{"commands":["0088008100"]}`); !errors.Is(err, ErrICCIDUnreadable) {
		t.Fatalf("expected ErrICCIDUnreadable, got %v", err)
	}
	for _, cmd := range c.cmds {
		if len(cmd) >= 2 && cmd[1] == 0x88 {
			t.Fatalf("requested APDU was executed despite unreadable ICCID: %x", cmd)
		}
	}
}

func TestProbeBoundReaderChecksICCIDBeforePIN(t *testing.T) {
	iccidBytes, _ := hex.DecodeString("98108240332219775677") // 89012804332291776577
	t.Run("mismatch", func(t *testing.T) {
		c := &fakeCard{queue: [][]byte{
			{0x90, 0x00},
			{0x90, 0x00},
			append(append([]byte(nil), iccidBytes...), 0x90, 0x00),
		}}
		svc := NewWithBackend(&fakeBackend{
			readers: []RawReader{{Name: "reader", USBPath: "1-9", CardPresent: true}},
			card:    c,
		})
		if _, err := svc.ProbeBoundReader(context.Background(), Selector{USBPath: "1-9"}, "89000000000000000099", "1234"); !errors.Is(err, ErrCardChanged) {
			t.Fatalf("expected ErrCardChanged, got %v", err)
		}
		for _, cmd := range c.cmds {
			if len(cmd) >= 2 && cmd[1] == 0x20 {
				t.Fatalf("PIN VERIFY APDU sent on mismatched card: %x", cmd)
			}
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		c := &fakeCard{}
		svc := NewWithBackend(&fakeBackend{
			readers: []RawReader{{Name: "reader", USBPath: "1-9", CardPresent: true}},
			card:    c,
		})
		if _, err := svc.ProbeBoundReader(context.Background(), Selector{USBPath: "1-9"}, "89000000000000000099", "1234"); !errors.Is(err, ErrICCIDUnreadable) {
			t.Fatalf("expected ErrICCIDUnreadable, got %v", err)
		}
		for _, cmd := range c.cmds {
			if len(cmd) >= 2 && cmd[1] == 0x20 {
				t.Fatalf("PIN VERIFY APDU sent on unreadable card: %x", cmd)
			}
		}
	})
}

type failTxCard struct {
	cmds [][]byte
}

func (f *failTxCard) BeginTransaction() error { return errors.New("transaction busy") }
func (f *failTxCard) EndTransaction() error   { return nil }
func (f *failTxCard) Close() error            { return nil }
func (f *failTxCard) Transmit(cmd []byte) ([]byte, error) {
	f.cmds = append(f.cmds, append([]byte(nil), cmd...))
	return []byte{0x90, 0x00}, nil
}

func TestBeginTransactionErrorAborts(t *testing.T) {
	card := &failTxCard{}
	svc := NewWithBackend(&fakeBackend{
		readers: []RawReader{{Name: "reader", USBPath: "1-9", CardPresent: true}},
		card:    card,
	})
	if _, err := svc.ProbeBoundReader(context.Background(), Selector{USBPath: "1-9"}, "89000000000000000001", "1234"); err == nil {
		t.Fatal("expected ProbeBoundReader to fail when BeginTransaction fails")
	}
	if _, err := svc.BatchExchange(context.Background(), Selector{USBPath: "1-9"}, "89000000000000000001", `{"commands":["00A40004023F0000"]}`); err == nil {
		t.Fatal("expected BatchExchange to fail when BeginTransaction fails")
	}
	if _, err := svc.ReadICCID(context.Background(), Selector{USBPath: "1-9"}); err == nil {
		t.Fatal("expected ReadICCID to fail when BeginTransaction fails")
	}
	if len(card.cmds) != 0 {
		t.Fatalf("expected 0 APDUs transmitted on BeginTransaction error, got %d", len(card.cmds))
	}
}

func TestStrictMatchingMultiSlotAndEmptySelector(t *testing.T) {
	readers := []RawReader{
		{Name: "AK9563 00 00", Index: 0, USBPath: "1-9", CardPresent: true},
		{Name: "AK9563 00 00", Index: 1, USBPath: "1-12", CardPresent: true},
		{Name: "DualSlot 00 00", Index: 2, USBPath: "1-13", CardPresent: true},
		{Name: "DualSlot 00 01", Index: 3, USBPath: "1-13", CardPresent: true},
	}
	// Empty selector rejected
	if _, err := MatchReaderStrict(readers, Selector{}); !errors.Is(err, ErrInvalidSelector) {
		t.Fatalf("expected ErrInvalidSelector, got %v", err)
	}
	// Same name on different USB ports strictly matches USBPath, never falls back to name.
	if r, err := MatchReaderStrict(readers, Selector{USBPath: "1-12", Name: "AK9563 00 00"}); err != nil || r.USBPath != "1-12" {
		t.Fatalf("expected 1-12, got %+v err=%v", r, err)
	}
	if _, err := MatchReaderStrict(readers, Selector{USBPath: "1-99", Name: "AK9563 00 00"}); !errors.Is(err, ErrReaderNotFound) {
		t.Fatalf("expected ErrReaderNotFound (no name fallback), got %v", err)
	}
	// Multi-slot under same USB path requires SlotNo.
	if _, err := MatchReaderStrict(readers, Selector{USBPath: "1-13"}); !errors.Is(err, ErrAmbiguousReader) {
		t.Fatalf("expected ErrAmbiguousReader for multi-slot without SlotNo, got %v", err)
	}
	slot1 := 1
	r1, err := MatchReaderStrict(readers, Selector{USBPath: "1-13", SlotNo: &slot1})
	if err != nil || r1.ReaderKey != "usb:1-13#1" {
		t.Fatalf("expected usb:1-13#1, got %+v err=%v", r1, err)
	}
	// Ambiguous same-name selector fails explicitly.
	if _, err := MatchReaderStrict(readers, Selector{Name: "AK9563 00 00"}); !errors.Is(err, ErrAmbiguousReader) {
		t.Fatalf("expected ErrAmbiguousReader for duplicate names, got %v", err)
	}
}

func TestPerReaderPCSCLockConcurrency(t *testing.T) {
	svc := NewWithBackend(&fakeBackend{})
	enteredA := make(chan struct{})
	releaseA := make(chan struct{})
	doneA := make(chan error, 1)
	go func() {
		doneA <- svc.WithReaderLock("usb:1-9#0", func() error {
			close(enteredA)
			<-releaseA
			return nil
		})
	}()
	<-enteredA
	// Reader B must not block behind Reader A's lock.
	bDone := make(chan error, 1)
	go func() {
		bDone <- svc.WithReaderLock("usb:1-12#0", func() error {
			return nil
		})
	}()
	if err := <-bDone; err != nil {
		t.Fatalf("reader B blocked or failed: %v", err)
	}
	close(releaseA)
	if err := <-doneA; err != nil {
		t.Fatalf("reader A failed: %v", err)
	}
}

func TestQuickCardSwapDiffDetection(t *testing.T) {
	prev := []RawReader{{Name: "AK9563 00 00", USBPath: "1-9", CardPresent: true, EventCounter: 2, ATR: []byte{0x3B, 0x9F}}}
	// Steady state emits no events (zero APDU interference).
	if evs := DiffReaderSnapshots(prev, prev); len(evs) != 0 {
		t.Fatalf("expected 0 events in steady state, got %+v", evs)
	}
	// EventCounter bump while CardPresent stays true detects quick swap.
	swappedCnt := []RawReader{{Name: "AK9563 00 00", USBPath: "1-9", CardPresent: true, EventCounter: 4, ATR: []byte{0x3B, 0x9F}}}
	if evs := DiffReaderSnapshots(prev, swappedCnt); len(evs) != 1 || evs[0].Type != WatchCardSwapped {
		t.Fatalf("expected WatchCardSwapped on EventCounter change, got %+v", evs)
	}
	// ATR change while CardPresent stays true detects quick swap.
	swappedATR := []RawReader{{Name: "AK9563 00 00", USBPath: "1-9", CardPresent: true, EventCounter: 2, ATR: []byte{0x3B, 0x00}}}
	if evs := DiffReaderSnapshots(prev, swappedATR); len(evs) != 1 || evs[0].Type != WatchCardSwapped {
		t.Fatalf("expected WatchCardSwapped on ATR change, got %+v", evs)
	}
	// uint16 wraparound (65534 -> 0) must emit WatchCardSwapped.
	wrapPrev := RawReader{Name: "Mock 00 00", USBPath: "1-9", CardPresent: true, EventCounter: 65534, ATR: []byte{0x3B}}
	wrapCur := wrapPrev
	wrapCur.EventCounter = 0
	if evs := DiffReaderSnapshots([]RawReader{wrapPrev}, []RawReader{wrapCur}); len(evs) != 1 || evs[0].Type != WatchCardSwapped {
		t.Fatalf("expected WatchCardSwapped on counter wraparound 65534->0, got %+v", evs)
	}
	// Readers explicitly marked EventCounterUnsupported emit no counter-only swap.
	unsupPrev := wrapPrev
	unsupPrev.EventCounterUnsupported = true
	unsupCur := wrapCur
	unsupCur.EventCounterUnsupported = true
	if evs := DiffReaderSnapshots([]RawReader{unsupPrev}, []RawReader{unsupCur}); len(evs) != 0 {
		t.Fatalf("expected 0 events when counter unsupported, got %+v", evs)
	}
}

func TestPCSCLiteSlotSuffixParsingAndInstanceRenameStability(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
		ok   bool
	}{
		{"Dual 00 00", 0, true},
		{"Dual 00 01", 1, true},
		{"Dual 01 00", 0, true},
		{"Dual 00 0A", 10, true},
		{"NonStandard", 0, false},
	} {
		got, ok := ParseReaderSlotStrict(tc.name)
		if got != tc.want || ok != tc.ok || ParseReaderSlot(tc.name) != tc.want {
			t.Fatalf("%q got (%d,%v), want (%d,%v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
	old := []RawReader{{USBPath: "1-9", Name: "Same 00 00", CardPresent: true}}
	cur := []RawReader{{USBPath: "1-9", Name: "Same 01 00", CardPresent: true}}
	if evs := DiffReaderSnapshots(old, cur); len(evs) != 0 {
		t.Fatalf("expected 0 events on instance index rename, got %+v", evs)
	}
	// Unparseable multi-slot names sharing one USBPath must be marked ambiguous.
	colliding := normalizeReaders([]RawReader{
		{USBPath: "1-9", Name: "CustomA"},
		{USBPath: "1-9", Name: "CustomB"},
	})
	if !colliding[0].IdentityAmbiguous || !colliding[1].IdentityAmbiguous {
		t.Fatalf("expected colliding reader keys marked ambiguous, got %+v", colliding)
	}
}

type queuedMoveBackend struct {
	signal chan struct{}
	moved  chan struct{}
	opened chan string
}

func (b *queuedMoveBackend) Available() bool { return true }
func (b *queuedMoveBackend) ListReaders(context.Context) ([]RawReader, error) {
	select {
	case <-b.moved:
		return []RawReader{{USBPath: "1-12", Name: "Mock 00 00", CardPresent: true}}, nil
	default:
		select {
		case b.signal <- struct{}{}:
		default:
		}
		return []RawReader{{USBPath: "1-9", Name: "Mock 00 00", CardPresent: true}}, nil
	}
}
func (b *queuedMoveBackend) Open(_ context.Context, name string) (Card, error) {
	b.opened <- name
	return nil, errors.New("unexpected Open")
}

func TestQueuedOperationReverifiesTargetAfterLock(t *testing.T) {
	b := &queuedMoveBackend{
		signal: make(chan struct{}, 1),
		moved:  make(chan struct{}),
		opened: make(chan string, 1),
	}
	svc := NewWithBackend(b)
	done := make(chan error, 1)
	err := svc.WithReaderLock("usb:1-9#0", func() error {
		go func() {
			_, rErr := svc.ReadICCID(context.Background(), Selector{USBPath: "1-9"})
			done <- rErr
		}()
		select {
		case <-b.signal:
		case <-time.After(2 * time.Second):
			return errors.New("enumeration timeout")
		}
		close(b.moved)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case rErr := <-done:
		if !errors.Is(rErr, ErrReaderNotFound) {
			t.Fatalf("expected ErrReaderNotFound after move, got %v", rErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("operation timeout")
	}
	select {
	case name := <-b.opened:
		t.Fatalf("Open(%q) called after device moved to 1-12", name)
	default:
	}
}

type movedNameBackend struct {
	moved  bool
	seen   chan struct{}
	opened bool
	fn     func() (string, bool)
}

func (b *movedNameBackend) Available() bool { return true }
func (b *movedNameBackend) ListReaders(context.Context) ([]RawReader, error) {
	port, wasMoved := b.fn()
	if !wasMoved {
		select {
		case b.seen <- struct{}{}:
		default:
		}
	}
	return []RawReader{{Name: "Same 00 00", USBPath: port, CardPresent: true}}, nil
}
func (b *movedNameBackend) Open(context.Context, string) (Card, error) {
	b.opened = true
	return nil, errors.New("unexpected Open")
}

func TestQueuedNameSelectorRejectsPortMove(t *testing.T) {
	moved := make(chan struct{})
	b := &movedNameBackend{
		seen: make(chan struct{}, 1),
		fn: func() (string, bool) {
			select {
			case <-moved:
				return "1-12", true
			default:
				return "1-9", false
			}
		},
	}
	svc := NewWithBackend(b)
	done := make(chan error, 1)
	err := svc.WithReaderLock("usb:1-9#0", func() error {
		go func() {
			_, rErr := svc.ReadICCID(context.Background(), Selector{Name: "Same 00 00"})
			done <- rErr
		}()
		select {
		case <-b.seen:
		case <-time.After(2 * time.Second):
			return errors.New("lookup timeout")
		}
		close(moved)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case rErr := <-done:
		if !errors.Is(rErr, ErrReaderChanged) {
			t.Fatalf("expected ErrReaderChanged, got %v", rErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("operation timeout")
	}
	if b.opened {
		t.Fatal("queued name-only selector must not follow device to new port")
	}
}

func TestAmbiguousDuplicateSerialWatchStabilityAndDisambiguation(t *testing.T) {
	a := []RawReader{
		{Name: "X 00 00", SerialNo: "Shared", CardPresent: true},
		{Name: "X 01 00", SerialNo: "Shared", CardPresent: false},
	}
	b := []RawReader{a[1], a[0]}
	if ev := DiffReaderSnapshots(a, a); len(ev) != 0 {
		t.Fatalf("expected 0 events on identical ambiguous snapshot, got %+v", ev)
	}
	if ev := DiffReaderSnapshots(a, b); len(ev) != 0 {
		t.Fatalf("expected 0 events on reordered ambiguous snapshot, got %+v", ev)
	}
	resolved := []RawReader{
		{Name: "X 00 00", USBPath: "1-9", SerialNo: "Shared", CardPresent: true},
		{Name: "X 01 00", USBPath: "1-12", SerialNo: "Shared", CardPresent: false},
	}
	ev := DiffReaderSnapshots(a, resolved)
	if len(ev) < 2 {
		t.Fatalf("expected reader_added events after disambiguation, got %+v", ev)
	}
}

type dynamicListBackend struct {
	list   func(context.Context) []RawReader
	opened atomic.Bool
}

func (b *dynamicListBackend) Available() bool { return true }
func (b *dynamicListBackend) ListReaders(ctx context.Context) ([]RawReader, error) {
	return b.list(ctx), nil
}
func (b *dynamicListBackend) Open(context.Context, string) (Card, error) {
	b.opened.Store(true)
	return nil, errors.New("unexpected Open")
}

func TestThirdSnapshotPortChangeRejectsOpen(t *testing.T) {
	var calls atomic.Int32
	b := &dynamicListBackend{list: func(context.Context) []RawReader {
		i := calls.Add(1)
		path := "1-12"
		if i == 1 {
			path = ""
		} else if i == 2 {
			path = "1-9"
		}
		return []RawReader{{Name: "Mock 00 00", USBPath: path, SerialNo: "StableSerial", CardPresent: true}}
	}}
	s := NewWithBackend(b)
	_, err := s.ReadICCID(context.Background(), Selector{Name: "Mock 00 00"})
	if !errors.Is(err, ErrReaderChanged) {
		t.Fatalf("expected ErrReaderChanged on 3rd snapshot port move, got %v", err)
	}
	if b.opened.Load() {
		t.Fatal("Open called after port changed from 1-9 to 1-12")
	}
}

func TestComplementaryPartialIdentityLeaseNoDeadlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var phase atomic.Int32
		gate := make(chan struct{})
		b := &dynamicListBackend{list: func(context.Context) []RawReader {
			switch phase.Add(1) {
			case 1:
				return []RawReader{{Name: "Mock 00 00", SerialNo: "StableSerial", CardPresent: true}}
			case 3:
				return []RawReader{{Name: "Mock 00 00", USBPath: "1-9", CardPresent: true}}
			case 2:
				<-gate
			}
			return []RawReader{{Name: "Mock 00 00", USBPath: "1-9", SerialNo: "StableSerial", CardPresent: true}}
		}}
		s := NewWithBackend(b)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 2)
		var entered atomic.Int32
		run := func() {
			done <- s.WithTargetLock(ctx, Selector{Name: "Mock 00 00"}, func(RawReader) error {
				entered.Add(1)
				return nil
			})
		}
		go run()
		synctest.Wait()
		go run()
		synctest.Wait()
		close(gate)
		synctest.Wait()
		if got := len(done); got != 2 {
			cancel()
			t.Fatalf("expected 2/2 requests returned without cancellation, got %d/2", got)
		}
		if e1, e2 := <-done, <-done; e1 != nil || e2 != nil || entered.Load() != 2 {
			t.Fatalf("unexpected outcomes: e1=%v e2=%v entered=%d", e1, e2, entered.Load())
		}
	})
}

func TestListReadersPropagatesKeyCollisionAmbiguity(t *testing.T) {
	readers := []RawReader{
		{Name: "Mock 00 00", SerialNo: "Shared", CardPresent: true},
		{Name: "Mock 01 00", SerialNo: "Shared", CardPresent: true},
	}
	s := NewWithBackend(&dynamicListBackend{list: func(context.Context) []RawReader { return readers }})
	info, err := s.ListReaders(context.Background())
	if err != nil || len(info) != 2 {
		t.Fatalf("ListReaders failed: info=%+v err=%v", info, err)
	}
	if info[0].ReaderKey != info[1].ReaderKey || !info[0].IdentityAmbiguous || !info[1].IdentityAmbiguous {
		t.Fatalf("expected colliding keys marked ambiguous in ListReaders, got %+v", info)
	}
}

func TestStrongAndWeakLeaseConflictRules(t *testing.T) {
	strongA := makeSlotLeaseSpec([]string{"usb:1-9#0"}, []string{"Same 00 00"})
	strongB := makeSlotLeaseSpec([]string{"usb:1-12#0"}, []string{"Same 00 00"})
	weakA := makeSlotLeaseSpec([]string{"name:Same 00 00"}, nil)
	weakOther := makeSlotLeaseSpec([]string{"name:Other 00 00"}, nil)

	if leasesConflict(strongA, strongB) {
		t.Fatal("distinct strong USB ports sharing a mock name must not conflict")
	}
	if !leasesConflict(weakA, strongA) || !leasesConflict(strongA, weakA) {
		t.Fatal("weak name-only lease must conflict with strong lease sharing that name")
	}
	if leasesConflict(weakA, weakOther) {
		t.Fatal("weak leases with different names must not conflict")
	}
	serialA := makeSlotLeaseSpec([]string{"serial:stableserial#0"}, []string{"Same 00 00"})
	if !leasesConflict(serialA, strongA) || !leasesConflict(strongA, serialA) {
		t.Fatal("serial-only and USB-only leases sharing a name must conflict")
	}
}

func TestSlotIdentityTransitionMatrix(t *testing.T) {
	forms := []string{"N", "S", "U", "US"}
	makeReader := func(form string) RawReader {
		r := RawReader{Name: "Mock 00 00", CardPresent: true}
		if form == "U" || form == "US" {
			r.USBPath = "1-9"
		}
		if form == "S" || form == "US" {
			r.SerialNo = "StableSerial"
		}
		return r
	}
	for _, from := range forms {
		for _, to := range forms {
			t.Run(from+"_to_"+to, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					cur := makeReader(from)
					var same, other atomic.Int32
					errStop := errors.New("mock Open reached")
					b := &matrixTestBackend{
						list: func() []RawReader {
							return []RawReader{cur, {Name: "Other 00 00", USBPath: "1-12", Index: 1, CardPresent: true}}
						},
						open: func(name string) error {
							if name == "Mock 00 00" {
								same.Add(1)
							} else {
								other.Add(1)
							}
							return errStop
						},
					}
					s := NewWithBackend(b)
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					entered := make(chan struct{})
					release := make(chan struct{})
					done := make(chan error, 1)
					go func() {
						done <- s.WithTargetLock(ctx, Selector{Name: "Mock 00 00"}, func(RawReader) error {
							close(entered)
							<-release
							return nil
						})
					}()
					synctest.Wait()
					<-entered
					cur = makeReader(to)
					s.InvalidateCache()
					readDone := make(chan error, 2)
					for _, name := range []string{"Mock 00 00", "Other 00 00"} {
						go func() {
							_, e := s.ReadICCID(ctx, Selector{Name: name})
							readDone <- e
						}()
					}
					synctest.Wait()
					gotSame, gotOther := same.Load(), other.Load()
					close(release)
					synctest.Wait()
					if len(done) != 1 || len(readDone) != 2 {
						cancel()
						t.Fatal("request still waiting after lease release")
					}
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					for i := 0; i < 2; i++ {
						if err := <-readDone; !errors.Is(err, errStop) && !errors.Is(err, ErrReaderChanged) && !errors.Is(err, ErrAmbiguousReader) {
							t.Fatalf("unexpected error: %v", err)
						}
					}
					if gotSame != 0 || gotOther != 1 {
						t.Fatalf("%s->%s beforeRelease same=%d other=%d (want 0, 1)", from, to, gotSame, gotOther)
					}
				})
			})
		}
	}
}

type matrixTestBackend struct {
	list func() []RawReader
	open func(string) error
}

func (b *matrixTestBackend) Available() bool                                  { return true }
func (b *matrixTestBackend) ListReaders(context.Context) ([]RawReader, error) { return b.list(), nil }
func (b *matrixTestBackend) Open(_ context.Context, name string) (Card, error) {
	return nil, b.open(name)
}

func TestAcquireLockedTargetCancelDuringRefreshSkipsOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls, opens atomic.Int32
	errStop := errors.New("mock Open reached")
	b := &matrixTestBackend{
		list: func() []RawReader {
			if calls.Add(1) == 2 {
				cancel()
			}
			return []RawReader{{Name: "Mock 00 00", USBPath: "1-9", SerialNo: "StableSerial", CardPresent: true}}
		},
		open: func(string) error {
			opens.Add(1)
			return errStop
		},
	}
	s := NewWithBackend(b)
	if _, err := s.ReadICCID(ctx, Selector{USBPath: "1-9"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if opens.Load() != 0 {
		t.Fatalf("expected 0 Open calls after refresh cancel, got %d", opens.Load())
	}
	// Subsequent valid request on the same slot must still proceed (lease released).
	if _, err := s.ReadICCID(context.Background(), Selector{USBPath: "1-9"}); !errors.Is(err, errStop) || opens.Load() != 1 {
		t.Fatalf("subsequent request blocked or failed: opens=%d err=%v", opens.Load(), err)
	}
}

func TestSharedSerialAcrossDistinctUSBPortsRunsInParallel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var otherOpens atomic.Int32
		errStop := errors.New("mock Open reached")
		b := &matrixTestBackend{
			list: func() []RawReader {
				return []RawReader{
					{Name: "Mock 00 00", USBPath: "1-9", SerialNo: "00000000", CardPresent: true},
					{Name: "Other 01 00", USBPath: "1-12", SerialNo: "00000000", CardPresent: true, Index: 1},
				}
			},
			open: func(name string) error {
				if name == "Other 01 00" {
					otherOpens.Add(1)
				}
				return errStop
			},
		}
		s := NewWithBackend(b)
		entered := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- s.WithTargetLock(context.Background(), Selector{USBPath: "1-9"}, func(RawReader) error {
				close(entered)
				<-release
				return nil
			})
		}()
		synctest.Wait()
		<-entered
		read := make(chan error, 1)
		go func() {
			_, err := s.ReadICCID(context.Background(), Selector{USBPath: "1-12"})
			read <- err
		}()
		synctest.Wait()
		before := otherOpens.Load()
		close(release)
		synctest.Wait()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if err := <-read; !errors.Is(err, errStop) {
			t.Fatal(err)
		}
		if before != 1 {
			t.Fatalf("expected distinct USB ports sharing a serial to run in parallel, got before=%d", before)
		}
	})
	// Snapshot with only one USB-pathed device must remain conservative.
	if shared := sharedSerialsInSnapshot(normalizeReaders([]RawReader{
		{Name: "Mock 00 00", USBPath: "1-9", SerialNo: "00000000"},
		{Name: "Other 01 00", SerialNo: "00000000"},
	})); shared["00000000"] {
		t.Fatal("serial must not be treated as shared unless >=2 distinct USB ports are online")
	}
}

func TestSharedSerialLeasePreservedAfterRediscovery(t *testing.T) {
	const (
		nm0 = "Twin 00 00"
		nm1 = "Twin 01 00"
		sn  = "00000000"
	)
	synctest.Test(t, func(t *testing.T) {
		var later atomic.Bool
		var opens atomic.Int32
		errStop := errors.New("mock Open reached")
		b := &matrixTestBackend{
			list: func() []RawReader {
				if !later.Load() {
					return []RawReader{
						{Name: nm0, USBPath: "1-12", SerialNo: sn, CardPresent: true, SlotKnown: true},
						{Name: nm1, USBPath: "1-9", SerialNo: sn, CardPresent: true, SlotKnown: true},
					}
				}
				return []RawReader{
					{Name: nm0, SerialNo: sn, CardPresent: true, SlotKnown: true},
				}
			},
			open: func(name string) error {
				if name == nm0 {
					opens.Add(1)
				}
				return errStop
			},
		}
		s := NewWithBackend(b)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		entered := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- s.WithTargetLock(ctx, Selector{USBPath: "1-9"}, func(r RawReader) error {
				if r.Name != nm1 {
					return errors.New("expected A")
				}
				close(entered)
				<-release
				return nil
			})
		}()
		synctest.Wait()
		<-entered
		later.Store(true)
		s.InvalidateCache()
		read := make(chan error, 1)
		go func() {
			_, e := s.ReadICCID(ctx, Selector{Name: nm0})
			read <- e
		}()
		synctest.Wait()
		before := opens.Load()
		close(release)
		synctest.Wait()
		if len(done) != 1 || len(read) != 1 {
			cancel()
			t.Fatal("request stalled after lease release")
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if err := <-read; !errors.Is(err, errStop) {
			t.Fatalf("expected mock Open after release, got %v", err)
		}
		if before != 0 || opens.Load() != 1 {
			t.Fatalf("expected before=0 after=1, got before=%d after=%d", before, opens.Load())
		}
	})
}

func TestRepeatedSerialNameReassignmentRejectsWrongDevice(t *testing.T) {
	const (
		nm0 = "Twin 00 00"
		nm1 = "Twin 01 00"
		sn  = "00000000"
	)
	errStop := errors.New("mock Open reached")
	runCase := func(t *testing.T, byPort bool) {
		t.Helper()
		var n atomic.Int32
		opened := "none"
		b := &matrixTestBackend{
			list: func() []RawReader {
				if n.Add(1) == 1 {
					return []RawReader{
						{Name: nm0, USBPath: "1-9", SerialNo: sn, CardPresent: true, SlotKnown: true},
						{Name: nm1, USBPath: "1-12", SerialNo: sn, CardPresent: true, SlotKnown: true},
					}
				}
				return []RawReader{
					{Name: nm0, SerialNo: sn, CardPresent: true, SlotKnown: true},
					{Name: nm1, USBPath: "1-9", SerialNo: sn, CardPresent: true, SlotKnown: true},
				}
			},
			open: func(name string) error {
				if name == nm0 {
					opened = "B"
				} else if name == nm1 {
					opened = "A"
				}
				return errStop
			},
		}
		s := NewWithBackend(b)
		sel := Selector{Name: nm0}
		if byPort {
			sel.USBPath = "1-9"
		}
		_, err := s.ReadICCID(context.Background(), sel)
		if byPort {
			if opened != "A" || !errors.Is(err, errStop) {
				t.Fatalf("expected explicit port to follow A, got opened=%s err=%v", opened, err)
			}
			return
		}
		if opened != "none" || !errors.Is(err, ErrAmbiguousReader) {
			t.Fatalf("expected ErrAmbiguousReader with no Open on reassigned name, got opened=%s err=%v", opened, err)
		}
	}
	t.Run("by_name_rejected", func(t *testing.T) { runCase(t, false) })
	t.Run("by_port_follows_A", func(t *testing.T) { runCase(t, true) })
	t.Run("target_lock_refused_before_callback", func(t *testing.T) {
		var n atomic.Int32
		called := false
		b := &matrixTestBackend{
			list: func() []RawReader {
				if n.Add(1) == 1 {
					return []RawReader{
						{Name: nm0, USBPath: "1-9", SerialNo: sn, CardPresent: true, SlotKnown: true},
						{Name: nm1, USBPath: "1-12", SerialNo: sn, CardPresent: true, SlotKnown: true},
					}
				}
				return []RawReader{
					{Name: nm0, SerialNo: sn, CardPresent: true, SlotKnown: true},
					{Name: nm1, USBPath: "1-9", SerialNo: sn, CardPresent: true, SlotKnown: true},
				}
			},
			open: func(string) error { return errStop },
		}
		s := NewWithBackend(b)
		err := s.WithTargetLock(context.Background(), Selector{Name: nm0}, func(RawReader) error {
			called = true
			return nil
		})
		if called || !errors.Is(err, ErrAmbiguousReader) {
			t.Fatalf("expected callback skipped with ErrAmbiguousReader, got called=%t err=%v", called, err)
		}
	})
}

func TestSharedSerialTransitionMatrix(t *testing.T) {
	const (
		nm0 = "Twin 00 00"
		nm1 = "Twin 01 00"
		sn  = "00000000"
	)
	forms := []string{"N", "S", "U", "US"}
	makeReader := func(form string) RawReader {
		r := RawReader{Name: nm0, CardPresent: true, SlotKnown: true}
		if form == "S" || form == "US" {
			r.SerialNo = sn
		}
		if form == "U" || form == "US" {
			r.USBPath = "1-9"
		}
		return r
	}
	errStop := errors.New("mock Open reached")
	for _, from := range forms {
		for _, to := range forms {
			t.Run(from+"_to_"+to, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var same, other atomic.Int32
					cur := makeReader(from)
					b := &matrixTestBackend{
						list: func() []RawReader {
							return []RawReader{cur, {Name: nm1, USBPath: "1-12", SerialNo: sn, CardPresent: true, SlotKnown: true}}
						},
						open: func(name string) error {
							if name == nm0 {
								same.Add(1)
							} else {
								other.Add(1)
							}
							return errStop
						},
					}
					s := NewWithBackend(b)
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					entered := make(chan struct{})
					release := make(chan struct{})
					done := make(chan error, 1)
					go func() {
						done <- s.WithTargetLock(ctx, Selector{Name: nm0}, func(RawReader) error {
							close(entered)
							<-release
							return nil
						})
					}()
					synctest.Wait()
					select {
					case err := <-done:
						if errors.Is(err, ErrAmbiguousReader) || errors.Is(err, ErrReaderChanged) {
							return
						}
						t.Fatalf("unexpected early refusal: %v", err)
					case <-entered:
					default:
						cancel()
						t.Fatal("first request stalled")
					}
					cur = makeReader(to)
					s.InvalidateCache()
					read := make(chan error, 2)
					for _, name := range []string{nm0, nm1} {
						go func() {
							_, e := s.ReadICCID(ctx, Selector{Name: name})
							read <- e
						}()
					}
					synctest.Wait()
					gotSame, gotOther := same.Load(), other.Load()
					close(release)
					synctest.Wait()
					if len(done) != 1 || len(read) != 2 {
						cancel()
						t.Fatal("request stalled after release")
					}
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					for range 2 {
						if err := <-read; !errors.Is(err, errStop) && !errors.Is(err, ErrAmbiguousReader) && !errors.Is(err, ErrReaderChanged) {
							t.Fatalf("unexpected error: %v", err)
						}
					}
					if gotSame != 0 || (from == "US" && to == "US" && gotOther != 1) {
						t.Fatalf("shared %s->%s beforeRelease same=%d other=%d", from, to, gotSame, gotOther)
					}
				})
			})
		}
	}
}

type stage3AWatchBackend struct {
	watchFn func(ctx context.Context, prev []RawReader) ([]RawReader, error)
	listFn  func(ctx context.Context) ([]RawReader, error)
}

func (b *stage3AWatchBackend) Available() bool { return true }
func (b *stage3AWatchBackend) Open(context.Context, string) (Card, error) {
	return nil, ErrNoCard
}
func (b *stage3AWatchBackend) ListReaders(ctx context.Context) ([]RawReader, error) {
	return b.listFn(ctx)
}
func (b *stage3AWatchBackend) WatchOnce(ctx context.Context, prev []RawReader) ([]RawReader, error) {
	return b.watchFn(ctx, prev)
}

func TestStage3AWatchSnapshotsRecoveryAndErrorPreservesPrev(t *testing.T) {
	r1 := RawReader{Name: "Sim Reader 00 00", USBPath: "1-9", SerialNo: "S3A-1", CardPresent: true, EventCounter: 1, ATR: []byte{0x3b, 0x01}}
	r2 := RawReader{Name: "Sim Reader 00 00", USBPath: "1-9", SerialNo: "S3A-1", CardPresent: true, EventCounter: 3, ATR: []byte{0x3b, 0x02}}
	r3 := RawReader{Name: "Sim Reader 00 00", USBPath: "1-9", SerialNo: "S3A-1", CardPresent: true, EventCounter: 5, ATR: []byte{0x3b, 0x03}}

	var (
		watchStep  atomic.Int32
		listCalls  atomic.Int32
		sampleErrs atomic.Int32
		inCallback atomic.Bool
		overlap    atomic.Bool
		snapStep   atomic.Int32
	)
	prevOnErrRetry := make(chan []RawReader, 1)
	recoveryDone := make(chan struct{}, 1)
	errSeen := make(chan error, 1)
	gotSnaps := make(chan []RawReader, 4)

	b := &stage3AWatchBackend{
		watchFn: func(ctx context.Context, prev []RawReader) ([]RawReader, error) {
			step := watchStep.Add(1)
			switch step {
			case 1:
				return []RawReader{r1}, nil
			case 2:
				return nil, errors.New("mock pcsc watch error")
			case 3:
				cp := make([]RawReader, len(prev))
				copy(cp, prev)
				prevOnErrRetry <- cp
				return []RawReader{r2}, nil
			default:
				<-ctx.Done()
				return nil, ctx.Err()
			}
		},
		listFn: func(ctx context.Context) ([]RawReader, error) {
			listCalls.Add(1)
			return []RawReader{r3}, nil
		},
	}

	svc := NewWithBackend(b)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- svc.WatchSnapshots(ctx, func(prev, cur []RawReader) time.Duration {
			if !inCallback.CompareAndSwap(false, true) {
				overlap.Store(true)
			}
			defer inCallback.Store(false)
			cp := make([]RawReader, len(cur))
			copy(cp, cur)
			gotSnaps <- cp
			switch snapStep.Add(1) {
			case 1:
				return 0
			case 2:
				// Ask WatchSnapshots to perform a fresh complete ListReaders recovery sample.
				return 35 * time.Millisecond
			case 3:
				recoveryDone <- struct{}{}
				return 0
			default:
				return 0
			}
		}, func(err error) {
			sampleErrs.Add(1)
			select {
			case errSeen <- err:
			default:
			}
		})
	}()

	// Step 1: initial snapshot r1.
	select {
	case s1 := <-gotSnaps:
		if len(s1) != 1 || s1[0].EventCounter != 1 {
			t.Fatalf("unexpected initial snapshot: %+v", s1)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial snapshot")
	}

	// Step 2: sampling error fires callback without emitting an empty snapshot.
	select {
	case err := <-errSeen:
		if err == nil {
			t.Fatal("expected non-nil sample error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sample error")
	}

	// Step 3: retry watch call receives preserved prev=[r1] (never cleared to empty).
	select {
	case prev := <-prevOnErrRetry:
		if len(prev) != 1 || prev[0].EventCounter != 1 {
			t.Fatalf("sampling error corrupted prev snapshot: %+v", prev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-error watch retry")
	}
	select {
	case s2 := <-gotSnaps:
		if len(s2) != 1 || s2[0].EventCounter != 3 {
			t.Fatalf("unexpected second snapshot (expected r2, not empty): %+v", s2)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for r2 snapshot")
	}

	// Step 4: positive recoveryDelay triggered fresh complete ListReaders snapshot r3.
	select {
	case <-recoveryDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ListReaders recovery snapshot")
	}
	select {
	case s3 := <-gotSnaps:
		if len(s3) != 1 || s3[0].EventCounter != 5 {
			t.Fatalf("unexpected recovery snapshot: %+v", s3)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for r3 snapshot payload")
	}

	if listCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 ListReaders recovery call, got %d", listCalls.Load())
	}
	if sampleErrs.Load() != 1 {
		t.Fatalf("expected 1 sample error, got %d", sampleErrs.Load())
	}
	if overlap.Load() {
		t.Fatal("onSnapshot callbacks overlapped concurrently")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchSnapshots returned unexpected error on cancel: %v", err)
	}
}

type pinProbeCard struct {
	selectedEF uint16
	fcpUSIM    []byte
	verifySW   []byte
	imsiSW     []byte
	verifyCmds int
}

func (c *pinProbeCard) BeginTransaction() error { return nil }
func (c *pinProbeCard) EndTransaction() error   { return nil }
func (c *pinProbeCard) Close() error            { return nil }
func (c *pinProbeCard) Transmit(cmd []byte) ([]byte, error) {
	usim := "A0000000871002FFFFFFFF8903020000"
	switch cmd[1] {
	case 0xA4:
		if cmd[2] == 0x00 {
			fid := (uint16(cmd[5]) << 8) | uint16(cmd[6])
			c.selectedEF = fid
			if fid == 0x2F00 {
				return append(mustHex("621a8205422100260383022f008a01058b032f0607800200728801f0"), 0x90, 0x00), nil
			}
			return []byte{0x90, 0x00}, nil
		}
		return append(append([]byte(nil), c.fcpUSIM...), 0x90, 0x00), nil
	case 0x20:
		if len(cmd) > 4 && cmd[4] == 0x08 {
			c.verifyCmds++
			return []byte{0x63, 0xC2}, nil
		}
		return append([]byte(nil), c.verifySW...), nil
	case 0xB0:
		switch c.selectedEF {
		case 0x2FE2:
			return append(mustHex("98108240332219775677"), 0x90, 0x00), nil
		case 0x6F07:
			if len(c.imsiSW) > 0 {
				return append([]byte(nil), c.imsiSW...), nil
			}
			// IMSI 515660123456789
			return append(mustHex("085951661032547698"), 0x90, 0x00), nil
		case 0x6FAD:
			return []byte{0x00, 0x00, 0x00, 0x02, 0x90, 0x00}, nil
		}
	case 0xB2:
		if c.selectedEF == 0x2F00 && cmd[2] == 1 {
			b := mustHex(usim)
			return append(append([]byte{0x61, byte(len(b) + 2), 0x4F, byte(len(b))}, b...), 0x90, 0x00), nil
		}
	}
	return []byte{0x6A, 0x82}, nil
}

func TestProbeCardIdentityPIN1Disabled63Cx(t *testing.T) {
	t.Run("fcp_c6_disabled_with_63c3_skips_verify", func(t *testing.T) {
		cases := []struct {
			name string
			fcp  string
		}{
			{name: "with_usage_qualifier", fcp: "620bc609900100950108830101"},
			{name: "real_card_ps_do_60", fcp: "620ec60c90016083010183018183010a"},
			{name: "real_card_ps_do_70", fcp: "6211c60f90017083010183010a83010b830181"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				card := &pinProbeCard{
					fcpUSIM:  mustHex(tc.fcp),
					verifySW: []byte{0x63, 0xC3},
				}
				svc := NewWithBackend(&fakeBackend{
					readers: []RawReader{{Name: "ESTK", USBPath: "1-12", CardPresent: true}},
					card:    card,
				})
				info, err := svc.ProbeReader(context.Background(), Selector{USBPath: "1-12"}, "1234")
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if info.PINEnabled == nil || *info.PINEnabled {
					t.Fatalf("expected PINEnabled=false from FCP 0xC6, got %+v", info.PINEnabled)
				}
				if card.verifyCmds != 0 {
					t.Fatalf("expected VERIFY skipped when FCP 0xC6 disables PIN1, got %d", card.verifyCmds)
				}
				if info.IMSI != "515660123456789" || info.MCC != "515" || info.MNC != "66" {
					t.Fatalf("unexpected identity: %+v", info)
				}
			})
		}
	})

	t.Run("fcp_c6_enabled_with_63c3_stays_pin_required", func(t *testing.T) {
		// PS_DO = 0xE0 -> bit 7 = 1 (PIN1 enabled)
		card := &pinProbeCard{
			fcpUSIM:  mustHex("620ec60c9001e083010183018183010a"),
			verifySW: []byte{0x63, 0xC3},
			imsiSW:   []byte{0x69, 0x82},
		}
		svc := NewWithBackend(&fakeBackend{
			readers: []RawReader{{Name: "LOCKED", USBPath: "1-8", CardPresent: true}},
			card:    card,
		})
		info, err := svc.ProbeReader(context.Background(), Selector{USBPath: "1-8"}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if info.PINEnabled == nil || !*info.PINEnabled {
			t.Fatalf("expected PINEnabled=true when FCP 0xC6 enables PIN1, got %+v", info.PINEnabled)
		}
		if info.IMSI != "" {
			t.Fatalf("expected empty IMSI, got %q", info.IMSI)
		}
	})

	t.Run("no_fcp_c6_63c3_stays_pin_required", func(t *testing.T) {
		card := &pinProbeCard{
			verifySW: []byte{0x63, 0xC3},
		}
		svc := NewWithBackend(&fakeBackend{
			readers: []RawReader{{Name: "LEGACY", USBPath: "1-9", CardPresent: true}},
			card:    card,
		})
		info, err := svc.ProbeReader(context.Background(), Selector{USBPath: "1-9"}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if info.PINEnabled == nil || !*info.PINEnabled {
			t.Fatalf("expected PINEnabled=true without FCP 0xC6, got %+v", info.PINEnabled)
		}
	})

	t.Run("6983_blocked_stays_immediate_error", func(t *testing.T) {
		card := &pinProbeCard{
			fcpUSIM:  mustHex("620bc609900100950108830101"),
			verifySW: []byte{0x69, 0x83},
		}
		svc := NewWithBackend(&fakeBackend{
			readers: []RawReader{{Name: "BLOCKED", USBPath: "1-7", CardPresent: true}},
			card:    card,
		})
		info, err := svc.ProbeReader(context.Background(), Selector{USBPath: "1-7"}, "")
		if err == nil || info.PINEnabled == nil || !*info.PINEnabled || info.PINTries == nil || *info.PINTries != 0 {
			t.Fatalf("expected immediate blocked PIN error, got info=%+v err=%v", info, err)
		}
	})
}
