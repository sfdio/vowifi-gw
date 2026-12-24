package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/store"
)

func TestBuildISIMAutoOverrides(t *testing.T) {
	y := BuildISIMAutoOverrides("", "310", "280", true, "310280229159884@private.att.net", "sip:310280229159884@one.att.net")
	if !strings.Contains(y, `"310/280"`) || !strings.Contains(y, "ims_identity_source: auto") {
		t.Fatalf("unexpected ISIM auto override YAML:\n%s", y)
	}
	// Custom YAML wins
	custom := "carrier_overrides:\n  \"310/280\":\n    ims_identity_source: isim\n"
	if got := BuildISIMAutoOverrides(custom, "310", "280", true, "a@b.c", "sip:a@b.c"); got != custom {
		t.Fatalf("expected custom YAML preserved, got %q", got)
	}
	// Non-ISIM card emits nothing
	if got := BuildISIMAutoOverrides("", "234", "087", false, "", ""); got != "" {
		t.Fatalf("expected empty YAML for non-ISIM card, got %q", got)
	}
}

func TestStoreSMSIdempotencyAndCallLifecycle(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	line, err := st.CreateLine(store.Line{Name: "RP", MCC: "310", MNC: "280"})
	if err != nil {
		t.Fatal(err)
	}
	pxMgr := proxy.NewManager(st, t.TempDir(), "nonexistent", nil)
	mgr := NewManager(st, nil, pxMgr, nil)
	rt := &lineRuntime{
		mgr:    mgr,
		lineID: line.ID,
		line:   line,
		status: LineStatus{LineID: line.ID},
	}

	ev := `{"type":"sms","message_id":"abc123","sender":"+18005550199","content":"Hello","at":"2026-12-23T12:00:00Z"}`
	if err := rt.StoreSMS(ev); err != nil {
		t.Fatal(err)
	}
	if err := rt.StoreSMS(ev); err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(line.ID, 10)
	if err != nil || len(msgs) != 1 || msgs[0].Body != "Hello" {
		t.Fatalf("expected 1 deduped message, got %+v err=%v", msgs, err)
	}

	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"outgoing","direction":"outgoing","peer":"+18002428478","call_id":"c1","codec":"AMR"}}`)
	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"active","direction":"outgoing","peer":"+18002428478","call_id":"c1","codec":"AMR"}}`)
	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"ended","direction":"outgoing","peer":"+18002428478","call_id":"c1","codec":"AMR"}}`)

	calls, err := st.ListCalls(line.ID, 10)
	if err != nil || len(calls) != 1 || calls[0].State != "ended" || calls[0].AnsweredAt == nil || calls[0].EndedAt == nil {
		t.Fatalf("unexpected CDRs: %+v err=%v", calls, err)
	}
}

func newTestRuntime(t *testing.T, iccid string) (*lineRuntime, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	line, err := db.CreateLine(store.Line{ID: "L1", Name: "LineA", Enabled: true, ReaderPort: "1-9", ICCID: iccid})
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(db, nil, proxy.NewManager(db, t.TempDir(), "missing-sing-box", nil), nil)
	t.Cleanup(func() { _ = m.Close() })
	rt := &lineRuntime{mgr: m, lineID: line.ID, line: line, callSub: newCallEventSub()}
	rt.engine = mobilecore.NewEngine(rt)
	m.runtimes[line.ID] = rt
	return rt, path
}

func TestStopDuringStatusWrite(t *testing.T) {
	rt, path := newTestRuntime(t, "89000000000000000001")
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	finished := make(chan any, 1)
	go func() {
		defer func() { finished <- recover() }()
		rt.OnEvent(`{"type":"status","call":{"state":"active","direction":"outgoing","call_id":"c1"}}`)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for rt.snapshot().Call.State != "active" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if rt.snapshot().Call.State != "active" {
		t.Fatal("status update never started")
	}
	if err := rt.mgr.StopLine(rt.lineID); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if caught := <-finished; caught != nil {
		t.Fatalf("panic during concurrent stop: %v", caught)
	}
}

func TestRejectedDialKeepsCall(t *testing.T) {
	rt, _ := newTestRuntime(t, "89000000000000000001")
	rt.lastCallState = "active"
	rt.lastCallID = "c1"
	rt.status.Call = CallStatus{State: "active", Direction: "outgoing", CallID: "c1"}
	first := rt.callSub.ch

	_, _, err := rt.mgr.Dial(context.Background(), rt.lineID, "123")
	if !errors.Is(err, ErrLineBusy) {
		t.Fatalf("expected ErrLineBusy, got %v", err)
	}
	select {
	case _, ok := <-first:
		if !ok {
			t.Fatal("rejected second dial closed existing call subscription")
		}
	default:
	}
}

func TestDialSyncOnEventAndRollback(t *testing.T) {
	rt, _ := newTestRuntime(t, "89000000000000000001")
	rt.callSub = nil
	// Failed command must roll back callSub & dialPending cleanly so next Dial isn't stuck busy.
	if _, _, err := rt.mgr.Dial(context.Background(), rt.lineID, "+18002428478"); err == nil {
		t.Fatal("expected dial error on unstarted engine")
	}
	rt.mu.RLock()
	sub, pending := rt.callSub, rt.dialPending
	rt.mu.RUnlock()
	if sub != nil || pending {
		t.Fatalf("expected rollback after failed dial, got sub=%v pending=%v", sub, pending)
	}

	// Simulate pre-reserved subscription during in-flight Command and synchronous OnEvent delivery.
	preSub := newCallEventSub()
	rt.mu.Lock()
	rt.callSub = preSub
	rt.dialPending = true
	rt.mu.Unlock()
	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"early","direction":"outgoing","call_id":"c-sync","early_media":true}}`)
	select {
	case ev := <-preSub.ch:
		if ev.State != "early" || !ev.EarlyMedia {
			t.Fatalf("unexpected early event: %+v", ev)
		}
	default:
		t.Fatal("synchronous OnEvent during dialPending lost early event")
	}
	rt.mu.Lock()
	rt.dialPending = false
	rt.mu.Unlock()
}

func TestDisconnectEndsOutboundCall(t *testing.T) {
	rt, _ := newTestRuntime(t, "89000000000000000001")
	events := rt.callSub.ch
	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"active","direction":"outgoing","call_id":"c1"}}`)
	select {
	case ev := <-events:
		if ev.State != "active" {
			t.Fatalf("expected active, got %s", ev.State)
		}
	default:
		t.Fatal("missing active event")
	}
	rt.OnEvent(`{"type":"status","phase":"failed","registered":false,"retrying":true,"error":"tunnel disconnected"}`)
	rt.OnEvent(`{"type":"status","phase":"ready","registered":true,"call":{"state":"idle"}}`)
	select {
	case ev, ok := <-events:
		if !ok || (ev.State != "failed" && ev.State != "ended") {
			t.Fatalf("expected terminal event, got ev=%+v ok=%v", ev, ok)
		}
	default:
		t.Fatal("no terminal event after active -> disconnected -> idle")
	}
	rows, err := rt.mgr.store.ListCalls(rt.lineID, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("calls=%d err=%v", len(rows), err)
	}
	if rows[0].EndedAt == nil || rows[0].State != "failed" {
		t.Fatalf("dangling call record after disconnect: %+v", rows[0])
	}
}

type reviewReaderBackend struct {
	iccidHex string
	cmds     [][]byte
}

func (b *reviewReaderBackend) Available() bool { return true }
func (b *reviewReaderBackend) ListReaders(context.Context) ([]pcsc.RawReader, error) {
	return []pcsc.RawReader{{Name: "mock", USBPath: "1-9", CardPresent: true}}, nil
}
func (b *reviewReaderBackend) Open(context.Context, string) (pcsc.Card, error) { return b, nil }
func (*reviewReaderBackend) BeginTransaction() error                           { return nil }
func (*reviewReaderBackend) EndTransaction() error                             { return nil }
func (*reviewReaderBackend) Close() error                                      { return nil }
func (b *reviewReaderBackend) Transmit(cmd []byte) ([]byte, error) {
	b.cmds = append(b.cmds, append([]byte(nil), cmd...))
	if cmd[1] == 0xB0 {
		out := make([]byte, len(b.iccidHex)/2+2)
		for i := 0; i < len(b.iccidHex)/2; i++ {
			var v byte
			_, _ = fmt.Sscanf(b.iccidHex[i*2:i*2+2], "%02x", &v)
			out[i] = v
		}
		out[len(out)-2], out[len(out)-1] = 0x90, 0x00
		return out, nil
	}
	if cmd[1] == 0xA4 {
		return []byte{0x90, 0x00}, nil
	}
	return []byte{0x6a, 0x82}, nil
}

func TestStartupKeepsBoundCard(t *testing.T) {
	rt, _ := newTestRuntime(t, "89000000000000000001")
	m := rt.mgr
	backend := &reviewReaderBackend{iccidHex: "98000000000000000020"} // 89000000000000000002
	m.pcsc = pcsc.NewWithBackend(backend)
	l := rt.line
	l.PIN = "1234"
	l.ProxyMode = "proxy"
	l.ProxyID = "absent"
	if _, err := m.store.UpdateLine(l); err != nil {
		t.Fatal(err)
	}
	err := m.StartLine(context.Background(), l.ID)
	if !errors.Is(err, pcsc.ErrCardChanged) {
		t.Fatalf("expected ErrCardChanged, got %v", err)
	}
	for _, cmd := range backend.cmds {
		if len(cmd) >= 2 && cmd[1] == 0x20 {
			t.Fatalf("old PIN sent to mismatched card: %x", cmd)
		}
	}
	got, readErr := m.store.GetLine(l.ID)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if got.ICCID != l.ICCID {
		t.Fatalf("original binding %s overwritten by %s", l.ICCID, got.ICCID)
	}
}

func TestManualStopWinsOverDelayedResume(t *testing.T) {
	rt, _ := newTestRuntime(t, "89000000000000000001")
	m := rt.mgr
	paused := m.StopLinesForReader(rt.line.ReaderPort, "")
	if len(paused) != 1 {
		t.Fatal("failed to set up eSIM pause")
	}
	if err := m.DisableLine(rt.lineID); err != nil {
		t.Fatal(err)
	}
	m.ResumeLines(context.Background(), paused)
	line, err := m.store.GetLine(rt.lineID)
	if err != nil {
		t.Fatal(err)
	}
	if line.Enabled || m.IsLineRunning(rt.lineID) {
		t.Fatalf("manual stop overridden: enabled=%v runtime=%v", line.Enabled, m.IsLineRunning(rt.lineID))
	}
}

func TestESIMProfileSwitchMatchesBoundLineByICCID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "switch.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lineA, err := db.CreateLine(store.Line{
		ID: "line-a", Name: "US-A", Enabled: true, ReaderPort: "1-9",
		ICCID: "89000000000000000001", IMSI: "310280000000001", MCC: "310", MNC: "280",
	})
	if err != nil {
		t.Fatal(err)
	}
	lineB, err := db.CreateLine(store.Line{
		ID: "line-b", Name: "UK-B", Enabled: true, ReaderPort: "1-9",
		ICCID: "89000000000000000002", IMSI: "234150000000002", MCC: "234", MNC: "15",
	})
	if err != nil {
		t.Fatal(err)
	}
	backend := &reviewReaderBackend{iccidHex: "98000000000000000020"} // 89000000000000000002 (Profile B)
	m := NewManager(db, pcsc.NewWithBackend(backend), proxy.NewManager(db, t.TempDir(), "missing", nil), nil)
	defer m.Close()

	resumed := m.ResumeMatchingLinesForReader(context.Background(), "1-9", "", "")
	if len(resumed) != 1 || resumed[0] != lineB.ID {
		t.Fatalf("expected only line-b resumed for active ICCID B, got %v", resumed)
	}
	if m.IsLineRunning(lineA.ID) || !m.IsLineRunning(lineB.ID) {
		t.Fatalf("expected lineA stopped and lineB running, got A=%v B=%v", m.IsLineRunning(lineA.ID), m.IsLineRunning(lineB.ID))
	}
}

func TestTwoPartSMSReassembly(t *testing.T) {
	rt, _ := newTestRuntime(t, "89000000000000000001")
	for _, i := range []int{2, 1, 2} {
		text := []string{"", "你", "好"}[i]
		hexPayload := []string{"", "4f60", "597d"}[i]
		event := fmt.Sprintf(`{"type":"sms","sim_id":"A","message_id":"M%d","sender":"123","at":"2026-01-01T12:00:00Z","content":"%s","concat_reference":12,"concat_ref_bits":8,"concat_total":2,"concat_sequence":%d,"concat_alphabet":"ucs2","concat_payload":"%s"}`, i, text, i, hexPayload)
		if err := rt.StoreSMS(event); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := rt.mgr.store.ListMessages(rt.lineID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Body != "你好" {
		t.Fatalf("expected one assembled SMS 你好, got %+v", rows)
	}
}

func TestSameNameDifferentUSBPathIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iso.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l1, err := db.CreateLine(store.Line{ID: "L1", Name: "Card1", Enabled: true, ReaderPort: "1-9", ReaderName: "AK9563 00 00"})
	if err != nil {
		t.Fatal(err)
	}
	l2, err := db.CreateLine(store.Line{ID: "L2", Name: "Card2", Enabled: true, ReaderPort: "1-12", ReaderName: "AK9563 00 00"})
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(db, nil, proxy.NewManager(db, t.TempDir(), "missing", nil), nil)
	defer m.Close()
	rt1 := &lineRuntime{mgr: m, lineID: l1.ID, line: l1}
	rt1.engine = mobilecore.NewEngine(rt1)
	rt2 := &lineRuntime{mgr: m, lineID: l2.ID, line: l2}
	rt2.engine = mobilecore.NewEngine(rt2)
	m.runtimes[l1.ID] = rt1
	m.runtimes[l2.ID] = rt2

	// Operating on USB 1-12 with the shared ReaderName must NOT stop USB 1-9.
	stopped := m.StopLinesForReader("1-12", "AK9563 00 00")
	if len(stopped) != 1 || stopped[0] != l2.ID {
		t.Fatalf("expected only L2 stopped, got %v", stopped)
	}
	if !m.IsLineRunning(l1.ID) || m.IsLineRunning(l2.ID) {
		t.Fatalf("expected L1 running and L2 stopped, got L1=%v L2=%v", m.IsLineRunning(l1.ID), m.IsLineRunning(l2.ID))
	}
}
