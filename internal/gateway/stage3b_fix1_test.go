package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/store"
)

func waitSlotReadyICCID(t *testing.T, rm *ReaderManager, readerID, iccid string) ReaderSnapshot {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap, err := rm.Snapshot(readerID); err == nil && snap.State == StateReady && snap.ICCID == iccid {
			return snap
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s ready with %s", readerID, iccid)
	return ReaderSnapshot{}
}

func TestStage3BDeleteOfflineCardOwnershipAndConcurrency(t *testing.T) {
	v2, err := store.OpenV2(filepath.Join(t.TempDir(), "del.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	b := &rmBackend{}
	rm := NewReaderManager(v2, pcsc.NewWithBackend(b), ReaderManagerOptions{
		Proxies: &rmFakeProxy{},
		EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			return &rmFakeEngine{host: h}
		},
	})
	defer rm.Close()

	const cardB = "8944108023456786931"
	if _, err := v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct", AutoStart: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.UpsertSimCard(store.SimCard{ICCID: cardB, MCC: "234", ProxyMode: "direct", AutoStart: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.CreateSIPExtension(store.SIPExtension{
		Username: "1001", Password: "pw", BindType: "card", CardICCID: rmCardA, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.CreateSIPExtension(store.SIPExtension{
		Username: "1002", Password: "pw", BindType: "card", CardICCID: cardB, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v2.SaveMessage(store.V2Message{CardICCID: cardB, Direction: "in", Peer: "Three", Body: "keep me", Status: "received"}); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
	b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
	if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	waitSlotReadyICCID(t, rm, rid, rmCardA)

	// Invalid targets rejected.
	for _, bad := range []string{"", "   ", "unassigned:legacy", "UNASSIGNED:foo"} {
		if err := rm.DeleteOfflineCard(bad); !errors.Is(err, store.ErrInvalidTarget) {
			t.Fatalf("DeleteOfflineCard(%q) expected ErrInvalidTarget, got %v", bad, err)
		}
	}
	// Present/owned card rejected.
	if err := rm.DeleteOfflineCard(rmCardA); !errors.Is(err, ErrTargetConflict) {
		t.Fatalf("expected ErrTargetConflict for online Card A, got %v", err)
	}
	// Offline card B deleted, history preserved, ext 1002 disabled.
	if err := rm.DeleteOfflineCard(cardB); err != nil {
		t.Fatalf("offline Card B delete failed: %v", err)
	}
	if _, err := v2.GetSimCard(cardB); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected Card B deleted, got %v", err)
	}
	if ext, err := v2.GetSIPExtensionByUsername("1002"); err != nil || ext.Enabled {
		t.Fatalf("expected ext 1002 disabled, got ext=%+v err=%v", ext, err)
	}
	if msgs, err := v2.ListMessagesFiltered(cardB, "", 10); err != nil || len(msgs) != 1 {
		t.Fatalf("expected Card B history preserved, got len=%d err=%v", len(msgs), err)
	}

	// Stress concurrency between repeated probes/remove/reinsert and DeleteOfflineCard.
	var wg sync.WaitGroup
	stopCh := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopCh:
				return
			default:
				_ = rm.DeleteOfflineCard(rmCardA)
			}
		}
	}()
	for i := uint16(2); i <= 12; i++ {
		present := i%2 == 0
		r := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: present, EventCounter: i}
		cards := map[string]*rmSimCard{}
		if present {
			cards[r.Name] = &rmSimCard{iccidHex: rmCardA, imsi: "310280123456789"}
		}
		b.set([]pcsc.RawReader{r}, cards)
		_ = rm.SyncSnapshot(ctx, b.readers)
		time.Sleep(5 * time.Millisecond)
	}
	close(stopCh)
	wg.Wait()

	// If Card A is present/owned at the end, its DB row must exist.
	if snap, err := rm.Snapshot(rid); err == nil && snap.CardPresent && snap.ICCID == rmCardA {
		if _, err := v2.GetSimCard(rmCardA); err != nil {
			t.Fatalf("Card A is present on slot but missing from DB: %v", err)
		}
	}
}

func TestStage3BSendSMSInflightAndCacheIDConflict(t *testing.T) {
	v2, err := store.OpenV2(filepath.Join(t.TempDir(), "sms_conflict.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()

	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	var smsCalls atomic.Int32
	var nextOutcome atomic.Value
	nextOutcome.Store("accepted")

	b := &rmBackend{}
	rm := NewReaderManager(v2, pcsc.NewWithBackend(b), ReaderManagerOptions{
		Proxies: &rmFakeProxy{},
		EngineFactory: func(h mobilecore.Host) VoWiFiEngine {
			e := &rmFakeEngine{host: h}
			e.cmdHook = func(cmd string) (string, error) {
				if strings.Contains(cmd, `"sms"`) {
					smsCalls.Add(1)
					select {
					case entered <- struct{}{}:
					default:
					}
					<-release
					mode, _ := nextOutcome.Load().(string)
					if mode == "unknown" {
						return "", context.DeadlineExceeded
					}
					raw, _ := json.Marshal(map[string]any{"status": "accepted"})
					return string(raw), nil
				}
				return "{}", nil
			}
			return e
		},
	})
	defer rm.Close()

	ctx := context.Background()
	if _, err := v2.UpsertSimCard(store.SimCard{ICCID: rmCardA, MCC: "310", ProxyMode: "direct", AutoStart: true}); err != nil {
		t.Fatal(err)
	}
	r1 := pcsc.RawReader{Name: "AK 00 00", USBPath: "1-9", SerialNo: "S1", CardPresent: true, EventCounter: 1}
	b.set([]pcsc.RawReader{r1}, map[string]*rmSimCard{r1.Name: {iccidHex: rmCardA, imsi: "310280123456789"}})
	if err := rm.SyncSnapshot(ctx, b.readers); err != nil {
		t.Fatal(err)
	}
	rid := readerIDByKey(t, rm, "usb:1-9#0")
	snap := waitSlotReadyICCID(t, rm, rid, rmCardA)
	guard := ReaderTargetGuard{ExpectedSlotVersion: snap.SlotVersion, ExpectedICCID: rmCardA, UseIfMatch: true}

	// 1. In-flight conflict path: while first request is blocked in engine.Command("sms"),
	// a different recipient/body returns ErrSMSIDConflict immediately, while an identical
	// request waits and deduplicates cleanly.
	var res1, resSame SMSSendResult
	var err1, errSame error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		res1, err1 = rm.SendSMSEx(ctx, rid, guard, SMSRequest{
			Recipient: "+18005550101", Text: "SECRET-BODY-1", ClientMsgID: "cid-inflight",
		})
	}()
	<-entered

	// Different recipient while in-flight -> immediate conflict, empty message, zero leak.
	resDiffTo, errDiffTo := rm.SendSMSEx(ctx, rid, guard, SMSRequest{
		Recipient: "+18005550102", Text: "SECRET-BODY-1", ClientMsgID: "cid-inflight",
	})
	if !errors.Is(errDiffTo, ErrSMSIDConflict) || resDiffTo.Message.Body != "" {
		t.Fatalf("expected immediate ErrSMSIDConflict for diff recipient while in-flight, got res=%+v err=%v", resDiffTo, errDiffTo)
	}
	// Different body while in-flight -> immediate conflict.
	resDiffBody, errDiffBody := rm.SendSMSEx(ctx, rid, guard, SMSRequest{
		Recipient: "+18005550101", Text: "OTHER-BODY", ClientMsgID: "cid-inflight",
	})
	if !errors.Is(errDiffBody, ErrSMSIDConflict) || resDiffBody.Message.Body != "" {
		t.Fatalf("expected immediate ErrSMSIDConflict for diff body while in-flight, got res=%+v err=%v", resDiffBody, errDiffBody)
	}

	// Identical concurrent request waits for completion and deduplicates.
	sameDone := make(chan struct{})
	go func() {
		defer close(sameDone)
		resSame, errSame = rm.SendSMSEx(ctx, rid, guard, SMSRequest{
			Recipient: "+18005550101", Text: "SECRET-BODY-1", ClientMsgID: "cid-inflight",
		})
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	<-sameDone

	if err1 != nil || !res1.EngineExecuted || res1.DeliveryState != "accepted" {
		t.Fatalf("unexpected primary send result: res=%+v err=%v", res1, err1)
	}
	if errSame != nil || !resSame.Duplicate || resSame.EngineExecuted || resSame.Message.Body != "SECRET-BODY-1" {
		t.Fatalf("unexpected identical concurrent dedup result: res=%+v err=%v", resSame, errSame)
	}

	// 2. Recent cache path (accepted): different body/recipient -> ErrSMSIDConflict with empty Message.
	if resC, errC := rm.SendSMSEx(ctx, rid, guard, SMSRequest{
		Recipient: "+18005550101", Text: "CACHE-DIFF", ClientMsgID: "cid-inflight",
	}); !errors.Is(errC, ErrSMSIDConflict) || resC.Message.Body != "" {
		t.Fatalf("expected ErrSMSIDConflict on cached accepted entry, got res=%+v err=%v", resC, errC)
	}

	// 3. Recent cache path (unknown outcome): different body -> ErrSMSIDConflict with empty Message.
	nextOutcome.Store("unknown")
	if resU, errU := rm.SendSMSEx(ctx, rid, guard, SMSRequest{
		Recipient: "+18005550103", Text: "UNKNOWN-ORIG", ClientMsgID: "cid-unknown",
	}); !errors.Is(errU, ErrSMSOutcomeUnknown) || resU.DeliveryState != "unknown" {
		t.Fatalf("expected unknown outcome, got res=%+v err=%v", resU, errU)
	}
	if resUC, errUC := rm.SendSMSEx(ctx, rid, guard, SMSRequest{
		Recipient: "+18005550103", Text: "UNKNOWN-DIFF", ClientMsgID: "cid-unknown",
	}); !errors.Is(errUC, ErrSMSIDConflict) || resUC.Message.Body != "" {
		t.Fatalf("expected ErrSMSIDConflict on cached unknown entry, got res=%+v err=%v", resUC, errUC)
	}

	// 4. DB-only persisted dedup key (not in memory cache): different intent -> ErrSMSIDConflict.
	if _, _, err := v2.SaveMessage(store.V2Message{
		CardICCID: rmCardA, ReaderID: rid, Direction: "out",
		Peer: "+18005550104", Body: "DB-ORIG", Status: "accepted",
		DedupKey: "out:" + rmCardA + ":cid-db-only",
	}); err != nil {
		t.Fatal(err)
	}
	if resD, errD := rm.SendSMSEx(ctx, rid, guard, SMSRequest{
		Recipient: "+18005550104", Text: "DB-DIFF", ClientMsgID: "cid-db-only",
	}); !errors.Is(errD, ErrSMSIDConflict) || resD.Message.Body != "" {
		t.Fatalf("expected ErrSMSIDConflict on DB-only entry, got res=%+v err=%v", resD, errD)
	}

	if got := smsCalls.Load(); got != 2 {
		t.Fatalf("expected exactly 2 engine executions (cid-inflight, cid-unknown), got %d", got)
	}
}
