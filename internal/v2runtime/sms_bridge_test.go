package v2runtime

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/store"
)

type fakeSMSSink struct {
	mu      sync.Mutex
	items   []InboundSMSDelivery
	failFor map[string]int // extID -> remaining errors
}

func (f *fakeSMSSink) DeliverInboundSMS(_ context.Context, msg InboundSMSDelivery) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failFor != nil && f.failFor[msg.ExtensionID] > 0 {
		f.failFor[msg.ExtensionID]--
		return errors.New("temporary sip sink offline")
	}
	f.items = append(f.items, msg)
	return nil
}

func (f *fakeSMSSink) snapshot() []InboundSMSDelivery {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]InboundSMSDelivery, len(f.items))
	copy(out, f.items)
	return out
}

func encodeUCS2Hex(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		b[i*2] = byte(v >> 8)
		b[i*2+1] = byte(v)
	}
	return hex.EncodeToString(b)
}

func waitReadyICCID(t *testing.T, rm *gateway.ReaderManager, readerID, iccid string) gateway.ReaderSnapshot {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap, err := rm.Snapshot(readerID); err == nil && snap.State == gateway.StateReady && snap.ICCID == iccid {
			return snap
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s ready with %s", readerID, iccid)
	return gateway.ReaderSnapshot{}
}

func TestStage3BSMSBridgeMultiCardExtensionIsolation(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenV2(filepath.Join(t.TempDir(), "bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := simdev.NewHarness(st)
	if err := h.SeedDemoStore(); err != nil {
		t.Fatal(err)
	}
	// Enable auto_start on Card B so Card B comes up ready in reader 01 during the swap test.
	cardB, err := st.GetSimCard(simdev.CardBICCID)
	if err != nil {
		t.Fatal(err)
	}
	tTrue := true
	if _, err := st.UpdateSimCardPolicy(cardB.ICCID, cardB.PolicyVersion, store.SimCardPolicyPatch{
		AutoStart: &tTrue,
		ProxyMode: ptrStr("direct"),
	}); err != nil {
		t.Fatal(err)
	}

	rm := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
		EngineFactory: h.EngineFactory(),
		ESIM:          h.ESIM,
		Proxies:       h.Proxies,
	})
	defer rm.Close()
	h.BindManager(rm, nil)
	obs := NewObserver(h.PCSC, rm, ObserverOptions{})
	obsCtx, obsCancel := context.WithCancel(ctx)
	defer obsCancel()
	obsDone := make(chan error, 1)
	go func() { obsDone <- obs.Run(obsCtx) }()

	waitReadyICCID(t, rm, "rdr-demo-01", simdev.CardAICCID)

	sink := &fakeSMSSink{}
	bridge := NewSMSBridge(st, rm, sink, SMSBridgeOptions{PollInterval: 50 * time.Millisecond})

	// Voice-only reader-bound extension 2001 MUST NOT be allowed to send SMS.
	if _, err := bridge.ResolveExtensionSMSTarget("2001"); !errors.Is(err, ErrSMSPermissionDenied) {
		t.Fatalf("expected ErrSMSPermissionDenied for reader-bound ext 2001, got %v", err)
	}

	// Freeze 1001's target while Card A is in reader 01.
	oldTargetA, err := bridge.ResolveExtensionSMSTarget("1001")
	if err != nil {
		t.Fatal(err)
	}
	if oldTargetA.ReaderID != "rdr-demo-01" || oldTargetA.CardICCID != simdev.CardAICCID {
		t.Fatalf("unexpected resolved target A: %+v", oldTargetA)
	}

	// Move Card A to reader 02 (scene 4), then wait until A is ready on rdr-demo-02.
	if err := h.ApplyScenario(ctx, 4); err != nil {
		t.Fatal(err)
	}
	waitReadyICCID(t, rm, "rdr-demo-02", simdev.CardAICCID)

	// Old frozen target (slot 01, old version) MUST fail with 0 sends.
	if _, err := bridge.SendSMSForResolvedTarget(ctx, oldTargetA, "+18005550100", "stale move", "old-move-1"); err == nil {
		t.Fatal("stale resolved target after card A moved must fail")
	}
	if got := h.SMSSendCount(simdev.CardAICCID); got != 0 {
		t.Fatalf("expected 0 sends on stale target, got %d", got)
	}

	// New request resolves Card A in reader 02 and succeeds strictly on Card A.
	resA, err := bridge.SendSMSForExtension(ctx, "1001", "+18005550100", "after move", "new-move-1")
	if err != nil {
		t.Fatalf("expected new send on moved Card A to succeed, got %v", err)
	}
	if resA.Message.ReaderID != "rdr-demo-02" || resA.Message.CardICCID != simdev.CardAICCID {
		t.Fatalf("unexpected reader/card recorded after move: %+v", resA.Message)
	}
	if got := h.SMSSendCount(simdev.CardAICCID); got != 1 {
		t.Fatalf("expected 1 send on Card A, got %d", got)
	}

	// Simultaneously place Card B in reader 01 and Card A in reader 02.
	if err := h.SetDualCardsBIn01AIn02(ctx); err != nil {
		t.Fatal(err)
	}
	waitReadyICCID(t, rm, "rdr-demo-01", simdev.CardBICCID)
	waitReadyICCID(t, rm, "rdr-demo-02", simdev.CardAICCID)

	// Drain initial demo messages first.
	_, _ = bridge.SyncPendingInbound(ctx)
	beforeCount := len(sink.snapshot())

	// Old frozen target for A on reader 01 cannot send using Card B (and causes 0 sends on both A and B).
	beforeA := h.SMSSendCount(simdev.CardAICCID)
	if _, err := bridge.SendSMSForResolvedTarget(ctx, oldTargetA, "+18005550100", "hijack B", "hijack-1"); err == nil {
		t.Fatal("1001 old target must not send via Card B in reader 01")
	}
	if gotA, gotB := h.SMSSendCount(simdev.CardAICCID)-beforeA, h.SMSSendCount(simdev.CardBICCID); gotA != 0 || gotB != 0 {
		t.Fatalf("stale 1001 target must cause 0 sends on A and B: A=%d B=%d", gotA, gotB)
	}

	// New 1001 request resolves A in reader 02; new 1002 request resolves B in reader 01.
	resA2, err := bridge.SendSMSForExtension(ctx, "1001", "+18005550100", "dual A on 02", "dual-a-1")
	if err != nil || resA2.Message.ReaderID != "rdr-demo-02" || resA2.Message.CardICCID != simdev.CardAICCID {
		t.Fatalf("expected 1001 dual send on rdr-demo-02/Card A, got res=%+v err=%v", resA2, err)
	}
	resB1, err := bridge.SendSMSForExtension(ctx, "1002", "+447700900111", "dual B on 01", "dual-b-1")
	if err != nil || resB1.Message.ReaderID != "rdr-demo-01" || resB1.Message.CardICCID != simdev.CardBICCID {
		t.Fatalf("expected 1002 dual send on rdr-demo-01/Card B, got res=%+v err=%v", resB1, err)
	}

	// Inject inbound SMS on B (reader 01) AND A (reader 02) -> strictly isolated delivery (0 to 2001).
	if err := h.InjectIncomingSMS(simdev.CardBICCID, "+447700900111", "Hello B only", "in-b-only-1"); err != nil {
		t.Fatal(err)
	}
	if err := h.InjectIncomingSMS(simdev.CardAICCID, "+18005550199", "Hello A only", "in-a-only-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.SyncPendingInbound(ctx); err != nil {
		t.Fatal(err)
	}
	got := sink.snapshot()[beforeCount:]
	if len(got) != 2 {
		t.Fatalf("expected exactly 2 isolated inbound deliveries (B->1002, A->1001), got %d: %+v", len(got), got)
	}
	seenB, seenA := false, false
	for _, d := range got {
		if d.Username == "1002" && d.CardICCID == simdev.CardBICCID && d.ReaderID == "rdr-demo-01" && d.Body == "Hello B only" {
			seenB = true
		} else if d.Username == "1001" && d.CardICCID == simdev.CardAICCID && d.ReaderID == "rdr-demo-02" && d.Body == "Hello A only" {
			seenA = true
		} else {
			t.Fatalf("unexpected cross-card or voice-ext delivery: %+v", d)
		}
	}
	if !seenB || !seenA {
		t.Fatalf("missing expected isolated delivery: seenB=%v seenA=%v got=%+v", seenB, seenA, got)
	}

	// Revoke receive permission on 1002 -> next inbound on B must NOT be delivered.
	ext1002, _ := st.GetSIPExtensionByUsername("1002")
	ext1002.SMSReceiveEnabled = false
	if _, err := st.UpdateSIPExtension(ext1002); err != nil {
		t.Fatal(err)
	}
	if err := h.InjectIncomingSMS(simdev.CardBICCID, "+447700900111", "After revoke", "in-b-revoke-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.SyncPendingInbound(ctx); err != nil {
		t.Fatal(err)
	}
	if len(sink.snapshot()[beforeCount:]) != 2 {
		t.Fatalf("revoked extension 1002 must not receive new SMS: %+v", sink.snapshot()[beforeCount:])
	}

	obsCancel()
	<-obsDone
}

func TestStage3BSMSBridgeChineseConcatDedupAndFiltering(t *testing.T) {
	ctx := context.Background()
	store.SetConcatDecoder(mobilecore.DecodeConcatUserData)
	st, err := store.OpenV2(filepath.Join(t.TempDir(), "concat_bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := simdev.NewHarness(st)
	if err := h.SeedDemoStore(); err != nil {
		t.Fatal(err)
	}
	rm := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
		EngineFactory: h.EngineFactory(),
		ESIM:          h.ESIM,
		Proxies:       h.Proxies,
	})
	defer rm.Close()
	h.BindManager(rm, nil)
	raw, err := h.Backend.ListReaders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.SyncSnapshot(ctx, raw); err != nil {
		t.Fatal(err)
	}
	waitReadyICCID(t, rm, "rdr-demo-01", simdev.CardAICCID)

	sink := &fakeSMSSink{}
	bridge := NewSMSBridge(st, rm, sink, SMSBridgeOptions{PollInterval: 50 * time.Millisecond})
	// Drain seeded demo messages first so we measure only the new concat & filtering events.
	if _, err := bridge.SyncPendingInbound(ctx); err != nil {
		t.Fatal(err)
	}
	baseCount := len(sink.snapshot())

	// Also persist an unassigned inbound message and an outbound message: neither may ever be delivered.
	if _, _, err := st.SaveMessage(store.V2Message{
		ID:        "msg-unassigned-1",
		CardICCID: "unassigned:legacy",
		Direction: "in",
		Peer:      "+18005550000",
		Body:      "legacy unassigned",
		Status:    "received",
		DedupKey:  "unassigned-1",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.SendSMSForExtension(ctx, "1001", "+18005550100", "outbound no echo", "out-no-echo-1"); err != nil {
		t.Fatal(err)
	}

	// Inject 2-part Chinese UCS-2 concatenated SMS (fragment 1 MUST NOT be pushed individually!).
	part1Text := "你好，这是一条测试长短信第一部分："
	part2Text := "这是第二部分，合并后应只推送一次！"
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if err := h.InjectIncomingSMSPart(simdev.CardAICCID, map[string]any{
		"message_id":       "seg-cn-1",
		"sim_id":           simdev.CardAICCID,
		"sender":           "+18005550123",
		"sender_kind":      "international",
		"content":          part1Text,
		"at":               nowStr,
		"concat_reference": 42,
		"concat_ref_bits":  8,
		"concat_total":     2,
		"concat_sequence":  1,
		"concat_alphabet":  "ucs2",
		"concat_payload":   encodeUCS2Hex(part1Text),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.SyncPendingInbound(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(sink.snapshot()[baseCount:]); got != 0 {
		t.Fatalf("fragment 1 must not be delivered individually, got %d deliveries", got)
	}

	// Inject fragment 2 and also replay fragment 2 (duplicate notification).
	part2 := map[string]any{
		"message_id":       "seg-cn-2",
		"sim_id":           simdev.CardAICCID,
		"sender":           "+18005550123",
		"sender_kind":      "international",
		"content":          part2Text,
		"at":               nowStr,
		"concat_reference": 42,
		"concat_ref_bits":  8,
		"concat_total":     2,
		"concat_sequence":  2,
		"concat_alphabet":  "ucs2",
		"concat_payload":   encodeUCS2Hex(part2Text),
	}
	if err := h.InjectIncomingSMSPart(simdev.CardAICCID, part2); err != nil {
		t.Fatal(err)
	}
	// Duplicate replay of fragment 2 MUST be deduplicated cleanly.
	if err := h.InjectIncomingSMSPart(simdev.CardAICCID, part2); err != nil {
		t.Fatal(err)
	}
	// Call SyncPendingInbound twice without relying on Subscribe() events.
	if _, err := bridge.SyncPendingInbound(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.SyncPendingInbound(ctx); err != nil {
		t.Fatal(err)
	}

	delivered := sink.snapshot()[baseCount:]
	if len(delivered) != 1 {
		t.Fatalf("expected exactly 1 assembled delivery (no fragments/out/unassigned/dups), got %d: %+v", len(delivered), delivered)
	}
	d := delivered[0]
	if d.Username != "1001" || d.CardICCID != simdev.CardAICCID || d.ReaderID != "rdr-demo-01" || d.Body != part1Text+part2Text {
		t.Fatalf("unexpected assembled delivery: %+v", d)
	}

	// Transient sink error retries cleanly without duplicating already-delivered extensions.
	sink.mu.Lock()
	sink.failFor = map[string]int{"ext-demo-1001": 1}
	sink.mu.Unlock()
	if err := h.InjectIncomingSMS(simdev.CardAICCID, "+18005550123", "Retry me once", "in-retry-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.SyncPendingInbound(ctx); err == nil {
		t.Fatal("expected transient sink error on first attempt")
	}
	if _, err := bridge.SyncPendingInbound(ctx); err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	delivered = sink.snapshot()[baseCount:]
	if len(delivered) != 2 || delivered[1].Body != "Retry me once" {
		t.Fatalf("expected retry to deliver strictly once, got %+v", delivered)
	}
}

func ptrStr(s string) *string { return &s }

func TestStage3BSMSBridgeInboundScanEdgeCases(t *testing.T) {
	for _, kind := range []string{"short_control", "across_pages", "same_ms_smaller_id", "incomplete_filtered", "multi_ext_partial_retry_auth_and_unassigned"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			st, err := store.OpenV2(filepath.Join(t.TempDir(), "bridge_edge.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := simdev.NewHarness(st).SeedDemoStore(); err != nil {
				t.Fatal(err)
			}
			sink := &fakeSMSSink{}
			b := NewSMSBridge(st, nil, sink, SMSBridgeOptions{})
			syncExpect := func(wantErr bool) {
				t.Helper()
				_, err := b.SyncPendingInbound(ctx)
				if (err != nil) != wantErr {
					t.Fatalf("sync err=%v wantErr=%v", err, wantErr)
				}
			}
			syncExpect(false)
			base := len(sink.snapshot())
			at := time.Now().UTC().Add(time.Minute).Truncate(time.Millisecond)
			add := func(id, card, dir string, partial bool) {
				t.Helper()
				if _, ok, err := st.SaveMessage(store.V2Message{
					ID: id, CardICCID: card, ReaderID: "rdr-demo-01",
					Direction: dir, Peer: "test", Body: "body-" + id,
					Status: "received", PersistedAt: at, Incomplete: partial,
				}); err != nil || !ok {
					t.Fatalf("SaveMessage %s failed: ok=%v err=%v", id, ok, err)
				}
			}

			switch kind {
			case "short_control", "across_pages":
				want := 3
				if kind == "across_pages" {
					want = 101
				}
				for i := 0; i < want; i++ {
					add(fmt.Sprintf("edge-%03d", i), simdev.CardAICCID, "in", false)
				}
				sink.failFor = map[string]int{"ext-demo-1001": 1}
				syncExpect(true)
				syncExpect(false)
				syncExpect(false)
				got := sink.snapshot()[base:]
				seen := map[string]bool{}
				for _, m := range got {
					if seen[m.MessageID] || m.Username != "1001" {
						t.Fatalf("duplicate or wrong ext: %+v", m)
					}
					seen[m.MessageID] = true
				}
				if len(got) != want || !seen["edge-000"] {
					t.Fatalf("got=%d want=%d first=%v", len(got), want, seen["edge-000"])
				}
			case "same_ms_smaller_id":
				add("edge-z", simdev.CardAICCID, "in", false)
				syncExpect(false)
				add("edge-a", simdev.CardAICCID, "in", false)
				syncExpect(false)
				got := sink.snapshot()[base:]
				if len(got) != 2 || got[0].MessageID != "edge-z" || got[1].MessageID != "edge-a" {
					t.Fatalf("same-ms smaller-ID missed or reordered: %+v", got)
				}
			case "incomplete_filtered":
				add("edge-partial", simdev.CardAICCID, "in", true)
				syncExpect(false)
				if got := sink.snapshot()[base:]; len(got) != 0 {
					t.Fatalf("incomplete SMS must not be delivered: %+v", got)
				}
			case "multi_ext_partial_retry_auth_and_unassigned":
				ext2, err := st.CreateSIPExtension(store.SIPExtension{
					Username: "1009", Password: "pw", BindType: "card",
					CardICCID: simdev.CardAICCID, Enabled: true,
					SMSSendEnabled: false, SMSReceiveEnabled: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				add("edge-unassigned", "unassigned:legacy", "in", false)
				add("edge-outbound", simdev.CardAICCID, "out", false)
				add("edge-m1", simdev.CardAICCID, "in", false)
				// ext2 fails once while 1001 succeeds; retry must NOT duplicate 1001.
				sink.failFor = map[string]int{ext2.ID: 1}
				syncExpect(true)
				syncExpect(false)
				got := sink.snapshot()[base:]
				if len(got) != 2 {
					t.Fatalf("expected 1 delivery to 1001 and 1 to 1009, got %d: %+v", len(got), got)
				}
				// Next message fails for ext2, then ext2 receive permission is revoked before retry.
				add("edge-m2", simdev.CardAICCID, "in", false)
				sink.failFor = map[string]int{ext2.ID: 1}
				syncExpect(true)
				ext2.SMSReceiveEnabled = false
				if _, err := st.UpdateSIPExtension(ext2); err != nil {
					t.Fatal(err)
				}
				syncExpect(false)
				got = sink.snapshot()[base:]
				if len(got) != 3 {
					t.Fatalf("revoked ext 1009 must not receive edge-m2 on retry, got %d: %+v", len(got), got)
				}
				for _, d := range got {
					if d.MessageID == "edge-unassigned" || d.MessageID == "edge-outbound" {
						t.Fatalf("forbidden message delivered: %+v", d)
					}
					if d.MessageID == "edge-m2" && d.Username == "1009" {
						t.Fatalf("revoked extension received retried message: %+v", d)
					}
				}
			}
		})
	}
}
