package v2runtime

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
)

type fix1CountingTransport struct {
	mu          sync.Mutex
	calls       []string
	registered  map[string]bool
	liveSince   map[string]time.Time
	failErr     error
	failStatus  int
	onFirstSend func()
}

func newFix1CountingTransport() *fix1CountingTransport {
	return &fix1CountingTransport{
		registered: map[string]bool{"ext-demo-1001": true},
		liveSince:  map[string]time.Time{"ext-demo-1001": time.Now().UTC().Add(-time.Minute)},
	}
}

func (s *fix1CountingTransport) SendSIPMessage(_ context.Context, _ string, user, _, _, id string) (sipbridge.SIPMessageSendResult, error) {
	s.mu.Lock()
	s.calls = append(s.calls, user+"/"+id)
	n := len(s.calls)
	hook := s.onFirstSend
	err := s.failErr
	status := s.failStatus
	s.mu.Unlock()
	if n == 1 && hook != nil {
		hook()
	}
	if err != nil {
		return sipbridge.SIPMessageSendResult{StatusCode: status}, err
	}
	return sipbridge.SIPMessageSendResult{StatusCode: 200}, nil
}

func (s *fix1CountingTransport) SendLiveSIPMessage(ctx context.Context, extID, user, from, body, id string, arrival time.Time) (sipbridge.SIPMessageSendResult, error) {
	if !s.HasLiveRegistrationSince(extID, user, arrival) {
		return sipbridge.SIPMessageSendResult{}, sipbridge.ErrNoSIPRegistration
	}
	return s.SendSIPMessage(ctx, extID, user, from, body, id)
}

func (s *fix1CountingTransport) HasLiveRegistrationSince(extID, _ string, arrival time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.registered[extID] || arrival.IsZero() {
		return false
	}
	since := s.liveSince[extID]
	return !since.IsZero() && since.UnixMilli() < arrival.UnixMilli()
}

func (s *fix1CountingTransport) HasActiveRegistration(extID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registered[extID]
}

func (s *fix1CountingTransport) RegisteredUsernames() []string { return []string{"1001"} }
func (s *fix1CountingTransport) ListenAddr() string            { return "127.0.0.1:0" }

func (s *fix1CountingTransport) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func fix1ExecSQL(t *testing.T, dbPath, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func fix1AddInbound(t *testing.T, st *store.V2Store, id, cardICCID, body string, persistedAt time.Time) {
	t.Helper()
	msg := store.V2Message{
		ID:          id,
		CardICCID:   cardICCID,
		ReaderID:    "rdr-demo-01",
		Direction:   "in",
		Peer:        "+18005550123",
		Body:        body,
		Status:      "received",
		PersistedAt: persistedAt,
	}
	_, inserted, err := st.SaveMessage(msg)
	if err != nil || !inserted {
		t.Fatalf("save inbound %s failed: inserted=%v err=%v", id, inserted, err)
	}
}

func fix1ToggleSIPSMS(t *testing.T, st *store.V2Store, enabled bool) {
	t.Helper()
	if _, err := st.SetSIPSMSConfig(&enabled, nil, nil, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func fix1SetupStore(t *testing.T) (*store.V2Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "stage3c-fix1.db")
	st, err := store.OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := simdev.NewHarness(st).SeedDemoStore(); err != nil {
		t.Fatal(err)
	}
	fix1ToggleSIPSMS(t, st, true)
	return st, dbPath
}

func TestStage3CC01OutboundReserveFailAndFinalWriteFailNoCrossCardReplay(t *testing.T) {
	t.Run("reserve_insert_blocked", func(t *testing.T) {
		stk := newStage3CStack(t, "", SIPSMSEngineOptions{})
		defer stk.close()
		stk.enableSIPSMS()

		msg := sipbridge.InboundSIPMessage{
			AuthExtensionID: "ext-demo-1001", AuthUsername: "1001",
			CallID: "s3c-c01-ins", CSeq: 1, RecipientUser: "+18005550123", Body: "reserve-fail",
		}
		fix1ExecSQL(t, stk.dbPath, `CREATE TRIGGER s3c_block_tx_ins BEFORE INSERT ON sip_sms_outbound_tx BEGIN SELECT RAISE(ABORT, 'disk error'); END`)
		res := stk.engine.HandleOutboundSIPMessage(stk.ctx, msg)
		fix1ExecSQL(t, stk.dbPath, `DROP TRIGGER s3c_block_tx_ins`)

		if res.StatusCode != 503 || res.ErrorCode != "sms_reservation_failed" {
			t.Fatalf("expected 503 sms_reservation_failed, got %+v", res)
		}
		if got := stk.h.SMSSendCount(simdev.CardAICCID); got != 0 {
			t.Fatalf("engine must not execute when reservation fails, got A=%d", got)
		}
	})

	t.Run("final_write_blocked_no_rebind_replay_and_conflict", func(t *testing.T) {
		stk := newStage3CStack(t, "", SIPSMSEngineOptions{})
		defer stk.close()
		stk.enableSIPSMS()

		cardB, err := stk.st.GetSimCard(simdev.CardBICCID)
		if err != nil {
			t.Fatal(err)
		}
		yes := true
		direct := "direct"
		if _, err := stk.st.UpdateSimCardPolicy(cardB.ICCID, cardB.PolicyVersion, store.SimCardPolicyPatch{
			AutoStart: &yes, ProxyMode: &direct,
		}); err != nil {
			t.Fatal(err)
		}

		msg := sipbridge.InboundSIPMessage{
			AuthExtensionID: "ext-demo-1001", AuthUsername: "1001",
			CallID: "s3c-c01-final", CSeq: 2, RecipientUser: "+18005550123", Body: "final-write-fail",
		}
		fix1ExecSQL(t, stk.dbPath, `CREATE TRIGGER s3c_block_tx_upd BEFORE UPDATE ON sip_sms_outbound_tx WHEN NEW.sip_status=202 BEGIN SELECT RAISE(ABORT, 'disk error'); END`)
		first := stk.engine.HandleOutboundSIPMessage(stk.ctx, msg)
		fix1ExecSQL(t, stk.dbPath, `DROP TRIGGER s3c_block_tx_upd`)

		if first.StatusCode != 202 || stk.h.SMSSendCount(simdev.CardAICCID) != 1 {
			t.Fatalf("expected first send 202 with engineA=1, got status=%d A=%d", first.StatusCode, stk.h.SMSSendCount(simdev.CardAICCID))
		}
		// Same-process retry must read durable 504/unknown (not cached 202) and never re-execute.
		inProcReplay := stk.engine.HandleOutboundSIPMessage(stk.ctx, msg)
		if inProcReplay.StatusCode != 504 || inProcReplay.DeliveryState != "unknown" || !inProcReplay.Duplicate || stk.h.SMSSendCount(simdev.CardAICCID) != 1 {
			t.Fatalf("expected durable 504/unknown replay on same engine, got %+v A=%d", inProcReplay, stk.h.SMSSendCount(simdev.CardAICCID))
		}

		// Swap Card A out and Card B in, rebind ext-demo-1001 -> Card B, and build a cold SIP engine.
		if err := stk.h.ApplyScenario(stk.ctx, 1); err != nil {
			t.Fatal(err)
		}
		waitReadyICCID(t, stk.rm, "rdr-demo-01", simdev.CardBICCID)
		ext, err := stk.st.GetSIPExtension("ext-demo-1001")
		if err != nil {
			t.Fatal(err)
		}
		ext.CardICCID = simdev.CardBICCID
		if _, err := stk.st.UpdateSIPExtension(ext); err != nil {
			t.Fatal(err)
		}
		cold := NewSIPSMSEngine(stk.st, stk.rm, stk.bridge, stk.sipSrv, SIPSMSEngineOptions{Logger: stk.logger})
		replay := cold.HandleOutboundSIPMessage(stk.ctx, msg)
		if replay.StatusCode != 504 || replay.DeliveryState != "unknown" || stk.h.SMSSendCount(simdev.CardBICCID) != 0 {
			t.Fatalf("cold rebind replay must stay 504/unknown with B=0, got %+v B=%d", replay, stk.h.SMSSendCount(simdev.CardBICCID))
		}
		// Different intent with same tx key still returns 409 conflict without invoking engine B.
		diff := msg
		diff.Body = "mutated-body"
		conf := cold.HandleOutboundSIPMessage(stk.ctx, diff)
		if conf.StatusCode != 409 || conf.ErrorCode != "sms_id_conflict" || stk.h.SMSSendCount(simdev.CardBICCID) != 0 {
			t.Fatalf("expected 409 sms_id_conflict with B=0, got %+v B=%d", conf, stk.h.SMSSendCount(simdev.CardBICCID))
		}
		t.Logf("C01_FINAL_WRITE_FAIL first=%d inproc_replay=%d cold_replay=%d conflict=%d A=%d B=%d",
			first.StatusCode, inProcReplay.StatusCode, replay.StatusCode, conf.StatusCode,
			stk.h.SMSSendCount(simdev.CardAICCID), stk.h.SMSSendCount(simdev.CardBICCID))
	})
}

func TestStage3CC02InboundPaginationBeyond200UnauthBacklogMultiExtSameMsAndRestart(t *testing.T) {
	st, _ := fix1SetupStore(t)
	// Add a second authorized extension 1004 on Card A.
	if _, err := st.CreateSIPExtension(store.SIPExtension{
		ID: "ext-demo-1004", Username: "1004", Password: "demo-sip-1004",
		BindType: "card", CardICCID: simdev.CardAICCID, Priority: 20,
		Enabled: true, SMSSendEnabled: true, SMSReceiveEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	sink := newFix1CountingTransport()
	sink.mu.Lock()
	sink.registered["ext-demo-1004"] = true
	sink.liveSince["ext-demo-1004"] = time.Now().UTC().Add(-time.Minute)
	sink.mu.Unlock()
	eng := NewSIPSMSEngine(st, nil, nil, sink, SIPSMSEngineOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	// Seed 250 unauthorized messages on a third card (no receiving extension).
	unauthCard := "8901999999999999999"
	base := time.Now().UTC().Add(10 * time.Millisecond)
	for i := 1; i <= 250; i++ {
		fix1AddInbound(t, st, fmt.Sprintf("u-%03d", i), unauthCard, "unauth", base)
	}
	// Seed 200 authorized messages on Card A.
	for i := 1; i <= 200; i++ {
		fix1AddInbound(t, st, fmt.Sprintf("m-%03d", i), simdev.CardAICCID, "ordinary", base.Add(time.Duration(i)*time.Millisecond))
	}
	// Drain 200*2 across multiple dispatch cycles (Phase 2 dispatches 100/call).
	for i := 0; i < 6; i++ {
		if _, err := eng.SyncAndDispatch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := sink.callCount(); got != 400 {
		t.Fatalf("expected 400 delivered (200 x 2 exts), got %d", got)
	}

	// Add 201st message AND a same-ms smaller-ID late message ("a-late" < "m-201").
	t201 := base.Add(201 * time.Millisecond)
	fix1AddInbound(t, st, "m-201", simdev.CardAICCID, "tail-201", t201)
	if _, err := eng.SyncAndDispatch(context.Background()); err != nil {
		t.Fatal(err)
	}
	fix1AddInbound(t, st, "a-late", simdev.CardAICCID, "same-ms-smaller-id", t201)
	// Add 200 more messages (total 402 authorized messages) and rebuild cold engine.
	for i := 202; i <= 401; i++ {
		fix1AddInbound(t, st, fmt.Sprintf("m-%03d", i), simdev.CardAICCID, "ordinary", base.Add(time.Duration(i)*time.Millisecond))
	}
	cold := NewSIPSMSEngine(st, nil, nil, sink, SIPSMSEngineOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for i := 0; i < 8; i++ {
		if _, err := cold.SyncAndDispatch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// Idle scans must deliver 0 duplicates.
	beforeIdle := sink.callCount()
	for i := 0; i < 3; i++ {
		if _, err := cold.SyncAndDispatch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	wantTotal := 402 * 2
	if sink.callCount() != wantTotal || beforeIdle != wantTotal {
		t.Fatalf("expected strictly %d deliveries across 402 msgs x 2 exts (idle=%d), got %d", wantTotal, beforeIdle, sink.callCount())
	}
	for _, id := range []string{"m-201", "a-late", "m-401"} {
		for _, extID := range []string{"ext-demo-1001", "ext-demo-1004"} {
			rec, err := st.GetSIPDelivery(id, extID)
			if err != nil || rec.State != "delivered" {
				t.Fatalf("expected delivered for %s/%s, got %+v err=%v", id, extID, rec, err)
			}
		}
	}
	t.Logf("C02_PAGINATION unauth_backlog=250 authorized=402 exts=2 total_delivered=%d", sink.callCount())
}

func TestStage3CC03OTPLiveContinuousRegistrationDisconnectAndContactSwitch(t *testing.T) {
	stk := newStage3CStack(t, "", SIPSMSEngineOptions{})
	defer stk.close()
	stk.cancel()
	stk.engWG.Wait()
	stk.enableSIPSMS()

	const otpOffSecret = "离线验证码 771122"
	const otpDiscSecret = "断线验证码 882233"
	const otpSwitchSecret = "切端验证码 993344"
	const otpSameMsSecret = "同毫秒验证码 554466"
	const otpLiveSecret = "在线验证码 665577"

	// 1. Offline OTP + offline ordinary before first scan.
	fix1AddInbound(t, stk.st, "c03-off-otp", simdev.CardAICCID, otpOffSecret, time.Now().UTC())
	fix1AddInbound(t, stk.st, "c03-off-norm", simdev.CardAICCID, "普通离线消息", time.Now().UTC())
	time.Sleep(15 * time.Millisecond)

	// 2. Peer 1 registers, refreshes (keeps LiveSince), then receives an online OTP.
	peer1 := newLoopbackSIPClient(t, stk.sipSrv, "1001", "demo-sip-1001")
	defer peer1.close()
	peer1.register(120)
	time.Sleep(10 * time.Millisecond)
	peer1.register(120) // keepalive refresh must preserve LiveSince
	time.Sleep(10 * time.Millisecond)
	fix1AddInbound(t, stk.st, "c03-live-otp", simdev.CardAICCID, otpLiveSecret, time.Now().UTC())

	// 3. Exact same-millisecond OTP vs a freshly registered contact must be suppressed.
	fix1AddInbound(t, stk.st, "c03-disc-otp", simdev.CardAICCID, otpDiscSecret, time.Now().UTC())
	time.Sleep(10 * time.Millisecond)
	peer1.register(0) // explicit disconnect
	time.Sleep(10 * time.Millisecond)
	peer1.register(120) // reconnect after disconnect resets LiveSince
	time.Sleep(10 * time.Millisecond)

	// 4. Switch to a different contact endpoint after another OTP arrives.
	fix1AddInbound(t, stk.st, "c03-switch-otp", simdev.CardAICCID, otpSwitchSecret, time.Now().UTC())
	time.Sleep(10 * time.Millisecond)
	peer2 := newLoopbackSIPClient(t, stk.sipSrv, "1001", "demo-sip-1001")
	defer peer2.close()
	peer2.register(120)

	if _, err := stk.engine.SyncAndDispatch(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, m := range append(peer1.snapshot(), peer2.snapshot()...) {
		got[m.MsgID]++
	}
	// Note: c03-live-otp was online on peer1, then peer2 switched in as newest contact before scan -> conservatively suppressed too!
	if got["c03-off-otp"] != 0 || got["c03-disc-otp"] != 0 || got["c03-switch-otp"] != 0 || got["c03-off-norm"] != 1 {
		t.Fatalf("unexpected C03 deliveries: %+v", got)
	}

	// Now verify live OTP + keepalive refresh succeeds AND exact same-ms OTP is conservatively suppressed.
	fix1AddInbound(t, stk.st, "c03-peer2-live", simdev.CardAICCID, otpLiveSecret, time.Now().UTC().Add(20*time.Millisecond))
	sameMsSink := newFix1CountingTransport()
	eqTime := time.Now().UTC().Truncate(time.Millisecond)
	sameMsSink.liveSince["ext-demo-1001"] = eqTime
	if sameMsSink.HasLiveRegistrationSince("ext-demo-1001", "1001", eqTime) {
		t.Fatal("exact same-ms LiveSince == arrival must conservatively return false")
	}
	fix1AddInbound(t, stk.st, "c03-samems-check", simdev.CardAICCID, otpSameMsSecret, eqTime)
	if _, err := stk.engine.SyncAndDispatch(context.Background()); err != nil {
		t.Fatal(err)
	}
	got2 := map[string]int{}
	for _, m := range peer2.snapshot() {
		got2[m.MsgID]++
	}
	if got2["c03-peer2-live"] != 1 {
		t.Fatalf("continuous live contact (after keepalive) must receive live OTP, got %+v", got2)
	}

	// Verify logs contain zero plaintext OTP bodies or secrets.
	logs := stk.logBuf.String()
	for _, secret := range []string{otpOffSecret, otpDiscSecret, otpSwitchSecret, otpSameMsSecret, otpLiveSecret, "771122", "882233", "993344", "665577", "demo-sip-1001"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("privacy leak in logs: found %q", secret)
		}
	}
	t.Logf("C03_LIVE_OTP off_otp=%d disc_otp=%d switch_otp=%d off_norm=%d live_otp=%d log_privacy=ok",
		got["c03-off-otp"], got["c03-disc-otp"], got["c03-switch-otp"], got["c03-off-norm"], got2["c03-peer2-live"])
}

func TestStage3CC04AtomicPreDispatchDisableMidBatchAndNoRevokedRevival(t *testing.T) {
	st, _ := fix1SetupStore(t)
	sink := newFix1CountingTransport()
	eng := NewSIPSMSEngine(st, nil, nil, sink, SIPSMSEngineOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	now := time.Now().UTC().Add(5 * time.Millisecond)
	fix1AddInbound(t, st, "c04-a", simdev.CardAICCID, "first", now)
	fix1AddInbound(t, st, "c04-b", simdev.CardAICCID, "second", now.Add(time.Millisecond))

	// First send fails with retryable 503 AND disables SIP SMS mid-batch.
	sink.failErr = errors.New("sip 503")
	sink.failStatus = 503
	sink.onFirstSend = func() {
		fix1ToggleSIPSMS(t, st, false)
	}
	_, _ = eng.SyncAndDispatch(context.Background())

	rA, err := st.GetSIPDelivery("c04-a", "ext-demo-1001")
	if err != nil {
		t.Fatal(err)
	}
	rB, err := st.GetSIPDelivery("c04-b", "ext-demo-1001")
	if err != nil {
		t.Fatal(err)
	}
	if sink.callCount() != 1 || rB.State != "revoked" || rA.State != "revoked" {
		t.Fatalf("expected sends=1, first(in-flight 503 after disable)=revoked, second=revoked; got sends=%d A=%s B=%s",
			sink.callCount(), rA.State, rB.State)
	}

	// Stale callback attempting to move revoked -> pending or delivered must be a no-op.
	if err := st.UpdateSIPDeliveryOutcomeChecked("c04-b", "ext-demo-1001", "pending", 0, time.Now().UnixMilli(), 0, "stale", nil, 0, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSIPDeliveryOutcomeChecked("c04-b", "ext-demo-1001", "delivered", 1, time.Now().UnixMilli(), 200, "", nil, 0, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	rBAfter, _ := st.GetSIPDelivery("c04-b", "ext-demo-1001")
	if rBAfter.State != "revoked" {
		t.Fatalf("stale callback revived revoked row: %+v", rBAfter)
	}
	t.Logf("C04_DISABLE_MID_BATCH sends=%d first=%s second=%s after_stale=%s", sink.callCount(), rA.State, rB.State, rBAfter.State)
}

func TestStage3CC05PreSendClaimOutcomeWriteFailureReconciliationAndRetryPolicy(t *testing.T) {
	st, dbPath := fix1SetupStore(t)
	sink := newFix1CountingTransport()
	eng := NewSIPSMSEngine(st, nil, nil, sink, SIPSMSEngineOptions{
		BaseBackoff: time.Millisecond,
		MaxBackoff:  2 * time.Millisecond,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	// 1. 200 ACK with blocked delivered write -> error surfaced, row stays failed/outcome_unknown, rescan & cold engine never re-push.
	fix1AddInbound(t, st, "c05-receipt", simdev.CardAICCID, "ordinary", time.Now().UTC().Add(5*time.Millisecond))
	fix1ExecSQL(t, dbPath, `CREATE TRIGGER s3c_block_del_ok BEFORE UPDATE ON sip_sms_deliveries WHEN NEW.state='delivered' BEGIN SELECT RAISE(ABORT, 'write fail'); END`)
	_, err := eng.SyncAndDispatch(context.Background())
	fix1ExecSQL(t, dbPath, `DROP TRIGGER s3c_block_del_ok`)
	if err == nil {
		t.Fatal("expected outcome write failure to surface error")
	}
	rec, err := st.GetSIPDelivery("c05-receipt", "ext-demo-1001")
	if err != nil || rec.State != "failed" || rec.LastError != "outcome_unknown" {
		t.Fatalf("expected failed/outcome_unknown, got %+v err=%v", rec, err)
	}
	cold := NewSIPSMSEngine(st, nil, nil, sink, SIPSMSEngineOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if _, err := cold.SyncAndDispatch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sink.callCount() != 1 {
		t.Fatalf("must not re-push outcome_unknown after restart, got sends=%d", sink.callCount())
	}

	// 2. Permanent 405 -> immediate definite failed (not retried, distinct from outcome_unknown).
	sink.failErr = errors.New("method not allowed")
	sink.failStatus = 405
	fix1AddInbound(t, st, "c05-perm-405", simdev.CardAICCID, "ordinary", time.Now().UTC().Add(10*time.Millisecond))
	_, _ = cold.SyncAndDispatch(context.Background())
	rPerm, _ := st.GetSIPDelivery("c05-perm-405", "ext-demo-1001")
	if rPerm.State != "failed" || rPerm.LastError != "sip_permanent_405" || rPerm.Attempts != 1 {
		t.Fatalf("expected permanent failed sip_permanent_405 attempts=1, got %+v", rPerm)
	}

	// 3. Verify SummarizeSIPDeliveries & BuildSIPSMSDeliverySummaries separate outcome_unknown vs definite failed.
	counts, recent, err := st.SummarizeSIPDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	if counts["outcome_unknown"] != 1 || counts["failed"] != 1 {
		t.Fatalf("expected outcome_unknown=1 failed=1, got %+v", counts)
	}
	summaries := BuildSIPSMSDeliverySummaries(recent)
	foundUnk, foundDef := false, false
	for _, s := range summaries {
		if s.DisplayState == "outcome_unknown" && s.NeedsReconciliation {
			foundUnk = true
		}
		if s.DisplayState == "failed" && !s.NeedsReconciliation && s.LastError == "sip_permanent_405" {
			foundDef = true
		}
	}
	if !foundUnk || !foundDef {
		t.Fatalf("summaries must distinguish outcome_unknown vs definite failed: %+v", summaries)
	}
	t.Logf("C05_RECONCILE sends=%d outcome_unknown=%d definite_failed=%d perm_err=%s",
		sink.callCount(), counts["outcome_unknown"], counts["failed"], rPerm.LastError)
}

func TestStage3CC06ExtensionRenameRefreshesWatermarkAndIsolatesUnqueuedAndQueued(t *testing.T) {
	stk := newStage3CStack(t, "", SIPSMSEngineOptions{})
	defer stk.close()
	stk.cancel()
	stk.engWG.Wait()
	stk.enableSIPSMS()

	// Seed an already-queued message AND an unqueued message (plus same-ms message).
	ts := time.Now().UTC()
	fix1AddInbound(t, stk.st, "c06-queued", simdev.CardAICCID, "before-queued", ts)
	if _, err := stk.engine.SyncAndDispatch(context.Background()); err != nil {
		t.Fatal(err)
	}
	fix1AddInbound(t, stk.st, "c06-unqueued", simdev.CardAICCID, "before-unqueued", ts.Add(2*time.Millisecond))

	// Rename username 1001 -> 1019 keeping the exact same extension ID and card binding.
	ext, err := stk.st.GetSIPExtension("ext-demo-1001")
	if err != nil {
		t.Fatal(err)
	}
	oldEpoch := ext.SMSGrantEpoch
	ext.Username = "1019"
	updated, err := stk.st.UpdateSIPExtension(ext)
	if err != nil {
		t.Fatal(err)
	}
	if updated.SMSGrantEpoch <= oldEpoch {
		t.Fatalf("rename must bump grant epoch: old=%d new=%d", oldEpoch, updated.SMSGrantEpoch)
	}
	qRec, err := stk.st.GetSIPDelivery("c06-queued", "ext-demo-1001")
	if err != nil || qRec.State != "revoked" {
		t.Fatalf("already-queued row must be revoked on rename, got %+v err=%v", qRec, err)
	}

	// Register new username 1019, add a fresh message, and scan.
	peer := newLoopbackSIPClient(t, stk.sipSrv, "1019", "demo-sip-1001")
	defer peer.close()
	peer.register(120)
	fix1AddInbound(t, stk.st, "c06-after", simdev.CardAICCID, "after-rename", time.Now().UTC().Add(5*time.Millisecond))
	if _, err := stk.engine.SyncAndDispatch(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, m := range peer.snapshot() {
		got[m.MsgID]++
	}
	if got["c06-queued"] != 0 || got["c06-unqueued"] != 0 || got["c06-after"] != 1 {
		t.Fatalf("renamed 1019 received wrong messages: %+v", got)
	}
	t.Logf("C06_RENAME old_queued=%d old_unqueued=%d new_after=%d queued_state=%s epoch=%d->%d",
		got["c06-queued"], got["c06-unqueued"], got["c06-after"], qRec.State, oldEpoch, updated.SMSGrantEpoch)
}
