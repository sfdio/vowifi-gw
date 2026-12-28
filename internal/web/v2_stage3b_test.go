package web

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/v2runtime"
)

type stage3BFixture struct {
	dbPath string
	st     *store.V2Store
	h      *simdev.Harness
	rm     *gateway.ReaderManager
	obs    *v2runtime.Observer
	srv    *V2Server
	ts     *httptest.Server
	client *http.Client
	ck     *http.Cookie
	stop   func()
}

func newStage3BFixture(t *testing.T) *stage3BFixture {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "stage3b.db")
	st, err := store.OpenV2(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	h := simdev.NewHarness(st)
	if err := h.SeedDemoStore(); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	rm := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
		EngineFactory: h.EngineFactory(),
		ESIM:          h.ESIM,
		Proxies:       h.Proxies,
	})
	h.BindManager(rm, nil)
	ctx, cancel := context.WithCancel(context.Background())
	obs := v2runtime.NewObserver(h.PCSC, rm, v2runtime.ObserverOptions{})
	obsDone := make(chan error, 1)
	go func() { obsDone <- obs.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap, err := rm.Snapshot("rdr-demo-01"); err == nil && snap.State == gateway.StateReady && snap.ICCID == simdev.CardAICCID {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	srv, err := NewV2Server(V2Config{
		ListenAddr:    "127.0.0.1:0",
		AdminPassword: "pw3b",
		SimMode:       true,
		Sim:           h,
		Observer:      obs,
	}, st, rm, nil)
	if err != nil {
		cancel()
		<-obsDone
		_ = rm.Close()
		_ = st.Close()
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	client := ts.Client()
	ck := loginCookie(t, client, ts.URL, "pw3b")

	return &stage3BFixture{
		dbPath: dbPath,
		st:     st,
		h:      h,
		rm:     rm,
		obs:    obs,
		srv:    srv,
		ts:     ts,
		client: client,
		ck:     ck,
		stop: func() {
			_ = srv.Close(context.Background())
			ts.Close()
			cancel()
			<-obsDone
			_ = rm.Close()
			_ = st.Close()
		},
	}
}

func (f *stage3BFixture) doJSON(t *testing.T, method, path string, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, f.ts.URL+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(f.ck)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestStage3BSendSMSIdempotencyAndDoubleClick(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	snap, err := f.rm.Snapshot("rdr-demo-01")
	if err != nil {
		t.Fatal(err)
	}

	// Normal send -> accepted (NOT delivered without explicit receipt).
	payload := map[string]any{
		"slot_version":   snap.SlotVersion,
		"expected_iccid": simdev.CardAICCID,
		"recipient":      "+18005550100",
		"text":           "Hello Stage 3B",
		"client_msg_id":  "dup-click-1",
	}
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", payload, nil)
			codes[idx] = code
		}(i)
	}
	wg.Wait()
	if codes[0] != 200 || codes[1] != 200 {
		t.Fatalf("expected concurrent duplicate submit both 200, got %v", codes)
	}
	// Sequential replay of same client_msg_id must also deduplicate.
	code3, resp3 := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", payload, nil)
	if code3 != 200 || resp3["delivery_state"] != "accepted" || resp3["duplicate"] != true {
		t.Fatalf("unexpected sequential dedup response: code=%d body=%v", code3, resp3)
	}
	if got := f.h.SMSSendCount(simdev.CardAICCID); got != 1 {
		t.Fatalf("expected engine SMS executed strictly once, got %d", got)
	}
	msgs, err := f.st.ListMessagesFiltered(simdev.CardAICCID, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	outCount := 0
	for _, m := range msgs {
		if m.Direction == "out" && m.DedupKey == "out:"+simdev.CardAICCID+":dup-click-1" {
			outCount++
			if m.Status != "accepted" || m.ReaderID != "rdr-demo-01" {
				t.Fatalf("unexpected stored message: %+v", m)
			}
		}
	}
	if outCount != 1 {
		t.Fatalf("expected strictly 1 outbound history row, got %d", outCount)
	}

	// Explicit delivery receipt -> delivered.
	f.h.SetNextSMSOutcome("delivered")
	codeDel, respDel := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"expected_iccid": simdev.CardAICCID,
		"recipient":      "+18005550100",
		"text":           "With receipt",
		"client_msg_id":  "del-receipt-1",
	}, map[string]string{"If-Match": `"` + snap.SlotVersion + `"`})
	if codeDel != 200 || respDel["delivery_state"] != "delivered" {
		t.Fatalf("expected delivered receipt, got code=%d body=%v", codeDel, respDel)
	}
}

func TestStage3BStaleSMSSubmissionZeroSends(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	orig, err := f.rm.Snapshot("rdr-demo-01")
	if err != nil {
		t.Fatal(err)
	}

	// Missing parameters -> 400.
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"expected_iccid": simdev.CardAICCID, "recipient": "+18005550100", "text": "x",
	}, nil); code != 400 {
		t.Fatalf("expected 400 missing slot_version, got %d", code)
	}
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": orig.SlotVersion, "recipient": "+18005550100", "text": "x",
	}, nil); code != 400 {
		t.Fatalf("expected 400 missing expected_iccid, got %d", code)
	}

	// Cross-site Origin / Sec-Fetch-Site -> 403.
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": orig.SlotVersion, "expected_iccid": simdev.CardAICCID, "recipient": "+18005550100", "text": "x",
	}, map[string]string{"Origin": "https://evil.example"}); code != 403 {
		t.Fatalf("expected 403 on cross-origin POST, got %d", code)
	}
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": orig.SlotVersion, "expected_iccid": simdev.CardAICCID, "recipient": "+18005550100", "text": "x",
	}, map[string]string{"Sec-Fetch-Site": "cross-site"}); code != 403 {
		t.Fatalf("expected 403 on cross-site Sec-Fetch-Site, got %d", code)
	}

	// Same slot_version with wrong expected_iccid -> 409.
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": orig.SlotVersion, "expected_iccid": simdev.CardBICCID, "recipient": "+18005550100", "text": "x",
	}, nil); code != 409 {
		t.Fatalf("expected 409 same-version identity conflict, got %d", code)
	}

	// A -> B swap -> stale form returns 412, 0 sends.
	if err := f.h.ApplyScenario(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": orig.SlotVersion, "expected_iccid": simdev.CardAICCID, "recipient": "+18005550100", "text": "stale swap",
	}, nil); code != 412 {
		t.Fatalf("expected 412 after A->B swap, got %d", code)
	}

	// Remove -> reinsert A (new slot_version!) -> stale form still returns 412, 0 sends.
	if err := f.h.ApplyScenario(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	if err := f.h.ApplyScenario(context.Background(), 5); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": orig.SlotVersion, "expected_iccid": simdev.CardAICCID, "recipient": "+18005550100", "text": "stale reinsert",
	}, nil); code != 412 {
		t.Fatalf("expected 412 after A remove+reinsert, got %d", code)
	}

	// Reader disconnect -> 412/409, 0 sends.
	if err := f.h.ApplyScenario(context.Background(), 3); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": orig.SlotVersion, "expected_iccid": simdev.CardAICCID, "recipient": "+18005550100", "text": "stale disconnect",
	}, nil); code != 412 && code != 409 {
		t.Fatalf("expected 412/409 after disconnect, got %d", code)
	}

	if gotA, gotB := f.h.SMSSendCount(simdev.CardAICCID), f.h.SMSSendCount(simdev.CardBICCID); gotA != 0 || gotB != 0 {
		t.Fatalf("stale forms must cause zero sends: A=%d B=%d", gotA, gotB)
	}
	msgs, _ := f.st.ListMessagesFiltered("", "", 50)
	for _, m := range msgs {
		if m.Direction == "out" {
			t.Fatalf("unexpected false outbound record: %+v", m)
		}
	}
}

func TestStage3BSendSMSHistoryFailureAndUnknownOutcome(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	snap, err := f.rm.Snapshot("rdr-demo-01")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Timeout / unknown outcome -> HTTP 504, NO automatic retry.
	f.h.SetNextSMSOutcome("unknown")
	code, resp := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": snap.SlotVersion, "expected_iccid": simdev.CardAICCID,
		"recipient": "+18005550100", "text": "maybe sent", "client_msg_id": "unk-1",
	}, nil)
	if code != 504 || resp["delivery_state"] != "unknown" || resp["engine_executed"] != true {
		t.Fatalf("expected 504 unknown outcome, got code=%d body=%v", code, resp)
	}
	if f.h.SMSSendCount(simdev.CardAICCID) != 1 {
		t.Fatalf("unknown outcome must not auto-retry, got %d sends", f.h.SMSSendCount(simdev.CardAICCID))
	}

	// 2. Engine rejected -> HTTP 502 failed.
	f.h.SetNextSMSOutcome("failed")
	code, resp = f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": snap.SlotVersion, "expected_iccid": simdev.CardAICCID,
		"recipient": "+18005550100", "text": "rejected", "client_msg_id": "fail-1",
	}, nil)
	if code != 502 || resp["delivery_state"] != "failed" {
		t.Fatalf("expected 502 failed, got code=%d body=%v", code, resp)
	}

	// 3. Executed on engine, then DB history insert fails -> HTTP 500 history_save_failed, NO retry.
	f.h.SetNextSMSOutcome("accepted")
	rawDB, err := sql.Open("sqlite", f.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`CREATE TRIGGER stage3b_block_msg BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	defer rawDB.Exec(`DROP TRIGGER IF EXISTS stage3b_block_msg`)

	beforeSends := f.h.SMSSendCount(simdev.CardAICCID)
	code, resp = f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": snap.SlotVersion, "expected_iccid": simdev.CardAICCID,
		"recipient": "+18005550100", "text": "save fails", "client_msg_id": "hist-fail-1",
	}, nil)
	if code != 500 || resp["delivery_state"] != "history_save_failed" || resp["engine_executed"] != true || resp["history_persisted"] != false {
		t.Fatalf("expected 500 history_save_failed, got code=%d body=%v", code, resp)
	}
	// Rapid duplicate submit with same client_msg_id MUST NOT re-execute the engine!
	_, _ = f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
		"slot_version": snap.SlotVersion, "expected_iccid": simdev.CardAICCID,
		"recipient": "+18005550100", "text": "save fails", "client_msg_id": "hist-fail-1",
	}, nil)
	if got := f.h.SMSSendCount(simdev.CardAICCID) - beforeSends; got != 1 {
		t.Fatalf("history_save_failed must never auto-retry or replay, got %d sends", got)
	}
}

func TestStage3BCallSessionStopPersistenceAndCardPolicyConflict(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	snap, err := f.rm.Snapshot("rdr-demo-01")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Dial Call 1 -> hangup -> Dial Call 2 -> late hangup/DTMF on Call 1 MUST NOT affect Call 2.
	code1, dial1 := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/dial", map[string]any{
		"slot_version": snap.SlotVersion, "expected_iccid": simdev.CardAICCID, "destination": "+18005550101",
	}, nil)
	if code1 != 200 || dial1["session_id"] == "" {
		t.Fatalf("dial 1 failed: code=%d body=%v", code1, dial1)
	}
	sid1 := dial1["session_id"].(string)
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/calls/"+sid1+"/hangup", nil, nil); code != 200 {
		t.Fatalf("hangup call 1 failed: %d", code)
	}
	code2, dial2 := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/dial", map[string]any{
		"slot_version": snap.SlotVersion, "expected_iccid": simdev.CardAICCID, "destination": "+18005550102",
	}, nil)
	if code2 != 200 || dial2["session_id"] == "" {
		t.Fatalf("dial 2 failed: code=%d body=%v", code2, dial2)
	}
	sid2 := dial2["session_id"].(string)
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/calls/"+sid1+"/hangup", nil, nil); code != 409 {
		t.Fatalf("expected late hangup on sid1 -> 409, got %d", code)
	}
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/calls/"+sid1+"/dtmf", map[string]any{"digit": "9"}, nil); code != 409 {
		t.Fatalf("expected late dtmf on sid1 -> 409, got %d", code)
	}
	s2, _ := f.rm.Snapshot("rdr-demo-01")
	if s2.ActiveSessionID != sid2 || s2.Call.State != "active" {
		t.Fatalf("late hangup affected call 2: %+v", s2)
	}
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/calls/"+sid2+"/dtmf", map[string]any{"digit": "5"}, nil); code != 200 {
		t.Fatalf("expected dtmf on sid2 -> 200, got %d", code)
	}
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/calls/"+sid2+"/hangup", nil, nil); code != 200 {
		t.Fatalf("expected hangup on sid2 -> 200, got %d", code)
	}

	// 2. Card policy CAS conflict returns 409 with current_policy_version.
	cardA, err := f.st.GetSimCard(simdev.CardAICCID)
	if err != nil {
		t.Fatal(err)
	}
	oldVer := cardA.PolicyVersion
	if code, _ := f.doJSON(t, http.MethodPatch, "/api/v2/cards/"+simdev.CardAICCID, map[string]any{
		"expected_policy_version": oldVer, "name": "RedPocket Renamed",
	}, nil); code != 200 {
		t.Fatalf("first policy patch failed: %d", code)
	}
	codeConf, bodyConf := f.doJSON(t, http.MethodPatch, "/api/v2/cards/"+simdev.CardAICCID, map[string]any{
		"expected_policy_version": oldVer, "name": "Stale Overwrite",
	}, nil)
	if codeConf != 409 || int64(bodyConf["current_policy_version"].(float64)) != oldVer+1 {
		t.Fatalf("expected 409 policy_version_conflict with current=%d, got code=%d body=%v", oldVer+1, codeConf, bodyConf)
	}

	// 3. ManualStop when DB persist fails returns stopped=true, persisted=false.
	rawDB, err := sql.Open("sqlite", f.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`CREATE TRIGGER stage3b_block_card BEFORE UPDATE ON sim_cards BEGIN SELECT RAISE(ABORT, 'readonly card'); END`); err != nil {
		t.Fatal(err)
	}
	snapNow, _ := f.rm.Snapshot("rdr-demo-01")
	codeStop, bodyStop := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/stop", map[string]any{
		"slot_version": snapNow.SlotVersion, "expected_iccid": simdev.CardAICCID,
	}, nil)
	_, _ = rawDB.Exec(`DROP TRIGGER stage3b_block_card`)
	if codeStop != 500 || bodyStop["stopped"] != true || bodyStop["persisted"] != false {
		t.Fatalf("expected stop with persist failure -> 500 stopped=true persisted=false, got code=%d body=%v", codeStop, bodyStop)
	}

	// 4. Active card delete -> 409; offline Card B delete -> 200 preserving history and disabling 1002.
	if err := f.h.ApplyScenario(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.doJSON(t, http.MethodDelete, "/api/v2/cards/"+simdev.CardAICCID, nil, nil); code != 409 {
		t.Fatalf("active card delete must return 409, got %d", code)
	}
	if code, body := f.doJSON(t, http.MethodDelete, "/api/v2/cards/"+simdev.CardBICCID, nil, nil); code != 200 || body["history_preserved"] != true {
		t.Fatalf("offline card B delete failed: code=%d body=%v", code, body)
	}
	if ext1002, err := f.st.GetSIPExtensionByUsername("1002"); err != nil || ext1002.Enabled {
		t.Fatalf("expected 1002 disabled after offline Card B delete: ext=%+v err=%v", ext1002, err)
	}
	if msgsB, err := f.st.ListMessagesFiltered(simdev.CardBICCID, "", 20); err != nil || len(msgsB) == 0 {
		t.Fatalf("expected Card B message history preserved after delete, got len=%d err=%v", len(msgsB), err)
	}

	// 5. SIP extension API rejects reader-bound SMS permissions.
	if code, _ := f.doJSON(t, http.MethodPost, "/api/v2/sip/extensions", map[string]any{
		"username": "2099", "password": "pw", "bind_type": "reader",
		"reader_id": "rdr-demo-02", "sms_send_enabled": true,
	}, nil); code != 400 {
		t.Fatalf("expected 400 for reader-bound SMS permission, got %d", code)
	}
}

func TestStage3BDeleteOfflineCardRejectsReinsertedCard(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()
	ctx := context.Background()

	// Pull Card A out and confirm slot is empty before DELETE starts.
	if err := f.h.ApplyScenario(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if s, err := f.rm.Snapshot("rdr-demo-01"); err != nil || s.State != gateway.StateEmpty {
		t.Fatalf("need empty reader before delete test: snap=%+v err=%v", s, err)
	}
	beforeMsgs, err := f.st.ListMessagesFiltered(simdev.CardAICCID, "", 20)
	if err != nil || len(beforeMsgs) == 0 {
		t.Fatalf("expected seeded Card A history, len=%d err=%v", len(beforeMsgs), err)
	}

	// Deterministic synchronization point right after the advisory HTTP snapshot
	// check and before ReaderManager.DeleteOfflineCard(iccid).
	hookRan := false
	f.srv.beforeDeleteOfflineCardHook = func(hctx context.Context, iccid string) {
		if iccid != simdev.CardAICCID {
			return
		}
		hookRan = true
		if err := f.h.ApplyScenario(hctx, 5); err != nil {
			t.Errorf("reinsert scenario 5 failed: %v", err)
		}
		s, err := f.rm.Snapshot("rdr-demo-01")
		if err != nil || s.State != gateway.StateReady || s.ICCID != simdev.CardAICCID {
			t.Errorf("reinsert was not ready before authoritative delete check: snap=%+v err=%v", s, err)
		}
	}

	code, body := f.doJSON(t, http.MethodDelete, "/api/v2/cards/"+simdev.CardAICCID, nil, nil)
	f.srv.beforeDeleteOfflineCardHook = nil
	if !hookRan {
		t.Fatal("beforeDeleteOfflineCardHook did not execute")
	}
	errObj, _ := body["error"].(map[string]any)
	if code != http.StatusConflict || errObj["code"] != "card_active" {
		t.Fatalf("reinserted Card A delete must return 409 card_active, got code=%d body=%v", code, body)
	}
	if _, err := f.st.GetSimCard(simdev.CardAICCID); err != nil {
		t.Fatalf("reinserted Card A record must remain intact: %v", err)
	}
	if msgs, err := f.st.ListMessagesFiltered(simdev.CardAICCID, "", 20); err != nil || len(msgs) != len(beforeMsgs) {
		t.Fatalf("Card A history must remain intact: got=%d want=%d err=%v", len(msgs), len(beforeMsgs), err)
	}
	if ext, err := f.st.GetSIPExtensionByUsername("1001"); err != nil || !ext.Enabled {
		t.Fatalf("Card A extension 1001 must remain enabled: ext=%+v err=%v", ext, err)
	}

	// Control: offline Card B can still be deleted, preserving history and disabling 1002.
	codeB, bodyB := f.doJSON(t, http.MethodDelete, "/api/v2/cards/"+simdev.CardBICCID, nil, nil)
	if codeB != http.StatusOK || bodyB["history_preserved"] != true {
		t.Fatalf("offline Card B control delete failed: code=%d body=%v", codeB, bodyB)
	}
	if _, err := f.st.GetSimCard(simdev.CardBICCID); err != store.ErrNotFound {
		t.Fatalf("expected Card B removed, got %v", err)
	}
	if extB, err := f.st.GetSIPExtensionByUsername("1002"); err != nil || extB.Enabled {
		t.Fatalf("expected ext 1002 disabled, got ext=%+v err=%v", extB, err)
	}
	if msgsB, err := f.st.ListMessagesFiltered(simdev.CardBICCID, "", 20); err != nil || len(msgsB) == 0 {
		t.Fatalf("expected Card B history preserved, got len=%d err=%v", len(msgsB), err)
	}
}

func TestStage3BSendSMSClientMsgIDConflict(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	snap, err := f.rm.Snapshot("rdr-demo-01")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		cid      string
		to       string
		text     string
		wantCode int
		wantDup  bool
	}{
		{"original", "fix1-a", "+18005550101", "ORIGINAL-SECRET-X", 200, false},
		{"identical_replay", "fix1-a", "+18005550101", "ORIGINAL-SECRET-X", 200, true},
		{"different_recipient", "fix1-a", "+18005550102", "ORIGINAL-SECRET-X", 409, false},
		{"different_body", "fix1-a", "+18005550101", "DIFFERENT-Y", 409, false},
		{"persisted_only_different_body", "fix1-db", "+18005550101", "DIFFERENT-Y", 409, false},
	} {
		if tc.cid == "fix1-db" {
			if _, _, err := f.st.SaveMessage(store.V2Message{
				CardICCID: snap.ICCID, ReaderID: snap.ReaderID, Direction: "out",
				Peer: tc.to, Body: "STORED-SECRET-X", Status: "accepted",
				DedupKey: "out:" + snap.ICCID + ":" + tc.cid,
			}); err != nil {
				t.Fatal(err)
			}
		}
		code, out := f.doJSON(t, http.MethodPost, "/api/v2/readers/rdr-demo-01/sms", map[string]any{
			"slot_version":   snap.SlotVersion,
			"expected_iccid": snap.ICCID,
			"recipient":      tc.to,
			"text":           tc.text,
			"client_msg_id":  tc.cid,
		}, nil)
		if code != tc.wantCode {
			t.Fatalf("%s: got status %d want %d body=%v", tc.name, code, tc.wantCode, out)
		}
		if tc.wantCode == 200 && out["duplicate"] != tc.wantDup {
			t.Fatalf("%s: got duplicate=%v want %v", tc.name, out["duplicate"], tc.wantDup)
		}
		if tc.wantCode == 409 {
			errObj, _ := out["error"].(map[string]any)
			if errObj["code"] != "sms_id_conflict" {
				t.Fatalf("%s: expected error.code=sms_id_conflict, got %v", tc.name, out)
			}
			if _, hasMsg := out["message"]; hasMsg {
				t.Fatalf("%s: 409 conflict must not return prior message: %v", tc.name, out)
			}
			raw, _ := json.Marshal(out)
			if bytes.Contains(raw, []byte("SECRET-X")) {
				t.Fatalf("%s: 409 conflict leaked prior message text: %s", tc.name, raw)
			}
		}
	}
	if n := f.h.SMSSendCount(snap.ICCID); n != 1 {
		t.Fatalf("expected strictly 1 engine execution, got %d", n)
	}
}

func TestStage3BMarkMessagesReadScopeRestriction(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	db, err := sql.Open("sqlite", f.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, card := range []string{simdev.CardBICCID, "unassigned:fixture"} {
		if _, _, err := f.st.SaveMessage(store.V2Message{
			CardICCID: card, Direction: "in", Peer: "scope-test", Body: "scope-body", Status: "received",
		}); err != nil {
			t.Fatal(err)
		}
	}
	doRaw := func(raw string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, f.ts.URL+"/api/v2/messages/read", bytes.NewBufferString(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(f.ck)
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	unread := func() int {
		n, err := f.st.CountUnreadMessages()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	for _, tc := range []struct {
		name      string
		raw       string
		wantCode  int
		wantCount int
	}{
		{"empty_raw", "", 400, 3},
		{"empty_object", "{}", 400, 3},
		{"invalid_json", `"no object"`, 400, 3},
		{"malformed_json", "{bad", 400, 3},
		{"trailing_token", `{"scope":"assigned"} {}`, 400, 3},
		{"unknown_field", `{"scope":"assigned","extra":1}`, 400, 3},
		{"scope_unassigned", `{"scope":"unassigned"}`, 400, 3},
		{"scope_all", `{"scope":"all"}`, 400, 3},
		{"iccid_unassigned", `{"iccid":"unassigned:fixture"}`, 400, 3},
		{"iccid_unassigned_upper", `{"iccid":"UNASSIGNED:fixture"}`, 400, 3},
		{"iccid_blank", `{"iccid":"   "}`, 400, 3},
		{"contradictory", `{"iccid":"` + simdev.CardAICCID + `","scope":"assigned"}`, 400, 3},
		{"single_card_a", `{"iccid":"` + simdev.CardAICCID + `"}`, 200, 2},
		{"assigned_all", `{"scope":"assigned"}`, 200, 1},
	} {
		if _, err := db.Exec(`UPDATE messages SET read=0 WHERE id='msg-demo-a1' OR peer='scope-test'`); err != nil {
			t.Fatal(err)
		}
		if got := unread(); got != 3 {
			t.Fatalf("%s: fixture did not reset to 3 unread, got %d", tc.name, got)
		}
		code, out := doRaw(tc.raw)
		if got := unread(); code != tc.wantCode || got != tc.wantCount {
			t.Fatalf("%s: got status=%d unread=%d body=%v (want status=%d unread=%d)", tc.name, code, got, out, tc.wantCode, tc.wantCount)
		}
		if tc.wantCode == 400 {
			errObj, _ := out["error"].(map[string]any)
			if errObj["code"] != "invalid_scope" {
				t.Fatalf("%s: expected invalid_scope error code, got %v", tc.name, out)
			}
		}
	}
}
