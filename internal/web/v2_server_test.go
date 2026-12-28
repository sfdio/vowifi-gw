package web

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mobilecore "github.com/sfdio/vowifi-gw/core"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/simdev"
	"github.com/sfdio/vowifi-gw/internal/store"
	"github.com/sfdio/vowifi-gw/internal/v2runtime"
)

func loginCookie(t *testing.T, client *http.Client, baseURL, password string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"password": password})
	resp, err := client.Post(baseURL+"/api/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "vgw_session" {
			return c
		}
	}
	t.Fatal("missing vgw_session cookie")
	return nil
}

func authedGET(t *testing.T, client *http.Client, url string, ck *http.Cookie) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if ck != nil {
		req.AddCookie(ck)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func TestStage3AAuthMinimalHealthAndLegacyRoutes(t *testing.T) {
	st, err := store.OpenV2(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := simdev.NewHarness(st)
	_ = h.SeedDemoStore()
	rm := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
		EngineFactory: h.EngineFactory(),
		ESIM:          h.ESIM,
		Proxies:       h.Proxies,
	})
	defer rm.Close()
	srv, err := NewV2Server(V2Config{
		ListenAddr:    "127.0.0.1:0",
		Version:       "test-3a",
		AdminPassword: "secret",
		SimMode:       true,
		Sim:           h,
	}, st, rm, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	defer srv.Close(context.Background())
	client := ts.Client()

	// Public /api/health strictly returns ok, arch, version.
	code, raw := authedGET(t, client, ts.URL+"/api/health", nil)
	if code != 200 {
		t.Fatalf("health status=%d", code)
	}
	var pub map[string]any
	if err := json.Unmarshal(raw, &pub); err != nil {
		t.Fatal(err)
	}
	if len(pub) != 3 || pub["ok"] != true || pub["arch"] != "v2" || pub["version"] != "test-3a" {
		t.Fatalf("public health leaked extra fields: %v", pub)
	}

	// All protected /api/v2/* routes reject unauthenticated access with 401.
	for _, p := range []string{"/api/v2/health", "/api/v2/readers", "/api/v2/cards", "/api/v2/euiccs", "/api/v2/events", "/api/v2/sim/scenarios"} {
		code, _ = authedGET(t, client, ts.URL+p, nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s, got %d", p, code)
		}
	}

	ck := loginCookie(t, client, ts.URL, "secret")
	// V1 legacy routes must NOT be mounted (404).
	for _, legacy := range []string{"/api/lines", "/api/esim/overview", "/api/readers", "/api/readers/probe"} {
		code, _ = authedGET(t, client, ts.URL+legacy, ck)
		if code != http.StatusNotFound {
			t.Fatalf("expected 404 on legacy route %s, got %d", legacy, code)
		}
	}
	// Static index must include CSP.
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("missing Content-Security-Policy on static UI")
	}
}

func TestStage3AValidateV2AuthConfig(t *testing.T) {
	if err := ValidateV2AuthConfig("127.0.0.1:8090", "", false); err == nil {
		t.Fatal("expected error without allowInsecureLocal")
	}
	for _, bad := range []string{":8090", "0.0.0.0:8090", "[::]:8090", "192.168.1.10:8090"} {
		if err := ValidateV2AuthConfig(bad, "", true); err == nil {
			t.Fatalf("expected error on non-loopback %q", bad)
		}
	}
	for _, okAddr := range []string{"127.0.0.1:8090", "[::1]:8090", "localhost:8090"} {
		if err := ValidateV2AuthConfig(okAddr, "", true); err != nil {
			t.Fatalf("expected loopback %q allowed, got %v", okAddr, err)
		}
	}
}

// Pause only the watcher's next observation, never the hardware counters
// or the manager's synchronous read methods. The initial mock change can
// otherwise be consumed during the HTTP measurement.
type measurementWatch struct {
	*simdev.Backend
	settled chan struct{}
	resume  chan struct{}
}

func (b *measurementWatch) WatchOnce(ctx context.Context, prev []pcsc.RawReader) ([]pcsc.RawReader, error) {
	if prev != nil && b.settled != nil {
		close(b.settled)
		b.settled = nil
		select {
		case <-b.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return b.Backend.WatchOnce(ctx, prev)
}

func TestStage3AZeroHardwareReadsAndRedaction(t *testing.T) {
	st, err := store.OpenV2(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := simdev.NewHarness(st)
	if err := h.SeedDemoStore(); err != nil {
		t.Fatal(err)
	}
	// Attach a secret PIN on Card A and verify it never leaks.
	cardA, _ := st.GetSimCard(simdev.CardAICCID)
	pin := "9876"
	if _, err := st.UpdateSimCardPolicy(cardA.ICCID, cardA.PolicyVersion, store.SimCardPolicyPatch{PIN: &pin}); err != nil {
		t.Fatal(err)
	}

	rm := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
		EngineFactory: h.EngineFactory(),
		ESIM:          h.ESIM,
		Proxies:       h.Proxies,
	})
	defer rm.Close()
	h.BindManager(rm, nil)
	settled, resume := make(chan struct{}), make(chan struct{})
	watch := &measurementWatch{Backend: h.Backend, settled: settled, resume: resume}
	obs := v2runtime.NewObserver(pcsc.NewWithBackend(watch), rm, v2runtime.ObserverOptions{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	obsDone := make(chan error, 1)
	go func() { obsDone <- obs.Run(ctx) }()

	select {
	case <-settled:
	case <-time.After(3 * time.Second):
		t.Fatal("initial observation did not finish")
	}
	var ready, chip bool
	for _, s := range rm.Snapshots() {
		if s.State == gateway.StateReady && s.ICCID == simdev.CardAICCID {
			ready = true
		}
		if s.State == gateway.StateEUICCNoProfile && s.EID == simdev.ChipEID {
			chip = true
		}
	}
	if !ready || !chip {
		t.Fatal("initial simulation not ready")
	}

	srv, err := NewV2Server(V2Config{
		ListenAddr:    "127.0.0.1:0",
		AdminPassword: "pw",
		SimMode:       true,
		Sim:           h,
		Observer:      obs,
	}, st, rm, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()
	ck := loginCookie(t, client, ts.URL, "pw")

	// Measure only the repeated GETs with the watcher paused.
	before := h.Counters()
	for i := 0; i < 5; i++ {
		for _, p := range []string{"/api/v2/health", "/api/v2/readers", "/api/v2/cards", "/api/v2/euiccs"} {
			code, raw := authedGET(t, client, ts.URL+p, ck)
			if code != 200 {
				t.Fatalf("GET %s failed: %d", p, code)
			}
			if strings.Contains(string(raw), `"9876"`) || strings.Contains(string(raw), `"pin":`) {
				t.Fatalf("secret PIN leaked on %s: %s", p, string(raw))
			}
		}
	}
	after := h.Counters()
	if before != after {
		t.Fatalf("GET reads must cause zero hardware activity: before=%+v after=%+v", before, after)
	}

	close(resume)

	// Verify Card A moving to Reader 02 keeps strictly 1 card record and turns eUICC cached.
	body, _ := json.Marshal(map[string]int{"id": 4})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v2/sim/scenario", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(ck)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("scenario 4 failed: %d", resp.StatusCode)
	}

	_, cardsRaw := authedGET(t, client, ts.URL+"/api/v2/cards", ck)
	var cardsRes struct {
		Items []V2CardDTO `json:"items"`
	}
	_ = json.Unmarshal(cardsRaw, &cardsRes)
	countA := 0
	for _, c := range cardsRes.Items {
		if c.ICCID == simdev.CardAICCID {
			countA++
			if !c.HasPIN {
				t.Fatal("expected has_pin=true")
			}
			if c.ActiveReaderID != "rdr-demo-02" {
				t.Fatalf("expected Card A active on rdr-demo-02, got %q", c.ActiveReaderID)
			}
		}
	}
	if countA != 1 {
		t.Fatalf("expected exactly 1 Card A entry, got %d", countA)
	}
	_, euRaw := authedGET(t, client, ts.URL+"/api/v2/euiccs", ck)
	var euRes struct {
		Items []V2EUICCDTO `json:"items"`
	}
	_ = json.Unmarshal(euRaw, &euRes)
	if len(euRes.Items) != 1 || euRes.Items[0].Online || euRes.Items[0].EIDStatus != "cached" {
		t.Fatalf("expected eUICC cached offline after move_a_to_02, got %+v", euRes.Items)
	}

	// Verify SSE receives refresh hint WITHOUT payload and cancels cleanly on Close.
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v2/events", nil)
	sseReq.AddCookie(ck)
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	hintCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				hintCh <- line
				return
			}
		}
	}()
	srv.BroadcastRefresh("snapshot", "rdr-demo-02", "nonce:1")
	select {
	case line := <-hintCh:
		if strings.Contains(line, "payload") || strings.Contains(line, "9876") {
			t.Fatalf("SSE hint leaked payload/secret: %s", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive SSE refresh hint")
	}

	closeDone := make(chan struct{})
	go func() {
		_ = srv.Close(context.Background())
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("srv.Close hung with open SSE stream")
	}
	cancel()
	<-obsDone
}

func TestStage3AIdentityProvenanceDTO(t *testing.T) {
	now := time.Now().UTC()
	cachedEID := "89049032005008882600012345677814"
	snaps := []gateway.ReaderSnapshot{
		// Ordinary card probe carrying DB-cached EID -> MUST NOT report eid_status=verified or current_eid!
		{
			ReaderID: "r1", DisplayName: "读卡器 01", USBPath: "1-9", CardPresent: true,
			State: gateway.StateReady, ICCID: "8901410427960534102", EID: cachedEID,
			Registered: true, MessagingReady: true, CallReady: true, UpdatedAt: now,
		},
		// Natural insert -> disconnect where DB reader.LastICCID is empty -> last_known MUST be nil!
		{
			ReaderID: "r2", DisplayName: "读卡器 02", USBPath: "1-10", CardPresent: false,
			State: gateway.StateDisconnected, UpdatedAt: now,
		},
		// Duplicate ICCID conflict -> MUST NOT become active card owner or verified!
		{
			ReaderID: "r3", DisplayName: "读卡器 03", USBPath: "1-11", CardPresent: true,
			State: gateway.StateDuplicateICCIDConflict, ICCID: "8901410427960534102", UpdatedAt: now,
		},
	}
	dbReaders := []store.Reader{
		{ID: "r1", ReaderKey: "usb:1-9#0", DisplayName: "读卡器 01", LastICCID: "8901410427960534102"},
		{ID: "r2", ReaderKey: "usb:1-10#0", DisplayName: "读卡器 02", LastICCID: ""}, // intentionally empty
		{ID: "r3", ReaderKey: "usb:1-11#0", DisplayName: "读卡器 03"},
	}
	dbCards := []store.SimCard{
		{ICCID: "8901410427960534102", Name: "Card A", EID: cachedEID, LastReaderID: "r2", AutoStart: true},
	}
	readers, _ := buildReaderDTOs(snaps, dbReaders, dbCards, nil, nil)
	byID := map[string]V2ReaderDTO{}
	for _, r := range readers {
		byID[r.ReaderID] = r
	}

	r1 := byID["r1"]
	if r1.ICCIDStatus != "verified" || r1.EIDStatus != "cached" || r1.CurrentEID != "" || r1.CachedEID != cachedEID || r1.Capabilities.ESIM {
		t.Fatalf("ordinary card with cached EID misclassified: %+v", r1)
	}
	r2 := byID["r2"]
	if r2.Online || r2.LastKnown != nil || r2.ICCIDStatus != "unknown" || r2.CurrentCard != nil {
		t.Fatalf("offline reader with empty LastICCID must not reverse-infer from card.LastReaderID: %+v", r2)
	}
	r3 := byID["r3"]
	if r3.ICCIDStatus != "unknown" || r3.CurrentCard != nil || r3.Capabilities.SMS || r3.Capabilities.Call || r3.ConflictICCID != "4102" {
		t.Fatalf("duplicate conflict reader exposed active card: %+v", r3)
	}

	cards, _ := buildCardDTOs(dbCards, readers)
	if len(cards) != 1 || cards[0].ActiveReaderID != "r1" || cards[0].EIDStatus != "cached" {
		t.Fatalf("unexpected card ownership: %+v", cards)
	}
	// Verify unused imports stay clean in case tests expand.
	var _ mobilecore.Host
	var _ pcsc.RawReader
}

func TestStage3AHTTPProvenanceCachedEIDAndNaturalOffline(t *testing.T) {
	ctx := context.Background()

	// Part 1: Card A with DB-cached EID + euiccs row synced through real ReaderManager (ESIM: nil).
	t.Run("cached_eid_never_marked_verified", func(t *testing.T) {
		st, err := store.OpenV2(filepath.Join(t.TempDir(), "v2.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		now := time.Now().UTC()
		if _, err := st.UpsertSimCard(store.SimCard{
			ICCID:     simdev.CardAICCID,
			Name:      "Card A",
			EID:       simdev.ChipEID,
			MCC:       "310",
			MNC:       "280",
			ProxyMode: "auto",
			AutoStart: false,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.UpsertEUICC(store.EUICC{
			EID:          simdev.ChipEID,
			DefaultSMDP:  "rsp.example.com",
			LastSyncedAt: &now,
		}); err != nil {
			t.Fatal(err)
		}

		h := simdev.NewHarness(st)
		rawAll, err := h.Backend.ListReaders(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var rawA []pcsc.RawReader
		for _, r := range rawAll {
			if r.USBPath == simdev.Reader1USB {
				rawA = append(rawA, r)
			}
		}
		if len(rawA) != 1 {
			t.Fatalf("expected 1 simulated reader for Card A, got %d", len(rawA))
		}

		rm := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
			EngineFactory: h.EngineFactory(),
			ESIM:          nil,
			Proxies:       h.Proxies,
		})
		defer rm.Close()
		if err := rm.SyncSnapshot(ctx, rawA); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			snaps := rm.Snapshots()
			if len(snaps) == 1 && snaps[0].ICCID == simdev.CardAICCID && snaps[0].State == gateway.StateStandby {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}

		srv, err := NewV2Server(V2Config{
			ListenAddr:    "127.0.0.1:0",
			AdminPassword: "pw",
		}, st, rm, nil)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		defer srv.Close(ctx)
		client := ts.Client()
		ck := loginCookie(t, client, ts.URL, "pw")

		code, rawReaders := authedGET(t, client, ts.URL+"/api/v2/readers", ck)
		if code != 200 {
			t.Fatalf("GET /api/v2/readers status=%d", code)
		}
		var rRes struct {
			Items []V2ReaderDTO `json:"items"`
		}
		if err := json.Unmarshal(rawReaders, &rRes); err != nil {
			t.Fatal(err)
		}
		if len(rRes.Items) != 1 {
			t.Fatalf("expected 1 reader, got %d", len(rRes.Items))
		}
		r := rRes.Items[0]
		if r.ICCIDStatus != "verified" || r.EIDStatus != "cached" || r.CurrentEID != "" || r.CachedEID != simdev.ChipEID || r.Capabilities.ESIM {
			t.Fatalf("unexpected reader provenance with cached EID and ESIM=nil: %+v", r)
		}

		code, rawEU := authedGET(t, client, ts.URL+"/api/v2/euiccs", ck)
		if code != 200 {
			t.Fatalf("GET /api/v2/euiccs status=%d", code)
		}
		var eRes struct {
			Items []V2EUICCDTO `json:"items"`
		}
		if err := json.Unmarshal(rawEU, &eRes); err != nil {
			t.Fatal(err)
		}
		if len(eRes.Items) != 1 || eRes.Items[0].Online || eRes.Items[0].EIDStatus != "cached" || eRes.Items[0].ActiveReaderID != "" {
			t.Fatalf("cached eUICC must stay offline without live chip probe: %+v", eRes.Items)
		}
	})

	// Part 2: Natural insert -> disconnect on a fresh DB where readers.last_iccid is empty
	// while sim_cards.last_reader_id is populated.
	t.Run("natural_offline_no_reverse_inference", func(t *testing.T) {
		st, err := store.OpenV2(filepath.Join(t.TempDir(), "v2.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		h := simdev.NewHarness(st)
		rawAll, err := h.Backend.ListReaders(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var rawA []pcsc.RawReader
		for _, r := range rawAll {
			if r.USBPath == simdev.Reader1USB {
				rawA = append(rawA, r)
			}
		}
		rm := gateway.NewReaderManager(st, h.PCSC, gateway.ReaderManagerOptions{
			EngineFactory: h.EngineFactory(),
			ESIM:          nil,
			Proxies:       h.Proxies,
		})
		defer rm.Close()
		if err := rm.SyncSnapshot(ctx, rawA); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			snaps := rm.Snapshots()
			if len(snaps) == 1 && snaps[0].ICCID == simdev.CardAICCID && snaps[0].State == gateway.StateStandby {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if err := rm.SyncSnapshot(ctx, nil); err != nil {
			t.Fatal(err)
		}
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			snaps := rm.Snapshots()
			if len(snaps) == 1 && snaps[0].State == gateway.StateDisconnected {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}

		dbReaders, err := st.ListReaders()
		if err != nil {
			t.Fatal(err)
		}
		if len(dbReaders) != 1 || dbReaders[0].LastICCID != "" {
			t.Fatalf("expected readers.last_iccid empty on natural insert->disconnect, got %+v", dbReaders)
		}
		dbCard, err := st.GetSimCard(simdev.CardAICCID)
		if err != nil {
			t.Fatal(err)
		}
		if dbCard.LastReaderID == "" {
			t.Fatalf("expected sim_cards.last_reader_id populated, got %+v", dbCard)
		}

		srv, err := NewV2Server(V2Config{
			ListenAddr:    "127.0.0.1:0",
			AdminPassword: "pw",
		}, st, rm, nil)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		defer srv.Close(ctx)
		client := ts.Client()
		ck := loginCookie(t, client, ts.URL, "pw")

		code, rawReaders := authedGET(t, client, ts.URL+"/api/v2/readers", ck)
		if code != 200 {
			t.Fatalf("GET /api/v2/readers status=%d", code)
		}
		var rRes struct {
			Items []V2ReaderDTO `json:"items"`
		}
		if err := json.Unmarshal(rawReaders, &rRes); err != nil {
			t.Fatal(err)
		}
		if len(rRes.Items) != 1 {
			t.Fatalf("expected 1 offline reader, got %d", len(rRes.Items))
		}
		r := rRes.Items[0]
		if r.Online || r.ICCIDStatus != "unknown" || r.CurrentCard != nil || r.LastKnown != nil {
			t.Fatalf("natural offline reader must not expose current_card or reverse-inferred last_known: %+v", r)
		}
	})
}

func TestStage3AHealthUnassignedHistoryTotalsAndErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	st, err := store.OpenV2(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv, err := NewV2Server(V2Config{ListenAddr: "127.0.0.1:0", AdminPassword: "test-only"}, st, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{500, 501} {
		if _, err := db.Exec(`DELETE FROM calls; DELETE FROM messages;`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?)
INSERT INTO messages(id,card_iccid,direction,peer,body,status,created_at)
SELECT 'm'||i,CASE WHEN i=1 THEN 'unassigned:legacy' ELSE '8901234567890123456' END,'in','test','x','ok',i FROM n`, n); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO calls(id,card_iccid,call_id,direction,peer,state,started_at)
SELECT id,card_iccid,id,'in',peer,'ended',created_at FROM messages`); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		srv.handleV2Health(w, httptest.NewRequest(http.MethodGet, "/api/v2/health", nil))
		var h V2HealthDTO
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &h) != nil {
			t.Fatalf("rows=%d health status=%d body=%s", n, w.Code, w.Body.String())
		}
		if h.UnassignedMessages != 1 || h.UnassignedCalls != 1 {
			t.Fatalf("rows=%d expected unassigned=1/1, got %d/%d", n, h.UnassignedMessages, h.UnassignedCalls)
		}
	}

	// Query error must return explicit HTTP 500 storage_error instead of silently reporting 0.
	if _, err := db.Exec(`DROP TABLE messages`); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.handleV2Health(w, httptest.NewRequest(http.MethodGet, "/api/v2/health", nil))
	var errResp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if w.Code != http.StatusInternalServerError || json.Unmarshal(w.Body.Bytes(), &errResp) != nil || errResp.Error.Code != "storage_error" {
		t.Fatalf("expected 500 storage_error on broken history table, got status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestStage3ALocalInsecureModeRequiresSimMode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		addr    string
		simMode bool
		wantOK  bool
	}{
		{"sim_loopback_allowed", "127.0.0.1:0", true, true},
		{"nonsim_loopback_rejected", "127.0.0.1:0", false, false},
		{"sim_wildcard_rejected", ":0", true, false},
		{"sim_non_loopback_rejected", "0.0.0.0:0", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewV2Server(V2Config{
				ListenAddr:         tc.addr,
				SimMode:            tc.simMode,
				AllowInsecureLocal: true,
			}, nil, nil, nil)
			if (err == nil) != tc.wantOK {
				t.Fatalf("wantOK=%v got err=%v", tc.wantOK, err)
			}
		})
	}
}
