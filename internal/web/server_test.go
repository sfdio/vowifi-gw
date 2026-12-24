package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/sfdio/vowifi-gw/internal/esim"
	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
	"github.com/sfdio/vowifi-gw/internal/sipbridge"
	"github.com/sfdio/vowifi-gw/internal/store"
)

func TestWebAPIEndToEndAndRedaction(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "web.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pcscSvc := pcsc.New()
	pxMgr := proxy.NewManager(st, t.TempDir(), "nonexistent", nil)
	gwMgr := gateway.NewManager(st, pcscSvc, pxMgr, nil)
	esimMgr := esim.NewManager(pcscSvc, pxMgr, gwMgr, "nonexistent-lpac", nil)

	srv := NewServer(Config{
		ListenAddr:    "127.0.0.1:0",
		Version:       "test",
		AdminPassword: "secret",
		SIPPort:       5068,
		SIPAdvertise:  "192.168.0.108",
		RTPStart:      20000,
		RTPEnd:        20099,
	}, st, pcscSvc, pxMgr, gwMgr, nil, esimMgr, nil)
	h := srv.Handler()

	// 1. Static UI served without auth
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "VoWiFi SIP") {
		t.Fatalf("expected SPA HTML, got %d", rec.Code)
	}

	// 2. Protected route rejects unauthenticated
	req = httptest.NewRequest(http.MethodGet, "/api/lines", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 3. Login succeeds
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"password":"secret"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(rec.Result().Cookies()) == 0 {
		t.Fatalf("login failed: %d", rec.Code)
	}
	cookie := rec.Result().Cookies()[0]

	// 4. Import proxy & verify redaction in GET /api/proxies
	req = httptest.NewRequest(http.MethodPost, "/api/proxies/import", bytes.NewBufferString(`{"text":"vless://my-secret-uuid@1.2.3.4:443?security=reality&pbk=my-secret-pbk#US-LA"}`))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("import failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "my-secret-uuid") || strings.Contains(rec.Body.String(), "my-secret-pbk") {
		t.Fatalf("secret leaked in import response: %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/proxies", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "my-secret-uuid") {
		t.Fatalf("GET /api/proxies failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Create line & check /api/lines hides PIN and SIP password
	req = httptest.NewRequest(http.MethodPost, "/api/lines", bytes.NewBufferString(`{"name":"RedPocket","reader_port":"1-9","mcc":"310","mnc":"280","pin":"1234"}`))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create line failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"pin":"1234"`) || strings.Contains(rec.Body.String(), `"sip_password"`) {
		t.Fatalf("secret leaked in POST /api/lines: %s", rec.Body.String())
	}
	var rpLine store.Line
	if err := json.Unmarshal(rec.Body.Bytes(), &rpLine); err != nil || !rpLine.HasSIPPassword {
		t.Fatalf("expected has_sip_password=true on created line: %s err=%v", rec.Body.String(), err)
	}
	// GET /api/lines and GET /api/sip/status must not leak sip_password
	req = httptest.NewRequest(http.MethodGet, "/api/lines", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"sip_password"`) {
		t.Fatalf("GET /api/lines leaked sip_password: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/sip/status", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"sip_password"`) {
		t.Fatalf("GET /api/sip/status leaked sip_password: %d %s", rec.Code, rec.Body.String())
	}
	// Dedicated secret endpoint requires auth and returns password with no-store
	req = httptest.NewRequest(http.MethodGet, "/api/lines/"+rpLine.ID+"/sip-secret", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated sip-secret, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/lines/"+rpLine.ID+"/sip-secret", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sip_password"`) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected sip-secret response: %d cc=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	// 6. Health check public endpoint
	req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil || health["ok"] != true || health["lines_count"].(float64) != 1 {
		t.Fatalf("unexpected health: %s", rec.Body.String())
	}
	if _, ok := health["lpac_available"]; !ok {
		t.Fatalf("expected lpac_available in health: %s", rec.Body.String())
	}

	// 7. eSIM status protected route & QR decode endpoint
	req = httptest.NewRequest(http.MethodGet, "/api/esim/status", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/esim/status, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/esim/status", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"available":false`) {
		t.Fatalf("unexpected /api/esim/status: %d %s", rec.Code, rec.Body.String())
	}

	bmp, err := qrcode.NewQRCodeWriter().Encode("LPA:1$rsp.web.test$WEB-MATCH-77", gozxing.BarcodeFormat_QR_CODE, 256, 256, nil)
	if err != nil {
		t.Fatal(err)
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, bmp); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]string{
		"image_base64": "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBuf.Bytes()),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/esim/decode-qr", bytes.NewReader(payload))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("decode-qr failed: %d %s", rec.Code, rec.Body.String())
	}
	var decoded esim.ActivationCode
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil || decoded.SMDP != "rsp.web.test" || decoded.MatchingID != "WEB-MATCH-77" {
		t.Fatalf("unexpected decode-qr response: %s", rec.Body.String())
	}

	// 8. Line IMEI Luhn validation, User-Agent sanitization, and epdg_skip_cert_verify
	req = httptest.NewRequest(http.MethodPost, "/api/lines", bytes.NewBufferString(`{"name":"BadIMEI","imei":"354912345678900"}`))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid IMEI checksum, got %d %s", rec.Code, rec.Body.String())
	}

	validIMEI := "354912345678906"
	if _, err := validateIMEI(validIMEI); err != nil {
		t.Fatalf("test IMEI should be Luhn valid: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/lines", bytes.NewBufferString(`{"name":"AirLine","reader_port":"1-12","mcc":"530","mnc":"05","imei":"354912345678906","user_agent":"  iOS/26.6 iPhone18,4\r\n  ","epdg_skip_cert_verify":true}`))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid line, got %d %s", rec.Code, rec.Body.String())
	}
	var createdLine store.Line
	if err := json.Unmarshal(rec.Body.Bytes(), &createdLine); err != nil {
		t.Fatal(err)
	}
	if createdLine.IMEI != validIMEI || createdLine.UserAgent != "iOS/26.6 iPhone18,4" || !createdLine.EPDGSkipCertVerify {
		t.Fatalf("unexpected created line: %+v", createdLine)
	}

	req = httptest.NewRequest(http.MethodPut, "/api/lines/"+createdLine.ID, bytes.NewBufferString(`{"imei":"123"}`))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short IMEI update, got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "/api/lines/"+createdLine.ID, bytes.NewBufferString(`{"user_agent":"Apple iPhone18,4/26.6","epdg_skip_cert_verify":false}`))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating line, got %d %s", rec.Code, rec.Body.String())
	}
	var updatedLine store.Line
	if err := json.Unmarshal(rec.Body.Bytes(), &updatedLine); err != nil {
		t.Fatal(err)
	}
	if updatedLine.IMEI != validIMEI || updatedLine.UserAgent != "Apple iPhone18,4/26.6" || updatedLine.EPDGSkipCertVerify {
		t.Fatalf("unexpected updated line: %+v", updatedLine)
	}

	// 9. PUT /api/country-exits returns reconnected_lines and updating a stopped line does not auto-start it
	req = httptest.NewRequest(http.MethodPut, "/api/country-exits", bytes.NewBufferString(`{"exits":{}}`))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for PUT /api/country-exits, got %d %s", rec.Code, rec.Body.String())
	}
	var exitResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &exitResp); err != nil {
		t.Fatal(err)
	}
	if _, ok := exitResp["reconnected_lines"]; !ok {
		t.Fatalf("expected reconnected_lines in response: %s", rec.Body.String())
	}
	if gwMgr.IsLineRunning(createdLine.ID) {
		t.Fatalf("stopped line %s should not be auto-started by update", createdLine.ID)
	}
}

func TestSIPAdvertiseIPHotUpdateAndSource(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "adv.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pxMgr := proxy.NewManager(st, t.TempDir(), "missing", nil)
	gwMgr := gateway.NewManager(st, nil, pxMgr, nil)
	defer gwMgr.Close()
	sipSrv, err := sipbridge.NewServer(sipbridge.Config{ListenPort: 0, AdvertiseIP: "192.168.0.10", RTPStart: 27100, RTPEnd: 27110}, gwMgr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sipSrv.Close()

	// DB-backed hot update when env var is empty
	ws := NewServer(Config{SIPPort: 5068, SIPAdvertise: "192.168.0.10"}, st, nil, pxMgr, gwMgr, sipSrv, nil, nil)
	h := ws.Handler()
	req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"settings":{"sip_advertise_ip":"192.168.0.99"}}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT settings failed: %d %s", rec.Code, rec.Body.String())
	}
	if got := sipSrv.AdvertiseIP(); got != "192.168.0.99" {
		t.Fatalf("expected live SetAdvertiseIP=192.168.0.99, got %q", got)
	}
	var putResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &putResp)
	if putResp["sip_advertise_effective"] != "192.168.0.99" || putResp["sip_advertise_source"] != "db" {
		t.Fatalf("unexpected putResp: %+v", putResp)
	}

	// Env var overrides DB value and reports source="env"
	wsEnv := NewServer(Config{SIPPort: 5068, SIPAdvertise: "10.0.0.1", SIPAdvertiseEnv: "10.0.0.1"}, st, nil, pxMgr, gwMgr, sipSrv, nil, nil)
	rec2 := httptest.NewRecorder()
	wsEnv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/sip/status", nil))
	var sipResp map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &sipResp)
	if sipResp["sip_advertise_effective"] != "10.0.0.1" || sipResp["sip_advertise_source"] != "env" {
		t.Fatalf("expected env source override, got %+v", sipResp)
	}
}

func TestSIPAdvertiseConcurrentRaceConsistencyAndClear(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	px := proxy.NewManager(st, t.TempDir(), "missing", nil)
	gw := gateway.NewManager(st, nil, px, nil)
	defer gw.Close()
	sipSrv, err := sipbridge.NewServer(sipbridge.Config{ListenPort: 0, AdvertiseIP: "192.0.2.1", RTPStart: 27100, RTPEnd: 27110}, gw, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sipSrv.Close()
	s := NewServer(Config{SIPPort: 5068, SIPAdvertise: "192.0.2.1"}, st, nil, px, gw, sipSrv, nil, nil)
	h := s.Handler()

	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, kind := range []string{"PUT", "PUT", "HEALTH", "SETTINGS", "SIP"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 120; i++ {
				var req *http.Request
				switch kind {
				case "PUT":
					req = httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(fmt.Sprintf(`{"settings":{"sip_advertise_ip":"192.0.2.%d"}}`, i%2+1)))
				case "HEALTH":
					req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
				case "SETTINGS":
					req = httptest.NewRequest(http.MethodGet, "/api/settings", nil)
				case "SIP":
					req = httptest.NewRequest(http.MethodGet, "/api/sip/status", nil)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("%s returned %d", kind, rec.Code)
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	// After concurrent writes finish, DB, SIP runtime, /api/health, and /api/settings must agree.
	dbVal, _ := st.GetSetting("sip_advertise_ip")
	liveVal := sipSrv.AdvertiseIP()
	hRec := httptest.NewRecorder()
	h.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	var hResp map[string]any
	_ = json.Unmarshal(hRec.Body.Bytes(), &hResp)
	sRec := httptest.NewRecorder()
	h.ServeHTTP(sRec, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
	var sResp map[string]any
	_ = json.Unmarshal(sRec.Body.Bytes(), &sResp)
	if dbVal == "" || dbVal != liveVal || hResp["sip_advertise_ip"] != dbVal || sResp["sip_advertise_effective"] != dbVal {
		t.Fatalf("post-race divergence: db=%q live=%q health=%v settings=%v", dbVal, liveVal, hResp["sip_advertise_ip"], sResp["sip_advertise_effective"])
	}

	// Clearing sip_advertise_ip restores auto-detection ("", "auto").
	clrRec := httptest.NewRecorder()
	h.ServeHTTP(clrRec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"settings":{"sip_advertise_ip":""}}`)))
	if clrRec.Code != http.StatusOK {
		t.Fatalf("clear PUT failed: %d", clrRec.Code)
	}
	var clrResp map[string]any
	_ = json.Unmarshal(clrRec.Body.Bytes(), &clrResp)
	if sipSrv.AdvertiseIP() != "" || clrResp["sip_advertise_effective"] != "" || clrResp["sip_advertise_source"] != "auto" {
		t.Fatalf("expected auto after clear, live=%q resp=%+v", sipSrv.AdvertiseIP(), clrResp)
	}
}
