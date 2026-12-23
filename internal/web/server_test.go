package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sfdio/vowifi-gw/internal/gateway"
	"github.com/sfdio/vowifi-gw/internal/pcsc"
	"github.com/sfdio/vowifi-gw/internal/proxy"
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

	srv := NewServer(Config{
		ListenAddr:    "127.0.0.1:0",
		Version:       "test",
		AdminPassword: "secret",
		SIPPort:       5068,
		SIPAdvertise:  "192.168.0.108",
		RTPStart:      20000,
		RTPEnd:        20099,
	}, st, pcscSvc, pxMgr, gwMgr, nil, nil)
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

	// 5. Create line & check /api/lines hides PIN
	req = httptest.NewRequest(http.MethodPost, "/api/lines", bytes.NewBufferString(`{"name":"RedPocket","reader_port":"1-9","mcc":"310","mnc":"280","pin":"1234"}`))
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create line failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"pin":"1234"`) {
		t.Fatalf("PIN leaked: %s", rec.Body.String())
	}

	// 6. Health check public endpoint
	req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil || health["ok"] != true || health["lines_count"].(float64) != 1 {
		t.Fatalf("unexpected health: %s", rec.Body.String())
	}
}
