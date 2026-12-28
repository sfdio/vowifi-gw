package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/sfdio/vowifi-gw/internal/simdev"
)

func TestV2Stage3DProxyAPIAndStrategyA(t *testing.T) {
	f := newStage3BFixture(t)
	defer f.stop()

	// 1. Unauthenticated requests rejected with 401.
	for _, path := range []string{"/api/v2/proxies", "/api/v2/country-exits"} {
		resp, err := f.client.Get(f.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s, got %d", path, resp.StatusCode)
		}
	}

	doAuthed := func(method, path string, body any, origin string) (int, []byte) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, f.ts.URL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(f.ck)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// 2. Cross-origin mutations rejected with 403.
	if code, _ := doAuthed(http.MethodPost, "/api/v2/proxies/import", map[string]any{"text": ""}, "https://evil.example"); code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin import, got %d", code)
	}
	if code, _ := doAuthed(http.MethodPut, "/api/v2/country-exits", map[string]any{"exits": map[string]string{}}, "https://evil.example"); code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin country-exits, got %d", code)
	}

	// 3. Import hy2:// + vless:// nodes with zero secret leakage.
	hySecret := "super-secret-hy2-token-xyz"
	vlessSecret := "11111111-2222-3333-4444-555555555555"
	pbkSecret := "secret-reality-public-key"
	importText := strings.Join([]string{
		"# comment line",
		"hy2://" + hySecret + "@203.0.113.10:443/?insecure=1&sni=example.com#US-Hy2",
		"vless://" + vlessSecret + "@203.0.113.20:443?security=reality&pbk=" + pbkSecret + "&sid=deadbeef#PH-VLESS",
		"bad://invalid-uri-with-secret-token",
	}, "\n")
	code, raw := doAuthed(http.MethodPost, "/api/v2/proxies/import", map[string]any{"text": importText}, f.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("import failed: %d %s", code, raw)
	}
	if strings.Contains(string(raw), hySecret) || strings.Contains(string(raw), vlessSecret) || strings.Contains(string(raw), pbkSecret) || strings.Contains(string(raw), "outbound_json") || strings.Contains(string(raw), "raw_uri") || strings.Contains(string(raw), "invalid-uri-with-secret-token") {
		t.Fatalf("import response leaked secret or raw URI: %s", raw)
	}
	var impRes struct {
		Imported int              `json:"imported"`
		Items    []map[string]any `json:"items"`
		Errors   []string         `json:"errors"`
	}
	if err := json.Unmarshal(raw, &impRes); err != nil {
		t.Fatal(err)
	}
	if impRes.Imported != 2 || len(impRes.Items) != 2 || len(impRes.Errors) != 1 {
		t.Fatalf("unexpected import result: %+v", impRes)
	}
	id1, _ := impRes.Items[0]["id"].(string)
	id2, _ := impRes.Items[1]["id"].(string)

	// 4. List proxies never leaks secrets.
	code, raw = doAuthed(http.MethodGet, "/api/v2/proxies", nil, "")
	if code != http.StatusOK {
		t.Fatalf("list failed: %d %s", code, raw)
	}
	if strings.Contains(string(raw), hySecret) || strings.Contains(string(raw), vlessSecret) || strings.Contains(string(raw), pbkSecret) || strings.Contains(string(raw), "outbound_json") || strings.Contains(string(raw), "raw_uri") {
		t.Fatalf("list response leaked secret: %s", raw)
	}

	// 5. Probe in sim mode returns 400.
	if code, _ := doAuthed(http.MethodPost, "/api/v2/proxies/"+id1+"/probe", map[string]any{}, f.ts.URL); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on sim probe, got %d", code)
	}

	// 6. Update proxy name/country/enabled.
	code, raw = doAuthed(http.MethodPatch, "/api/v2/proxies/"+id1, map[string]any{
		"name":    "US-Exit",
		"country": "US",
		"enabled": false,
	}, f.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("update failed: %d %s", code, raw)
	}
	var updated map[string]any
	_ = json.Unmarshal(raw, &updated)
	if updated["name"] != "US-Exit" || updated["country"] != "us" || updated["enabled"] != false {
		t.Fatalf("unexpected updated proxy: %+v", updated)
	}

	// 7. Country exits rejects unknown proxy_id, accepts valid mapping.
	if code, _ := doAuthed(http.MethodPut, "/api/v2/country-exits", map[string]any{
		"exits": map[string]string{"us": "px-does-not-exist"},
	}, f.ts.URL); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on nonexistent proxy_id in country-exits, got %d", code)
	}
	if code, raw = doAuthed(http.MethodPut, "/api/v2/country-exits", map[string]any{
		"exits": map[string]string{"US": id1, "PH": id2},
	}, f.ts.URL); code != http.StatusOK {
		t.Fatalf("put country-exits failed: %d %s", code, raw)
	}
	code, raw = doAuthed(http.MethodGet, "/api/v2/country-exits", nil, "")
	if code != http.StatusOK {
		t.Fatalf("get country-exits failed: %d %s", code, raw)
	}
	var exitsRes struct {
		Exits map[string]string `json:"exits"`
	}
	_ = json.Unmarshal(raw, &exitsRes)
	if exitsRes.Exits["us"] != id1 || exitsRes.Exits["ph"] != id2 {
		t.Fatalf("unexpected country exits: %+v", exitsRes.Exits)
	}

	// 8. Pin Card A to id2, then delete id2 -> Strategy A keeps proxy_mode='proxy' and clears proxy_id.
	cardA, err := f.st.GetSimCard(simdev.CardAICCID)
	if err != nil {
		t.Fatal(err)
	}
	code, raw = doAuthed(http.MethodPatch, "/api/v2/cards/"+simdev.CardAICCID, map[string]any{
		"expected_policy_version": cardA.PolicyVersion,
		"proxy_mode":              "proxy",
		"proxy_id":                id2,
	}, f.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("pin card failed: %d %s", code, raw)
	}
	code, raw = doAuthed(http.MethodDelete, "/api/v2/proxies/"+id2, nil, f.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("delete proxy failed: %d %s", code, raw)
	}
	after, err := f.st.GetSimCard(simdev.CardAICCID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ProxyMode != "proxy" || after.ProxyID != "" {
		t.Fatalf("Strategy A violated after deleting pinned proxy: mode=%q proxy_id=%q", after.ProxyMode, after.ProxyID)
	}
}
