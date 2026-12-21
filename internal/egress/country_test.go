package egress

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCountryCheck(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, " hk\n")
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/large":
			_, _ = io.WriteString(w, "HK"+strings.Repeat(" ", 32))
		default:
			_, _ = io.WriteString(w, "123")
		}
	}))
	defer srv.Close()
	for _, path := range []string{"/redirect", "/large", "/invalid"} {
		if _, err := queryCountry(ctx(t), srv.URL+path, srv.Client().Transport); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
	code, err := queryCountry(ctx(t), srv.URL+"/ok", srv.Client().Transport)
	if err != nil || code != "HK" {
		t.Fatalf("code=%q err=%v", code, err)
	}
	up := CheckResult{OK: true}
	if !checkCountry(up, "HK", code, nil).OK || checkCountry(up, "US", code, nil).OK ||
		checkCountry(up, "HK", "", errors.New("unavailable")).OK || checkCountry(CheckResult{}, "HK", code, nil).OK {
		t.Fatal("country and UDP must both pass")
	}
}

func TestCountryProbeCannotBypassSOCKS(t *testing.T) {
	// The fake relay allows UDP but refuses CONNECT. An HTTP request must
	// never reach the local test server directly.
	addr := startFakeSOCKS(t, modeHealthy, "", "")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("country lookup bypassed the proxy")
	}))
	defer srv.Close()
	e, _ := newTestEgress(t, "  - {name: hk, url: 'socks5://"+addr+"'}", "{proxy: hk, country: HK, country_url: '"+srv.URL+"'}", "")
	if addr, err := e.Ensure(ctx(t)); err == nil || addr != "" || !strings.Contains(err.Error(), "country lookup failed") {
		t.Fatalf("unverified node accepted: %q, %v", addr, err)
	}
	if s := e.Status(); !s.CountryCheck || s.State != StateError || s.SOCKSAddr != "" {
		t.Fatalf("unexpected status: %+v", s)
	}
}
