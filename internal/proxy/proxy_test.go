package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sfdio/vowifi-gw/internal/store"
)

func TestParseShareURIsAndRedaction(t *testing.T) {
	// IPv6 VLESS Reality
	vlessURI := "vless://4d9abae1-aeba-4c77-99d2-a72fdd5e4773@[2404:3881:114:2038::1]:15509/?type=tcp&encryption=none&flow=xtls-rprx-vision&sni=www.analog.com&fp=chrome&security=reality&pbk=lsJRdcczdY025TqA-M2yd5YQ_xaHlbtUizyX6fhgTAk&sid=2e87b418061570f8&packetEncoding=xudp#%F0%9F%87%AD%F0%9F%87%B0%20HKBN"
	v, err := ParseShareURI(vlessURI)
	if err != nil {
		t.Fatal(err)
	}
	if v.Protocol != "vless" || v.Outbound["server"] != "2404:3881:114:2038::1" || v.Outbound["server_port"] != 15509 || v.CountryHint != "hk" {
		t.Fatalf("unexpected vless parse: %+v", v)
	}
	red := RedactURI(vlessURI)
	if strings.Contains(red, "4d9abae1") || strings.Contains(red, "lsJRdcczd") {
		t.Fatalf("RedactURI leaked secrets: %s", red)
	}

	// Hysteria2
	hy, err := ParseShareURI("hy2://secretpass@us.example.net:8443/?sni=us.example.net&insecure=1&obfs=salamander&obfs-password=obfspw#US-LA")
	if err != nil {
		t.Fatal(err)
	}
	if hy.Protocol != "hysteria2" || hy.CountryHint != "us" || hy.Outbound["password"] != "secretpass" {
		t.Fatalf("unexpected hy2 parse: %+v", hy)
	}

	// Shadowsocks SIP002
	ss, err := ParseShareURI("ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#SG-Node")
	if err != nil {
		t.Fatal(err)
	}
	if ss.Protocol != "shadowsocks" || ss.Outbound["method"] != "aes-256-gcm" || ss.CountryHint != "sg" {
		t.Fatalf("unexpected ss parse: %+v", ss)
	}

	// Trojan
	tr, err := ParseShareURI("trojan://mypass@uk.example.net:443?type=ws&path=/ws&host=uk.example.net&sni=uk.example.net#London-GB")
	if err != nil {
		t.Fatal(err)
	}
	if tr.Protocol != "trojan" || tr.CountryHint != "gb" {
		t.Fatalf("unexpected trojan parse: %+v", tr)
	}

	// SOCKS5
	sk, err := ParseShareURI("socks5://user:pass@127.0.0.1:1080#Local")
	if err != nil {
		t.Fatal(err)
	}
	if sk.Protocol != "socks" || sk.Outbound["username"] != "user" {
		t.Fatalf("unexpected socks parse: %+v", sk)
	}
}

func TestBuildConfigAndLineResolutionPrecedence(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := NewManager(st, t.TempDir(), "nonexistent-sing-box", nil)

	usNode, _ := ParseShareURI("socks5://10.0.0.1:1080#US-Exit")
	pUS, err := st.CreateProxy(store.Proxy{
		Name: usNode.Name, Protocol: usNode.Protocol, RawURI: usNode.RawURI,
		ServerDisplay: usNode.ServerDisplay, OutboundJSON: usNode.OutboundJSON,
		Country: "us", LocalPort: 24001, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	gbNode, _ := ParseShareURI("socks5://10.0.0.2:1080#GB-Exit")
	pGB, err := st.CreateProxy(store.Proxy{
		Name: gbNode.Name, Protocol: gbNode.Protocol, RawURI: gbNode.RawURI,
		ServerDisplay: gbNode.ServerDisplay, OutboundJSON: gbNode.OutboundJSON,
		Country: "gb", LocalPort: 24002, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetCountryExits(map[string]string{"us": pUS.ID})

	cfg, count, err := BuildConfig([]store.Proxy{pUS, pGB})
	if err != nil || count != 2 {
		t.Fatalf("BuildConfig failed: count=%d err=%v", count, err)
	}
	raw, _ := json.Marshal(cfg)
	if !strings.Contains(string(raw), `"listen_port":24001`) || !strings.Contains(string(raw), `"out-`+pGB.ID+`"`) {
		t.Fatalf("unexpected sing-box config: %s", string(raw))
	}

	// auto -> matches explicit country exit (310 -> us)
	addr, _, mode, err := m.ResolveForLine(store.Line{MCC: "310", ProxyMode: "auto"})
	if err != nil || addr != "127.0.0.1:24001" || mode != "country:us" {
		t.Fatalf("auto resolve failed: addr=%s mode=%s err=%v", addr, mode, err)
	}
	// auto -> auto-matches proxy tagged with matching country when no explicit country_exits entry exists (234 -> gb)
	addr, name, mode, err := m.ResolveForLine(store.Line{MCC: "234", ProxyMode: "auto"})
	if err != nil || addr != "127.0.0.1:24002" || mode != "country:gb" || name != "GB-Exit" {
		t.Fatalf("auto country-tag fallback failed: addr=%s name=%s mode=%s err=%v", addr, name, mode, err)
	}
	// explicit country_exits overrides auto country-tag match
	_ = st.SetCountryExits(map[string]string{"us": pUS.ID, "gb": pUS.ID})
	addr, _, mode, err = m.ResolveForLine(store.Line{MCC: "234", ProxyMode: "auto"})
	if err != nil || addr != "127.0.0.1:24001" || mode != "country:gb" {
		t.Fatalf("explicit country_exits override failed: addr=%s mode=%s err=%v", addr, mode, err)
	}
	// explicit proxy overrides country exit
	addr, _, mode, err = m.ResolveForLine(store.Line{MCC: "310", ProxyMode: "proxy", ProxyID: pGB.ID})
	if err != nil || addr != "127.0.0.1:24002" || mode != "proxy" {
		t.Fatalf("explicit resolve failed: addr=%s mode=%s err=%v", addr, mode, err)
	}
	// direct bypasses country exit
	addr, _, mode, err = m.ResolveForLine(store.Line{MCC: "310", ProxyMode: "direct"})
	if err != nil || addr != "" || mode != "direct" {
		t.Fatalf("direct resolve failed: addr=%s mode=%s err=%v", addr, mode, err)
	}
	// unmapped country with no matching proxy falls back to direct
	addr, _, mode, err = m.ResolveForLine(store.Line{MCC: "454", ProxyMode: "auto"})
	if err != nil || addr != "" || mode != "direct" {
		t.Fatalf("unmapped resolve failed: addr=%s mode=%s err=%v", addr, mode, err)
	}
}

func TestReloadImmediateExitReturnsError(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	bin := filepath.Join(dir, "fake-sing-box")
	script := "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'fake version'; exit 0; fi\necho 'failed to start' >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(db, dir, bin, nil)
	defer mgr.Close()
	if !mgr.Status().Available {
		t.Fatal("stub failed version probe")
	}
	if _, err := db.CreateProxy(store.Proxy{Enabled: true, OutboundJSON: `{"type":"direct"}`}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reload(); err == nil {
		t.Fatalf("expected Reload error on immediate child exit, got nil (running=%v last_error=%q)", mgr.Status().Running, mgr.Status().LastError)
	}
	if mgr.Status().Running {
		t.Fatal("expected Running=false after immediate child exit")
	}
}

func TestResolveForCardStrategyA(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "sa.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := NewManager(st, t.TempDir(), "nonexistent-sing-box", nil)
	pGB, err := st.CreateProxy(store.Proxy{Name: "GB", Protocol: "socks", OutboundJSON: `{"type":"direct"}`, Country: "gb", LocalPort: 24010, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// Explicit direct succeeds even when sing-box is down.
	if addr, _, mode, _, err := m.ResolveForCard(store.SimCard{MCC: "310", ProxyMode: "direct"}); err != nil || addr != "" || mode != "direct" {
		t.Fatalf("direct failed: addr=%q mode=%q err=%v", addr, mode, err)
	}
	// proxy mode with empty proxy_id MUST wait (never fall back to direct!).
	if _, _, _, _, err := m.ResolveForCard(store.SimCard{MCC: "310", ProxyMode: "proxy", ProxyID: ""}); !strings.Contains(err.Error(), ErrWaitingProxy.Error()) {
		t.Fatalf("expected ErrWaitingProxy for empty proxy_id, got %v", err)
	}
	// auto mode MUST NOT use country-tag match (GB proxy exists with country="gb", no country_exits row).
	if _, _, _, _, err := m.ResolveForCard(store.SimCard{MCC: "234", ProxyMode: "auto"}); !strings.Contains(err.Error(), ErrWaitingProxy.Error()) {
		t.Fatalf("expected ErrWaitingProxy when country_exits unmapped, got %v", err)
	}
	// auto mode with unknown MCC MUST wait.
	if _, _, _, _, err := m.ResolveForCard(store.SimCard{MCC: "", ProxyMode: "auto"}); !strings.Contains(err.Error(), ErrWaitingProxy.Error()) {
		t.Fatalf("expected ErrWaitingProxy for unknown MCC, got %v", err)
	}
	// auto mode with explicit country_exits but sing-box not running MUST wait.
	_ = st.SetCountryExits(map[string]string{"gb": pGB.ID})
	if _, _, _, _, err := m.ResolveForCard(store.SimCard{MCC: "234", ProxyMode: "auto"}); !strings.Contains(err.Error(), ErrWaitingProxy.Error()) {
		t.Fatalf("expected ErrWaitingProxy when sing-box not running, got %v", err)
	}
	// When sing-box is running, explicit country_exits succeeds.
	m.mu.Lock()
	m.running = true
	m.mu.Unlock()
	addr, name, mode, _, err := m.ResolveForCard(store.SimCard{MCC: "234", ProxyMode: "auto"})
	if err != nil || addr != "127.0.0.1:24010" || name != "GB" || mode != "country:gb" {
		t.Fatalf("expected explicit mapping ok when running, got addr=%q name=%q mode=%q err=%v", addr, name, mode, err)
	}
}

func TestV2StoreProxyManagerAndReloadListenersOutsideMutex(t *testing.T) {
	v2, err := store.OpenV2(filepath.Join(t.TempDir(), "v2p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	m := NewManager(v2, t.TempDir(), "nonexistent-sing-box", nil)
	calls := 0
	unsub := m.AddReloadListener(func() {
		// Calling Status() inside listener proves m.mu is NOT held during callback.
		_ = m.Status()
		calls++
	})
	px, err := v2.CreateProxy(store.Proxy{Name: "US", Protocol: "socks", OutboundJSON: `{"type":"direct"}`, Country: "us", LocalPort: 24020, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := v2.SetCountryExits(map[string]string{"us": px.ID}); err != nil {
		t.Fatal(err)
	}
	m.SetRunningStateForTest(true)
	addr, name, mode, _, err := m.ResolveForCard(store.SimCard{MCC: "310", ProxyMode: "auto"})
	if err != nil || addr != "127.0.0.1:24020" || name != "US" || mode != "country:us" {
		t.Fatalf("expected v2 proxy resolve ok, got addr=%q name=%q mode=%q err=%v", addr, name, mode, err)
	}
	m.NotifyConfigChanged()
	if calls != 2 {
		t.Fatalf("expected 2 listener invocations, got %d", calls)
	}
	unsub()
	m.NotifyConfigChanged()
	if calls != 2 {
		t.Fatalf("expected listener unsubscribed, got %d", calls)
	}
}
