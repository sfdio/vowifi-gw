package egress

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

// goldenLinks are rendered to testdata/<name>.singbox.json (and
// <name>.xray.json for nodes that go through Xray-core).
var goldenLinks = []struct{ name, link string }{
	{"socks_auth", "socks5://user:pass@198.51.100.7:1080#VPS"},
	{"vless_reality", "vless://" + testUUID + "@vless.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123abcd&type=tcp#R"},
	{"vless_ws_tls", "vless://" + testUUID + "@203.0.113.5:8443?security=tls&sni=ws.example.com&type=ws&host=ws.example.com&path=%2Fray%3Fed%3D2048&alpn=h2,http/1.1#ws"},
	{"vless_xhttp", "vless://" + testUUID + "@vless.example.com:443?security=tls&sni=vless.example.com&type=xhttp&path=%2Fx&mode=auto#xh"},
	{"vmess_grpc", "vmess://" + "eyJ2IjoiMiIsInBzIjoiVk0iLCJhZGQiOiJ2bWVzcy5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjAwMDAwMDAwLTAwMDAtNDAwMC04MDAwLTAwMDAwMDAwMDAwMSIsImFpZCI6IjAiLCJuZXQiOiJncnBjIiwicGF0aCI6InN2YyIsInRscyI6InRscyIsInNuaSI6InZtZXNzLmV4YW1wbGUuY29tIn0="},
	{"trojan_httpupgrade", "trojan://trojan-pass@trojan.example.com:443?sni=trojan.example.com&type=httpupgrade&host=trojan.example.com&path=%2Fup#tj"},
	{"shadowsocks", "ss://YWVzLTI1Ni1nY206c3MtcGFzcw@198.51.100.20:8388#SS"},
	{"hysteria2", "hysteria2://hy-pass@hy.example.com:8443/?sni=hy.example.com&obfs=salamander&obfs-password=obfs-pass&upmbps=50#HY"},
	{"tuic", "tuic://" + testUUID + ":tuic-pass@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com#TU"},
}

func checkGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update to create)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from generated config:\n%s", path, got)
	}
}

// renderGolden builds the configs exactly as Egress.launch does (with Xray
// configured), with fixed ports.
func renderGolden(t *testing.T, link string) (singbox, xray []byte) {
	t.Helper()
	node, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	var outbound map[string]any
	if NeedsXray(node, true) {
		xo, err := XrayOutbound(node, OutboundTag)
		if err != nil {
			t.Fatal(err)
		}
		if xray, err = MarshalConfig(XrayConfig(xo, 20001)); err != nil {
			t.Fatal(err)
		}
		outbound = ChainOutbound(OutboundTag, 20001)
	} else if outbound, err = SingBoxOutbound(node, OutboundTag); err != nil {
		t.Fatal(err)
	}
	if singbox, err = MarshalConfig(SingBoxConfig(outbound, 20000, "warn")); err != nil {
		t.Fatal(err)
	}
	return singbox, xray
}

func TestGoldenConfigs(t *testing.T) {
	for _, g := range goldenLinks {
		t.Run(g.name, func(t *testing.T) {
			singbox, xray := renderGolden(t, g.link)
			checkGolden(t, filepath.Join("testdata", g.name+".singbox.json"), singbox)
			xrayPath := filepath.Join("testdata", g.name+".xray.json")
			if xray != nil {
				checkGolden(t, xrayPath, xray)
			} else if _, err := os.Stat(xrayPath); err == nil && !*update {
				t.Fatalf("%s exists but node does not use xray", xrayPath)
			}
		})
	}
}

func TestSingBoxConfigShape(t *testing.T) {
	node, _ := ParseLink("trojan://pw@trojan.example.com:443#t")
	out, _ := SingBoxOutbound(node, OutboundTag)
	cfg := SingBoxConfig(out, 31000, "")
	raw, _ := json.Marshal(cfg)
	var parsed struct {
		Inbounds []struct {
			Listen string `json:"listen"`
			Port   int    `json:"listen_port"`
		} `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Route     struct {
			Final string `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Inbounds) != 1 || parsed.Inbounds[0].Listen != "127.0.0.1" || parsed.Inbounds[0].Port != 31000 {
		t.Fatalf("inbounds=%+v", parsed.Inbounds)
	}
	// Fail closed by construction: the proxy is the only outbound.
	if len(parsed.Outbounds) != 1 || parsed.Route.Final != OutboundTag {
		t.Fatalf("outbounds=%v final=%s", parsed.Outbounds, parsed.Route.Final)
	}
	for _, o := range parsed.Outbounds {
		if o["type"] == "direct" {
			t.Fatal("direct outbound present")
		}
	}
}

func TestXrayRouting(t *testing.T) {
	reality, _ := ParseLink(goldenLinks[1].link)
	xhttp, _ := ParseLink(goldenLinks[3].link)
	ws, _ := ParseLink(goldenLinks[2].link)
	if NeedsXray(reality, false) || !NeedsXray(reality, true) {
		t.Fatal("reality: native sing-box without xray, xray when configured")
	}
	if !NeedsXray(xhttp, false) {
		t.Fatal("xhttp always needs xray")
	}
	if _, err := SingBoxOutbound(xhttp, OutboundTag); err == nil {
		t.Fatal("xhttp rendered for sing-box")
	}
	if NeedsXray(ws, true) {
		t.Fatal("plain ws/tls should stay in sing-box")
	}
	if err := nodeUsable(xhttp, false); err == nil || !strings.Contains(err.Error(), "egress.xray") {
		t.Fatalf("xhttp without xray: %v", err)
	}
}

// TestRealSingBoxAcceptsGolden runs `sing-box check` on every generated
// config when a sing-box binary is available (PATH or $VOWIFID_SINGBOX).
func TestRealSingBoxAcceptsGolden(t *testing.T) {
	bin := os.Getenv("VOWIFID_SINGBOX")
	if bin == "" {
		bin = "sing-box"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		t.Skip("sing-box not installed; skipping real config check")
	}
	dir := t.TempDir()
	for _, g := range goldenLinks {
		singbox, _ := renderGolden(t, g.link)
		file := filepath.Join(dir, g.name+".json")
		if err := os.WriteFile(file, singbox, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(path, "check", "-c", file).CombinedOutput(); err != nil {
			t.Errorf("%s: sing-box check failed: %v\n%s", g.name, err, out)
		}
	}
	// Without Xray configured, REALITY goes to sing-box natively.
	node, _ := ParseLink(goldenLinks[1].link)
	out, _ := SingBoxOutbound(node, OutboundTag)
	raw, _ := MarshalConfig(SingBoxConfig(out, 20000, "warn"))
	file := filepath.Join(dir, "native_reality.json")
	_ = os.WriteFile(file, raw, 0o600)
	if out, err := exec.Command(path, "check", "-c", file).CombinedOutput(); err != nil {
		t.Errorf("native reality: sing-box check failed: %v\n%s", err, out)
	}
}

// TestRealXrayAcceptsGolden runs `xray run -test` when Xray-core is available.
func TestRealXrayAcceptsGolden(t *testing.T) {
	bin := os.Getenv("VOWIFID_XRAY")
	if bin == "" {
		bin = "xray"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		t.Skip("xray not installed; skipping real config check")
	}
	dir := t.TempDir()
	for _, g := range goldenLinks {
		_, xray := renderGolden(t, g.link)
		if xray == nil {
			continue
		}
		file := filepath.Join(dir, g.name+".json")
		_ = os.WriteFile(file, xray, 0o600)
		if out, err := exec.Command(path, "run", "-test", "-config", file).CombinedOutput(); err != nil {
			t.Errorf("%s: xray -test failed: %v\n%s", g.name, err, out)
		}
	}
}
