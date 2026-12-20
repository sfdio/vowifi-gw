package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const example = `
data_dir: /tmp/vowifid-test
web:
  listen: 0.0.0.0:7575
  token: test-token-not-secret
notify:
  webhook:
    url: https://hooks.example.test/sms
sims:
  - id: uk1
    transport: {type: at, device: /dev/ttyUSB2, baud: 115200, logical_channel: true}
    proxy: socks5://198.51.100.7:1080
    epdg: epdg.example.test
    imei: "35000000000000"
    card: {smsc: "+15550100999"}
  - transport: {type: pcsc, reader: "Example Reader"}
`

func TestParseExample(t *testing.T) {
	cfg, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SIMs) != 2 || cfg.SIMs[0].Proxy != "198.51.100.7:1080" || cfg.SIMs[1].ID != "sim2" || !cfg.SIMs[1].AutoStartEnabled() {
		t.Fatalf("cfg=%+v", cfg.SIMs)
	}
	if !cfg.SIMs[0].Transport.LogicalChannel || cfg.SIMs[0].Card["smsc"] == "" {
		t.Fatal("transport/card fields not decoded")
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"no sims":            "web: {listen: 127.0.0.1:1}\n",
		"bad transport":      "sims: [{transport: {type: usb}}]\n",
		"at without device":  "sims: [{transport: {type: at}}]\n",
		"bad proxy":          "sims: [{transport: {type: pcsc}, proxy: nohost}]\n",
		"bad imei":           "sims: [{transport: {type: pcsc}, imei: 12ab}]\n",
		"unknown card field": "sims: [{transport: {type: pcsc}, card: {ki: x}}]\n",
		"open without auth":  "web: {listen: 0.0.0.0:7575}\nsims: [{transport: {type: pcsc}}]\n",
		"unknown key":        "sims: [{transport: {type: pcsc}}]\nbogus: 1\n",
		"dup id":             "sims: [{id: a, transport: {type: pcsc}}, {id: a, transport: {type: pcsc}}]\n",
		"half basic auth":    "web: {username: u}\nsims: [{transport: {type: pcsc}}]\n",
		"telegram no chat":   "notify: {telegram: {bot_token: x}}\nsims: [{transport: {type: pcsc}}]\n",
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := Parse([]byte("sims: [{transport: {type: pcsc}}]\n"))
	if err != nil {
		t.Fatalf("loopback without auth should be allowed: %v", err)
	}
	if cfg.Web.Listen != "127.0.0.1:7575" {
		t.Errorf("default listen = %q, want 127.0.0.1:7575", cfg.Web.Listen)
	}
}

func TestLoadCarrierFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "carrier.yaml"), []byte("profiles: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vowifid.yaml")
	if err := os.WriteFile(path, []byte("sims: [{transport: {type: pcsc}, carrier_overrides_file: carrier.yaml}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.SIMs[0].CarrierOverrides, "profiles") {
		t.Fatal("carrier overrides file not loaded")
	}
}
