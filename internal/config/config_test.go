package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

const egressExample = `
egress:
  sing_box: /usr/local/bin/sing-box
  check_interval: 30s
proxies:
  - name: us-vps
    url: socks5://user:pass@198.51.100.7:1080
  - name: hk-sub
    url: https://sub.example.com/api/v1/client/subscribe?token=PLACEHOLDER
    refresh: 12h
  - name: jp-reality
    url: vless://00000000-0000-4000-8000-000000000001@vless.example.com:443?security=reality&pbk=AAAA&sni=www.example.com#JP
sims:
  - id: a
    transport: {type: pcsc}
    egress: {proxy: hk-sub, node: auto, country: hk}
  - id: b
    transport: {type: pcsc}
    egress: {proxy: us-vps}
`

func TestParseEgress(t *testing.T) {
	cfg, err := Parse([]byte(egressExample))
	if err != nil {
		t.Fatal(err)
	}
	e := cfg.Egress
	if e.SingBox != "/usr/local/bin/sing-box" || e.CheckInterval.Seconds() != 30 || e.CheckTimeout.Seconds() != 8 || e.FailThreshold != 2 || e.LogLevel != "warn" {
		t.Fatalf("egress=%+v", e)
	}
	if len(e.DNSTargets) != 1 || e.DNSTargets[0] != "1.1.1.1:53" || e.STUNTargets[0] != "stun.cloudflare.com:3478" || e.DNSQuery != "example.com" {
		t.Fatalf("probe defaults=%+v", e)
	}
	if k := cfg.Proxies[0].Kind(); k != "socks5" {
		t.Fatalf("kind=%s", k)
	}
	if cfg.Proxies[1].Kind() != "subscription" || cfg.Proxies[1].Refresh.Hours() != 12 || cfg.Proxies[2].Kind() != "link" || cfg.Proxies[0].Refresh.Hours() != 6 {
		t.Fatalf("proxies=%+v", cfg.Proxies)
	}
	if s := cfg.SIMs[0].Egress; s.Country != "HK" || s.Node != "auto" {
		t.Fatalf("sim egress=%+v", s)
	}
	if cfg.SIMs[1].Egress.Node != "auto" {
		t.Fatal("node default not auto")
	}
}

func TestParseEgressRejects(t *testing.T) {
	sim := "\nsims: [{transport: {type: pcsc}, egress: {proxy: p}}]\n"
	cases := map[string]string{
		"unknown proxy":      "proxies: [{name: q, url: 'socks5://198.51.100.7:1080'}]" + sim,
		"dup proxy":          "proxies: [{name: p, url: 'socks5://198.51.100.7:1080'}, {name: p, url: 'socks5://198.51.100.8:1080'}]" + sim,
		"bad name":           "proxies: [{name: 'a b', url: 'socks5://198.51.100.7:1080'}]" + sim,
		"bad scheme":         "proxies: [{name: p, url: 'wireguard://x@192.0.2.1:1'}]" + sim,
		"no scheme":          "proxies: [{name: p, url: '198.51.100.7:1080'}]" + sim,
		"http subscription":  "proxies: [{name: p, url: 'http://sub.example.com/s'}]" + sim,
		"short refresh":      "proxies: [{name: p, url: 'https://sub.example.com/s', refresh: 1m}]" + sim,
		"proxy and egress":   "proxies: [{name: p, url: 'socks5://198.51.100.7:1080'}]\nsims: [{transport: {type: pcsc}, proxy: '198.51.100.7:1080', egress: {proxy: p}}]\n",
		"bad country":        "proxies: [{name: p, url: 'socks5://198.51.100.7:1080'}]\nsims: [{transport: {type: pcsc}, egress: {proxy: p, country: HKG}}]\n",
		"no probe targets":   "egress: {dns_targets: [], stun_targets: []}\nproxies: [{name: p, url: 'socks5://198.51.100.7:1080'}]" + sim,
		"bad probe target":   "egress: {dns_targets: ['1.1.1.1']}\nproxies: [{name: p, url: 'socks5://198.51.100.7:1080'}]" + sim,
		"tiny interval":      "egress: {check_interval: 1s}\nproxies: [{name: p, url: 'socks5://198.51.100.7:1080'}]" + sim,
		"bad log level":      "egress: {log_level: loud}\nproxies: [{name: p, url: 'socks5://198.51.100.7:1080'}]" + sim,
		"unknown egress key": "proxies: [{name: p, url: 'socks5://198.51.100.7:1080'}]\nsims: [{transport: {type: pcsc}, egress: {proxy: p, fallback: direct}}]\n",
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := "proxies: [{name: p, url: 'http://127.0.0.1:8000/sub'}]" + sim
	if _, err := Parse([]byte(ok)); err != nil {
		t.Errorf("loopback http subscription rejected: %v", err)
	}
}

func TestNotifyRetryAndPrivacyConfig(t *testing.T) {
	cfg, err := Parse([]byte(`
sims: [{id: a, transport: {type: pcsc}}]
notify:
  telegram: {bot_token: "1:fake", chat_id: "1", mask_codes: true}
  webhook: {url: "https://hooks.example.test/x", include_body: false}
  retry: {initial: 2s, max_backoff: 10m, max_age: 12h}
`))
	if err != nil {
		t.Fatal(err)
	}
	n := cfg.Notify
	if !n.Telegram.MaskCodes || !n.Telegram.BodyIncluded() || n.Webhook.BodyIncluded() {
		t.Fatalf("privacy %+v %+v", n.Telegram.Privacy, n.Webhook.Privacy)
	}
	if n.Retry.Initial != 2*time.Second || n.Retry.MaxBackoff != 10*time.Minute || n.Retry.MaxAge != 12*time.Hour || n.Retention != 7*24*time.Hour {
		t.Fatalf("retry %+v retention %v", n.Retry, n.Retention)
	}
}

// The reassembly settings of the previous model are deprecated no-ops:
// still accepted with any value so existing configurations load, and
// reported for a startup warning.
func TestSMSConcatConfig(t *testing.T) {
	cfg, err := Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMS.ConcatTimeout != DefaultConcatTimeout || len(cfg.SMS.DeprecatedKeys()) != 0 {
		t.Fatalf("defaults %+v %v", cfg.SMS, cfg.SMS.DeprecatedKeys())
	}
	if _, err := Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\nsms: {concat_timeout: 1s}\n")); err == nil {
		t.Fatal("tiny concat_timeout accepted")
	}
	old, err := Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\nsms: {concat_timeout: 168h, concat_scts_window: 5m, concat_part_spread: 0, concat_hold: 11m}\n"))
	if err != nil {
		t.Fatalf("configuration of the previous release rejected: %v", err)
	}
	if old.SMS.ConcatTimeout != 168*time.Hour {
		t.Fatalf("concat_timeout %v", old.SMS.ConcatTimeout)
	}
	if got := old.SMS.DeprecatedKeys(); len(got) != 3 || got[0] != "sms.concat_scts_window" || got[1] != "sms.concat_part_spread" || got[2] != "sms.concat_hold" {
		t.Fatalf("deprecated keys %v", got)
	}
}

func TestRecoveryConfig(t *testing.T) {
	cfg, err := Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r := cfg.Recovery; r.Disabled || r.InitialBackoff != 5*time.Second || r.MaxBackoff != 10*time.Minute || r.GiveUpAfter != 0 || r.StableAfter != 10*time.Minute {
		t.Fatalf("defaults %+v", r)
	}
	cfg, err = Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\nrecovery: {max_backoff: 2m, give_up_after: 6h}\n"))
	if err != nil || cfg.Recovery.MaxBackoff != 2*time.Minute || cfg.Recovery.GiveUpAfter != 6*time.Hour {
		t.Fatalf("%+v %v", cfg.Recovery, err)
	}
	if _, err := Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\nrecovery: {initial_backoff: 1h, max_backoff: 1m}\n")); err == nil {
		t.Fatal("initial_backoff > max_backoff accepted")
	}
}

func TestHealthConfig(t *testing.T) {
	cfg, err := Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\n"))
	if err != nil || cfg.Health.AlertAfter != 10*time.Minute || cfg.Health.SelfCheckInterval != 0 || cfg.Health.DisableAlerts {
		t.Fatalf("defaults %+v %v", cfg.Health, err)
	}
	cfg, err = Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\nhealth: {alert_after: 30m, self_check_interval: 15m}\n"))
	if err != nil || cfg.Health.AlertAfter != 30*time.Minute || cfg.Health.SelfCheckInterval != 15*time.Minute {
		t.Fatalf("%+v %v", cfg.Health, err)
	}
	for _, bad := range []string{"health: {alert_after: 10s}", "health: {self_check_interval: 5s}", "health: {self_check_interval: -1m}"} {
		if _, err := Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\n" + bad + "\n")); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

func TestWebhookDefaultsToHTTPS(t *testing.T) {
	parse := func(hook string) (*Config, error) {
		return Parse([]byte("sims: [{id: a, transport: {type: pcsc}}]\nnotify:\n  webhook: " + hook + "\n"))
	}
	cfg, err := parse(`{url: "hooks.example.test/sms"}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Notify.Webhook.URL; got != "https://hooks.example.test/sms" {
		t.Fatalf("url = %q, want https default", got)
	}
	if !cfg.Notify.Webhook.EffectivePrivacy().BodyIncluded() {
		t.Fatal("https webhook should include body by default")
	}
	for _, ok := range []string{`{url: "http://127.0.0.1:9000/x"}`, `{url: "http://localhost/x"}`, `{url: "http://[::1]/x"}`} {
		if _, err := parse(ok); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{`{url: "http://192.0.2.10/x"}`, `{url: "http://hooks.example.test/x"}`, `{url: "ftp://hooks.example.test/x"}`, `{url: ""}`} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	cfg, err = parse(`{url: "http://192.0.2.10/x", allow_insecure_http: true}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notify.Webhook.EffectivePrivacy().BodyIncluded() {
		t.Fatal("insecure remote http should hide body by default")
	}
}

func TestWebTLSDefault(t *testing.T) {
	cfg, err := Parse([]byte("sims: [{transport: {type: pcsc}}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Web.TLSEnabled() || cfg.Web.TLS != "auto" {
		t.Fatalf("tls default = %q", cfg.Web.TLS)
	}
	cfg, err = Parse([]byte("web: {tls: \"off\"}\nsims: [{transport: {type: pcsc}}]\n"))
	if err != nil || cfg.Web.TLSEnabled() {
		t.Fatalf("tls off: %v", err)
	}
	for _, bad := range []string{"web: {tls: maybe}\n", "web: {tls: \"off\", tls_cert: a, tls_key: b}\n"} {
		if _, err := Parse([]byte(bad + "sims: [{transport: {type: pcsc}}]\n")); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestEgressCountryURL(t *testing.T) {
	const prefix = "proxies: [{name: p, url: 'socks5://127.0.0.1:1080'}]\nsims:\n  - transport: {type: pcsc}\n    egress: {proxy: p, "
	for _, fields := range []string{
		"country_url: 'https://geo.example.test'",
		"country: US, country_url: 'http://geo.example.test'",
		"country: US, country_url: 'https://name:pw@geo.example.test'",
		"country: US, country_url: 'https:///geo'",
	} {
		if _, err := Parse([]byte(prefix + fields + "}")); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
	for _, fields := range []string{"country: us", "country: us, country_url: 'https://geo.example.test'"} {
		c, err := Parse([]byte(prefix + fields + "}"))
		if err != nil || c.SIMs[0].Egress.Country != "US" {
			t.Fatalf("%s: %v", fields, err)
		}
	}
}
