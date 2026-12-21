// Package config loads the vowifid YAML configuration.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultListen is the web panel address used when web.listen is empty.
const DefaultListen = "127.0.0.1:7575"

// Config is the top-level vowifid configuration.
type Config struct {
	DataDir string `yaml:"data_dir"`
	Web     Web    `yaml:"web"`
	Notify  Notify `yaml:"notify"`
	SMS     SMS    `yaml:"sms"`
	// Recovery configures unattended restarts of failed SIM sessions.
	Recovery Recovery `yaml:"recovery"`
	// Health configures per-SIM service monitoring and alerts.
	Health Health `yaml:"health"`
	// Backup configures periodic SQLite backups into data_dir/backups.
	Backup Backup `yaml:"backup"`
	// Egress holds proxy-core settings shared by all SIMs.
	Egress Egress `yaml:"egress"`
	// Proxies is the proxy library SIMs pick their egress from.
	Proxies []Proxy `yaml:"proxies"`
	SIMs    []SIM   `yaml:"sims"`
}

// Egress configures the external proxy core (sing-box, optionally chained to
// Xray-core) and the UDP health check. vowifid only runs these as separate
// executables; it never links them.
type Egress struct {
	SingBox       string        `yaml:"sing_box"`  // executable; default "sing-box" in PATH
	Xray          string        `yaml:"xray"`      // optional executable for REALITY / XHTTP
	LogLevel      string        `yaml:"log_level"` // sing-box log level; default warn
	CheckInterval time.Duration `yaml:"check_interval"`
	CheckTimeout  time.Duration `yaml:"check_timeout"`
	FailThreshold int           `yaml:"fail_threshold"` // consecutive failed checks before the SIM is stopped
	DNSTargets    []string      `yaml:"dns_targets"`
	DNSQuery      string        `yaml:"dns_query"`
	STUNTargets   []string      `yaml:"stun_targets"`
}

// Proxy is one named entry of the proxy library. URL is a socks5:// URL, a
// share link (vless://, vmess://, trojan://, ss://, hysteria2://, tuic://)
// or an http(s) subscription URL returning a base64 list of share links.
type Proxy struct {
	Name    string        `yaml:"name"`
	URL     string        `yaml:"url"`
	Refresh time.Duration `yaml:"refresh"` // subscriptions only; default 6h
}

// Kind classifies the entry: "socks5", "link" or "subscription".
func (p Proxy) Kind() string {
	scheme, _, _ := strings.Cut(strings.TrimSpace(p.URL), "://")
	switch strings.ToLower(scheme) {
	case "socks5", "socks":
		return "socks5"
	case "http", "https":
		return "subscription"
	}
	return "link"
}

// SIMEgress selects a SIM's egress from the proxy library.
type SIMEgress struct {
	Proxy   string `yaml:"proxy"`   // name of a proxies entry
	Node    string `yaml:"node"`    // node name inside a subscription, or "auto" (default)
	Country string `yaml:"country"` // ISO 3166 alpha-2, display only
}

// DefaultConcatTimeout bounds how long parts of a multipart SMS wait.
const DefaultConcatTimeout = 24 * time.Hour

// DefaultConcatSCTSWindow bounds how far apart the service-centre
// timestamps of two parts of one multipart SMS may be.
const DefaultConcatSCTSWindow = 5 * time.Minute

// SMS configures inbound SMS handling.
type SMS struct {
	// ConcatTimeout: after this, a multipart SMS with parts still missing is
	// stored (and notified) with an "[incomplete]" marker. Default 24h.
	ConcatTimeout time.Duration `yaml:"concat_timeout"`
	// ConcatSCTSWindow: two parts whose service-centre timestamps differ by
	// more than this never belong to one message (a reused reference).
	// Default 5m, 1s to 1h.
	ConcatSCTSWindow time.Duration `yaml:"concat_scts_window"`
	// ConcatPartSpread: a message whose parts' service-centre timestamps
	// are closer than this is completed as soon as its last part arrives;
	// one whose parts are further apart (but within concat_scts_window)
	// waits ConcatHold for competing parts. 0 holds every multipart SMS.
	// Unset: DefaultConcatPartSpread; 0 to concat_scts_window.
	ConcatPartSpread *time.Duration `yaml:"concat_part_spread"`
	// ConcatHold: how long such a message waits. Default 30s, 1s to 10m.
	ConcatHold time.Duration `yaml:"concat_hold"`
}

// DefaultConcatPartSpread and DefaultConcatHold: see SMS.
const (
	DefaultConcatPartSpread = time.Minute
	DefaultConcatHold       = 30 * time.Second
)

// Recovery: a SIM whose session ends on its own (reader / serial error, card
// removed, repeated IKE failures) is restarted with exponential backoff.
type Recovery struct {
	Disabled       bool          `yaml:"disabled"`
	InitialBackoff time.Duration `yaml:"initial_backoff"` // default 5s
	MaxBackoff     time.Duration `yaml:"max_backoff"`     // default 10m
	// GiveUpAfter stops retrying after failing continuously this long
	// (0, the default, retries forever). Time spent waiting for an absent
	// reader / serial device counts: it is measured from the first failure.
	GiveUpAfter time.Duration `yaml:"give_up_after"`
	// DeviceTimeout gives up after the reader / serial device has been
	// absent this long while a restart is due (0, the default: wait for it
	// indefinitely, bounded only by GiveUpAfter).
	DeviceTimeout time.Duration `yaml:"device_timeout"`
	// StableAfter: this long in phase ready resets the backoff (default 10m).
	StableAfter time.Duration `yaml:"stable_after"`
	// Authentication failures (IKE peer authentication, EAP failure,
	// SIM-rejected AKA challenge) are retried slowly to protect the SIM
	// and the subscription: the first retry waits AuthFailureMinBackoff
	// (default 5m; a floor applied after jitter, and it wins over a smaller
	// max_backoff), doubling per consecutive authentication failure up to
	// AuthFailureMaxBackoff (default 1h, never below the floor). After
	// AuthFailureGiveUp consecutive authentication failures (default 10;
	// -1 never) recovery gives up until a manual start. An AKA
	// resynchronisation (AUTS) is not an authentication failure.
	AuthFailureMinBackoff time.Duration `yaml:"auth_failure_min_backoff"`
	AuthFailureMaxBackoff time.Duration `yaml:"auth_failure_max_backoff"`
	AuthFailureGiveUp     int           `yaml:"auth_failure_give_up"`
}

// ApplyDefaults fills unset durations.
func (r *Recovery) ApplyDefaults() {
	if r.InitialBackoff == 0 {
		r.InitialBackoff = 5 * time.Second
	}
	if r.MaxBackoff == 0 {
		r.MaxBackoff = 10 * time.Minute
	}
	if r.MaxBackoff < r.InitialBackoff {
		r.MaxBackoff = r.InitialBackoff
	}
	if r.StableAfter == 0 {
		r.StableAfter = 10 * time.Minute
	}
	if r.AuthFailureMinBackoff == 0 {
		r.AuthFailureMinBackoff = 5 * time.Minute
	}
	if r.AuthFailureMaxBackoff == 0 {
		r.AuthFailureMaxBackoff = time.Hour
	}
	if r.AuthFailureMaxBackoff < r.AuthFailureMinBackoff {
		r.AuthFailureMaxBackoff = r.AuthFailureMinBackoff
	}
	if r.AuthFailureGiveUp == 0 {
		r.AuthFailureGiveUp = 10
	}
}

// Health: each SIM the user wants running is watched (IMS registration,
// tunnel, egress, recovery); one that stays unhealthy for AlertAfter is
// reported through notify, once per episode, with a recovery notice.
type Health struct {
	// AlertAfter: unhealthy this long before an alert (default 10m, >= 1m).
	AlertAfter time.Duration `yaml:"alert_after"`
	// DisableAlerts keeps monitoring (status / panel) but sends nothing.
	DisableAlerts bool `yaml:"disable_alerts"`
	// SelfCheckInterval: while healthy, ask the core to verify the IMS path
	// (OPTIONS, or a re-REGISTER when the binding is close to expiry) this
	// often. 0 (default) disables it; minimum 1m.
	SelfCheckInterval time.Duration `yaml:"self_check_interval"`
}

// ApplyDefaults fills unset values.
func (h *Health) ApplyDefaults() {
	if h.AlertAfter == 0 {
		h.AlertAfter = 10 * time.Minute
	}
}

// Backup: a consistent copy of the database (VACUUM INTO) every Interval
// (default 24h) into data_dir/backups, keeping the newest Keep (default 7).
type Backup struct {
	Disabled bool          `yaml:"disabled"`
	Interval time.Duration `yaml:"interval"`
	Keep     int           `yaml:"keep"`
}

// Web configures the HTTP panel and JSON API.
type Web struct {
	Listen   string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	Token    string `yaml:"token"`
	TLSCert  string `yaml:"tls_cert"`
	TLSKey   string `yaml:"tls_key"`
	// TLS is "auto" (default) or "off". With auto and no tls_cert/tls_key,
	// vowifid serves HTTPS with a self-signed certificate it creates and
	// keeps in data_dir/tls. "off" serves plain HTTP.
	TLS string `yaml:"tls"`
}

// TLSEnabled reports whether the panel is served over HTTPS.
func (w Web) TLSEnabled() bool { return w.TLSCert != "" || w.TLS != "off" }

// Notify configures outbound notifications on incoming SMS / calls. They
// go through a persistent outbox and are retried with exponential backoff.
type Notify struct {
	Telegram *Telegram `yaml:"telegram"`
	Webhook  *Webhook  `yaml:"webhook"`
	Retry    Retry     `yaml:"retry"`
	// Retention: delivered and failed outbox rows are deleted after this
	// (default 7d); pending rows are kept until delivered or failed.
	Retention time.Duration `yaml:"retention"`
}

// Retry bounds notification redelivery: initial delay, doubling up to
// MaxBackoff, giving up MaxAge after the event was queued.
type Retry struct {
	Initial    time.Duration `yaml:"initial"`     // default 5s
	MaxBackoff time.Duration `yaml:"max_backoff"` // default 30m
	MaxAge     time.Duration `yaml:"max_age"`     // default 24h
}

// Privacy controls what a channel receives.
type Privacy struct {
	// IncludeBody sends the SMS text. Unset, it defaults to true (the
	// gateway's purpose is forwarding SMS, verification codes included),
	// except for a webhook over plain http:// to a non-loopback host, where
	// it defaults to false so message text never crosses a network in clear
	// text unless explicitly allowed. false sends only sender, SIM and time.
	IncludeBody *bool `yaml:"include_body"`
	// MaskCodes replaces the digits of likely one-time codes (runs of 4-8
	// digits) with '*'.
	MaskCodes bool `yaml:"mask_codes"`
}

// BodyIncluded applies the default (true).
func (p Privacy) BodyIncluded() bool { return p.IncludeBody == nil || *p.IncludeBody }

// EffectivePrivacy is the webhook's privacy with the transport-dependent
// include_body default applied (see Privacy.IncludeBody).
func (w Webhook) EffectivePrivacy() Privacy {
	p := w.Privacy
	if p.IncludeBody == nil && w.PlainHTTP() {
		no := false
		p.IncludeBody = &no
	}
	return p
}

// PlainHTTP reports a webhook URL that is http:// to a non-loopback host.
func (w Webhook) PlainHTTP() bool {
	u, err := url.Parse(w.URL)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

type Telegram struct {
	BotToken string `yaml:"bot_token"`
	ChatID   string `yaml:"chat_id"`
	APIBase  string `yaml:"api_base"` // default https://api.telegram.org
	Privacy  `yaml:",inline"`
}

type Webhook struct {
	// URL is the endpoint. A URL without a scheme gets https://. Plain
	// http:// is accepted only for loopback hosts, or for remote hosts when
	// AllowInsecureHTTP is set.
	URL     string            `yaml:"url"`
	Headers map[string]string `yaml:"headers"`
	// AllowInsecureHTTP permits http:// to a non-loopback host. Headers
	// (tokens) and any included text then cross the network in clear text.
	AllowInsecureHTTP bool `yaml:"allow_insecure_http"`
	Privacy           `yaml:",inline"`
}

// ApplyDefaults fills unset retry and retention values.
func (n *Notify) ApplyDefaults() {
	if n.Retry.Initial == 0 {
		n.Retry.Initial = 5 * time.Second
	}
	if n.Retry.MaxBackoff == 0 {
		n.Retry.MaxBackoff = 30 * time.Minute
	}
	if n.Retry.MaxAge == 0 {
		n.Retry.MaxAge = 24 * time.Hour
	}
	if n.Retention == 0 {
		n.Retention = 7 * 24 * time.Hour
	}
}

// SIM is one card and the VoWiFi session that uses it.
type SIM struct {
	ID        string    `yaml:"id"`
	Transport Transport `yaml:"transport"`
	// Proxy is a SOCKS5 host:port; ePDG traffic egresses there, e.g. a VPS
	// in the SIM's home country.
	Proxy string `yaml:"proxy"`
	// Egress is the managed alternative to Proxy: a proxies entry run
	// through sing-box (or used directly for plain SOCKS5), health-checked,
	// failing closed.
	Egress           *SIMEgress `yaml:"egress"`
	EPDG             string     `yaml:"epdg"`
	EPDGPort         int        `yaml:"epdg_port"`
	IMEI             string     `yaml:"imei"`
	CarrierOverrides string     `yaml:"carrier_overrides"`      // inline YAML
	CarrierFile      string     `yaml:"carrier_overrides_file"` // path to YAML
	AutoStart        *bool      `yaml:"auto_start"`
	// Card fields that override (or replace) what is probed from the SIM.
	Card map[string]string `yaml:"card"`
}

// Transport selects how APDUs reach the card.
type Transport struct {
	Type           string        `yaml:"type"`   // "at" or "pcsc"
	Device         string        `yaml:"device"` // AT: serial device, e.g. /dev/ttyUSB2
	Baud           int           `yaml:"baud"`
	Reader         string        `yaml:"reader"` // PC/SC: reader name substring
	LogicalChannel bool          `yaml:"logical_channel"`
	StripLe        bool          `yaml:"strip_le"`
	Timeout        time.Duration `yaml:"timeout"`
}

var (
	proxyNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	countryPattern   = regexp.MustCompile(`^[A-Z]{2}$`)
	linkSchemes      = map[string]bool{"vless": true, "vmess": true, "trojan": true, "ss": true, "hysteria2": true, "hy2": true, "tuic": true, "socks5": true, "socks": true}
	simIDPattern     = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	imeiPattern      = regexp.MustCompile(`^[0-9]{14,16}$`)
	allowedFields    = map[string]bool{"imsi": true, "mcc": true, "mnc": true, "iccid": true, "usim_aid": true, "isim_aid": true, "msisdn": true, "private_identity": true, "public_identity": true, "home_domain": true, "smsc": true, "smsc_target": true, "gid1": true, "gid2": true, "spn": true}
)

// Load reads and validates path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	base := filepath.Dir(path)
	for i := range cfg.SIMs {
		if file := cfg.SIMs[i].CarrierFile; file != "" {
			if !filepath.IsAbs(file) {
				file = filepath.Join(base, file)
			}
			data, err := os.ReadFile(file)
			if err != nil {
				return nil, fmt.Errorf("sim %s: carrier_overrides_file: %w", cfg.SIMs[i].ID, err)
			}
			cfg.SIMs[i].CarrierOverrides = string(data)
		}
	}
	return cfg, nil
}

// Parse decodes and validates YAML, applying defaults.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	decoder := yaml.NewDecoder(strings.NewReader(string(raw)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, err
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "/var/lib/vowifid"
	}
	if cfg.Web.Listen == "" {
		cfg.Web.Listen = DefaultListen
	}

	return &cfg, cfg.Validate()
}

// Validate checks the configuration for mistakes that would otherwise fail
// late (or insecurely).
func (c *Config) Validate() error {
	if len(c.SIMs) == 0 {
		return errors.New("at least one entry under sims is required")
	}
	c.Egress.applyDefaults()
	if r := c.Recovery; r.InitialBackoff < 0 || r.MaxBackoff < 0 || r.GiveUpAfter < 0 || r.DeviceTimeout < 0 || r.StableAfter < 0 || r.AuthFailureMinBackoff < 0 || r.AuthFailureMaxBackoff < 0 || (r.MaxBackoff > 0 && r.InitialBackoff > r.MaxBackoff) {
		return errors.New("recovery: durations must be positive and initial_backoff <= max_backoff")
	}
	c.Recovery.ApplyDefaults()
	c.Health.ApplyDefaults()
	if c.Health.AlertAfter < time.Minute || c.Health.SelfCheckInterval < 0 || (c.Health.SelfCheckInterval > 0 && c.Health.SelfCheckInterval < time.Minute) {
		return errors.New("health: alert_after must be at least 1m and self_check_interval 0 or at least 1m")
	}
	if c.Backup.Interval == 0 {
		c.Backup.Interval = 24 * time.Hour
	}
	if c.Backup.Keep == 0 {
		c.Backup.Keep = 7
	}
	if c.Backup.Interval < time.Hour || c.Backup.Keep < 1 {
		return errors.New("backup: interval must be at least 1h and keep at least 1")
	}
	if c.SMS.ConcatTimeout == 0 {
		c.SMS.ConcatTimeout = DefaultConcatTimeout
	}
	if c.SMS.ConcatTimeout < time.Minute {
		return errors.New("sms: concat_timeout must be at least 1m")
	}
	if c.SMS.ConcatSCTSWindow == 0 {
		c.SMS.ConcatSCTSWindow = DefaultConcatSCTSWindow
	}
	if c.SMS.ConcatSCTSWindow < time.Second || c.SMS.ConcatSCTSWindow > time.Hour {
		return errors.New("sms: concat_scts_window must be between 1s and 1h")
	}
	if c.SMS.ConcatPartSpread == nil {
		d := DefaultConcatPartSpread
		if d > c.SMS.ConcatSCTSWindow {
			d = c.SMS.ConcatSCTSWindow
		}
		c.SMS.ConcatPartSpread = &d
	}
	if *c.SMS.ConcatPartSpread < 0 || *c.SMS.ConcatPartSpread > c.SMS.ConcatSCTSWindow {
		return errors.New("sms: concat_part_spread must be between 0 and concat_scts_window")
	}
	if c.SMS.ConcatHold == 0 {
		c.SMS.ConcatHold = DefaultConcatHold
	}
	if c.SMS.ConcatHold < time.Second || c.SMS.ConcatHold > 10*time.Minute || c.SMS.ConcatHold >= c.SMS.ConcatTimeout {
		return errors.New("sms: concat_hold must be between 1s and 10m and shorter than concat_timeout")
	}
	for i := range c.Proxies {
		if c.Proxies[i].Refresh == 0 {
			c.Proxies[i].Refresh = 6 * time.Hour
		}
	}
	proxies, err := c.validateProxies()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for i := range c.SIMs {
		s := &c.SIMs[i]
		if s.ID == "" {
			s.ID = fmt.Sprintf("sim%d", i+1)
		}
		if !simIDPattern.MatchString(s.ID) {
			return fmt.Errorf("sim %q: id must match %s", s.ID, simIDPattern)
		}
		if seen[s.ID] {
			return fmt.Errorf("sim %q: duplicate id", s.ID)
		}
		seen[s.ID] = true
		switch s.Transport.Type {
		case "at":
			if s.Transport.Device == "" {
				return fmt.Errorf("sim %s: transport.device is required for at", s.ID)
			}
		case "pcsc":
		default:
			return fmt.Errorf("sim %s: transport.type must be at or pcsc", s.ID)
		}
		if s.Proxy != "" {
			proxy := strings.TrimPrefix(s.Proxy, "socks5://")
			if _, _, err := net.SplitHostPort(proxy); err != nil {
				return fmt.Errorf("sim %s: proxy must be SOCKS5 host:port", s.ID)
			}
			s.Proxy = proxy
		}
		if e := s.Egress; e != nil {
			if s.Proxy != "" {
				return fmt.Errorf("sim %s: set either proxy or egress, not both", s.ID)
			}
			if !proxies[e.Proxy] {
				return fmt.Errorf("sim %s: egress.proxy %q is not in proxies", s.ID, e.Proxy)
			}
			e.Country = strings.ToUpper(strings.TrimSpace(e.Country))
			if e.Country != "" && !countryPattern.MatchString(e.Country) {
				return fmt.Errorf("sim %s: egress.country must be a two-letter ISO code", s.ID)
			}
			e.Node = strings.TrimSpace(e.Node)
			if e.Node == "" {
				e.Node = "auto"
			}
		}
		if s.EPDGPort < 0 || s.EPDGPort > 65535 {
			return fmt.Errorf("sim %s: epdg_port out of range", s.ID)
		}
		if s.IMEI != "" && !imeiPattern.MatchString(s.IMEI) {
			return fmt.Errorf("sim %s: imei must be 14-16 digits", s.ID)
		}
		for key := range s.Card {
			if !allowedFields[key] {
				return fmt.Errorf("sim %s: unknown card field %q", s.ID, key)
			}
		}
	}
	hasAuth := c.Web.Token != "" || (c.Web.Username != "" && c.Web.Password != "")
	if !hasAuth && !loopback(c.Web.Listen) {
		return errors.New("web: set token or username/password when listening on a non-loopback address")
	}
	if (c.Web.Username == "") != (c.Web.Password == "") {
		return errors.New("web: username and password must be set together")
	}
	if (c.Web.TLSCert == "") != (c.Web.TLSKey == "") {
		return errors.New("web: tls_cert and tls_key must be set together")
	}
	switch c.Web.TLS {
	case "", "auto":
		c.Web.TLS = "auto"
	case "off":
		if c.Web.TLSCert != "" {
			return errors.New("web: tls: off conflicts with tls_cert")
		}
	default:
		return errors.New(`web.tls must be "auto" or "off"`)
	}
	c.Notify.ApplyDefaults()
	if r := c.Notify.Retry; r.Initial < 0 || r.MaxBackoff < r.Initial || r.MaxAge < r.Initial {
		return errors.New("notify.retry: need 0 < initial <= max_backoff and initial <= max_age")
	}
	if c.Notify.Retention < time.Hour {
		return errors.New("notify.retention must be at least 1h")
	}
	if t := c.Notify.Telegram; t != nil && (t.BotToken == "" || t.ChatID == "") {
		return errors.New("notify.telegram: bot_token and chat_id are required")
	}
	if w := c.Notify.Webhook; w != nil {
		if err := w.normalizeURL(); err != nil {
			return err
		}
	}
	return nil
}

func (e *Egress) applyDefaults() {
	if e.SingBox == "" {
		e.SingBox = "sing-box"
	}
	if e.LogLevel == "" {
		e.LogLevel = "warn"
	}
	if e.CheckInterval == 0 {
		e.CheckInterval = time.Minute
	}
	if e.CheckTimeout == 0 {
		e.CheckTimeout = 8 * time.Second
	}
	if e.FailThreshold == 0 {
		e.FailThreshold = 2
	}
	if e.DNSTargets == nil {
		e.DNSTargets = []string{"1.1.1.1:53"}
	}
	if e.STUNTargets == nil {
		e.STUNTargets = []string{"stun.cloudflare.com:3478"}
	}
	if e.DNSQuery == "" {
		e.DNSQuery = "example.com"
	}
}

func (c *Config) validateProxies() (map[string]bool, error) {
	e := c.Egress
	if e.CheckInterval < 5*time.Second || e.CheckTimeout < time.Second || e.CheckTimeout > time.Minute {
		return nil, errors.New("egress: check_interval must be >= 5s and check_timeout 1s..1m")
	}
	if e.FailThreshold < 1 {
		return nil, errors.New("egress: fail_threshold must be >= 1")
	}
	switch e.LogLevel {
	case "trace", "debug", "info", "warn", "error", "fatal", "panic":
	default:
		return nil, errors.New("egress: log_level must be a sing-box log level")
	}
	if len(e.DNSTargets)+len(e.STUNTargets) == 0 {
		return nil, errors.New("egress: at least one dns_targets or stun_targets entry is required")
	}
	for _, target := range append(append([]string{}, e.DNSTargets...), e.STUNTargets...) {
		if _, port, err := net.SplitHostPort(target); err != nil || port == "" {
			return nil, fmt.Errorf("egress: probe target %q must be host:port", target)
		}
	}
	names := map[string]bool{}
	for i := range c.Proxies {
		p := &c.Proxies[i]
		p.URL = strings.TrimSpace(p.URL)
		if !proxyNamePattern.MatchString(p.Name) {
			return nil, fmt.Errorf("proxies[%d]: name must match %s", i, proxyNamePattern)
		}
		if names[p.Name] {
			return nil, fmt.Errorf("proxies: duplicate name %q", p.Name)
		}
		names[p.Name] = true
		scheme, _, ok := strings.Cut(p.URL, "://")
		scheme = strings.ToLower(scheme)
		switch {
		case !ok:
			return nil, fmt.Errorf("proxy %s: url must be socks5://, a share link or an http(s) subscription URL", p.Name)
		case scheme == "https":
		case scheme == "http":
			// Subscriptions carry credentials: plain HTTP only to this host.
			u, err := url.Parse(p.URL)
			if err != nil || !loopback(net.JoinHostPort(u.Hostname(), "0")) && u.Hostname() != "localhost" {
				return nil, fmt.Errorf("proxy %s: subscription must use https (http only for localhost)", p.Name)
			}
		case linkSchemes[scheme]:
		default:
			return nil, fmt.Errorf("proxy %s: unsupported scheme %q", p.Name, scheme)
		}
		if p.Kind() == "subscription" && p.Refresh < 5*time.Minute {
			return nil, fmt.Errorf("proxy %s: refresh must be at least 5m", p.Name)
		}
	}
	return names, nil
}

func loopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// AutoStartEnabled defaults to true.
func (s SIM) AutoStartEnabled() bool { return s.AutoStart == nil || *s.AutoStart }

// normalizeURL defaults the scheme to https and refuses plain http to a
// remote host unless allow_insecure_http is set.
func (w *Webhook) normalizeURL() error {
	raw := strings.TrimSpace(w.URL)
	if raw == "" {
		return errors.New("notify.webhook: url is required")
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		if strings.Contains(raw, "://") {
			return errors.New("notify.webhook: url must be https (or http to a loopback host)")
		}
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("notify.webhook: invalid url")
	}
	w.URL = raw
	if w.PlainHTTP() && !w.AllowInsecureHTTP {
		return errors.New("notify.webhook: plain http:// to a remote host is refused; use https://, or set allow_insecure_http: true")
	}
	return nil
}
