// Package config loads the vowifid YAML configuration.
package config

import (
	"errors"
	"fmt"
	"net"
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
	SIMs    []SIM  `yaml:"sims"`
}

// Web configures the HTTP panel and JSON API.
type Web struct {
	Listen   string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	Token    string `yaml:"token"`
	TLSCert  string `yaml:"tls_cert"`
	TLSKey   string `yaml:"tls_key"`
}

// Notify configures outbound notifications on incoming SMS / calls.
type Notify struct {
	Telegram *Telegram `yaml:"telegram"`
	Webhook  *Webhook  `yaml:"webhook"`
}

type Telegram struct {
	BotToken string `yaml:"bot_token"`
	ChatID   string `yaml:"chat_id"`
	APIBase  string `yaml:"api_base"` // default https://api.telegram.org
}

type Webhook struct {
	URL     string            `yaml:"url"`
	Headers map[string]string `yaml:"headers"`
}

// SIM is one card and the VoWiFi session that uses it.
type SIM struct {
	ID        string    `yaml:"id"`
	Transport Transport `yaml:"transport"`
	// Proxy is a SOCKS5 host:port; ePDG traffic egresses there, e.g. a VPS
	// in the SIM's home country.
	Proxy            string `yaml:"proxy"`
	EPDG             string `yaml:"epdg"`
	EPDGPort         int    `yaml:"epdg_port"`
	IMEI             string `yaml:"imei"`
	CarrierOverrides string `yaml:"carrier_overrides"`      // inline YAML
	CarrierFile      string `yaml:"carrier_overrides_file"` // path to YAML
	AutoStart        *bool  `yaml:"auto_start"`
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
	simIDPattern  = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	imeiPattern   = regexp.MustCompile(`^[0-9]{14,16}$`)
	allowedFields = map[string]bool{"imsi": true, "mcc": true, "mnc": true, "iccid": true, "usim_aid": true, "isim_aid": true, "msisdn": true, "private_identity": true, "public_identity": true, "home_domain": true, "smsc": true, "smsc_target": true, "gid1": true, "gid2": true, "spn": true}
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
	if t := c.Notify.Telegram; t != nil && (t.BotToken == "" || t.ChatID == "") {
		return errors.New("notify.telegram: bot_token and chat_id are required")
	}
	if w := c.Notify.Webhook; w != nil && !strings.HasPrefix(w.URL, "http://") && !strings.HasPrefix(w.URL, "https://") {
		return errors.New("notify.webhook: url must be http(s)")
	}
	return nil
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
