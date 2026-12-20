// Package egress manages per-SIM egress through an external proxy core.
//
// vowifid never links sing-box or Xray-core: it writes a private JSON config
// and runs the proxy core as a separate child process, then hands the
// child's local SOCKS5 port to the VoWiFi core. This file turns proxy share
// links into a protocol-neutral Node.
package egress

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Node is one proxy server parsed from a share link.
type Node struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"` // socks, vless, vmess, trojan, shadowsocks, hysteria2, tuic
	Server   string `json:"server"`
	Port     int    `json:"port"`

	Username string `json:"username,omitempty"` // socks
	Password string `json:"password,omitempty"` // socks, trojan, shadowsocks, hysteria2, tuic
	UUID     string `json:"uuid,omitempty"`     // vless, vmess, tuic
	Flow     string `json:"flow,omitempty"`     // vless
	Method   string `json:"method,omitempty"`   // shadowsocks
	Security string `json:"security,omitempty"` // vmess cipher
	AlterID  int    `json:"alter_id,omitempty"` // vmess

	Obfs         string `json:"obfs,omitempty"` // hysteria2: salamander
	ObfsPassword string `json:"obfs_password,omitempty"`
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`

	CongestionControl string `json:"congestion_control,omitempty"` // tuic
	UDPRelayMode      string `json:"udp_relay_mode,omitempty"`     // tuic

	TLS       *TLS       `json:"tls,omitempty"`
	Transport *Transport `json:"transport,omitempty"`
}

// TLS describes the client TLS (or REALITY) layer.
type TLS struct {
	ServerName  string   `json:"server_name,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
	DisableSNI  bool     `json:"disable_sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Reality     bool     `json:"reality,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortID     string   `json:"short_id,omitempty"`
	SpiderX     string   `json:"spider_x,omitempty"`
}

// Transport is the V2Ray-style stream transport.
type Transport struct {
	Type         string `json:"type"` // ws, grpc, http, httpupgrade, xhttp
	Host         string `json:"host,omitempty"`
	Path         string `json:"path,omitempty"`
	ServiceName  string `json:"service_name,omitempty"`
	Mode         string `json:"mode,omitempty"` // xhttp mode
	MaxEarlyData int    `json:"max_early_data,omitempty"`
}

// Schemes lists the share-link schemes ParseLink understands.
var Schemes = []string{"socks5", "socks", "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic"}

// IsShareLink reports whether raw starts with a supported scheme.
func IsShareLink(raw string) bool {
	scheme, _, ok := strings.Cut(strings.TrimSpace(raw), "://")
	if !ok {
		return false
	}
	scheme = strings.ToLower(scheme)
	for _, s := range Schemes {
		if s == scheme {
			return true
		}
	}
	return false
}

// ParseLink parses one share link. Unknown query parameters and unsupported
// values are rejected instead of silently ignored, so a link never produces
// a weaker connection than the one it describes.
func ParseLink(raw string) (*Node, error) {
	raw = strings.TrimSpace(raw)
	scheme, _, ok := strings.Cut(raw, "://")
	if !ok {
		return nil, errors.New("not a share link (missing scheme://)")
	}
	var (
		node *Node
		err  error
	)
	switch strings.ToLower(scheme) {
	case "socks5", "socks":
		node, err = parseSocks(raw)
	case "vless":
		node, err = parseVLESSOrTrojan(raw, "vless")
	case "trojan":
		node, err = parseVLESSOrTrojan(raw, "trojan")
	case "vmess":
		node, err = parseVMess(raw)
	case "ss":
		node, err = parseShadowsocks(raw)
	case "hysteria2", "hy2":
		node, err = parseHysteria2(raw)
	case "tuic":
		node, err = parseTUIC(raw)
	default:
		return nil, fmt.Errorf("unsupported share link scheme %q", scheme)
	}
	if err != nil {
		return nil, fmt.Errorf("%s link: %w", strings.ToLower(scheme), err)
	}
	if node.Name == "" {
		node.Name = net.JoinHostPort(node.Server, strconv.Itoa(node.Port))
	}
	return node, nil
}

// ---- helpers ----

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// Never echo the link: it carries credentials.
		return nil, errors.New("malformed URL")
	}
	return u, nil
}

func hostPort(u *url.URL, defaultPort int) (string, int, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, errors.New("missing server host")
	}
	portText := u.Port()
	if portText == "" {
		if defaultPort == 0 {
			return "", 0, errors.New("missing server port")
		}
		return host, defaultPort, nil
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("invalid server port")
	}
	return host, port, nil
}

// params flattens a query, rejecting repeated and unknown keys.
func params(q url.Values, allowed ...string) (map[string]string, error) {
	ok := map[string]bool{}
	for _, key := range allowed {
		ok[key] = true
	}
	keys := make([]string, 0, len(q))
	for key := range q {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, key := range keys {
		if !ok[key] {
			return nil, fmt.Errorf("unsupported parameter %q", key)
		}
		if len(q[key]) != 1 {
			return nil, fmt.Errorf("parameter %q given more than once", key)
		}
		out[key] = q[key][0]
	}
	return out, nil
}

func boolParam(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	}
	return false, fmt.Errorf("invalid boolean %q", value)
}

func splitList(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func fragment(u *url.URL) string { return strings.TrimSpace(u.Fragment) }

var fingerprints = map[string]bool{"chrome": true, "firefox": true, "safari": true, "ios": true, "android": true, "edge": true, "360": true, "qq": true, "random": true, "randomized": true}

func decodeBase64(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, text)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if out, err := enc.DecodeString(text); err == nil {
			return out, nil
		}
	}
	return nil, errors.New("invalid base64")
}

// ---- socks5 ----

func parseSocks(raw string) (*Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return nil, err
	}
	if _, err := params(u.Query()); err != nil {
		return nil, err
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("unexpected path")
	}
	host, port, err := hostPort(u, 1080)
	if err != nil {
		return nil, err
	}
	node := &Node{Name: fragment(u), Protocol: "socks", Server: host, Port: port}
	if u.User != nil {
		node.Username = u.User.Username()
		node.Password, _ = u.User.Password()
		if len(node.Username) > 255 || len(node.Password) > 255 {
			return nil, errors.New("username/password longer than 255 bytes")
		}
	}
	return node, nil
}

// ---- vless / trojan (shared V2Ray query format) ----

var streamParams = []string{"type", "security", "sni", "peer", "alpn", "fp", "pbk", "sid", "spx", "host", "path", "serviceName", "mode", "headerType", "allowInsecure", "insecure"}

func parseVLESSOrTrojan(raw, protocol string) (*Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return nil, err
	}
	allowed := append([]string{}, streamParams...)
	if protocol == "vless" {
		allowed = append(allowed, "encryption", "flow", "packetEncoding")
	}
	p, err := params(u.Query(), allowed...)
	if err != nil {
		return nil, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return nil, err
	}
	if u.User == nil || u.User.Username() == "" {
		if protocol == "vless" {
			return nil, errors.New("missing uuid")
		}
		return nil, errors.New("missing password")
	}
	node := &Node{Name: fragment(u), Protocol: protocol, Server: host, Port: port}
	if protocol == "vless" {
		node.UUID = u.User.Username()
		if !uuidLike(node.UUID) {
			return nil, errors.New("uuid is not a UUID")
		}
		if enc := p["encryption"]; enc != "" && enc != "none" {
			return nil, fmt.Errorf("unsupported encryption %q (only none)", enc)
		}
		switch flow := p["flow"]; flow {
		case "", "xtls-rprx-vision":
			node.Flow = flow
		default:
			return nil, fmt.Errorf("unsupported flow %q", flow)
		}
		if pe := p["packetEncoding"]; pe != "" && pe != "xudp" {
			return nil, fmt.Errorf("unsupported packetEncoding %q (only xudp)", pe)
		}
	} else {
		node.Password = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			node.Password += ":" + pw
		}
	}
	security := p["security"]
	if security == "" && protocol == "trojan" {
		security = "tls"
	}
	if err := applyStream(node, p, security); err != nil {
		return nil, err
	}
	if node.Flow != "" && (node.TLS == nil || (node.Transport != nil)) {
		return nil, errors.New("flow xtls-rprx-vision needs tls or reality over raw tcp")
	}
	if protocol == "trojan" && node.TLS != nil && node.TLS.Reality {
		return nil, errors.New("reality is only supported for vless")
	}
	return node, nil
}

func uuidLike(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
				return false
			}
		}
	}
	return true
}

// applyStream maps security/transport parameters shared by vless, trojan and vmess.
func applyStream(node *Node, p map[string]string, security string) error {
	insecure := false
	for _, key := range []string{"allowInsecure", "insecure"} {
		b, err := boolParam(p[key])
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		insecure = insecure || b
	}
	fp := strings.ToLower(p["fp"])
	if fp != "" && !fingerprints[fp] {
		return fmt.Errorf("unsupported fingerprint %q", fp)
	}
	sni := p["sni"]
	if sni == "" {
		sni = p["peer"]
	}
	switch security {
	case "", "none":
		for _, key := range []string{"sni", "peer", "alpn", "fp", "pbk", "sid", "spx"} {
			if p[key] != "" {
				return fmt.Errorf("parameter %q needs security=tls or reality", key)
			}
		}
		if insecure {
			return errors.New("allowInsecure needs security=tls")
		}
	case "tls":
		if p["pbk"] != "" || p["sid"] != "" || p["spx"] != "" {
			return errors.New("pbk/sid/spx need security=reality")
		}
		node.TLS = &TLS{ServerName: sni, Insecure: insecure, ALPN: splitList(p["alpn"]), Fingerprint: fp}
	case "reality":
		if p["pbk"] == "" {
			return errors.New("reality needs pbk (public key)")
		}
		if insecure {
			return errors.New("allowInsecure is meaningless with reality")
		}
		if fp == "" {
			fp = "chrome"
		}
		node.TLS = &TLS{ServerName: sni, Reality: true, PublicKey: p["pbk"], ShortID: p["sid"], SpiderX: p["spx"], Fingerprint: fp, ALPN: splitList(p["alpn"])}
	default:
		return fmt.Errorf("unsupported security %q", security)
	}
	network := strings.ToLower(p["type"])
	if ht := p["headerType"]; ht != "" && ht != "none" {
		if network == "grpc" && (ht == "gun" || ht == "multi") {
			// some exporters put the gRPC mode here
		} else {
			return fmt.Errorf("unsupported headerType %q", ht)
		}
	}
	switch network {
	case "", "tcp", "raw":
		for _, key := range []string{"host", "path", "serviceName", "mode"} {
			if p[key] != "" {
				return fmt.Errorf("parameter %q needs a non-tcp transport", key)
			}
		}
	case "ws":
		path, early, err := splitEarlyData(p["path"])
		if err != nil {
			return err
		}
		node.Transport = &Transport{Type: "ws", Host: p["host"], Path: path, MaxEarlyData: early}
	case "grpc":
		if m := p["mode"]; m != "" && m != "gun" {
			return fmt.Errorf("unsupported grpc mode %q (only gun)", m)
		}
		node.Transport = &Transport{Type: "grpc", ServiceName: p["serviceName"]}
	case "http", "h2":
		node.Transport = &Transport{Type: "http", Host: p["host"], Path: p["path"]}
	case "httpupgrade":
		node.Transport = &Transport{Type: "httpupgrade", Host: p["host"], Path: p["path"]}
	case "xhttp", "splithttp":
		if node.Protocol != "vless" {
			return errors.New("xhttp is only supported for vless")
		}
		switch m := p["mode"]; m {
		case "", "auto", "packet-up", "stream-up", "stream-one":
		default:
			return fmt.Errorf("unsupported xhttp mode %q", m)
		}
		node.Transport = &Transport{Type: "xhttp", Host: p["host"], Path: p["path"], Mode: p["mode"]}
	default:
		return fmt.Errorf("unsupported transport type %q", network)
	}
	if node.Transport != nil && node.Transport.Type != "grpc" && node.Transport.Type != "xhttp" && p["serviceName"] != "" {
		return errors.New("serviceName needs type=grpc")
	}
	if node.Transport != nil && node.Transport.Type != "xhttp" && p["mode"] != "" && node.Transport.Type != "grpc" {
		return errors.New("mode needs type=grpc or xhttp")
	}
	return nil
}

// splitEarlyData moves a "?ed=N" suffix out of a WebSocket path.
func splitEarlyData(path string) (string, int, error) {
	base, query, ok := strings.Cut(path, "?")
	if !ok {
		return path, 0, nil
	}
	values, err := url.ParseQuery(query)
	if err != nil || len(values) != 1 || len(values["ed"]) != 1 {
		return "", 0, errors.New("unsupported query in ws path (only ?ed=N)")
	}
	n, err := strconv.Atoi(values.Get("ed"))
	if err != nil || n < 0 || n > 65535 {
		return "", 0, errors.New("invalid ws early data size")
	}
	return base, n, nil
}

// ---- vmess (base64 JSON, "v2rayN" format) ----

var vmessKeys = map[string]bool{"v": true, "ps": true, "add": true, "port": true, "id": true, "aid": true, "scy": true, "net": true, "type": true, "host": true, "path": true, "tls": true, "sni": true, "alpn": true, "fp": true, "allowInsecure": true}

func parseVMess(raw string) (*Node, error) {
	body := raw[len("vmess://"):]
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	decoded, err := decodeBase64(body)
	if err != nil {
		return nil, errors.New("payload is not base64 JSON")
	}
	var fields map[string]any
	if err := json.Unmarshal(decoded, &fields); err != nil {
		return nil, errors.New("payload is not base64 JSON")
	}
	str := map[string]string{}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !vmessKeys[key] {
			return nil, fmt.Errorf("unsupported field %q", key)
		}
		switch v := fields[key].(type) {
		case string:
			str[key] = v
		case float64:
			str[key] = strconv.FormatFloat(v, 'f', -1, 64)
		case bool:
			str[key] = strconv.FormatBool(v)
		case nil:
		default:
			return nil, fmt.Errorf("field %q has an unsupported type", key)
		}
	}
	if v := str["v"]; v != "" && v != "2" {
		return nil, fmt.Errorf("unsupported version %q", v)
	}
	if str["add"] == "" {
		return nil, errors.New("missing server host")
	}
	port, err := strconv.Atoi(str["port"])
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid server port")
	}
	if !uuidLike(str["id"]) {
		return nil, errors.New("id is not a UUID")
	}
	node := &Node{Name: strings.TrimSpace(str["ps"]), Protocol: "vmess", Server: strings.Trim(str["add"], "[]"), Port: port, UUID: str["id"]}
	if aid := str["aid"]; aid != "" {
		if node.AlterID, err = strconv.Atoi(aid); err != nil || node.AlterID < 0 {
			return nil, errors.New("invalid aid")
		}
	}
	switch scy := str["scy"]; scy {
	case "", "auto":
		node.Security = "auto"
	case "aes-128-gcm", "chacha20-poly1305", "none", "zero":
		node.Security = scy
	default:
		return nil, fmt.Errorf("unsupported cipher %q", scy)
	}
	p := map[string]string{"type": str["net"], "sni": str["sni"], "alpn": str["alpn"], "fp": str["fp"], "allowInsecure": str["allowInsecure"]}
	header := str["type"]
	switch p["type"] {
	case "grpc":
		if header != "" && header != "none" && header != "gun" {
			return nil, fmt.Errorf("unsupported grpc mode %q", header)
		}
		p["serviceName"] = str["path"]
	case "", "tcp", "raw":
		if header != "" && header != "none" {
			return nil, fmt.Errorf("unsupported header type %q", header)
		}
		if str["host"] != "" || str["path"] != "" {
			return nil, errors.New("host/path need a non-tcp transport")
		}
	default:
		if header != "" && header != "none" {
			return nil, fmt.Errorf("unsupported header type %q", header)
		}
		p["host"], p["path"] = str["host"], str["path"]
	}
	if p["type"] == "xhttp" || p["type"] == "splithttp" {
		return nil, errors.New("xhttp is only supported for vless")
	}
	security := str["tls"]
	if security == "reality" {
		return nil, errors.New("reality is only supported for vless")
	}
	for key, value := range p {
		if value == "" {
			delete(p, key)
		}
	}
	if err := applyStream(node, p, security); err != nil {
		return nil, err
	}
	return node, nil
}

// ---- shadowsocks (SIP002 and legacy base64 forms) ----

var ssMethods = map[string]bool{
	"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true, "chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true, "2022-blake3-chacha20-poly1305": true,
}

func parseShadowsocks(raw string) (*Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return nil, err
	}
	if u.Query().Has("plugin") {
		return nil, errors.New("SIP003 plugins are not supported")
	}
	if _, err := params(u.Query()); err != nil {
		return nil, err
	}
	name := fragment(u)
	var method, password string
	if u.User == nil || u.Host == "" || u.Port() == "" {
		// Legacy form: ss://base64(method:password@host:port)#name
		body := strings.TrimPrefix(raw, raw[:strings.Index(raw, "://")+3])
		if i := strings.IndexAny(body, "#?/"); i >= 0 {
			body = body[:i]
		}
		decoded, err := decodeBase64(body)
		if err != nil {
			return nil, errors.New("neither SIP002 nor legacy base64 form")
		}
		legacy, err := url.Parse("ss://" + string(decoded))
		if err != nil || legacy.User == nil {
			return nil, errors.New("neither SIP002 nor legacy base64 form")
		}
		legacy.Fragment = name
		u = legacy
		method = u.User.Username()
		password, _ = u.User.Password()
	} else if pw, ok := u.User.Password(); ok {
		// SIP002 with percent-encoded method:password (allowed for 2022 ciphers).
		method, password = u.User.Username(), pw
	} else {
		decoded, err := decodeBase64(u.User.Username())
		if err != nil {
			return nil, errors.New("userinfo is not base64(method:password)")
		}
		var ok bool
		method, password, ok = strings.Cut(string(decoded), ":")
		if !ok {
			return nil, errors.New("userinfo is not base64(method:password)")
		}
	}
	method = strings.ToLower(method)
	if !ssMethods[method] {
		return nil, fmt.Errorf("unsupported cipher %q", method)
	}
	if password == "" {
		return nil, errors.New("missing password")
	}
	host, port, err := hostPort(u, 0)
	if err != nil {
		return nil, err
	}
	return &Node{Name: name, Protocol: "shadowsocks", Server: host, Port: port, Method: method, Password: password}, nil
}

// ---- hysteria2 ----

func parseHysteria2(raw string) (*Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return nil, err
	}
	if u.Query().Has("mport") {
		return nil, errors.New("port hopping (mport) is not supported")
	}
	if u.Query().Has("pinSHA256") {
		return nil, errors.New("pinSHA256 is not supported; use a CA-signed certificate or insecure=1")
	}
	p, err := params(u.Query(), "sni", "insecure", "obfs", "obfs-password", "alpn", "upmbps", "downmbps")
	if err != nil {
		return nil, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return nil, err
	}
	if u.User == nil {
		return nil, errors.New("missing auth password")
	}
	password := u.User.Username()
	if pw, ok := u.User.Password(); ok {
		password += ":" + pw
	}
	insecure, err := boolParam(p["insecure"])
	if err != nil {
		return nil, fmt.Errorf("insecure: %w", err)
	}
	node := &Node{Name: fragment(u), Protocol: "hysteria2", Server: host, Port: port, Password: password,
		TLS: &TLS{ServerName: p["sni"], Insecure: insecure, ALPN: splitList(p["alpn"])}}
	switch obfs := p["obfs"]; obfs {
	case "":
		if p["obfs-password"] != "" {
			return nil, errors.New("obfs-password without obfs")
		}
	case "salamander":
		if p["obfs-password"] == "" {
			return nil, errors.New("obfs=salamander needs obfs-password")
		}
		node.Obfs, node.ObfsPassword = obfs, p["obfs-password"]
	default:
		return nil, fmt.Errorf("unsupported obfs %q", obfs)
	}
	for key, dst := range map[string]*int{"upmbps": &node.UpMbps, "downmbps": &node.DownMbps} {
		if v := p[key]; v != "" {
			n, err := strconv.Atoi(strings.TrimSuffix(strings.ToLower(v), "mbps"))
			if err != nil || n < 0 {
				return nil, fmt.Errorf("invalid %s", key)
			}
			*dst = n
		}
	}
	return node, nil
}

// ---- tuic (v5) ----

func parseTUIC(raw string) (*Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return nil, err
	}
	p, err := params(u.Query(), "congestion_control", "congestion-control", "udp_relay_mode", "udp-relay-mode", "alpn", "sni", "allow_insecure", "allowInsecure", "insecure", "disable_sni")
	if err != nil {
		return nil, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return nil, err
	}
	if u.User == nil {
		return nil, errors.New("missing uuid:password")
	}
	password, ok := u.User.Password()
	if !ok || password == "" {
		return nil, errors.New("missing password (tuic v5 needs uuid:password)")
	}
	node := &Node{Name: fragment(u), Protocol: "tuic", Server: host, Port: port, UUID: u.User.Username(), Password: password}
	if !uuidLike(node.UUID) {
		return nil, errors.New("uuid is not a UUID")
	}
	pick := func(a, b string) string {
		if p[a] != "" {
			return p[a]
		}
		return p[b]
	}
	switch cc := pick("congestion_control", "congestion-control"); cc {
	case "", "cubic", "new_reno", "bbr":
		node.CongestionControl = cc
	default:
		return nil, fmt.Errorf("unsupported congestion_control %q", cc)
	}
	switch mode := pick("udp_relay_mode", "udp-relay-mode"); mode {
	case "", "native", "quic":
		node.UDPRelayMode = mode
	default:
		return nil, fmt.Errorf("unsupported udp_relay_mode %q", mode)
	}
	tls := &TLS{ServerName: p["sni"], ALPN: splitList(p["alpn"])}
	for _, key := range []string{"allow_insecure", "allowInsecure", "insecure"} {
		b, err := boolParam(p[key])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		tls.Insecure = tls.Insecure || b
	}
	if tls.DisableSNI, err = boolParam(p["disable_sni"]); err != nil {
		return nil, fmt.Errorf("disable_sni: %w", err)
	}
	node.TLS = tls
	return node, nil
}
