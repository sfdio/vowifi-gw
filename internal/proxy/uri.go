package proxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type ParsedNode struct {
	Name          string
	Protocol      string
	RawURI        string
	ServerDisplay string
	Outbound      map[string]any
	OutboundJSON  string
	CountryHint   string
}

// ParseShareURI parses vless://, hy2://, hysteria2://, ss://, trojan://,
// socks5://, socks:// share links or a raw sing-box outbound JSON object.
func ParseShareURI(raw string) (*ParsedNode, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("proxy: empty URI")
	}
	if strings.HasPrefix(s, "{") {
		return parseRawJSON(s)
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("proxy: invalid URI: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	var node *ParsedNode
	switch scheme {
	case "vless":
		node, err = parseVLESS(u, s)
	case "hy2", "hysteria2":
		node, err = parseHysteria2(u, s)
	case "ss":
		node, err = parseShadowsocks(s)
	case "trojan":
		node, err = parseTrojan(u, s)
	case "socks5", "socks", "socks5h":
		node, err = parseSocks(u, s)
	default:
		return nil, fmt.Errorf("proxy: unsupported scheme %q", scheme)
	}
	if err != nil {
		return nil, err
	}
	if node.CountryHint == "" {
		node.CountryHint = DetectCountryHint(node.Name)
	}
	rawJSON, err := json.Marshal(node.Outbound)
	if err != nil {
		return nil, err
	}
	node.OutboundJSON = string(rawJSON)
	return node, nil
}

func parseRawJSON(s string) (*ParsedNode, error) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(s), &obj); err != nil {
		return nil, fmt.Errorf("proxy: invalid outbound JSON: %w", err)
	}
	proto, _ := obj["type"].(string)
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto == "" {
		return nil, errors.New("proxy: outbound JSON missing 'type'")
	}
	server, _ := obj["server"].(string)
	port := intFromAny(obj["server_port"])
	display := server
	if server != "" && port > 0 {
		display = net.JoinHostPort(server, strconv.Itoa(port))
	}
	name, _ := obj["tag"].(string)
	if name == "" {
		name = display
	}
	rawJSON, _ := json.Marshal(obj)
	return &ParsedNode{
		Name:          name,
		Protocol:      proto,
		RawURI:        s,
		ServerDisplay: display,
		Outbound:      obj,
		OutboundJSON:  string(rawJSON),
		CountryHint:   DetectCountryHint(name),
	}, nil
}

func intFromAny(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(x)
		return n
	default:
		return 0
	}
}

func unescapeName(fragment, fallback string) string {
	name, err := url.QueryUnescape(fragment)
	if err != nil {
		name = fragment
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return fallback
	}
	return name
}

func hostPortFromURL(u *url.URL, defaultPort int) (string, int, error) {
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", 0, errors.New("proxy: missing server host")
	}
	port := defaultPort
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("proxy: invalid port %q", p)
		}
		port = n
	}
	return host, port, nil
}

func parseVLESS(u *url.URL, raw string) (*ParsedNode, error) {
	id := ""
	if u.User != nil {
		id = u.User.Username()
	}
	if id == "" {
		return nil, errors.New("proxy: vless URI missing UUID")
	}
	host, port, err := hostPortFromURL(u, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	out := map[string]any{
		"type":        "vless",
		"server":      host,
		"server_port": port,
		"uuid":        id,
	}
	if flow := strings.TrimSpace(q.Get("flow")); flow != "" {
		out["flow"] = flow
	}
	if pe := strings.TrimSpace(q.Get("packetEncoding")); pe != "" {
		out["packet_encoding"] = pe
	} else {
		out["packet_encoding"] = "xudp"
	}

	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "tls" || security == "reality" {
		tlsCfg := map[string]any{"enabled": true}
		if sni := firstNonEmpty(q.Get("sni"), q.Get("peer")); sni != "" {
			tlsCfg["server_name"] = sni
		}
		if q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") || q.Get("insecure") == "1" {
			tlsCfg["insecure"] = true
		}
		if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
			tlsCfg["alpn"] = splitCSV(alpn)
		}
		if fp := strings.TrimSpace(q.Get("fp")); fp != "" {
			tlsCfg["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		if security == "reality" {
			pbk := strings.TrimSpace(q.Get("pbk"))
			if pbk == "" {
				return nil, errors.New("proxy: vless reality missing pbk")
			}
			reality := map[string]any{"enabled": true, "public_key": pbk}
			if sid := strings.TrimSpace(q.Get("sid")); sid != "" {
				reality["short_id"] = sid
			}
			tlsCfg["reality"] = reality
		}
		out["tls"] = tlsCfg
	}

	if tr := parseTransport(q); tr != nil {
		out["transport"] = tr
	}
	display := net.JoinHostPort(host, strconv.Itoa(port))
	return &ParsedNode{
		Name:          unescapeName(u.Fragment, "VLESS "+display),
		Protocol:      "vless",
		RawURI:        raw,
		ServerDisplay: display,
		Outbound:      out,
	}, nil
}

func parseHysteria2(u *url.URL, raw string) (*ParsedNode, error) {
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if p, ok := u.User.Password(); ok && p != "" {
			password = password + ":" + p
		}
	}
	host, port, err := hostPortFromURL(u, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	out := map[string]any{
		"type":        "hysteria2",
		"server":      host,
		"server_port": port,
		"password":    password,
	}
	if up := intFromAny(q.Get("upmbps")); up > 0 {
		out["up_mbps"] = up
	}
	if down := intFromAny(q.Get("downmbps")); down > 0 {
		out["down_mbps"] = down
	}
	if obfs := strings.TrimSpace(q.Get("obfs")); obfs != "" {
		o := map[string]any{"type": obfs}
		if pw := q.Get("obfs-password"); pw != "" {
			o["password"] = pw
		}
		out["obfs"] = o
	}
	tlsCfg := map[string]any{"enabled": true}
	if sni := firstNonEmpty(q.Get("sni"), q.Get("peer")); sni != "" {
		tlsCfg["server_name"] = sni
	}
	if q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") {
		tlsCfg["insecure"] = true
	}
	if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
		tlsCfg["alpn"] = splitCSV(alpn)
	}
	out["tls"] = tlsCfg

	display := net.JoinHostPort(host, strconv.Itoa(port))
	return &ParsedNode{
		Name:          unescapeName(u.Fragment, "Hy2 "+display),
		Protocol:      "hysteria2",
		RawURI:        raw,
		ServerDisplay: display,
		Outbound:      out,
	}, nil
}

func parseShadowsocks(raw string) (*ParsedNode, error) {
	rest := strings.TrimPrefix(raw, "ss://")
	name := ""
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		name = unescapeName(rest[idx+1:], "")
		rest = rest[:idx]
	}
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rest = rest[:idx]
	}
	var method, password, host string
	var port int
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		userPart := rest[:at]
		addrPart := rest[at+1:]
		decoded, err := decodeBase64Flex(userPart)
		if err == nil && strings.Contains(decoded, ":") {
			userPart = decoded
		} else if unesc, err2 := url.PathUnescape(userPart); err2 == nil {
			userPart = unesc
		}
		parts := strings.SplitN(userPart, ":", 2)
		if len(parts) != 2 {
			return nil, errors.New("proxy: invalid shadowsocks credentials")
		}
		method, password = parts[0], parts[1]
		h, pStr, err := net.SplitHostPort(addrPart)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid shadowsocks host:port: %w", err)
		}
		host = h
		port, err = strconv.Atoi(pStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("proxy: invalid shadowsocks port")
		}
	} else {
		decoded, err := decodeBase64Flex(rest)
		if err != nil {
			return nil, errors.New("proxy: invalid legacy shadowsocks URI")
		}
		at := strings.LastIndexByte(decoded, '@')
		if at < 0 {
			return nil, errors.New("proxy: invalid legacy shadowsocks URI")
		}
		creds := strings.SplitN(decoded[:at], ":", 2)
		if len(creds) != 2 {
			return nil, errors.New("proxy: invalid legacy shadowsocks credentials")
		}
		method, password = creds[0], creds[1]
		h, pStr, err := net.SplitHostPort(decoded[at+1:])
		if err != nil {
			return nil, err
		}
		host = h
		port, err = strconv.Atoi(pStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("proxy: invalid shadowsocks port")
		}
	}
	display := net.JoinHostPort(host, strconv.Itoa(port))
	if name == "" {
		name = "SS " + display
	}
	out := map[string]any{
		"type":        "shadowsocks",
		"server":      host,
		"server_port": port,
		"method":      method,
		"password":    password,
	}
	return &ParsedNode{
		Name:          name,
		Protocol:      "shadowsocks",
		RawURI:        raw,
		ServerDisplay: display,
		Outbound:      out,
	}, nil
}

func parseTrojan(u *url.URL, raw string) (*ParsedNode, error) {
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	if password == "" {
		return nil, errors.New("proxy: trojan URI missing password")
	}
	host, port, err := hostPortFromURL(u, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	tlsCfg := map[string]any{"enabled": true}
	if sni := firstNonEmpty(q.Get("sni"), q.Get("peer")); sni != "" {
		tlsCfg["server_name"] = sni
	}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") {
		tlsCfg["insecure"] = true
	}
	if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
		tlsCfg["alpn"] = splitCSV(alpn)
	}
	out := map[string]any{
		"type":        "trojan",
		"server":      host,
		"server_port": port,
		"password":    password,
		"tls":         tlsCfg,
	}
	if tr := parseTransport(q); tr != nil {
		out["transport"] = tr
	}
	display := net.JoinHostPort(host, strconv.Itoa(port))
	return &ParsedNode{
		Name:          unescapeName(u.Fragment, "Trojan "+display),
		Protocol:      "trojan",
		RawURI:        raw,
		ServerDisplay: display,
		Outbound:      out,
	}, nil
}

func parseSocks(u *url.URL, raw string) (*ParsedNode, error) {
	host, port, err := hostPortFromURL(u, 1080)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"type":        "socks",
		"server":      host,
		"server_port": port,
		"version":     "5",
	}
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			out["username"] = user
		}
		if pass, ok := u.User.Password(); ok && pass != "" {
			out["password"] = pass
		}
	}
	display := net.JoinHostPort(host, strconv.Itoa(port))
	return &ParsedNode{
		Name:          unescapeName(u.Fragment, "SOCKS5 "+display),
		Protocol:      "socks",
		RawURI:        raw,
		ServerDisplay: display,
		Outbound:      out,
	}, nil
}

func parseTransport(q url.Values) map[string]any {
	kind := strings.ToLower(strings.TrimSpace(q.Get("type")))
	switch kind {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if path := strings.TrimSpace(q.Get("path")); path != "" {
			tr["path"] = path
		}
		if host := strings.TrimSpace(q.Get("host")); host != "" {
			tr["headers"] = map[string]any{"Host": host}
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if sn := firstNonEmpty(q.Get("serviceName"), q.Get("service_name")); sn != "" {
			tr["service_name"] = sn
		}
		return tr
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade"}
		if path := strings.TrimSpace(q.Get("path")); path != "" {
			tr["path"] = path
		}
		if host := strings.TrimSpace(q.Get("host")); host != "" {
			tr["host"] = host
		}
		return tr
	default:
		return nil
	}
}

func decodeBase64Flex(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", errors.New("base64 decode failed")
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// RedactURI masks UUIDs, passwords, and Reality public keys before displaying or logging.
func RedactURI(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "{") {
		return "{...redacted outbound json...}"
	}
	u, err := url.Parse(s)
	if err != nil {
		return "***"
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	q := u.Query()
	for _, k := range []string{"pbk", "sid", "obfs-password", "password"} {
		if q.Has(k) {
			q.Set(k, "***")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}
