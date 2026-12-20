package egress

import (
	"encoding/json"
	"errors"
	"fmt"
)

// OutboundTag is the tag of the single proxy outbound in generated configs.
const OutboundTag = "proxy"

// NeedsXray reports whether node must run through Xray-core: XHTTP always,
// REALITY when an Xray binary is configured (sing-box can speak REALITY
// itself, which is used when Xray is not configured).
func NeedsXray(node *Node, xrayConfigured bool) bool {
	if node.Transport != nil && node.Transport.Type == "xhttp" {
		return true
	}
	return xrayConfigured && node.TLS != nil && node.TLS.Reality
}

// SupportsUDP reports whether the outbound can carry UDP (IKE/ESP). All
// protocols accepted by ParseLink do; this exists so a future protocol that
// cannot is refused instead of silently failing at IKE time.
func SupportsUDP(node *Node) bool {
	switch node.Protocol {
	case "socks", "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic":
		return true
	}
	return false
}

// SingBoxOutbound renders node as a sing-box outbound object.
func SingBoxOutbound(node *Node, tag string) (map[string]any, error) {
	if node.Transport != nil && node.Transport.Type == "xhttp" {
		return nil, errors.New("xhttp transport needs Xray-core (set egress.xray)")
	}
	out := map[string]any{"type": node.Protocol, "tag": tag, "server": node.Server, "server_port": node.Port}
	switch node.Protocol {
	case "socks":
		out["version"] = "5"
		if node.Username != "" {
			out["username"] = node.Username
		}
		if node.Password != "" {
			out["password"] = node.Password
		}
	case "vless":
		out["uuid"] = node.UUID
		if node.Flow != "" {
			out["flow"] = node.Flow
		}
		out["packet_encoding"] = "xudp"
	case "vmess":
		out["uuid"] = node.UUID
		out["security"] = node.Security
		if node.AlterID != 0 {
			out["alter_id"] = node.AlterID
		}
		out["packet_encoding"] = "xudp"
	case "trojan":
		out["password"] = node.Password
	case "shadowsocks":
		out["method"] = node.Method
		out["password"] = node.Password
	case "hysteria2":
		out["password"] = node.Password
		if node.Obfs != "" {
			out["obfs"] = map[string]any{"type": node.Obfs, "password": node.ObfsPassword}
		}
		if node.UpMbps > 0 {
			out["up_mbps"] = node.UpMbps
		}
		if node.DownMbps > 0 {
			out["down_mbps"] = node.DownMbps
		}
	case "tuic":
		out["uuid"] = node.UUID
		out["password"] = node.Password
		if node.CongestionControl != "" {
			out["congestion_control"] = node.CongestionControl
		}
		if node.UDPRelayMode != "" {
			out["udp_relay_mode"] = node.UDPRelayMode
		}
	default:
		return nil, fmt.Errorf("unsupported protocol %q", node.Protocol)
	}
	if node.TLS != nil {
		tls := map[string]any{"enabled": true}
		if node.TLS.ServerName != "" {
			tls["server_name"] = node.TLS.ServerName
		}
		if node.TLS.Insecure {
			tls["insecure"] = true
		}
		if node.TLS.DisableSNI {
			tls["disable_sni"] = true
		}
		alpn := node.TLS.ALPN
		if len(alpn) == 0 && (node.Protocol == "hysteria2" || node.Protocol == "tuic") {
			alpn = []string{"h3"}
		}
		if len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		if node.TLS.Fingerprint != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": node.TLS.Fingerprint}
		}
		if node.TLS.Reality {
			reality := map[string]any{"enabled": true, "public_key": node.TLS.PublicKey}
			if node.TLS.ShortID != "" {
				reality["short_id"] = node.TLS.ShortID
			}
			tls["reality"] = reality
		}
		out["tls"] = tls
	}
	if t := node.Transport; t != nil {
		transport := map[string]any{"type": t.Type}
		switch t.Type {
		case "ws":
			if t.Path != "" {
				transport["path"] = t.Path
			}
			if t.Host != "" {
				transport["headers"] = map[string]any{"Host": t.Host}
			}
			if t.MaxEarlyData > 0 {
				transport["max_early_data"] = t.MaxEarlyData
				transport["early_data_header_name"] = "Sec-WebSocket-Protocol"
			}
		case "grpc":
			if t.ServiceName != "" {
				transport["service_name"] = t.ServiceName
			}
		case "http":
			if t.Host != "" {
				transport["host"] = splitList(t.Host)
			}
			if t.Path != "" {
				transport["path"] = t.Path
			}
		case "httpupgrade":
			if t.Host != "" {
				transport["host"] = t.Host
			}
			if t.Path != "" {
				transport["path"] = t.Path
			}
		default:
			return nil, fmt.Errorf("unsupported transport %q", t.Type)
		}
		out["transport"] = transport
	}
	return out, nil
}

// SingBoxConfig is the full sing-box configuration for one SIM: a single
// SOCKS5 inbound (TCP + UDP) on 127.0.0.1:listenPort routed to outbound and
// nowhere else. There is deliberately no "direct" outbound, so a broken
// proxy can never fall back to the host's own route.
func SingBoxConfig(outbound map[string]any, listenPort int, logLevel string) map[string]any {
	if logLevel == "" {
		logLevel = "warn"
	}
	return map[string]any{
		"log": map[string]any{"level": logLevel, "timestamp": true},
		"dns": map[string]any{
			// Used only to resolve the proxy server's own hostname; the ePDG
			// name travels inside the SOCKS5 request and is resolved remotely.
			"servers": []any{map[string]any{"type": "local", "tag": "local"}},
		},
		"inbounds": []any{map[string]any{
			"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": listenPort,
		}},
		"outbounds": []any{outbound},
		"route": map[string]any{
			"final":                   outbound["tag"],
			"default_domain_resolver": "local",
		},
	}
}

// XrayOutbound renders a VLESS node (REALITY and/or XHTTP) for Xray-core.
func XrayOutbound(node *Node, tag string) (map[string]any, error) {
	if node.Protocol != "vless" {
		return nil, fmt.Errorf("xray chaining supports vless only, not %s", node.Protocol)
	}
	user := map[string]any{"id": node.UUID, "encryption": "none"}
	if node.Flow != "" {
		user["flow"] = node.Flow
	}
	stream := map[string]any{"network": "raw", "security": "none"}
	if t := node.Transport; t != nil {
		switch t.Type {
		case "xhttp":
			stream["network"] = "xhttp"
			settings := map[string]any{}
			if t.Host != "" {
				settings["host"] = t.Host
			}
			if t.Path != "" {
				settings["path"] = t.Path
			}
			if t.Mode != "" {
				settings["mode"] = t.Mode
			}
			stream["xhttpSettings"] = settings
		case "ws":
			stream["network"] = "ws"
			settings := map[string]any{}
			if t.Path != "" {
				settings["path"] = t.Path
			}
			if t.Host != "" {
				settings["host"] = t.Host
			}
			stream["wsSettings"] = settings
		case "grpc":
			stream["network"] = "grpc"
			stream["grpcSettings"] = map[string]any{"serviceName": t.ServiceName}
		case "httpupgrade":
			stream["network"] = "httpupgrade"
			stream["httpupgradeSettings"] = map[string]any{"host": t.Host, "path": t.Path}
		default:
			return nil, fmt.Errorf("transport %q is not supported through xray", t.Type)
		}
	}
	if tls := node.TLS; tls != nil {
		if tls.Reality {
			stream["security"] = "reality"
			reality := map[string]any{"publicKey": tls.PublicKey, "fingerprint": tls.Fingerprint}
			if tls.ServerName != "" {
				reality["serverName"] = tls.ServerName
			}
			if tls.ShortID != "" {
				reality["shortId"] = tls.ShortID
			}
			if tls.SpiderX != "" {
				reality["spiderX"] = tls.SpiderX
			}
			stream["realitySettings"] = reality
		} else {
			stream["security"] = "tls"
			settings := map[string]any{}
			if tls.ServerName != "" {
				settings["serverName"] = tls.ServerName
			}
			if tls.Insecure {
				settings["allowInsecure"] = true
			}
			if len(tls.ALPN) > 0 {
				settings["alpn"] = tls.ALPN
			}
			if tls.Fingerprint != "" {
				settings["fingerprint"] = tls.Fingerprint
			}
			stream["tlsSettings"] = settings
		}
	}
	return map[string]any{
		"protocol": "vless",
		"tag":      tag,
		"settings": map[string]any{"vnext": []any{map[string]any{
			"address": node.Server, "port": node.Port, "users": []any{user},
		}}},
		"streamSettings": stream,
	}, nil
}

// XrayConfig is a minimal Xray-core config: SOCKS5 (UDP enabled) on
// 127.0.0.1:listenPort to outbound only.
func XrayConfig(outbound map[string]any, listenPort int) map[string]any {
	return map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag": "socks-in", "listen": "127.0.0.1", "port": listenPort, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
		}},
		"outbounds": []any{outbound},
	}
}

// ChainOutbound is the sing-box outbound that forwards to a local Xray SOCKS port.
func ChainOutbound(tag string, xrayPort int) map[string]any {
	return map[string]any{"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": xrayPort, "version": "5"}
}

// MarshalConfig renders a config with stable key order and indentation.
func MarshalConfig(cfg map[string]any) ([]byte, error) {
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
