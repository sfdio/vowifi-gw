package egress

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

// All links below are placeholders: example.com / RFC 5737 addresses and
// made-up UUIDs and keys.
const testUUID = "00000000-0000-4000-8000-000000000001"

func vmessLink(t *testing.T, json string) string {
	t.Helper()
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(json))
}

func TestParseLinkValid(t *testing.T) {
	cases := []struct {
		name string
		link string
		want Node
	}{
		{"socks5 with auth", "socks5://user:pass@198.51.100.7:1080#VPS",
			Node{Name: "VPS", Protocol: "socks", Server: "198.51.100.7", Port: 1080, Username: "user", Password: "pass"}},
		{"socks5 plain default name", "socks5://198.51.100.7:1080",
			Node{Name: "198.51.100.7:1080", Protocol: "socks", Server: "198.51.100.7", Port: 1080}},
		{"vless reality vision", "vless://" + testUUID + "@vless.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=PUBLICKEYPLACEHOLDER&sid=0123abcd&type=tcp#HK%20Reality",
			Node{Name: "HK Reality", Protocol: "vless", Server: "vless.example.com", Port: 443, UUID: testUUID, Flow: "xtls-rprx-vision",
				TLS: &TLS{ServerName: "www.example.com", Reality: true, PublicKey: "PUBLICKEYPLACEHOLDER", ShortID: "0123abcd", Fingerprint: "chrome"}}},
		{"vless ws tls early data", "vless://" + testUUID + "@203.0.113.5:8443?security=tls&sni=ws.example.com&type=ws&host=ws.example.com&path=%2Fray%3Fed%3D2048&alpn=h2,http/1.1#ws",
			Node{Name: "ws", Protocol: "vless", Server: "203.0.113.5", Port: 8443, UUID: testUUID,
				TLS:       &TLS{ServerName: "ws.example.com", ALPN: []string{"h2", "http/1.1"}},
				Transport: &Transport{Type: "ws", Host: "ws.example.com", Path: "/ray", MaxEarlyData: 2048}}},
		{"vless xhttp", "vless://" + testUUID + "@vless.example.com:443?security=tls&sni=vless.example.com&type=xhttp&path=%2Fx&mode=auto#xh",
			Node{Name: "xh", Protocol: "vless", Server: "vless.example.com", Port: 443, UUID: testUUID,
				TLS: &TLS{ServerName: "vless.example.com"}, Transport: &Transport{Type: "xhttp", Path: "/x", Mode: "auto"}}},
		{"trojan default tls grpc", "trojan://secret-password@trojan.example.com:443?sni=trojan.example.com&type=grpc&serviceName=svc&allowInsecure=1#tj",
			Node{Name: "tj", Protocol: "trojan", Server: "trojan.example.com", Port: 443, Password: "secret-password",
				TLS: &TLS{ServerName: "trojan.example.com", Insecure: true}, Transport: &Transport{Type: "grpc", ServiceName: "svc"}}},
		{"vmess ws tls", vmessLink(t, `{"v":"2","ps":"VM","add":"vmess.example.com","port":"443","id":"`+testUUID+`","aid":"0","scy":"auto","net":"ws","type":"none","host":"vmess.example.com","path":"/vm","tls":"tls","sni":"vmess.example.com","alpn":"","fp":""}`),
			Node{Name: "VM", Protocol: "vmess", Server: "vmess.example.com", Port: 443, UUID: testUUID, Security: "auto",
				TLS: &TLS{ServerName: "vmess.example.com"}, Transport: &Transport{Type: "ws", Host: "vmess.example.com", Path: "/vm"}}},
		{"vmess numeric port tcp", vmessLink(t, `{"v":"2","ps":"plain","add":"192.0.2.9","port":10086,"id":"`+testUUID+`","aid":0,"net":"tcp","type":"none","tls":""}`),
			Node{Name: "plain", Protocol: "vmess", Server: "192.0.2.9", Port: 10086, UUID: testUUID, Security: "auto"}},
		{"ss sip002 base64", "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:ss-pass")) + "@198.51.100.20:8388#SS",
			Node{Name: "SS", Protocol: "shadowsocks", Server: "198.51.100.20", Port: 8388, Method: "aes-256-gcm", Password: "ss-pass"}},
		{"ss 2022 plain userinfo", "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@198.51.100.21:8388#ss22",
			Node{Name: "ss22", Protocol: "shadowsocks", Server: "198.51.100.21", Port: 8388, Method: "2022-blake3-aes-128-gcm", Password: "AAAAAAAAAAAAAAAAAAAAAA=="}},
		{"ss legacy", "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:pw@198.51.100.22:443")) + "#old",
			Node{Name: "old", Protocol: "shadowsocks", Server: "198.51.100.22", Port: 443, Method: "chacha20-ietf-poly1305", Password: "pw"}},
		{"hysteria2 obfs", "hysteria2://hy-pass@hy.example.com:8443/?sni=hy.example.com&obfs=salamander&obfs-password=obfs-pass&insecure=0&upmbps=50#HY",
			Node{Name: "HY", Protocol: "hysteria2", Server: "hy.example.com", Port: 8443, Password: "hy-pass", Obfs: "salamander", ObfsPassword: "obfs-pass", UpMbps: 50,
				TLS: &TLS{ServerName: "hy.example.com"}}},
		{"hy2 alias default port", "hy2://user:pw@203.0.113.40#h",
			Node{Name: "h", Protocol: "hysteria2", Server: "203.0.113.40", Port: 443, Password: "user:pw", TLS: &TLS{}}},
		{"tuic", "tuic://" + testUUID + ":tuic-pass@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com&allow_insecure=1#TU",
			Node{Name: "TU", Protocol: "tuic", Server: "tuic.example.com", Port: 443, UUID: testUUID, Password: "tuic-pass", CongestionControl: "bbr", UDPRelayMode: "native",
				TLS: &TLS{ServerName: "tuic.example.com", ALPN: []string{"h3"}, Insecure: true}}},
		{"ipv6 host", "trojan://pw@[2001:db8::1]:443?security=tls#v6",
			Node{Name: "v6", Protocol: "trojan", Server: "2001:db8::1", Port: 443, Password: "pw", TLS: &TLS{}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseLink(tc.link)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*got, tc.want) {
				t.Fatalf("got  %+v\nwant %+v (tls %+v / %+v, transport %+v / %+v)", *got, tc.want, got.TLS, tc.want.TLS, got.Transport, tc.want.Transport)
			}
		})
	}
}

func TestParseLinkRejects(t *testing.T) {
	cases := map[string]struct{ link, want string }{
		"unknown scheme":       {"wireguard://x@192.0.2.1:51820", "unsupported share link scheme"},
		"no scheme":            {"198.51.100.7:1080", "missing scheme"},
		"socks param":          {"socks5://198.51.100.7:1080?udp=1", `unsupported parameter "udp"`},
		"vless unknown param":  {"vless://" + testUUID + "@vless.example.com:443?security=tls&bogus=1", `unsupported parameter "bogus"`},
		"vless repeated":       {"vless://" + testUUID + "@vless.example.com:443?security=tls&sni=a.example.com&sni=b.example.com", "more than once"},
		"vless bad uuid":       {"vless://not-a-uuid@vless.example.com:443", "uuid is not a UUID"},
		"vless encryption":     {"vless://" + testUUID + "@vless.example.com:443?encryption=mlkem768x25519plus", "unsupported encryption"},
		"vless reality no pbk": {"vless://" + testUUID + "@vless.example.com:443?security=reality&sni=www.example.com", "needs pbk"},
		"vless kcp":            {"vless://" + testUUID + "@vless.example.com:443?type=kcp", "unsupported transport type"},
		"vless http header":    {"vless://" + testUUID + "@vless.example.com:443?type=tcp&headerType=http", "unsupported headerType"},
		"vless sni no tls":     {"vless://" + testUUID + "@vless.example.com:443?sni=a.example.com", "needs security=tls"},
		"vless vision on ws":   {"vless://" + testUUID + "@vless.example.com:443?security=tls&flow=xtls-rprx-vision&type=ws", "flow xtls-rprx-vision"},
		"vless bad fp":         {"vless://" + testUUID + "@vless.example.com:443?security=tls&fp=netscape", "unsupported fingerprint"},
		"vless bad port":       {"vless://" + testUUID + "@vless.example.com:99999", "invalid server port"},
		"trojan no password":   {"trojan://@trojan.example.com:443", "missing password"},
		"trojan unknown":       {"trojan://secret-password@trojan.example.com:443?bogus=1", `unsupported parameter "bogus"`},
		"trojan reality":       {"trojan://pw@trojan.example.com:443?security=reality&pbk=X", "only supported for vless"},
		"trojan xhttp":         {"trojan://pw@trojan.example.com:443?type=xhttp", "xhttp is only supported for vless"},
		"vmess not base64":     {"vmess://%%%", "base64 JSON"},
		"vmess unknown field":  {vmessLink(t, `{"add":"vmess.example.com","port":"443","id":"`+testUUID+`","net":"tcp","extra":"x"}`), `unsupported field "extra"`},
		"vmess bad cipher":     {vmessLink(t, `{"add":"vmess.example.com","port":"443","id":"`+testUUID+`","scy":"rc4"}`), "unsupported cipher"},
		"vmess header http":    {vmessLink(t, `{"add":"vmess.example.com","port":"443","id":"`+testUUID+`","net":"tcp","type":"http"}`), "unsupported header type"},
		"ss plugin":            {"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@198.51.100.20:8388?plugin=obfs-local", "plugins are not supported"},
		"ss stream cipher":     {"ss://" + base64.RawURLEncoding.EncodeToString([]byte("rc4-md5:pw")) + "@198.51.100.20:8388", "unsupported cipher"},
		"ss no port":           {"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@198.51.100.20", "neither SIP002"},
		"hy2 mport":            {"hysteria2://pw@hy.example.com:443?mport=20000-30000", "port hopping"},
		"hy2 pin":              {"hysteria2://pw@hy.example.com:443?pinSHA256=AB", "pinSHA256"},
		"hy2 bad obfs":         {"hysteria2://pw@hy.example.com:443?obfs=xor&obfs-password=sekrit-obfs", "unsupported obfs"},
		"hy2 obfs no pw":       {"hysteria2://pw@hy.example.com:443?obfs=salamander", "needs obfs-password"},
		"hy2 unknown":          {"hysteria2://pw@hy.example.com:443?fastopen=1", `unsupported parameter "fastopen"`},
		"tuic v4 token":        {"tuic://token-only@tuic.example.com:443", "missing password"},
		"tuic bad cc":          {"tuic://" + testUUID + ":pw@tuic.example.com:443?congestion_control=vegas", "unsupported congestion_control"},
		"tuic unknown":         {"tuic://" + testUUID + ":pw@tuic.example.com:443?reduce_rtt=1", `unsupported parameter "reduce_rtt"`},
	}
	for name, tc := range cases {
		_, err := ParseLink(tc.link)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", name, err, tc.want)
		}
		for _, secret := range []string{"secret-password", "sekrit-obfs"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error leaks credentials: %v", name, err)
			}
		}
	}
}

func TestIsShareLink(t *testing.T) {
	for link, want := range map[string]bool{"vless://x": true, "HY2://x": true, "https://sub.example.com/x": false, "nothing": false} {
		if got := IsShareLink(link); got != want {
			t.Errorf("%s: %v", link, got)
		}
	}
}

func TestParseSubscription(t *testing.T) {
	list := strings.Join([]string{
		"trojan://pw@trojan.example.com:443?security=tls#Same",
		"",
		"wireguard://nope@192.0.2.1:1",
		"vless://" + testUUID + "@vless.example.com:443?security=tls#Same",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")) + "@198.51.100.20:8388",
	}, "\r\n")
	for _, body := range []string{base64.StdEncoding.EncodeToString([]byte(list)), list} {
		nodes, skipped, err := ParseSubscription([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 3 || len(skipped) != 1 || !strings.HasPrefix(skipped[0], "line 3:") {
			t.Fatalf("nodes=%d skipped=%v", len(nodes), skipped)
		}
		if nodes[0].Name != "Same" || nodes[1].Name != "Same #2" || nodes[2].Name != "198.51.100.20:8388" {
			t.Fatalf("names: %s, %s, %s", nodes[0].Name, nodes[1].Name, nodes[2].Name)
		}
	}
	if _, _, err := ParseSubscription([]byte(base64.StdEncoding.EncodeToString([]byte("wireguard://x@192.0.2.1:1\n")))); err == nil {
		t.Fatal("subscription without usable nodes accepted")
	}
	if _, _, err := ParseSubscription([]byte("!!! not base64 !!!")); err == nil {
		t.Fatal("garbage accepted")
	}
}
