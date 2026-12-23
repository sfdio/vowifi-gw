# vowifi-gw

轻量级、单容器部署的 **VoWiFi → SIP/RTP 语音与短信网关**（Linux / NAS），核心协议栈直接复用 [NekokoLPA2](https://github.com/iebb/NekokoLPA2) 的 Go `mobilecore`（含 676 份运营商配置、3GPP ISIM 动态读取与 `ADF.ISIM` AKA 鉴权、422/Precondition/Early Media 通话信令及内置 AMR-NB 编解码），并结合：

- **`emiago/sipgo` 纯 SIP/RTP 语音桥**：将每张 SIM 卡暴露为标准 SIP 分机（MD5 Digest 鉴权、G.711 PCMA/PCMU 20ms 抖动缓冲、对称 RTP、RFC 4733 DTMF），直接用手机端 Linphone / Groundwire / Zoiper 接打电话，免除浏览器 WebRTC 的转码与抖动负担。
- **`sing-box` 代理管理器**：支持批量导入 `vless://`（含 IPv6 Reality）、`hy2://`、`ss://`、`trojan://`、`socks5://` 或 JSON outbound，按节点分配本地 `127.0.0.1:<port>` SOCKS5 UDP 出口，支持**单卡指定代理 / 按 SIM MCC 国家自动出口 / 直连**以及 TCP/出口 IP/UDP ASSOCIATE 健康探测。
- **PC/SC 读卡器管理**：只读扫描 USB 物理端口（如 `1-9`、`1-12`），支持 `61xx`/`9Fxx`/`6Cxx` APDU 规范化、事务级批量交换、ICCID 防串卡校验以及 USIM + ISIM 自动探测。
- **eSIM (SGP.22 LPA) 管理器**：内置 `lpac v2.3.0` 与纯 Go 二维码解析（支持上传或直接粘贴截图识别 `LPA:1$...`），支持查看 EID/剩余容量、下载写卡（可选走已配置的 `sing-box` 代理连 SM-DP+）、SM-DS 自动发现、Profile 启用/停用/改别名/删除及通知发送/清理，并与 VoWiFi 槽位自动互斥暂停/恢复。
- **纯 Go SQLite + 内嵌 Web 管理台**：零外部依赖前端 SPA（概览与线路、eSIM 管理、短信中心、代理与国家出口、SIP 分机与通话、实时日志与设置），支持 SSE 实时推送与幂等入站短信持久化（落盘后再回 RP-ACK）。

## 架构

```text
[手机 SIP 软电话: Linphone / Groundwire / Zoiper]
              │  SIP (5068 UDP/TCP) + G.711 RTP (20000-20099 UDP)
              ▼
┌──────────────────────────────────────────────────────────────┐
│                 vowifi-gw (单 Docker 容器)                    │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────────────┐  │
│  │  Web UI/API │  │ sipgo + RTP  │  │  SQLite (WAL)       │  │
│  │   (:8090)   │  │ 20ms Jitter  │  │  lines/sms/cdr/px   │  │
│  └──────┬──────┘  └──────┬───────┘  └──────────┬──────────┘  │
│         └────────────────┼─────────────────────┘             │
│                          ▼                                   │
│      core/ (NekokoLPA2 mobilecore + 676 运营商库 + AMR-NB)    │
│            │                             │                   │
│            ▼                             ▼                   │
│   PC/SC 读卡器 (/run/pcscd)     sing-box 本地 SOCKS5 UDP     │
└──────────────────────────────────────────────────────────────┘
```

## 快速部署 (Docker Compose)

1. 编辑 `docker-compose.yml`：
   - 将 `VOWIFI_SIP_ADVERTISE_IP` 设为你的 NAS 局域网或 VPN（WireGuard/Tailscale）IP；
   - 按需挂载 `/run/pcscd`（复用宿主或其它容器的 `pcscd`）或启用 `devices` 让容器内自带的 `pcscd` 直接接管 USB 读卡器；
   - 如需启用 WebUI 登录认证，设置 `VOWIFI_ADMIN_PASSWORD`。
2. 启动：
   ```bash
   docker compose up -d
   ```
3. 浏览器打开 `http://<NAS-IP>:8090`：
   - 在「代理与国家出口」中批量导入节点并配置国家出口（如 `us` / `gb` / `hk` / `nz`）；
   - 在「eSIM 管理」中读取 eUICC 芯片信息（EID/剩余容量）、上传/粘贴二维码或填入 `LPA:1$...` 下载写卡（可选择走 `sing-box` 代理）、切换/停用/改别名/删除 Profile 及处理通知队列；
   - 在「概览与线路」中读取物理读卡器并添加线路（支持 ISIM 的卡如 RedPocket/AT&T 会自动注入 `ims_identity_source: auto`）；
   - 在「SIP 分机与通话」查看每张卡的用户名与密码，填入 Linphone / Groundwire / Zoiper（服务器 `<NAS-IP>:5068`）即可接打电话。

## 环境变量与 eSIM API

- `VOWIFI_LPAC_BIN`：可选，指定 `lpac` 二进制路径（容器内默认为 `/usr/local/bin/lpac`）。
- 主要接口（均受登录鉴权保护，除 `/api/health` 外）：
  - `GET /api/esim/status`、`GET /api/esim/overview?port=<usb_path>&name=<reader_name>`
  - `POST /api/esim/decode-qr`（支持 `multipart/form-data` 的 `file` 或 JSON `image_base64`）
  - `POST /api/esim/download`、`POST /api/esim/discovery`
  - `POST /api/esim/profiles/{enable,disable,nickname,delete}`
  - `POST /api/esim/notifications/{process,remove}`

## 本地开发与测试

需要 Go 1.26、`g++`、`libpcsclite-dev`、`pkg-config`：

```bash
# 无 CGO 测试
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./...

# 完整 CGO + PC/SC + 内置 AMR-NB + 竞态检测
CGO_ENABLED=1 go vet -tags pcsc ./...
CGO_ENABLED=1 go test -race -tags pcsc ./internal/... ./cmd/...
CGO_ENABLED=1 go build -tags pcsc -o vowifi-gw ./cmd/vowifi-gw
```

## 开源许可与致谢

- 本仓库新增代码（`cmd/`、`internal/`）采用 **MIT License**（见 [LICENSE](LICENSE)）。
- `core/` 源自 [NekokoLPA2](https://github.com/iebb/NekokoLPA2) `mobilecore`（MIT），具体第三方声明见 [NOTICE](NOTICE) 与 `core/NOTICE.md`。
- 仅供个人研究与自有 SIM 卡测试使用，请遵守当地电信法规及运营商条款。
