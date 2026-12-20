# vowifi-gw / vowifid

个人用的 Linux VoWiFi 网关：把 SIM 卡（插在 PC/SC 读卡器或 Quectel EC20/EC25 模块里）通过 ePDG（IKEv2/IPsec）注册到运营商 IMS，
提供短信收发、语音通话（浏览器 WebAudio 收放音）和一个简单的 Web 面板 / JSON API。

核心协议栈 `core/` 来自 [NekokoLPA2](https://github.com/iebb/NekokoLPA2) 的 `mobilecore`（MIT），
本仓库在其上修复了若干通话缺陷，并加入了 Linux 宿主程序 `cmd/vowifid`。

> ⚠️ 状态：所有代码均通过单元测试，但**尚未在真实 SIM / 读卡器 / 运营商 ePDG 上验证**注册与通话。
> 请把它当作实验性软件，仅用于你自己拥有的 SIM 卡。

## 目录结构

```
core/                     NekokoLPA2 mobilecore（引擎、IKE/ESP、IMS、SIP、短信编解码）
  internal/vowifi/imscore/call_dialog.go   新增：re-INVITE / UPDATE / PRACK / 会话定时器
cmd/vowifid/              守护进程入口
internal/apdu/            APDU 桥：GET RESPONSE/6Cxx 处理、AT+CSIM、PC/SC、逻辑通道
internal/gateway/         实现核心 Host ABI（ExchangeAPDUs / StoreSMS / OnEvent）
internal/store/           SQLite（modernc.org/sqlite，纯 Go）短信与通话记录
internal/web/             内嵌网页面板 + JSON API + WebSocket 音频
internal/notify/          Telegram / Webhook 通知
internal/config/          YAML 配置
deploy/                   示例配置、systemd 单元
```

## 编译

需要 Go 1.26（`go.mod` 声明 `go 1.26.3`，旧版 Go 设置 `GOTOOLCHAIN=auto` 会自动下载）。

```sh
# 方式 A：仅 AT 串口（Quectel），纯 Go，无需 cgo
CGO_ENABLED=0 go build -o vowifid ./cmd/vowifid

# 方式 B：同时支持 PC/SC 读卡器（需要 cgo 与 libpcsclite）
sudo apt-get install -y gcc libpcsclite-dev pkg-config pcscd
CGO_ENABLED=1 go build -tags pcsc -o vowifid ./cmd/vowifid

./vowifid -version      # 显示是否编译了 pcsc 支持
```

AMR-NB：Linux 构建使用核心自带的 stub（只协商 PCMA/G.711 A-law + telephone-event）。
opencore-amr 源码保留在 `core/third_party/opencore-amr`，但只有 macOS/iOS 的 cgo 路径；
如运营商强制 AMR，需要自行为 Linux 增加 cgo 绑定（TODO）。

## 运行

```sh
sudo mkdir -p /etc/vowifid && sudo cp deploy/config.example.yaml /etc/vowifid/config.yaml
sudo $EDITOR /etc/vowifid/config.yaml
./vowifid -check -config /etc/vowifid/config.yaml   # 只校验配置
./vowifid -config /etc/vowifid/config.yaml
```

浏览器打开 `http://127.0.0.1:7575/`（默认监听 `127.0.0.1:7575`，可用 `web.listen` 修改），在右上角填入 `token`（或使用 Basic 认证）。

### 传输方式 A：Quectel EC20/EC25（AT+CSIM）

```yaml
sims:
  - id: modem1
    transport: {type: at, device: /dev/ttyUSB2, baud: 115200}
```

- EC2x 通常有 4 个 ttyUSB：`ttyUSB2` 是 AT 口（`ttyUSB3` 也可）。用户需在 `dialout` 组。
- 请先让 ModemManager 放开该端口（`systemctl stop ModemManager`，或用 udev 规则 `ENV{ID_MM_DEVICE_IGNORE}="1"`）。
- 每条 APDU 以 `AT+CSIM=<len>,"<hex>"` 发送；`61xx` 自动发 GET RESPONSE，`6Cxx` 以修正后的 Le 重发。
- `logical_channel: true`：先用 MANAGE CHANNEL 打开逻辑通道，再把 CLA 改写到该通道，避免选择 USIM/ISIM ADF 干扰模块自身对基本通道的使用。
- `strip_le: true`：部分固件拒绝带 Le 的 case-4 APDU 时打开。
- 模块的数据连接（LTE/WWAN）与本程序无关；ePDG 流量走主机的正常网络或 `proxy`。

### 传输方式 B：PC/SC 读卡器

```yaml
sims:
  - id: reader1
    transport: {type: pcsc, reader: "Identiv"}   # 读卡器名称子串，留空=第一个
```

需要 `-tags pcsc` 编译并运行 `pcscd`。每个 APDU 批次在 PC/SC 事务内执行；T=0 卡自动去掉 case-4 的 Le。

### 每张卡的出口代理

`proxy: 198.51.100.7:1080`（SOCKS5）让该 SIM 的 IKE/ESP 流量从指定出口（例如 SIM 所属国家的 VPS）发出。
其它字段：`epdg` / `epdg_port` 覆盖 ePDG，`imei` 指定 IMEI（不填则每次运行生成），
`carrier_overrides`（内联 YAML）或 `carrier_overrides_file` 覆盖运营商配置，`card:` 覆盖探测到的卡字段（如 `smsc`）。

## Web 面板与 API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/sims` | 所有 SIM 状态 |
| GET | `/api/status?sim=ID` | phase、registered、call_ready、carrier、epdg、call… |
| POST | `/api/start` `/api/stop` | 启动 / 停止会话 |
| GET/POST | `/api/sms` | 列表；发送 `{"to":"+1555…","text":"…"}` |
| GET | `/api/calls` | 通话记录 |
| POST | `/api/call` | `{"action":"dial","peer":"…"}`，`answer` / `reject` / `hangup` / `dtmf`（`digit`） |
| WS | `/api/audio?sim=ID&token=…` | 二进制帧，双向 8 kHz 单声道 s16le，每帧 320 字节（20 ms） |

认证：`Authorization: Bearer <token>`（WebSocket 用 `?token=`），或 HTTP Basic。
监听非回环地址时必须配置认证；配置 `tls_cert`/`tls_key` 可直接启用 HTTPS。
**浏览器只有在 HTTPS 或 localhost 下才允许使用麦克风**，远程使用请配 TLS 或用 `ssh -L 7575:127.0.0.1:7575`。
同一时间只允许一个音频客户端。

## 通知

```yaml
notify:
  telegram: {bot_token: "123456:placeholder", chat_id: "123456789"}
  webhook: {url: https://hooks.example.test/vowifi, headers: {Authorization: "Bearer placeholder"}}
```

收到短信或来电时异步推送；Webhook 的 JSON 为 `{"type":"sms|call","sim":…,"peer":…,"content":…,"at":…}`。

## systemd / Docker

```sh
sudo useradd --system --home /var/lib/vowifid --shell /usr/sbin/nologin vowifid
sudo install -m 0755 vowifid /usr/local/bin/
sudo cp deploy/vowifid.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl enable --now vowifid
```

```sh
docker build -t vowifid .
docker run -d --device /dev/ttyUSB2 --group-add dialout \
  -v /etc/vowifid:/etc/vowifid:ro -v vowifid-data:/var/lib/vowifid \
  -p 127.0.0.1:7575:7575 vowifid
```
容器内 `web.listen` 需设为 `0.0.0.0:7575` 并配置 token。PC/SC 方式可挂载宿主的 `/run/pcscd`。

## 相对上游的修改（通话）

见 `core/internal/vowifi/imscore/call_dialog.go` 与提交记录：

- re-INVITE（会话刷新、保持/恢复、换编码）不再回 486，按对话内重协商处理；无 SDP 的 re-INVITE 在 200 中给出 offer，并从 ACK 读取 answer。
- 对方 sendonly / inactive / `c=0.0.0.0` 时记为保持状态，暂停上行 RTP，不拆媒体。
- UPDATE / PRACK 携带 SDP 时在 200 中回 answer；未知 Call-ID / 对话的 UPDATE、PRACK、INFO 回 481。
- RFC 4028 会话定时器：协商 Session-Expires/Min-SE，作为刷新方时在一半间隔发 UPDATE（不支持时改用 re-INVITE），对方刷新方超时前发 BYE；422 重试。
- 来电对话记录本地/远端 tag、URI、Contact 与 Record-Route，修复我方在来电中挂断时 BYE 无法匹配对话的问题；2xx 带 Contact。

## 测试

```sh
go vet ./... && go test ./...
CGO_ENABLED=1 go test -race ./core/internal/vowifi/imscore/ ./internal/...
CGO_ENABLED=1 go vet -tags pcsc ./... && CGO_ENABLED=1 go test -tags pcsc ./internal/...
```

## 致谢与借鉴

### 直接使用的代码
| 项目 | 许可证 | 用到的部分 |
| --- | --- | --- |
| [iebb/NekokoLPA2](https://github.com/iebb/NekokoLPA2) | MIT | `mobilecore/` 整体导入为 `core/`（提交 ef0673a5）：IKEv2/EAP-AKA、ESP、IMS 注册、SMS、通话与 RTP |
| swu-go（随 NekokoLPA2 附带，作者 iniwex5） | MIT | `core/third_party/swu-go`：SWu IKEv2/IPsec |
| opencore-amr | Apache-2.0 | `core/third_party/opencore-amr`（Linux 默认不编译） |
| 运营商配置数据（随 NekokoLPA2 附带） | MIT | `core/internal/vowifi/carrier/data` |
| emiago/sipgo、gVisor、modernc.org/sqlite、ebfe/scard、gobwas/ws 等 | 见 go.mod | 作为依赖引用 |

### 只借鉴思路（没有复制任何代码）
| 项目 | 许可证 | 借鉴的地方 |
| --- | --- | --- |
| [selvakn/gsm-sip-bridge](https://github.com/selvakn/gsm-sip-bridge) | GPL | 通话中 re-INVITE/UPDATE、会话定时器的处理思路 |
| [MddIdd/mdd-sim-gateway](https://github.com/MddIdd/mdd-sim-gateway) | GPL | 每张卡独立出口代理，出口不通不漏流量 |
| [MengMengCode/VoCat](https://github.com/MengMengCode/VoCat) | Vocat Research & Evaluation | 单二进制 + SQLite + 内嵌前端的部署形态、测试与 CI 组织方式 |
| [yibaiba/hideck](https://github.com/yibaiba/hideck) | PolyForm Noncommercial | 多渠道通知、通话录音的功能设计 |
| [chenpinetree/SimCallHub](https://github.com/chenpinetree/SimCallHub) | MIT | 轻量 Go SIP 网关的整体设计（未使用代码） |

各项目的版权归原作者所有。完整的第三方声明见 [NOTICE](NOTICE)。

## 许可

MIT（见 `LICENSE`）。第三方组件见 `NOTICE`：NekokoLPA2 mobilecore（MIT）、swu-go（MIT）、
opencore-amr（Apache-2.0）、运营商配置数据（MIT）及各 Go 依赖的原许可。
未复制任何 GPL 或受限许可项目的代码。
