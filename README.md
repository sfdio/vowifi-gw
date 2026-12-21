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
internal/gateway/         实现核心 Host ABI（ExchangeAPDUs / StoreSMS / OnEvent）、自动恢复、健康监控
internal/store/           SQLite（modernc.org/sqlite，纯 Go）短信与通话记录
internal/web/             内嵌网页面板 + JSON API + WebSocket 音频
internal/notify/          Telegram / Webhook 通知
internal/config/          YAML 配置
internal/egress/          每卡出口：分享链接解析、sing-box/Xray 配置生成、子进程管理、UDP 健康检查
.github/workflows/ci.yml  CI：gofmt、vet、amd64/arm64 × CGO 0/1 测试、-tags pcsc、-race
deploy/                   示例配置、systemd 单元
```

## 编译

需要 Go 1.26（`go.mod` 声明 `go 1.26.3`，旧版 Go 设置 `GOTOOLCHAIN=auto` 会自动下载）。

```sh
# 推荐：cgo 构建，自动编译内置的 AMR-NB 编解码器（需要 gcc/g++，无需系统 AMR 库）
sudo apt-get install -y gcc g++
CGO_ENABLED=1 go build -o vowifid ./cmd/vowifid

# 同时支持 PC/SC 读卡器（另需 libpcsclite）
sudo apt-get install -y gcc g++ libpcsclite-dev pkg-config pcscd
CGO_ENABLED=1 go build -tags pcsc -o vowifid ./cmd/vowifid

# 纯 Go（无 cgo）：只有 AT 串口，语音只协商 PCMA
CGO_ENABLED=0 go build -o vowifid ./cmd/vowifid

./vowifid -version      # 显示是否编译了 pcsc 与 AMR-NB
```

语音编解码：PCMA（G.711 A-law）始终是首选。`CGO_ENABLED=1` 的 Linux 构建会用 cgo 直接编译
`core/third_party/opencore-amr` 里的 AMR-NB 源码（`core/internal/amrnb`，首次编译约十几秒，之后有缓存），
此时 SDP offer 为 `PCMA(8)`、`AMR/8000 mode-set=7(97)`、`telephone-event(101)`，运营商强制 AMR 时也能通话；
支持 octet-aligned 与 bandwidth-efficient 两种打包。`CGO_ENABLED=0` 或加 `-tags noamrcodec` 时退回只协商 PCMA 的 stub。
opencore-amr 只带 AMR-WB **解码器**、没有编码器，所以不提供 AMR-WB（双向通话需要编码）。

## 运行

```sh
sudo mkdir -p /etc/vowifid && sudo cp deploy/config.example.yaml /etc/vowifid/config.yaml
sudo $EDITOR /etc/vowifid/config.yaml
./vowifid -check -config /etc/vowifid/config.yaml   # 只校验配置
./vowifid -config /etc/vowifid/config.yaml
```

浏览器打开 `https://127.0.0.1:7575/`（默认 HTTPS，首次会提示自签名证书不受信任，核对启动日志里的 SHA-256 指纹后继续即可；默认监听 `127.0.0.1:7575`，可用 `web.listen` 修改），在右上角填入 `token`（或使用 Basic 认证）。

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
- 模块的数据连接（LTE/WWAN）与本程序无关；ePDG 流量走主机的正常网络，或该 SIM 配置的出口代理（见「出口代理」）。

### 传输方式 B：PC/SC 读卡器

```yaml
sims:
  - id: reader1
    transport: {type: pcsc, reader: "Identiv"}   # 读卡器名称子串，留空=第一个
```

需要 `-tags pcsc` 编译并运行 `pcscd`。每个 APDU 批次在 PC/SC 事务内执行；T=0 卡自动去掉 case-4 的 Le。

### 每张卡的其它字段

`epdg` / `epdg_port` 覆盖 ePDG，`imei` 指定 IMEI（不填则每次运行生成），
`carrier_overrides`（内联 YAML）或 `carrier_overrides_file` 覆盖运营商配置。
`card:` 按字段覆盖探测结果：没写全 `imsi`/`usim_aid`/`mcc`/`mnc` 时仍会自动读卡，然后把 `card:` 里写了的字段
（如 `smsc`、`msisdn`、`spn`）叠加在读卡结果之上，没写的字段沿用卡上的值。只写 `smsc` 时 `smsc_target`
自动取 `tel:<smsc>`；需要 SIP PSI 时另写 `smsc_target`。
出口代理见下一节。

## 出口代理（egress）

VoWiFi 的 IKE/ESP 是 UDP（500/4500），很多运营商的 ePDG 只接受本国 IP。每张 SIM 可以选一个出口，让它的 ePDG 流量从指定节点发出。

两种写法：

1. **旧写法** `proxy: 198.51.100.7:1080`：直接把一个无认证 SOCKS5 交给核心，不做健康检查。仍然支持。
2. **托管出口** `egress:`（推荐）：从代理库 `proxies:` 里选一项，vowifid 负责启动代理核心、检查 UDP 是否可用，**不可用时不启动 / 停止该 SIM（fail closed），绝不回退直连**。

### 配置示例

```yaml
egress:                              # 全部可省略，下面是默认值
  sing_box: sing-box                 # 可执行文件名或路径
  # xray: /usr/local/bin/xray        # 可选，仅 VLESS REALITY / XHTTP 节点使用
  log_level: warn
  check_interval: 60s                # 周期健康检查
  check_timeout: 8s
  fail_threshold: 2                  # 连续失败几次后停止 SIM（核心进程崩溃时立即停止）
  dns_targets: ["1.1.1.1:53"]        # UDP DNS 探测（经代理发送）
  dns_query: example.com
  stun_targets: ["stun.cloudflare.com:3478"]   # STUN Binding 探测（域名由代理端解析）

proxies:                             # 代理库：每项一个名字 + 一个 url
  - name: us-vps                     # 无认证 SOCKS5：直接交给核心，不经 sing-box
    url: socks5://198.51.100.7:1080
  - name: us-vps-auth                # 带认证的 SOCKS5：经 sing-box（核心的 SOCKS5 客户端不支持认证）
    url: socks5://user:password@198.51.100.8:1080
  - name: jp-reality                 # 单条分享链接
    url: vless://00000000-0000-4000-8000-000000000000@vless.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=PUBLIC_KEY_PLACEHOLDER&sid=0123abcd&type=tcp#JP
  - name: sg-hy2
    url: hysteria2://PASSWORD@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=OBFS_PLACEHOLDER#SG
  - name: hk-sub                     # 订阅：返回 base64 编码的分享链接列表
    url: https://sub.example.com/link/PLACEHOLDER_TOKEN
    refresh: 6h                      # 刷新间隔（≥5m）

sims:
  - id: hk1
    transport: {type: at, device: /dev/ttyUSB2}
    egress: {proxy: hk-sub, node: auto, country: HK}   # auto = 按订阅顺序第一个健康的节点
  - id: jp1
    transport: {type: pcsc}
    egress: {proxy: jp-reality, country: JP}           # 单链接只有一个节点，node 省略即可
  - id: uk1
    transport: {type: pcsc}
    egress: {proxy: hk-sub, node: "HK 02"}             # 固定节点：它不健康时不会换别的节点
```

支持的链接：`socks5://`、`vless://`（tcp/ws/grpc/http/httpupgrade/xhttp，tls/reality，`flow=xtls-rprx-vision`）、
`vmess://`（v2rayN base64 JSON）、`trojan://`、`ss://`（SIP002 与旧 base64 格式，AEAD/2022 加密，不支持插件）、
`hysteria2://` / `hy2://`（salamander 混淆，不支持端口跳跃与 pinSHA256）、`tuic://`（v5，uuid:password）。
**未知参数或不支持的取值会直接报错**，而不是被悄悄忽略。`vowifid -check` 会解析全部单链接。

### 出口检测与地区校验

只设置 `country` 时，面板把它标为配置地区，沿用旧版的选点规则。若需要按实际检测结果筛选，给该 SIM 增加
`country_url`，将下面的示例地址替换为你信任的 HTTPS 服务。服务要按请求来源 IP 返回两位国家或地区代码，例如 `HK`。

```yaml
egress:
  proxy: hk-sub
  node: auto
  country: HK
  country_url: https://geo.example.com/country
```

这段配置写在 `sims` 的对应条目下。检测通过该候选节点的 SOCKS5 出口发起 HTTPS GET，服务会看到出口 IP。
程序拒绝重定向，要求 HTTP 200 且响应正文去除首尾空白后为两位英文字母。校验和 UDP 探测并行，共用超时。
地区不匹配、服务不可用或响应无效均算检测失败。启动时跳过失败节点，固定节点不替换。
运行时按原有的连续失败阈值处理。状态里 `country_check` 表示已启用，`last_check.observed_country` 记录本次返回的地区。

IP 地区归属取决于所选服务，HTTPS 和 UDP 也可能走不同出口。DNS 或 STUN 能收到应答只说明相应 UDP 探测通过。
请另看面板的 IKE 隧道和 IMS 注册状态判断实际 VoWiFi 连接。运行中点击「测试出口」只检测当前代理，不重建进程、不改端口，
也不计入自动切换的连续失败次数。尚未运行时可以拉起代理做检测。

### 工作方式

- 每张 SIM 在 `data_dir/egress/<sim>/` 下生成私有（目录 0700，文件 0600）的 `sing-box.json`：
  一个监听 `127.0.0.1:<随机空闲端口>` 的 SOCKS 入站（TCP+UDP），唯一的出站就是选中的节点——**配置里没有 direct 出站**。
  vowifid 以子进程方式运行 `sing-box run -c …`，等端口打开后把 `127.0.0.1:端口` 作为该 SIM 的 SOCKS5 代理交给核心；
  ePDG 域名放在 SOCKS5 请求里由远端解析。
- 配置了 `egress.xray` 时，REALITY 与 XHTTP 节点由 Xray-core 承载：先起 `xray run -config xray.json`（本地 SOCKS 入站），
  sing-box 的出站改成指向这个本地端口的 socks（sing-box → Xray → 节点）。未配置 xray 时 REALITY 用 sing-box 自带实现，XHTTP 报错。
- 通过 SOCKS5 UDP ASSOCIATE 同时发一个 DNS A 查询和一个 STUN Binding 请求，任一收到匹配的应答即通过 UDP 检测
  （有的出口屏蔽 53 端口或 STUN，但 IKE 照常可用）。启动前检查一次，之后每 `check_interval` 检查一次。
- `node: auto`（默认）按顺序逐个尝试，用第一个健康的节点；全部不健康则 SIM 不启动，状态里给出原因。
  运行中连续 `fail_threshold` 次失败会停止 SIM，并在之后的检查中重新选节点，恢复后自动重新启动该 SIM。
- sing-box / xray 崩溃会按指数退避（1s 起，最长 1 分钟）重启；崩溃时 SIM 立即停止，代理恢复并通过检查后再启动。
  vowifid 退出时结束所有子进程（Linux 上还设置了 `PR_SET_PDEATHSIG`，vowifid 异常退出时内核也会杀掉它们）。
- 订阅在 vowifid 所在主机上**直连**下载（不经代理），成功后缓存到 `data_dir/egress/subscriptions/<name>.txt`（0600），
  下载失败时使用上次的列表。订阅地址只允许 https（http 仅限 127.0.0.1 / localhost）。
  成功下载后按 `refresh` 判断是否过期。失败后首次等待 30 秒，之后翻倍，最长 5 分钟。
  多张卡共享同一订阅的等待时间。到期后下次选节点时重试，实际时间还取决于出口检查间隔。
  无缓存时保持阻断并显示原始下载错误。`subscription.fetched_at` 只记录本进程最近一次成功时间，`retry_at` 表示最早可重试时间。
- 状态 API（`/api/status` 的 `egress` 字段）与面板显示：代理名、节点、协议、国家、方式（direct / sing-box / sing-box+xray）、
  本地端口、状态、上次检查时间与结果、延迟、重启次数、订阅信息；`POST /api/egress/test?sim=ID` 立即检测一次（面板上的「测试出口」按钮）。
  API 与日志不会输出密码、UUID 等凭据。

### 安装 sing-box / Xray-core

需要 sing-box ≥ 1.12（使用新版 DNS 配置格式；已用 1.14.10 验证生成的配置）。从官方 Release 下载对应架构的二进制：

```sh
# sing-box（https://github.com/SagerNet/sing-box/releases）
VER=1.14.10; ARCH=arm64   # 或 amd64
curl -LO https://github.com/SagerNet/sing-box/releases/download/v$VER/sing-box-$VER-linux-$ARCH.tar.gz
tar xzf sing-box-$VER-linux-$ARCH.tar.gz && sudo install -m 0755 sing-box-$VER-linux-$ARCH/sing-box /usr/local/bin/

# Xray-core（可选，https://github.com/XTLS/Xray-core/releases）
curl -LO https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-arm64-v8a.zip   # amd64: Xray-linux-64.zip
unzip Xray-linux-arm64-v8a.zip xray && sudo install -m 0755 xray /usr/local/bin/
```

请自行核对 Release 页面给出的校验和。Docker 镜像不内置它们，可把宿主的二进制只读挂载进容器
（`-v /usr/local/bin/sing-box:/usr/local/bin/sing-box:ro`）并设置 `egress.sing_box`。

### 许可说明

sing-box（GPL-3.0-or-later）与 Xray-core（MPL-2.0）**没有被链接、vendoring 或复制进本仓库**：
vowifid 只生成 JSON 配置文件，并把它们作为独立的外部程序启动、通过本地 SOCKS5 端口通信。
因此本仓库仍以 MIT 发布；这两个程序由用户自行安装，并各自遵循其许可证。
出口设计参考了 MddIdd/mdd-sim-gateway（GPL）的公开设计思路（每卡独立代理、UDP 探测、REALITY/XHTTP 经 Xray 串联、失败即阻断），
没有复制其代码或文字。

## Web 面板与 API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/sims` | 所有 SIM 状态 |
| GET | `/api/status?sim=ID` | phase、registered、call_ready、carrier、epdg、call、egress、egress_blocked、recovery、health… |
| POST | `/api/start` `/api/stop` | 启动 / 停止会话 |
| GET/POST | `/api/sms` | 列表；发送 `{"to":"+1555…","text":"…"}` |
| GET | `/api/calls` | 通话记录 |
| POST | `/api/egress/test?sim=ID` | 立即通过该 SIM 的出口做 UDP 健康检查（必要时先启动出口），返回出口状态 |
| POST | `/api/call` | `{"action":"dial","peer":"…"}`，`answer` / `reject` / `hangup` / `dtmf`（`digit`） |
| WS | `/api/audio?sim=ID&epoch=N&token=…` | 二进制帧，双向 8 kHz 单声道 s16le，每帧 320 字节（20 ms） |

认证：`Authorization: Bearer <token>`（WebSocket 用 `?token=`），或 HTTP Basic。
监听非回环地址时必须配置认证。面板**默认走 HTTPS**（`web.tls: auto`）：
- 配了 `tls_cert`/`tls_key` 就用你的证书（推荐，例如 Let's Encrypt 或内网 CA）；
- 没配时 vowifid 自动生成自签名证书，存在 `data_dir/tls/`（私钥权限 600），覆盖 localhost、127.0.0.1、::1、本机主机名和监听地址（`0.0.0.0` 时覆盖本机各网卡地址），
  有效期 825 天，到期前 30 天或监听地址变了会在启动时自动重签；启动日志打印证书 SHA-256 指纹，浏览器警告时核对一致再继续；
- 确实要明文 HTTP（例如前面已有 Nginx/Caddy 反代终结 TLS）设 `web.tls: off`。

**浏览器只有在 HTTPS 或 localhost 下才允许使用麦克风**，默认 HTTPS 后远程也能用麦克风（需先信任证书）。
每张 SIM 同一时间只允许一个音频客户端。切卡会断开原卡音频、释放麦克风、取消旧页面读取，通话本身不会自动挂断。
有来电、正在拨号或通话时可点击「连接音频」。挂断、拒接、停止 SIM、通话结束或无法确认通话状态时自动释放麦克风，下一通需重新连接。
面板使用当前状态返回的 `audio_epoch` 作为 `epoch`，网关会拒绝旧通话的音频帧并关闭旧连接。
旧客户端省略 `epoch` 仍可预先连接，此时音频按 SIM 绑定，客户端需自行在通话结束时断开。
优先通过 AudioWorklet 采集，兼容模式使用 256 采样点的缓冲区。
浏览器以每 20 ms 一帧为目标发送音频，最多缓存 5 帧，网络拥塞时丢弃积压，实际时序受浏览器调度影响。

面板读取超时为 8 秒。状态每秒刷新，短信和通知每 5 秒刷新。通话状态或编号变化时立即刷新通话记录，
另外每 15 秒补查一次，以免漏掉两次轮询之间结束的短通话。超时后各项独立恢复，旧响应不会覆盖新数据。

### 短信提交防重

面板会在 IMS 短信服务尚未就绪和正在提交时禁用发送按钮。切卡后按 SIM 分别保留草稿和待确认请求，刷新页面或关闭标签页会清除这些内存数据。
若提示「未发出」，可在问题解决后点击「用原请求重试」。中途发送其他短信也会保留之前待确认的请求键。
未收到明确结果时请先核对发送记录。「用原请求重试」复用同一请求键，「作为新短信发送」经确认后使用新键，可能再次收费。
面板显示「已提交」代表请求已被接受，最终送达情况以运营商为准。

API 客户端可在 `POST /api/sms?sim=ID` 附带 `Idempotency-Key` 请求头。每次有意发送一条新短信时生成唯一随机键，
网络超时后重试同一条时复用原键。键长 1 到 128 个字符，可用英文字母、数字和 `._:-`。旧客户端不带该头仍可发送，但不享受此防重保护。

- 同一 SIM、键、收件人和内容已有成功回执时返回原结果，响应头包含 `Idempotency-Replayed: true`。
- 在首段进入发送队列前明确失败时，HTTP 502 响应含 `"submitted": false` 和 `"retryable": true`。原键仅可重试相同收件人和内容，网关不会自行重发。
- 同键更换收件人或内容、正在提交、发送结果未知时返回 HTTP 409。超时、部分分段已发出和旧版本遗留的未知结果都会继续阻止同键重发。
- SQLite 在调用 IMS 前写入 `sms_submissions`，记录按 SIM 隔离，保留至数据库被清理。表内只保存请求键、内容与收件人的联合摘要、时间、重试标记和回执。
  升级时自动建表、补充重试标记并为短信和通话历史建立分卡索引。更换数据库或回滚到旧备份后，缺失的请求记录无法防重。

## 无人值守恢复

每张 SIM 有一个监督协程：用户要求运行（启动过且没点停止）但引擎自己结束了——读卡器 / 串口初始化失败、
设备被拔出、卡被取出、IKE 认证反复失败、引擎进入终止的 `failed` 阶段——就关闭并重新打开传输、
用新的 reader generation 重启引擎，按指数退避（默认 5s 起翻倍，上限 10 分钟，±20% 抖动）。
连续处于 `ready` 达 `stable_after` 后退避清零。

**认证失败单独慢速重试**（保护 SIM 和号码，避免被运营商锁定）：IKE 对端认证失败、EAP-Failure、
USIM 拒绝 AKA 挑战（MAC 校验失败）都算认证失败（核心状态 `error_kind: auth`）。AKA 同步失败（AUTS 重同步）在交换内处理，**不算**认证失败、不受惩罚。

- 第一次重试至少等 `auth_failure_min_backoff`（默认 5m），之后每次连续认证失败翻倍，上限 `auth_failure_max_backoff`（默认 1h），同样 ±20% 抖动；
  **下限在抖动之后强制执行**，所以实际等待不会短于下限。`max_backoff`（普通失败的上限）或 `auth_failure_max_backoff` 小于下限时，以下限为准。
- 连续认证失败达到 `auth_failure_give_up` 次（默认 10，`-1` = 永不放弃）后进入 `gave_up`（`gave_up_reason: auth_failures`），
  不再自动重试，需检查后手动“启动”。中间出现一次普通失败或稳定运行达 `stable_after` 都会让连续计数清零。
- `recovery.consecutive_auth_failures` 显示当前连续认证失败次数。**相对上一版的变化**：认证失败的最短重试间隔由 1 分钟改为默认 5 分钟。

- 重启前先确认设备在：AT 串口检查设备节点是否存在（会跟随 `/dev/serial/by-id/…` 符号链接，
  **建议 `transport.device` 用 by-id 路径**，模组重新枚举成别的 ttyUSB 也能找回）；PC/SC 尝试打开读卡器（需有卡）。
  设备不在时状态为 `waiting_device`，每秒检查一次，回来后立即重启。
- **设备离线的时限**：等待设备**不算失败**（不增加 `consecutive_failures`、不拉长退避），但**计入 `give_up_after`**：
  该期限从第一次失败算起、包含等待设备的时间，并且在每次检查时最先判断——超过后进入 `gave_up`（`gave_up_reason: give_up_after`），
  即使设备随后插回也不会自动启动，需手动“启动”。另可设 `device_timeout`（默认 0 = 不单独限制）：
  设备连续缺失超过该时长就放弃（`gave_up_reason: device_missing`），两者谁先到按谁。
  `recovery` 与 `health` 状态里的 `device_missing_since`（以及 `recovery.device_missing_for`）显示设备离线了多久；
  离线期间健康状态为 `unhealthy`，超过 `health.alert_after` 照常告警。
- 不可重试的配置错误不会自动重试（状态 `config_error`）：引擎同步校验失败（IMEI、代理格式等）、
  运营商不支持、`carrier_overrides` 解析失败、生效配置不一致。YAML 语法错误或缺必填字段在启动时就会让 vowifid 退出。
- 出口仍然 fail-closed：出口不健康时 SIM 由出口监控保持停止，监督协程不会启动它。
- 用户点“停止”后不再自动重启；手动“启动”会清除 `gave_up` / `config_error`。

```yaml
recovery:
  # disabled: true
  initial_backoff: 5s
  max_backoff: 10m
  give_up_after: 0      # 从第一次失败起（含等待设备的时间）多久后放弃（0 = 永不放弃）
  device_timeout: 0     # 设备连续缺失多久后放弃（0 = 不单独限制）
  stable_after: 10m     # ready 持续多久后重置退避
  auth_failure_min_backoff: 5m   # 认证失败后的最短等待（抖动后仍保证）
  auth_failure_max_backoff: 1h   # 连续认证失败的退避上限
  auth_failure_give_up: 10       # 连续认证失败多少次后放弃（-1 = 永不）
```

`/api/status` 里的 `recovery`：`{"enabled":true,"state":"|waiting|waiting_device|gave_up|config_error","gave_up_reason":"give_up_after|device_missing|auth_failures","restarts":N,"consecutive_failures":N,"next_retry_at":"…","device_missing_since":"…","device_missing_for":"…","last_error":"…"}`；
核心状态另有 `error_kind`（`config` / `auth`）。面板“状态”一栏显示自动恢复情况。

## 服务健康监控

每张 SIM 每秒评估一次健康状态（`/api/status` 的 `health`，面板“状态”一栏显示）：

- 用户要求运行时，只有 `phase=ready`、IMS 已注册、信令通道可用（检测进行中也算正常）才是 `healthy`；
  否则为 `unhealthy`，`reason` 说明原因（出口不健康被阻断、读卡器 / 模组不在、等待重启、IKE 阶段卡住、未注册、信令通道断开等）。
  用户点了“停止”的 SIM 为 `stopped`，不告警。
- 记录：IMS 注册状态与上次注册（含续订）成功时间、注册到期时间；IKE/IPsec 隧道是否建立及建立时间；
  P-CSCF 是否可达、上次续订 / OPTIONS 检测成功时间、最近一次失败原因；最近收 / 发短信、最近通话时间（启动时从数据库补齐）；
  连续失败次数（与自动恢复一致）。
- 可选自检：`self_check_interval` 大于 0 时，健康状态下按此间隔让核心检测 IMS 通路（OPTIONS；注册临近到期时改为重新 REGISTER）。
  检测失败会让本次运行结束，由自动恢复重启。
- 告警：连续 `unhealthy` 超过 `alert_after`（默认 10 分钟）时通过已配置的通知渠道推送一次（类型 `health`，`state: "down"`，
  `detail` 为原因）；恢复正常时再推送一次 `state: "up"`。每段异常只告警一次（通知 id 为 `health:<sim>:down|up:<开始时间>`，按 id 去重）。
- 告警不会丢：
  - 告警写入持久化的通知发件箱后才记为“已告警”。写入失败（数据库忙 / 锁定等）时不标记，下一次评估用**同一个 id** 再写；
    写入成功后即使出口 / 网络中断，也由发件箱按退避重试投递（受 `notify.retry.max_age` 限制）。
  - 没有配置任何通知渠道时，告警无处可发，不记为“已告警”（只在日志里每段异常记一次警告）。
    异常期间加上通知渠道并重启后，该段异常照常补发 `down` 告警（`alert_after` 仍从异常真正开始时算），恢复时再发 `up`，
    不会只收到一条没有前因的 `up`。
  - 只有“异常”告警确实写入发件箱后，恢复时才发 `up` 通知；`up` 写入失败同样在之后的评估中重试，不会丢。
    待发的恢复通知**按异常段分别保存**（`health_pending_up` 表，每段一条，写入发件箱成功后逐条删除），
    连续几段异常都在 `up` 写入失败期间恢复时，每段的 `up` 都会补发，不会被后一段覆盖。
  - 只有 `up` 确实写入了某个真实通知渠道的发件箱后，才清除待发记录。没有通知渠道时（例如去掉渠道后重启），
    待发的 `up` 继续保留（含跨重启），日志记一次警告；之后加上渠道并重启，照常补发。
  - 异常段（开始时间、是否已告警）保存在 SQLite 的 `health_episodes` 表里，尚未写入的恢复通知保存在 `health_pending_up` 表里
    （旧版本保存在 `health_episodes` 里的单条待发恢复通知在升级后照常读取并补发）。
    守护进程重启后**不重新计时**：`alert_after` 从异常真正开始时算起；重启前已告警的，不会重复告警，恢复时照常发 `up`。
    重启后 SIM 尚未启动前不会清掉保存的异常段。用户手动停止 SIM（面板 / API 的“停止”）时**立即**结束该段并写入数据库，
    不发 `up`（用户自己的操作已经回应了告警），即使停止后在下一次健康评估之前又启动，也不会为旧异常段补发 `up`；
    已经欠下的、更早几段的 `up` 不受影响。守护进程正常退出 / 重启不算手动停止：异常段保留，重启恢复后照常发 `up`。
    手动停止时若数据库写入失败，会短暂重试几次；仍失败时 SIM 照样停止，但 `/api/stop` 返回错误（HTTP 409，说明“已停止但结束异常段未保存”）。
    已结束的状态保留在内存中并标记为未保存，由下一次健康评估或正常退出（`Close`）时再次写入，因此之后重启不会出现旧异常段的 `up`。

```yaml
health:
  alert_after: 10m          # 至少 1m
  self_check_interval: 0    # 0 = 关闭；开启时至少 1m，例如 15m
  # disable_alerts: true    # 只在状态 / 面板里显示，不推送
```

## 长短信（级联短信）

核心把每个分段（UDH IEI 0x00 8 位参考号 / 0x08 16 位参考号）单独交给网关，网关把分段持久化后核心才回 RP-ACK。
重组采用 **Android（AOSP）的模型**：行为移植自 AOSP `frameworks/opt/telephony` 的
[`InboundSmsHandler`、`InboundSmsTracker`、`SmsBroadcastUndelivered`](https://android.googlesource.com/platform/frameworks/opt/telephony/+/refs/heads/main/src/java/com/android/internal/telephony/)
（Copyright (C) 2013 The Android Open Source Project，Apache License 2.0）。Go 代码是按其行为重新编写的，没有逐行翻译 Java 代码；
署名见 [NOTICE](NOTICE) 和 `internal/store/concat.go` 文件头。

### 模型

- **原始分段表**：每个分段先写入 SQLite 的 `sms_parts` 表（对应 Android 的 raw 表），键为
  (SIM, 发送方, 参考号, 总段数, 序号)。在 Android 的键之外，网关还区分几项**同一条短信各分段一定相同、又能低成本明确判断**的信息：
  - 参考号位数（8 位与 16 位是两个参考号空间，数值相同也不会互相拼接或替换）；
  - 规范化发送方含号码类型（见下）；
  - 编码：字母表与 GSM-7 语言表。已知编码不同的分段**永不**拼在一起、也不互相替换；编码未知（旧核心未上报）的分段与任何编码兼容，
    但只在不需要猜测时才被归入某种编码（见下文“编码未知的分段：歧义标记与不猜测”）。
- **完全重复 → 丢弃**：同键、同序号、同短信中心时间戳（SCTS，Android 的 `date`）、同正文的分段，无论之前那份还在等待还是已经送达，都按重传丢弃。
  （SCTS 缺失 / 为零 / 无法解析时，要求时间戳文本相同且接收时间相差不超过 1 小时。）核心给的 message_id 相同且身份相符也视为重传（见下文“分段 id”）。
  这里与 AOSP 略有不同：AOSP（`InboundSmsTracker` / `InboundSmsHandler`）只把与**已处理**分段完全相同的分段当作重复丢弃，
  与**仍在等待**的分段完全相同的分段可以进入替换流程；网关对两种情况都直接去重（保留等待中的那份），结果相同的文字不会存两次。
  这是有意保留的差异（仅源码对照，未在 Android 设备上实测）。
- **同键同序号、内容不同 → 替换（不丢文字，与 Android 不同）**：新分段取代等待中的旧分段参与拼接（Android 的行为；
  编码未知的分段有例外，见下文“不猜测”）；
  Android 会直接删除旧分段，网关则把被挤掉的旧分段**立即单独存成一条不完整短信**（`[incomplete] 旧文字[…]`）并照常通知，
  同时记一条 WARN 日志（`replaced=<旧分段 id>`）。
- **齐全 → 拼接、送达一次**：当某键的 1..总段数 全部到齐，按序号拼接，写入 `sms` 表并与通知 outbox 在**同一个事务**里提交（提交后核心才 ACK），
  只通知一次；这些分段随即“关闭”（对应 Android 的 `deleted=1`），保留用于识别迟到的重传。
- **超时 → 以不完整短信送达（与 Android 不同）**：Android 把 7 天仍不齐的分段直接删除；网关不能悄悄丢文字，所以等待分段
  超过 `sms.concat_timeout`（默认 24h，设成 `168h` 即与 Android 的 7 天一致）后合成 `[incomplete] …` 短信保存并通知，缺的段用 `[…]` 占位。
  超时按**超时分区**计算，而不是按整个键：同一键下每种已知编码（字母表 + GSM-7 语言表）是一个分区，各自以本分区最早的等待分段计时、
  各自到期、各自成一条，下一次唤醒时间也取各分区截止时间中最早的一个——已知编码不同、永远拼不到一起的分段不会共享期限。
  编码未知的分段：没有已知编码时全部未知分段为一个分区；键下只有一种已知编码、且没有未知分段被标记为“有歧义”时，并入该分区（与它共用期限）；
  否则（有两种及以上已知编码，或曾经有过，见下）未知分段**单独成一个分区**，以其中最早的分段计时，到期单独成一条，不去猜它属于哪种编码。
  分区不会因为其他分区到期、补齐或重启而改变，所以结果与清理的时机无关：按时清理、延后一次清理、中途重启，
  得到的短信正文、通知 outbox 事件（含顺序）和下一次截止时间都相同。一次清理处理多个已到期分区时（例如错过了几次清理），
  在整个 SIM 范围内**按截止时间先后**依次保存（截止时间相同则按键、再按分区的固定顺序），与按时逐次清理的顺序一致。
- **编码未知的分段：歧义标记**：等待中的未知编码分段，只要在它等待期间同一键下**同时有两种及以上已知编码**的分段在等待
  （无论是它到达时已有，还是之后才到），就被标记为“有歧义”，标记写入 `sms_parts.ambiguous` 列并一直保留到它送达。
  已有未知分段被标记后，之后加入该键的未知分段也一并标记（它们属于同一个未知分区）。标记在分段到达时（同一事务内，先结算已到期分区之后）设定，
  因此只取决于到达顺序和时间，不取决于何时清理。有歧义的分段永远独立计时：其他编码先到期、被补齐、或网关重启后，即使只剩一种已知编码，
  它也不会被并入该编码、不会缩短或延长那种编码的期限。
- **编码未知的分段：不猜测**：
  - **提前补齐**：一条需要把未知编码分段归入某种编码的短信，只有在当前等待分段**恰好只能补齐一条**短信时才拼接；
    同时能补齐两条及以上（例如 GSM-7 第 1 段、UCS-2 第 1 段都在等，未知编码的第 2 段到达）时一条也不拼，各分段等到各自期限单独送达。
    全部由同一已知编码分段组成的短信不涉及猜测，照常在最后一段到达时拼接。
  - **同序号替换**：未知编码分段到达时，只有该序号上等待的已知编码分段**至多一种编码**时才替换（替换该编码的分段及该序号上无歧义的未知分段）；
    该序号上有两种及以上已知编码时一个都不替换，自己标记为有歧义并等待。有歧义的分段不会被任何分段替换（已知编码的同序号分段只替换本编码的分段），
    在已知编码的拼接中也只填补该编码**没有**本序号分段的空位，不会挤掉该编码自己的分段。
  - **启动 / 定时清理**：清理时对等待分段中已收齐的短信使用同一规则（`completeGroups`）：纯已知编码的照常送达；需要归入未知分段的只在唯一时送达。
    此外，清理时**不会**用有歧义的分段拼出短信——这样的分段只能在某个分段到达、且补齐唯一时被拼接，
    不会因为竞争的编码先到期而在之后某次清理中被拼进剩下的编码（否则结果又会取决于清理时机）。
- **到达时先结算同键已超时的分段**：新分段写入时，在**同一个事务**里先把同一键下已到期的分区按上面的规则存成不完整短信，再处理新分段；
  所以即使定时清理错过或写库失败，迟到的分段也不会与已超时的分段拼在一起。事务失败时什么都不写（分段仍在等待），核心不回 ACK，网络重发时重新结算。
- **超时之后才到的分段是一条新短信**：它重新等待，到它自己的超时再以 `[incomplete] …` 单独送达；已保存的短信**不会**被补写或改写。
- **已保存的短信不可变**：`sms` 表里的记录一旦写入就不再修改（重组只做 INSERT；同一批分段在清理后重来，推导出的 id 已被占用时换用下一个空闲 id 另存）。
- **整组保留**：已送达短信的分段保留 7 天，按**整条短信最后一个分段**的接收时间整组清理，不会只删其中几段。
- **重启安全**：分段、歧义标记和截止时间都在数据库里。定时清理在启动时立即运行一次：先把等待分段中**已经收齐**的短信（旧版本暂缓期间留下的）
  按与正常收件相同的规则（含上面的“不猜测”）选段、保存、绑定分段，并在同一事务里写入通知 outbox（对应 Android 启动时 `SmsBroadcastUndelivered` 的处理）；
  剩下的再按各分区的期限处理。之后按数据库报告的最早截止时间设定唤醒，
  所以重启前已在库里的分段会按时以不完整短信送达，不必等新分段或下一次周期清理（周期为 `concat_timeout/4`，最多 1 分钟）。
- **同序号多份时取最后收到的**：本版本会在新分段到达时替换旧分段，同键同序号的多个等待分段只可能由旧版本留下。
  正常收件、启动 / 定时清理的收齐判断和超时拆分都用同一个选择规则：按接收时间（相同时按写入顺序）取**最后收到**的那一份；
  被挤掉的较早分段到超时各自以不完整短信送达。

其余保持不变：

- **发送方规范化（保守）**：同一条短信的各分段带的是同一个 TP-OA，所以只去掉不影响身份的格式：
  `+15550100001`、`tel:+1-555-010-0001`、`sip:+15550100001@…;user=phone` 视为同一发送方；
  但带 `+` 的国际号码与不带 `+` 的同样数字（TON 未知 / 国内格式）、纯数字的字母发送方与同数字的短号码、
  大小写或空格不同的字母发送方都视为**不同**发送方。核心随分段上报号码类型（`sender_kind`：alphanumeric / international / national …）。
- **先拼原始数据再解码**：核心随每个分段交出未解码的用户数据（GSM-7 为去掉填充位后的 septet，UCS-2 / 8 位为原始字节）
  和语言表 ID，网关把同一编码的连续分段拼起来再**一次**解码。这样跨分段的 GSM-7 转义字符（如 `€`）、
  被拆开的 UTF-16 代理对（emoji、生僻字）和 GB18030 等多字节序列都能正确还原。缺原始数据的分段退回按各段文本拼接。
- **分段 id**：分段的 message_id 包含参考号位数、号码类型（已知时）和编码。旧版本核心生成的 id 可能缺这些信息，
  同一 id 下身份（参考号位数——任一方未上报则不限——、发送方键、编码兼容性）不符的分段改用包含身份信息的派生 id 分别保存。
- 序号为 0、序号大于总段数、总段数为 0 的分段不拒收（拒收会让网络无限重发，并可能卡住之后的所有短信），按普通短信保存。
- `sms` 表的 `incomplete` 列标记超时送达的不完整短信（仅供参考，不再用于改写）。

```yaml
sms:
  concat_timeout: 24h      # 至少 1m；设成 168h 与 Android 的 7 天一致
```

### 升级与兼容性

- **数据库迁移（自动，单个事务）**：旧版本的 `sms_parts` 启动时就地升级：补齐缺少的列；更早版本的发送方键按当前规则重算；
  删除上一版分组模型的列与索引（`group_id`、`standalone`、`complete`、`sms_parts_open_group` 等），并在 `PRAGMA user_version` 记录版本 1。
  等待中的分段继续等待（按新键）；已送达的分段保留到保留期结束，仍用于识别重传。上一版可能留下“同键同序号的多个等待分段”，
  它们都不会丢：无论拼接发生在新分段到达时还是启动 / 定时清理时，都取最后收到的那一份，其余的到超时各自以不完整短信送达。
  上一版在暂缓期间已收齐、尚未送达的短信，升级后第一次（启动时的）清理即送达，不再等到超时。
  `sms.incomplete` 列按列是否存在补加，与 `PRAGMA user_version` 无关（版本号已是 1 但缺这一列的库也会补上）。
  `sms_parts.ambiguous` 列（默认 0）同样按列是否存在补加，与 `PRAGMA user_version` 无关，版本号不变。
  旧版本不记录歧义，所以每次启动时（迁移的同一事务内）对仍在等待的分段补做标记：某键下等待中的已知编码有两种及以上、
  或已有未知分段被标记时，该键下所有等待中的未知编码分段标记为有歧义。旧版本运行期间竞争编码已到期或已送达的，无从得知，这些分段保持未标记
  （按旧版本时的规则：只剩一种已知编码时并入该编码）。重复运行不改变结果。降级到旧版本后该列被忽略（旧版本写入的分段为 0），
  再升级时按上述规则重新补标。
- **已弃用的配置项**：`sms.concat_scts_window`、`sms.concat_part_spread`、`sms.concat_hold` 不再有任何作用。为了让现有配置还能加载，
  它们仍被接受（任意值），启动时每项记一条 WARN 日志；请从配置中删除。
- **行为变化**：
  - 不再有暂缓（hold）：每条长短信在最后一段到达时立即送达。
  - 不再按 SCTS 窗口 / 段间差值判断归属：同键分段一律按上面的模型处理（见“已知限制”）。
  - 超时后到达的分段不再补写已保存的不完整短信，也不再产生 `sms:<sim>:<message_id>:r<分段数>` 形式的更新通知；
    升级前已排队的此类通知仍能正常取回正文。
  - Go API：`store.PartResult.SettleAt`、`store.SMS.Revision`、`Store.SetSCTSWindow`、`Store.SetConcatSettle` 及相关常量已删除；
    `store.PartResult` 新增 `Replaced`（被替换分段的 id）与 `Expired`（因超时存成不完整短信的 message_id）；
    `Store.SaveSMSPart` 新增可选参数 `store.ConcatTimeout(d)`（网关传入 `sms.concat_timeout`，用于到达时结算已超时分段；不传则只结算已收齐的旧分组）；
    `store.SweepResult.Messages` 现在也包含清理时送达的完整短信，新增 `Expired` 区分其中超时存成不完整的那些。
  - 编码未知分段（本版起）：曾与两种及以上已知编码同时等待的未知分段保持独立期限，不再在其他编码到期后并入剩下的编码；
    同时可补齐两条及以上短信时不再按编码名称排序取第一个，而是都不拼接、各自到期；与两种及以上已知编码同序号时不再同时替换它们，而是并存等待。
    `SweepResult.Messages` / `Expired` 及通知 outbox 中超时短信的顺序改为按截止时间先后（此前按键、再按分区）。

### 已知限制

以下情形与 Android 相同，属于接受的限制：同一发送方在同一参考号、同一总段数下**交错**发来两条短信（参考号被复用）时，
模型没有区分它们的依据——同序号的后到分段替换先到的，不同序号的分段会被拼在一起。上一版用 SCTS 时间窗、段间差值和暂缓
来区分这类情况，复杂且仍有无法判定的情形，现已移除。实测（两条 2 段短信 A、B，四段全部 24 种到达顺序，首段 SCTS 相差 1s 到 30m 结果相同）：
正确拼成 A1A2 + B1B2 的 8 种，串接（A1B2 / B1A2）12 种，其余 4 种只得到其中一条、另一条的分段被替换；
两条 3 段短信都缺第 3 段时，24 种顺序都会有分段被替换、12 种出现串接。不同发送方、不同 SIM、不同参考号位数 / 参考号 / 总段数、
已知编码不同的短信不受影响（拼接与超时期限都分开）。编码未知（旧核心未上报编码）的分段与任何编码兼容：同键下只有一种已知编码（或只有一种可能的补齐）时，它会被拼进 / 并入该编码的短信，
即使它其实属于另一条尚未出现的短信；有两种及以上可能时不猜测，各自到期单独送达，因而一条本可拼完整的短信可能以几条不完整短信送达。
有两个未知分段时它们共用最早那一个的期限（属于同一个未知分区）。旧版本数据库中已无法得知的歧义不会被补标（见“升级与兼容性”）。
启动时，迁移补标为有歧义的未知分段不会被清理拼进旧版本暂缓留下的短信（只在之后某个分段到达且补齐唯一时拼接），
即使此时补齐已经唯一；这类旧数据会以不完整短信到期送达。真实网络中同一发送方在短时间内复用同一参考号的情况很少见，因为发送端通常按条递增参考号。

上一版评审中写下、期望比该模型更严格（或测试已移除功能）的测试**没有删除**，而是移到构建标签 `strictconcat` 后面，
原样保留（只把对已删除设置 / 字段的引用改成注释或常量），用 `go test -tags strictconcat ./internal/store/ ./internal/gateway/` 运行，
**预期失败**，每个失败即对应下表中的一项限制。CI 只检查它们能编译（`go vet -tags strictconcat`）。

| 测试（`internal/store/concat_strict_test.go`，除注明外） | 场景 | 为什么在 AOSP 模型下不成立 |
| --- | --- | --- |
| `TestConcatReferenceReuseWhileOpenDoesNotMerge` | A1 等待中，B 复用参考号（B1、B2）；C2 等待中，两小时后 D1 复用参考号 | B1 替换 A1（A1 不送达）；D1 与 C2 拼成一条 |
| `TestConcatTimeoutStoresIncompleteAndSurvivesRestart` | 超时保存 `[incomplete] P1P2P3[…]` 后 P4 才到 | 迟到分段不再补写已保存的短信，单独成一条（前半段的超时 / 重启行为由 `TestAOSPTimeoutStoresIncomplete`、`TestAOSPRestart` 覆盖） |
| `TestConcatDefaultSCTSWindowSeparatesReusedReference` | A1 等待中，6 分钟后的 B2、B1 | 没有 SCTS 窗口：B2 与 A1 立即拼成一条 |
| `TestConcatRetentionKeepsCompleteMessagesWhole` | 旧版本已逐段删掉部分分段的已完成短信，其第 1 段以新 id 重传 | 已无对应分段可比对，重传作为新分段等待（原短信不被改写；整组保留由 `TestEdgeRetentionPreservesArchivedSMS` 覆盖） |
| `TestConcatInterleavedSameReferenceNeverCrossAssembles` | A1 B1 A2 B2 交错 | B1 替换 A1，B1+A2 拼成一条 |
| `TestConcatIdenticalFirstPartsOfTwoMessagesAreBothKept` | 两条首段文字相同、SCTS 不同的短信交错 | 第二个首段替换第一个，只送达一条完整短信 |
| `TestConcatLateFillAmbiguousIsStoredStandalone` | 超时后迟到的分段可补进两条不完整短信 | 迟到分段等自己的超时才送达，不再立即单独保存 |
| `TestSplitPartsLinkToTheirOwnMessage` | A1、B2、C1 同键，超时 | C1 替换 A1，C1+B2 合成一条不完整短信 |
| `TestLatePartLeavesSharedMessageAlone` | 同上，再模拟旧版本的共享关联并送来迟到分段 | 同上；且被替换的 A1 已不存在 |
| `TestExpireMissingLastPartsNeverMixes` | 两条 3 段短信都缺第 3 段，全部 24 种顺序 | 同序号替换、不同序号拼接 |
| `TestExpiryWaitsForRunningHold` | 暂缓期间到达的分段参与判断 | 没有暂缓；B1 替换 A1，X2 立即与之拼接 |
| `TestConcatGapTableDefaults` | 两条 2 段短信，首段间隔 1s–30m，24 种顺序 | 见上文实测 |
| `TestConcatGapTableHoldEveryMessage` | 同上，原为“全量暂缓”设置 | 设置已删除，同上 |
| `TestConcatLooseMessageCompletesAfterHold` | 段间 SCTS 相差 90 秒的短信先暂缓 | 没有暂缓，最后一段到达即送达 |
| `TestConcatUndecidablePairsSplitAtTimeout` | 两条无法区分的短信，原期望逐段不完整保存 | 各段到齐即拼接送达 |
| `TestSweepReportsNextDeadline` | 清理报告暂缓结束时间 | 没有暂缓；只报告最早等待分段的超时（由 `TestAOSPTimeoutStoresIncomplete` 覆盖） |
| `TestLifecycleMissingThirdSegments` | A1 B2 A2 B1（3 段，缺第 3 段） | 替换后剩下 B1+A2 |
| `TestLifecycleLatePartAfterAmbiguousSplit` | 超时拆分后迟到的 B1 补全 B2 | 不再拆分、也不再补写 |
| `TestLifecycleHoldOverlapsTimeout` | 暂缓与超时重叠 | 没有暂缓；B1 替换 A1，A2 立即与之拼接 |
| `TestEdgeAllFourPartArrivalOrders` | 两条 2 段短信相差 30 分钟，24 种顺序，期望零串接 | 见上文实测 |
| `TestIncompleteFlagMigration` | 旧库迁移后迟到分段补全不完整短信 | 不再补写（`incomplete` 列迁移由默认测试 `TestIncompleteColumnMigration` 覆盖，含 user_version 已为 1 的情形） |
| `TestAdditionalLateCompletionAfterFullPurge` | 超时后 B、C 迟到补全为 ABC | 迟到分段单独成一条；原记录不变的要求依然成立 |
| `TestFollowupInterleavedReference` | 两条短信相差 30 分钟、A2 在 B1 之后到达 | B1 替换 A1，B1+A2 拼成一条 |
| `TestStoreSMSHeldMultipartCompletesAfterHold`（`internal/gateway/concat_strict_test.go`） | 网关在暂缓结束时唤醒清理 | 没有暂缓，立即送达 |

另有两个只测试已删除内部实现的测试被删除：`TestHeldPlanMarksAllItsParts`（暂缓方案的内部函数 `decideSettle`）和
`TestConcatMigrationMarksCompleteGroups`（上一版 `complete` 列的迁移，该列已删除）。`TestExpireUncontestedPartsStayTogether`
去掉了“全量暂缓”那一轮（设置已不存在），`TestLifecycleHeldMessageAfterRestart` 去掉了对 `SettleAt` 的引用，
`internal/config` 中原属于 `TestNotifyRetryAndPrivacyConfig` 的 SCTS / 暂缓配置断言改为新的 `TestSMSConcatConfig`（检查弃用项仍可加载）。
其余并发 / 存储 / 通知相关测试未改动。

## 通知

```yaml
notify:
  telegram:
    bot_token: "123456:placeholder"
    chat_id: "123456789"
    mask_codes: true          # 把疑似验证码（4–8 位数字串）替换成 *
  webhook:
    url: https://hooks.example.test/vowifi
    headers: {Authorization: "Bearer placeholder"}
    include_body: false       # 只推送发送方 / SIM / 时间，不推短信正文
  retry: {initial: 5s, max_backoff: 30m, max_age: 24h}   # 默认值
  retention: 168h             # 已发送 / 已失败记录保留时长（默认 7 天）
```

收到短信或来电时推送（SIM 长时间异常时另有 `health` 告警，见“服务健康监控”）；Webhook 的 JSON 为 `{"id":…,"type":"sms|call|health","sim":…,"peer":…,"content":…,"state":…,"detail":…,"at":…}`，
`id` 形如 `sms:<sim>:<message_id>` / `call:<sim>:<call_id>`，接收端可用来去重；隐藏正文时带 `"body_hidden":true`。

**至少一次投递与去重**：每个 Webhook 请求带请求头 `Idempotency-Key` 和 `X-Vowifi-Event-Id`，值与 JSON 的 `id` 相同，
同一事件在重试和重启后都不变（旧版本在长短信被迟到分段补全时会发出 `id` 末尾带 `:r<分段数>` 的新事件；现在迟到分段单独成一条短信，不再产生这种 id）。
HTTP 成功后若把记录标为“已发送”失败（数据库忙 / 锁定 / 写入出错），网关**不会立即重发**：该记录在本进程内被挂起，
按 100ms 起翻倍（上限 30 秒）重试本地写回，直到写入成功；进程退出前再试一次。
只有在写回成功前进程崩溃或重启时才会再次推送，因此接收端应按 `Idempotency-Key`（或 `id`）去重。
Telegram 没有幂等接口，同样的挂起机制保证进程内不重复发送；崩溃后的重复无法在 Telegram 侧消除。

可靠投递：每条通知按渠道写入 SQLite 的 `notify_outbox`（渠道、事件、负载、尝试次数、下次尝试时间、最后错误、状态），
后台按指数退避重试（默认 5s 起翻倍，上限 30 分钟，入队 24 小时后仍失败则标记为失败）。
记录随数据库持久化，重启后继续投递；不再有内存队列满丢弃的情况，只受保留期限制。
同一渠道同一事件只入队一次（短信按 message_id、来电按 call_id 去重），短信重传不会重复推送。

短信与通知的一致性：保存短信（含长短信分段、拼好的整条、超时后的不完整短信）和写入 `notify_outbox` 在**同一个 SQLite 事务**里完成，
事务提交后网关才返回，核心随后才向网络回 RP-ACK。因此：提交前崩溃 → 两者都没有写入、也没回 ACK，网络会重发；
提交后、ACK 前崩溃 → 网络重发的短信按 message_id 去重，入队语句幂等，不会重复推送；不存在“短信已保存但通知丢了”的中间状态。
网络重发一条已保存的短信时会再次执行（幂等的）入队，旧版本留下的“已存未通知”的短信也会借此补发。
HTTP 4xx（408/425/429 除外，如 chat_id 错误、token 无效）视为永久错误，不再重试。

隐私：每个渠道可设 `include_body` 和 `mask_codes`（默认 `false`）。

- Webhook 默认走 HTTPS：`url` 不写协议时自动补 `https://`；明文 `http://` 只允许发往本机（localhost / 127.0.0.1 / ::1），
  发往其他地址会在启动时报错，除非显式设置 `allow_insecure_http: true`（此时请求头里的 token 也是明文传输）。
- `include_body` 未设置时：Telegram 和 HTTPS / 本机 Webhook 默认 `true`（转发短信、包括验证码本来就是网关的主要用途，
  默认关掉会让升级后的用户悄悄收不到内容）；**开启 `allow_insecure_http` 后用明文 `http://` 发往非本机地址时默认 `false`**，
  正文不会以明文穿过网络。**这是相对上一版的不兼容变化**：这种 Webhook 若仍要正文，需显式写 `include_body: true`（更好的做法是改用 HTTPS）。
  启动日志会说明每个渠道是否发送正文。正文发给 Telegram 意味着保存在 Telegram 服务器上；不想这样就设 `include_body: false` 或 `mask_codes: true`。
- 隐藏 / 打码在入队前完成，数据库里的待发负载不含被隐藏的正文。打码规则偏保守：4–8 位的日期、金额也会被打码，更长的号码不会。
- 正文只在待发送期间保存在发件箱里：记录一旦发送成功或最终失败，负载里的正文立即删除（旧版本留下的记录在启动后的第一次清理中处理），
  记录本身按 `retention` 删除。对已失败记录手动重试时，正文在投递时从短信表重新读取并按该渠道的隐私设置处理。
- **隐私设置改动对排队中的通知立即生效**：启动时，待发送记录的负载按**当前**渠道设置重新处理——
  现在不允许正文的（`include_body: false`，含明文远程 Webhook 的默认）从数据库里删除正文，开了 `mask_codes` 的补上打码；
  对应渠道已从配置中删除的待发送记录直接标记为失败（`channel no longer configured`）并删除正文。
  每次投递（含手动重试）前也再按当前设置处理一遍：不允许正文就隐藏，`mask_codes` 打码（已打码的不受影响）；
  若入队时正文被隐藏、而当前设置允许正文，则从短信表重新读取正文再按当前设置处理（短信已不在时保持隐藏）。
- API（`/api/notifications`）和日志都不含正文；投递错误里不再带出 Webhook 完整 URL（其中可能有密钥）。

期限：每条记录的期限是入队时间 + `retry.max_age`（默认 24h）。超过期限仍未送达的记录标记为失败，**不会在之后补发**
（例如网关停机两天后重启，不会再把两天前的验证码推出去）；最后一次重试排在期限之后时也直接判失败。
时间以 Unix 毫秒保存，与时区无关；系统时钟往回跳时，排在“最长退避”之后的重试会被视为已到期，避免记录长期卡在待发送。

面板“通知”一栏列出待发送和失败的通知，可单条或全部重试。API：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/notifications?status=pending\|failed\|sent&limit=N` | `{"stats":{…},"items":[…]}`，不含正文 |
| POST | `/api/notifications/retry` | `{"id":N}` 或 `{"all":true}`：立即重新入队（重置退避与期限） |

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
`--device` 只映射启动时存在的节点：模组拔插后重新枚举的设备进不了容器，需要无人值守恢复时建议用 systemd 部署。

systemd 单元为 `Type=notify`：启动完成后 vowifid 发送 `READY=1`；配置了 `WatchdogSec=120`，
每 60 秒在数据库能正常应答时发送 `WATCHDOG=1`，进程卡死时由 systemd 重启（`Restart=on-failure`）。
不在 systemd 下运行时这些通知自动跳过（纯 Go 实现，无需 libsystemd）。

数据库备份：默认每 24 小时用 `VACUUM INTO` 在 `data_dir/backups/` 写一份一致的副本（权限 0600），保留最新 7 份：

```yaml
backup: {interval: 24h, keep: 7}   # disabled: true 关闭
```

恢复时停止服务，把某个 `vowifid-<时间>.db` 复制为 `data_dir/vowifid.db`（并删除旧的 `-wal` / `-shm`）再启动。

## 相对上游的修改（通话）

见 `core/internal/vowifi/imscore/call_dialog.go` 与提交记录：

- re-INVITE（会话刷新、保持/恢复、换编码）不再回 486，按对话内重协商处理；无 SDP 的 re-INVITE 在 200 中给出 offer，并从 ACK 读取 answer。
- 对方 sendonly / inactive / `c=0.0.0.0` 时记为保持状态，暂停上行 RTP，不拆媒体。
- UPDATE / PRACK 携带 SDP 时在 200 中回 answer；未知 Call-ID / 对话的 UPDATE、PRACK、INFO 回 481。
- RFC 4028 会话定时器：协商 Session-Expires/Min-SE，作为刷新方时在一半间隔发 UPDATE（不支持时改用 re-INVITE），对方刷新方超时前发 BYE；422 重试。
- 来电对话记录本地/远端 tag、URI、Contact 与 Record-Route，修复我方在来电中挂断时 BYE 无法匹配对话的问题；2xx 带 Contact。

## 测试

安装 Node.js 18 或更高版本时，`go test ./internal/web` 还会执行离线面板测试。也可在仓库根目录单独运行
`node --test internal/web/panel_test.mjs`，无需安装 npm 包或接入 SIM。

```sh
CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./...
CGO_ENABLED=1 go vet ./... && CGO_ENABLED=1 go test ./...   # 含 AMR-NB 编解码往返测试
CGO_ENABLED=1 go test -race ./core/internal/vowifi/imscore/ ./internal/...
CGO_ENABLED=1 go vet -tags pcsc ./... && CGO_ENABLED=1 go test -tags pcsc ./internal/...   # 需 libpcsclite-dev
go test -tags strictconcat ./internal/store/ ./internal/gateway/   # 长短信“已知限制”的测试，预期失败（见上文）
(cd core/third_party/swu-go && go vet ./... && go test ./...)   # 内置的 swu-go 是独立模块
# 出口的真实二进制集成测试（PATH 里没有 sing-box / xray 时自动跳过）
VOWIFID_SINGBOX=/usr/local/bin/sing-box VOWIFID_XRAY=/usr/local/bin/xray go test -run Real -v ./internal/egress/
# 修改配置生成逻辑后重新生成 golden 文件
go test ./internal/egress/ -run Golden -update
```

CGO_ENABLED=1 需要 gcc 和 g++（AMR-NB 是 C/C++ 源码）。

GitHub Actions（`.github/workflows/ci.yml`）在每次推送到 main 和每个 PR 上运行：gofmt 检查；`go vet`（CGO_ENABLED=0 / 1，另检查 `-tags strictconcat` 的测试能编译）；
`go build` + `go test` 在 ubuntu-latest（amd64）和 ubuntu-24.04-arm（arm64）上各跑 CGO_ENABLED=0 和 1；
安装 libpcsclite-dev 后 `-tags pcsc` 的 vet / build / test（两种架构）；`-race` 跑 `internal/...` 和 imscore；
内置 swu-go 模块单独 vet / test。Go 版本取自 go.mod，模块与构建缓存由 setup-go 按 go.sum 缓存。不需要任何密钥。
真机（读卡器 / 模组 + 真实 ePDG）测试不在 CI 里。

## 致谢与借鉴

### 直接使用的代码
| 项目 | 许可证 | 用到的部分 |
| --- | --- | --- |
| [iebb/NekokoLPA2](https://github.com/iebb/NekokoLPA2) | MIT | `mobilecore/` 整体导入为 `core/`（提交 ef0673a5）：IKEv2/EAP-AKA、ESP、IMS 注册、SMS、通话与 RTP |
| swu-go（随 NekokoLPA2 附带，作者 iniwex5） | MIT | `core/third_party/swu-go`：SWu IKEv2/IPsec |
| opencore-amr | Apache-2.0 | `core/third_party/opencore-amr`：AMR-NB 编解码（Linux cgo 构建时经 `core/internal/amrnb` 从源码编译） |
| [AOSP frameworks/opt/telephony](https://android.googlesource.com/platform/frameworks/opt/telephony/) | Apache-2.0 | 长短信重组模型（`InboundSmsHandler` / `InboundSmsTracker` / `SmsBroadcastUndelivered` 的行为，移植到 `internal/store/concat.go`，Go 代码重新编写） |
| 运营商配置数据（随 NekokoLPA2 附带） | MIT | `core/internal/vowifi/carrier/data` |
| emiago/sipgo、gVisor、modernc.org/sqlite、ebfe/scard、gobwas/ws 等 | 见 go.mod | 作为依赖引用 |

### 只借鉴思路（没有复制任何代码）
| 项目 | 许可证 | 借鉴的地方 |
| --- | --- | --- |
| [selvakn/gsm-sip-bridge](https://github.com/selvakn/gsm-sip-bridge) | GPL | 通话中 re-INVITE/UPDATE、会话定时器的处理思路 |
| [MddIdd/mdd-sim-gateway](https://github.com/MddIdd/mdd-sim-gateway) | GPL | 每张卡独立出口代理、外部 sing-box 子进程、DNS+STUN 的 UDP 探测、REALITY/XHTTP 经 Xray 串联、出口不通不漏流量 |
| [MengMengCode/VoCat](https://github.com/MengMengCode/VoCat) | Vocat Research & Evaluation | 单二进制 + SQLite + 内嵌前端的部署形态、测试与 CI 组织方式 |
| [yibaiba/hideck](https://github.com/yibaiba/hideck) | PolyForm Noncommercial | 多渠道通知、通话录音的功能设计 |
| [chenpinetree/SimCallHub](https://github.com/chenpinetree/SimCallHub) | MIT | 轻量 Go SIP 网关的整体设计（未使用代码） |

各项目的版权归原作者所有。完整的第三方声明见 [NOTICE](NOTICE)。

## 许可

MIT（见 `LICENSE`）。第三方组件见 `NOTICE`：NekokoLPA2 mobilecore（MIT）、swu-go（MIT）、
opencore-amr（Apache-2.0）、AOSP 长短信重组模型（Apache-2.0）、运营商配置数据（MIT）及各 Go 依赖的原许可。
未复制任何 GPL 或受限许可项目的代码。sing-box（GPL）/ Xray-core（MPL）只作为用户自行安装的外部程序运行，未链接进本程序。
