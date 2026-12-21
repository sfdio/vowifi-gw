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

### 工作方式

- 每张 SIM 在 `data_dir/egress/<sim>/` 下生成私有（目录 0700，文件 0600）的 `sing-box.json`：
  一个监听 `127.0.0.1:<随机空闲端口>` 的 SOCKS 入站（TCP+UDP），唯一的出站就是选中的节点——**配置里没有 direct 出站**。
  vowifid 以子进程方式运行 `sing-box run -c …`，等端口打开后把 `127.0.0.1:端口` 作为该 SIM 的 SOCKS5 代理交给核心；
  ePDG 域名放在 SOCKS5 请求里由远端解析。
- 配置了 `egress.xray` 时，REALITY 与 XHTTP 节点由 Xray-core 承载：先起 `xray run -config xray.json`（本地 SOCKS 入站），
  sing-box 的出站改成指向这个本地端口的 socks（sing-box → Xray → 节点）。未配置 xray 时 REALITY 用 sing-box 自带实现，XHTTP 报错。
- 健康检查：通过 SOCKS5 UDP ASSOCIATE 同时发一个 DNS A 查询和一个 STUN Binding 请求，任一收到匹配的应答即为健康
  （有的出口屏蔽 53 端口或 STUN，但 IKE 照常可用）。启动前检查一次，之后每 `check_interval` 检查一次。
- `node: auto`（默认）按顺序逐个尝试，用第一个健康的节点；全部不健康则 SIM 不启动，状态里给出原因。
  运行中连续 `fail_threshold` 次失败会停止 SIM，并在之后的检查中重新选节点，恢复后自动重新启动该 SIM。
- sing-box / xray 崩溃会按指数退避（1s 起，最长 1 分钟）重启；崩溃时 SIM 立即停止，代理恢复并通过检查后再启动。
  vowifid 退出时结束所有子进程（Linux 上还设置了 `PR_SET_PDEATHSIG`，vowifid 异常退出时内核也会杀掉它们）。
- 订阅在 vowifid 所在主机上**直连**下载（不经代理），成功后缓存到 `data_dir/egress/subscriptions/<name>.txt`（0600），
  下载失败时使用上次的列表。订阅地址只允许 https（http 仅限 127.0.0.1 / localhost）。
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
| WS | `/api/audio?sim=ID&token=…` | 二进制帧，双向 8 kHz 单声道 s16le，每帧 320 字节（20 ms） |

认证：`Authorization: Bearer <token>`（WebSocket 用 `?token=`），或 HTTP Basic。
监听非回环地址时必须配置认证。面板**默认走 HTTPS**（`web.tls: auto`）：
- 配了 `tls_cert`/`tls_key` 就用你的证书（推荐，例如 Let's Encrypt 或内网 CA）；
- 没配时 vowifid 自动生成自签名证书，存在 `data_dir/tls/`（私钥权限 600），覆盖 localhost、127.0.0.1、::1、本机主机名和监听地址（`0.0.0.0` 时覆盖本机各网卡地址），
  有效期 825 天，到期前 30 天或监听地址变了会在启动时自动重签；启动日志打印证书 SHA-256 指纹，浏览器警告时核对一致再继续；
- 确实要明文 HTTP（例如前面已有 Nginx/Caddy 反代终结 TLS）设 `web.tls: off`。

**浏览器只有在 HTTPS 或 localhost 下才允许使用麦克风**，默认 HTTPS 后远程也能用麦克风（需先信任证书）。
同一时间只允许一个音频客户端。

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

核心把每个分段（UDH IEI 0x00 8 位参考号 / 0x08 16 位参考号）单独交给网关并在网关持久化后才回 RP-ACK。
网关在 SQLite 的 `sms_parts` 表里按 (SIM, 规范化后的发送方, 参考号位数, 参考号, 总段数, 分组, 序号) 保存分段：

- **发送方规范化（保守）**：同一条短信的各分段带的是同一个 TP-OA，所以只去掉不影响身份的格式：
  `+15550100001`、`tel:+1-555-010-0001`、`sip:+15550100001@…;user=phone` 视为同一发送方；
  但带 `+` 的国际号码与不带 `+` 的同样数字（TON 未知 / 国内格式）、纯数字的字母发送方与同数字的短号码、
  大小写或空格不同的字母发送方都视为**不同**发送方。核心随分段上报号码类型（`sender_kind`：alphanumeric / international / national …）。
- **先拼原始数据再解码**：核心随每个分段交出未解码的用户数据（GSM-7 为去掉填充位后的 septet，UCS-2 / 8 位为原始字节）
  和语言表 ID，网关把同一编码的连续分段拼起来再解码。这样跨分段的 GSM-7 转义字符（如 `€`）
  和被拆开的 UTF-16 代理对（emoji、生僻字）都能正确还原；单个分段因此不再被判为乱码而拒收。
  缺原始数据的分段退回按各段文本拼接；编码（或 GSM-7 语言表）不同的分段不会拼进同一条短信。
- **归属判断（宁可不拼，不猜）**：新分段只会并入满足全部条件的分组（尚未拼完的分组，或超时后已按不完整保存的分组）：
  同 SIM、同发送方、同参考号位数 / 参考号 / 总段数；该分组**缺**这个序号；编码兼容；
  与分组内每个分段的短信中心时间戳（SCTS）相差不超过 `sms.concat_scts_window`（默认 **5 分钟**，可设 1s–1h）；
  任一方时间戳缺失、为零或无法解析时，改按网关收到的时间比较（1 小时）。
  同一条短信的各分段由发送方连续提交，SCTS 通常只差几秒；相隔几十分钟、复用同一参考号的两条短信因此不会互为候选，
  无论 A1、A2、B1、B2 以什么顺序到达都不会拼成 A1B2 / B1A2（两条短信的 SCTS 相差超过该窗口时）。
  窗口之内也可能有两条复用参考号的短信，由下面的规则处理（含可保证的范围与限制）。
  - **何时拼成一条（`sms.concat_part_spread`，默认 1 分钟；`sms.concat_hold`，默认 30 秒）**：网关把同一键下尚未拼完的分段
    放在一起考虑，列出每一种“每个序号各取一段、两两满足上述条件”的组合（候选）。共用分段的候选互相竞争。
    - 没有竞争、且各段 SCTS 最大差值**小于** `concat_part_spread` → 最后一段到达时立即拼好并通知（绝大多数短信）。
    - 没有竞争、但各段相差较大（仍在 `concat_scts_window` 内）→ **暂缓**：同一键在 `concat_hold` 内没有再收到分段才拼好
      （由定时清理在暂缓结束时完成，仍按完整短信保存和通知；每次清理都返回最早的截止时间——暂缓结束或最早分段超时——并据此重新设定唤醒，
      所以重启时已在数据库中暂缓的分段也会按时完成，而不必等新分段到达或下一次周期清理）。期间到达的竞争分段会参与重新判断。
    - 有竞争、且所有竞争分段都已到齐 → 取“每条短信内部最大 SCTS 差值最小”的那一种分法（A1A2 + B1B2 优于 A1B2 + B1A2）；
      若有两种分法同样好，**不猜**，等到超时各段分别按不完整保存。
    - 有竞争、分段未到齐 → 只有在 `concat_part_spread` 之内、且与之竞争的都在其外的候选才立即拼好；其余等待。
    - 同一条短信被重新提交（各候选同序号内容相同）→ 拼差值最小的那一份。
    - 超时仍未拼成：分段到达时所入的“暂定分组”取决于到达顺序，**不**决定超时后的结果。超时处理把同一键下所有未拼完的分段放在一起，
      把“可能属于同一条短信”（序号不同、编码兼容、SCTS 在窗口内）的分段连成若干连通块，块内最早收到的分段超时、且块内没有分段处于暂缓期时，整块一起处理：
      - 块内任意两段都可能同属一条 → 没有竞争，合为一条不完整短信；
      - 否则列出块内所有“两两可同属一条”的最大分段集合，它们互相竞争：SCTS 差值小于 `concat_part_spread`、且与之竞争的集合都不满足这一点的，
        合为一条；同一条短信的重发副本（同序号内容相同）取差值最小的一份；其余分段重新按上述规则判断；
      - 仍无法判定的分段逐段单独按不完整保存。各序号齐全却未被拼成的分组同样逐段保存，不会作为“完整短信”保存一个猜测。
      - 每条结果按分段的行 ID 绑定到自己的短信记录（一段只属于一条短信）；迟到分段补全时还会校验该短信关联的分段正好是参与拼接的分段。
        旧版本留下的“多个分组指向同一条短信”的记录不会再被迟到分段原地改写，迟到分段单独保存。
  - 超时后才到的分段若能补进已按不完整保存的短信（且只匹配这一条），原地补全；同时还能匹配其他分组时，单独按不完整保存并立即通知。
  - **保证与限制**（`TestConcatGapTable*` 对两条 2 段短信、段间相差 1 秒、两条短信首段相差 1s/30s/2m/4m/6m/30m 的全部 24 种到达顺序逐一验证）：
    - 默认设置下，两条复用参考号的短信首段 SCTS 相差超过 `concat_part_spread`（且竞争分段在 `concat_hold` 内先后到达）时，
      不会拼成 A1B2 / B1A2：2m、4m、6m、30m 均为 24/24 正确拼成两条。
    - 相差小于 `concat_part_spread` 时，如果最先到达的两段恰好是两条短信的互补段（如 A1、B2），它们与一条正常短信**无法区分**，
      会被立即拼成一条（1s、30s 下 24 种顺序中有 8 种）。把 `concat_part_spread` 设为 `0` 后，每条长短信都暂缓 `concat_hold` 再拼，
      上述各间隔均为 24/24 正确；代价是每条长短信晚 `concat_hold` 送达。也可设成较小值（如 `10s`）折中：差值不小于它的正常短信只是晚到，不会丢。
    - 两条短信 SCTS 相同（A1 与 B1 同秒、A2 与 B2 同秒）时，各种分法同样好，无法区分。分段齐全时，**只有**开启全量等待
      （`concat_part_spread: 0`）时才保证不串接（只按不完整逐段保存）；缺段、直到超时都凑不齐的情况两种设置下都不串接（见下表）。
      默认设置下，若最先到达的两段恰好是 A1、B2，
      它们在 `concat_part_spread` 之内、当时又没有竞争分段，会被**立即**拼成一条（24 种顺序中 8 种串接、8 种正确、8 种只存残缺内容）。
    - 竞争分段间隔超过 `concat_hold` 到达时，先到的一组可能已按其自身拼好。
    - 超时前若同一键刚收到尚未超时的分段、其 `concat_hold` 尚未结束，或某组正在暂缓等待，超时处理会顺延到暂缓结束（最多晚 `concat_hold`），
      暂缓中的整套分法（所有相关分段）都不会被提前按残缺保存。
    - 这是排列意义上的结论，不代表真实网络中的串接率。
  - **实测**（每格为全部 24 种到达顺序；每条短信内各段 SCTS 相差 1 秒，四个分段依次间隔 1 秒到达；“全量等待”= `concat_part_spread: 0`，`concat_hold` 30s；
    由 `TestConcatGapTable*`、`TestExpireMissingLastPartsNeverMixes` 及复审探针测得）：

    | 场景 | 首段时间差 | 默认设置 | 全量等待 |
    | --- | --- | --- | --- |
    | 两条两段短信 | 同秒（第二段也同秒） | 串接 8，正确 8，只存残缺 8 | 只存残缺 24 |
    | 两条两段短信 | 1s、30s | 串接 8，正确 16 | 正确 24 |
    | 两条两段短信 | 2m、4m、6m、30m | 正确 24 | 正确 24 |
    | 两条三段短信，都缺第 3 段（超时后） | 0s、1s、30s | 逐段残缺 24，串接 0 | 逐段残缺 24，串接 0 |
    | 两条三段短信，都缺第 3 段（超时后） | 2m、4m | 每条各自成一条残缺 24，串接 0 | 逐段残缺 24，串接 0 |
    | 两条三段短信，都缺第 3 段（超时后） | 6m（超出 SCTS 窗口） | 每条各自成一条残缺 24 | 每条各自成一条残缺 24 |

    缺段且有竞争时，只有“段间差值在 `concat_part_spread` 之内、竞争者都不在”的分段才合为一条；全量等待下没有分段满足这一点，因此逐段保存（不丢、不串，但分成多条）。
  - 同序号、同内容、同时间戳、**且编码兼容**（编码与 GSM-7 语言表相同，或任一方未知）的分段视为重发并忽略；
    同内容但编码不同（如 UCS-2 与 GSM-7）或时间戳不同的分段可能是另一条短信，单独成组，不再丢弃。
- 乱序到达会按序号拼接，重传的分段按 message_id 去重；全部到齐后才写入 `sms` 表并只通知一次。
  分段的 message_id 包含参考号位数、号码类型（`sender_kind`，已知时）和编码（含 GSM-7 语言表），
  所以参考号数值相同的 8 位与 16 位分段、数字短号码 `88` 与显示为 `88` 的字母发送方、同文字的 UCS-2 与 GSM-7 分段
  都不会互相误判为重传。两层去重（按 message_id、按“同序号同内容同时间戳”）与分组使用同一套条件：
  同一规范化发送方（含号码类型）、参考号位数相同（任一方未上报则不限）、编码兼容。即使 id 相同（旧版本核心生成的 id），
  只要这些条件不符，网关也换用包含身份信息的派生 id 分别保存。
  **兼容性变化**：本版本起分段 id 的格式改变（8 位参考号的分段 id 也变了）。升级前已保存的分段在升级后重传时，
  按“同序号、同内容、同时间戳、发送方类型相同、编码相同或未知”的规则仍识别为重传。
- 超过 `sms.concat_timeout`（默认 24h）仍缺段的短信会以 `[incomplete] ` 开头保存并通知，缺的段用 `[…]` 占位。
  之后迟到的缺失分段（按上面的归属规则只匹配到这一条时）会补进这条短信并原地更新，再推送一次更新后的全文
  （通知 id 为 `sms:<sim>:<message_id>:r<分段数>`），而不是另起一组、过一天再报一条残缺短信。
- 序号为 0、序号大于总段数、总段数为 0 的分段不再拒收（拒收会让网络无限重发，并可能卡住之后的所有短信），按普通短信保存。
- 分段在重启后仍保留；已拼好的分段保留 7 天用于识别迟到的重传。保留期按**整条短信最后一个分段**的接收时间计算，
  到期后整组一起清理，不会只删掉其中几段。已完整保存的短信记录为“已完成”，之后任何分段都不会再改写它
  （不会被降级成 `[incomplete] …`）：仍能对上该短信的分段按重传忽略；整组清理之后才到的重传无从比对，按新分段处理，
  超时后另存为一条不完整短信，原有完整短信不受影响。旧数据库启动时自动迁移（`sms` 表里没有 `[incomplete] ` 前缀的已拼短信视为已完成）。
- “是否仍可补全”记在 `sms` 表的短信记录自身（`incomplete` 列），分段清理后依然有效。只有 `incomplete=1` 的记录会被迟到分段原地更新，
  更新语句带此条件并校验受影响行数；分段记录与短信记录不一致时以短信记录为准。拼好的短信 id 由分段 id 推导：
  整组清理后同一批首段重传、超时，推导出的 id 与旧记录相同时，**不会**沿用或关联旧记录，而是换用下一个空闲 id 另存
  （因此可能多出一条 `[incomplete] …` 通知，但旧的完整短信不会被改写）。旧数据库升级时自动加列：
  带 `[incomplete] ` 前缀且仍有未完成分组指向的记录标为可补全，其余（包括正文碰巧以该前缀开头的普通短信）一律视为已完成。

```yaml
sms:
  concat_timeout: 24h      # 至少 1m
  concat_scts_window: 5m   # 同一条短信各分段 SCTS 的最大差值，1s–1h；调大会让复用参考号的短信更容易被判为有歧义
  concat_part_spread: 1m   # 各段 SCTS 差值小于它即时拼好，否则暂缓 concat_hold；0 = 每条长短信都暂缓；0–concat_scts_window
  concat_hold: 30s         # 暂缓时长（从同一键最后收到分段算起），1s–10m，须小于 concat_timeout
```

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
同一事件在重试和重启后都不变（长短信被迟到分段补全时，`id` 末尾带 `:r<分段数>`，是一条新事件）。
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

```sh
CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./...
CGO_ENABLED=1 go vet ./... && CGO_ENABLED=1 go test ./...   # 含 AMR-NB 编解码往返测试
CGO_ENABLED=1 go test -race ./core/internal/vowifi/imscore/ ./internal/...
CGO_ENABLED=1 go vet -tags pcsc ./... && CGO_ENABLED=1 go test -tags pcsc ./internal/...   # 需 libpcsclite-dev
(cd core/third_party/swu-go && go vet ./... && go test ./...)   # 内置的 swu-go 是独立模块
# 出口的真实二进制集成测试（PATH 里没有 sing-box / xray 时自动跳过）
VOWIFID_SINGBOX=/usr/local/bin/sing-box VOWIFID_XRAY=/usr/local/bin/xray go test -run Real -v ./internal/egress/
# 修改配置生成逻辑后重新生成 golden 文件
go test ./internal/egress/ -run Golden -update
```

CGO_ENABLED=1 需要 gcc 和 g++（AMR-NB 是 C/C++ 源码）。

GitHub Actions（`.github/workflows/ci.yml`）在每次推送到 main 和每个 PR 上运行：gofmt 检查；`go vet`（CGO_ENABLED=0 / 1）；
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
opencore-amr（Apache-2.0）、运营商配置数据（MIT）及各 Go 依赖的原许可。
未复制任何 GPL 或受限许可项目的代码。sing-box（GPL）/ Xray-core（MPL）只作为用户自行安装的外部程序运行，未链接进本程序。
