# 02 · Tailscale 组网、防火墙与媒体排障指南

## 一、三种 Tailscale 拓扑与 Compose 选型

| 拓扑形态 | 判断依据 | 推荐配置 | 说明与限制 |
|---|---|---|---|
| **宿主机原生 Tailscale**（推荐） | `ip -4 addr` 在宿主机看到 `tailscale0` 及 `100.x.y.z` | `MODE=shared-pcscd`：`deploy/compose.yaml`（`network_mode: host`） | 避开 Docker NAT；Web 与 SIP 精确绑定 `<NAS_TS_IPV4>`；**禁止同时写 `ports:`**。 |
| **独立容器 · 内核 TUN 模式** | Tailscale 运行在单独容器，且拥有 `/dev/net/tun` 与 `tailscale0` | `MODE=tailscale-isolated`：`deploy/compose.tailscale-isolated.yaml` | 使用 `network_mode: "container:<TS容器名>"` 共享容器网络命名空间；**严禁改为 `0.0.0.0` 或映射公网端口**。端口占用检查须在该 TS 容器 netns 内执行。 |
| **Userspace 模式**（`--tun=userspace-networking`） | 无 `tailscale0` 网卡，仅代理监听 | **不可直接用于 SIP/RTP UDP** | 容器内无法直接 bind `<NAS_TS_IPV4>` 收发 UDP 媒体；需先切换为宿主机原生或内核 TUN 模式。 |

> 完整 `MODE` 与 `FILES` 组合（含模式 B 单台与双台 `deploy/compose.usb2.yaml`）见 `docs/03-dual-reader-and-switch-rollback.md` 第四节。所有模板均已固定 `create_host_path: false`，镜像由 `VOWIFI_IMAGE`（优先固定 GHCR `@sha256:...`）与 `VOWIFI_PULL_POLICY`（默认 `missing`）受控指定。

---

## 二、RTP 通配监听风险与防火墙清单（IPv4 + IPv6）

> **源码核实告警（`internal/sipbridge/rtp_bridge.go:38-45`）**：
> `PortPool.AllocateUDP()` 执行 `net.ListenUDP("udp", &net.UDPAddr{Port: port})`，**未绑定具体网卡 IP**。因此即使 `.env` 严格将 `VOWIFI_LISTEN_ADDR` 与 `VOWIFI_SIP_LISTEN_IP` 设为 `<NAS_TS_IPV4>`，通话期间分配的 **RTP UDP `22000-22099` 仍可能在所有接口（含 LAN / IPv6）上监听**！

请在飞牛系统防火墙与 Tailscale 控制台**手动核对**下列访问策略（本部署包不会自动修改任何规则，不做公网端口转发，也不影响其他 NAS 服务）：

### 2.1 飞牛宿主机防火墙检查清单（IPv4 + IPv6）
| 方向 / 协议 / 端口 | `tailscale0`（授权测试手机 IP） | LAN 网卡 / IPv4 | WAN / IPv6 公网 | 备注 |
|---|---|---|---|---|
| `18090/tcp`（Web 管理） | 允许（建议仅限本人管理设备） | 拒绝或按需内网 | **严禁放行** | 与 SIP 认证完全独立 |
| `15068/udp`（SIP 信令） | 允许（授权测试手机 Tailscale IP） | 拒绝 | **严禁放行** | 默认先测 UDP |
| `15068/tcp`（SIP 信令） | 允许（授权测试手机 Tailscale IP） | 拒绝 | **严禁放行** | UDP 通过后再切换验证 TCP |
| `22000-22099/udp`（RTP 媒体） | 允许（授权测试手机 Tailscale IP） | **拒绝**（因通配监听） | **严禁放行**（含 IPv6） | 防止旁路注入或公网暴露 |

### 2.2 Tailscale ACL 策略检查
在 Tailscale 管理后台核对 ACL / Grants（只开放测试手机到 NAS 的最小端口集，不要使用宽泛全端口放行）：
- 来源：本人测试手机 Tailscale 节点/标签
- 目标：NAS Tailscale 节点/标签
- 允许：`tcp:18090`、`udp:15068`、`tcp:15068`、`udp:22000-22099`
- 确认 NAS 与手机之间**未启用阻断直连或异常路由转发**（尽量直连，中继 DERP 下高抖动可能影响语音）。

### 2.3 密码与权限边界
- `VOWIFI_ADMIN_PASSWORD` 仅用于 **WebUI 登录**，与 SIP 分机密码（如 1001、1002）完全独立，**严禁复用**。
- 每个 SIP 分机使用独立的随机强密码，避免与旧版账号混用。

---

## 三、Linphone 注册、SDP 与单向音频排查矩阵

1. **验证注册**：在 V2 WebUI → **SIP 与通话** 页面查看「已注册分机」列表是否出现目标分机（如 `1001`），以及「SIP 监听」是否为 `<NAS_TS_IPV4>:15068`。
2. **检查 SDP 与媒体去向**（出现无声/单通时按顺序定位）：

| 现象 | 优先排查项 | 核对要点 |
|---|---|---|
| 注册超时 / 401 循环 | Tailscale 连通性、SIP 端口、密码 | 手机 Tailscale 是否已连上并能访问 `http://<NAS_TS_IPV4>:18090`；传输协议（UDP/TCP）与端口 `15068` 是否一致；用户名与独立分机密码是否输错。 |
| 接通但双方无声 | `VOWIFI_SIP_ADVERTISE_IP`、RTP 防火墙 | 确认 `VOWIFI_SIP_ADVERTISE_IP` 为手机**实际可达的 Tailscale IPv4**（非 `127.0.0.1`、非内网 `192.168.x.x`、非 Docker 网桥 IP）；检查 `22000-22099/udp` 是否在 `tailscale0` 放行。 |
| 单向音频（对方听见我 / 我听见对方） | SDP `c=IN IP4` / `m=audio`、手机网络/NAT、DERP | 在 Linphone 通话调试日志核对 NAS 返回的 SDP `c=` 行是否等于 `<NAS_TS_IPV4>`、`m=audio` 端口是否落在 `22000-22099`；切换 Wi-Fi ↔ 移动数据 + Tailscale 复测；核对 ACL 是否单向放行。 |
| 挂断后状态残留或异常 | 日志与通话会话 ID | 查看 V2 容器日志（脱敏）确认 `session_id` 已结束，勿反复快速点击拨号；必要时停用该卡并回查运营商网络与代理状态。 |
