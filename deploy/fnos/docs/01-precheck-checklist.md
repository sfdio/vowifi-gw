# 01 · 飞牛 fnOS x86 NAS 只读预检单

> **安全边界**：本预检全部为**只读静态检查**。不启停旧版、不修改防火墙/Tailscale、不运行 `pcsc_scan`、不打开 SIM 卡、不提交 PIN、不读取数据库内容，也不输出管理员密码、完整 `Env`、Tailscale 节点列表/密钥或完整设备序列号。

---

## 一、方法 A：飞牛 fnOS 图形界面只读检查路径

1. **旧版安装方式与元数据**
   - 打开飞牛桌面 → **Docker** → **容器**，找到正在运行的旧版 `vowifi-gw` 容器。
   - 切到 **详情 / 配置**（**不要点击编辑/重启/停止**），登记：安装方式（Compose 项目还是单容器）、容器名、镜像标签与镜像 ID、网络模式、重启策略、宿主机挂载目录与 USB 设备映射。
   - 切到 **Compose** 与 **容器列表**，查看是否存在 `watchtower`、`diun`、`ouroboros`、`autoheal` 等自动更新/自动拉起工具；并在飞牛 **任务计划** 中确认无定期拉起旧版的脚本。
2. **Tailscale 与候选端口**
   - 打开飞牛 **应用中心 / Docker** 确认 Tailscale 是「宿主机原生应用」还是「独立容器」。仅在控制台显示“在线”不能证明 IPv4 绑在宿主机网络命名空间。
   - 记下候选端口是否被飞牛系统服务或其他容器占用：Web `18090/tcp`、SIP `15068/udp+tcp`、RTP `22000-22099/udp`。
3. **PC/SC 通道**
   - 在旧版容器的挂载与设备页核对：它挂载的是 `/run/pcscd:/run/pcscd`（复用宿主机/独立 pcscd），还是 `/dev/bus/usb`（旧版容器内置 pcscd）。
   - **关键判断**：若旧版停止后其内置 `pcscd` 也会消失，必须先在宿主机安装启用 `pcscd`（推荐切回模式 A），或准备独占 USB 的 `compose.self-pcscd.yaml`（模式 B）。
4. **新建独立 V2 测试目录（必须预先创建空目录）**
   - 在飞牛 **文件管理** 中于**与旧版完全无关的独立位置**预先新建空目录（例如 `/vol1/1000/docker/vowifi-gw-v2-test/data`，实际路径待填），确认**不含任何隐藏文件**（如 `.DS_Store`、`@eaDir` 等）、不是旧版目录、不是符号链接别名、也不是旧版的子目录或父目录，且容器运行用户可写。
   - 若旧版使用 Docker 命名卷（named volume），须先通过飞牛 Docker 详情或 `docker volume inspect` 查清真实宿主机路径和权限，**不要填写无关占位路径**。
   - 模板已设置 `create_host_path: false`，并默认按 `.env` 中 `VOWIFI_IMAGE`（优先固定 `@sha256:...` 摘要）与 `VOWIFI_PULL_POLICY=missing` 拉取 GHCR 测试镜像（离线 `.tar` 方案设 `never`）；误填未创建的路径不会被 Docker 自动静默建空目录。

---

## 二、方法 B：可选只读 CLI 脚本（不改任何状态）

将本包 `scripts/nas-precheck-readonly.sh` 上传至 NAS 后，由你在终端手动执行：

```bash
bash scripts/nas-precheck-readonly.sh \
  --v2-data-dir <待创建的全新V2目录绝对路径> \
  --web-port 18090 \
  --sip-port 15068 \
  --rtp-start 22000 \
  --rtp-end 22099
```

若只需快速手查某一项，也可使用下列只读命令（已排除 `Env` 与节点列表）：

```bash
uname -m                                            # 确认 x86_64
docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
ip -4 addr show | grep -E 'tailscale|100\.' || true # 确认 Tailscale IPv4 是否在宿主机 netns
ss -tuln | grep -E ':(18090|15068|220[0-9]{2})\b' || echo '候选端口未见占用'
stat /run/pcscd/pcscd.comm 2>&1 || true             # 检查宿主机 pcscd socket
```

> **提示**：切勿把含完整 `docker inspect`（含 `Env`）或 `tailscale status` 节点清单的原始输出直接发给他人。

---

## 三、现场预检登记表（未知项标为「待填」，禁止猜测）

| 检查项 | 登记值 / 结论 |
|---|---|
| NAS CPU 架构（预期 `x86_64`） | 待现场填写 |
| 旧版安装方式（Compose / 单容器 / 其他） | 待现场填写 |
| 旧版容器名 / Compose 项目名 | 待现场填写 |
| 旧版镜像标签与镜像 ID（保留勿删） | 待现场填写 |
| 旧版重启策略 / 网络模式 | 待现场填写 |
| 旧版宿主机数据目录真实路径（`realpath`） | 待现场填写 |
| 旧版硬件接入（`/run/pcscd` / 内置 pcscd + `/dev/bus/usb`） | 待现场填写 |
| 自动更新/自愈任务（watchtower / cron / systemd） | 待现场填写 |
| Tailscale 部署形态（宿主机原生 / 容器内核 TUN / userspace） | 待现场填写 |
| NAS 实际可达 Tailscale IPv4 | 待现场填写 |
| 候选端口占用情况（`18090/tcp`、`15068/udp+tcp`、`22000-22099/udp`） | 待现场填写 |
| 宿主机 `pcscd` 与 `libccid` 状态 / socket 权限 | 待现场填写 |
| V2 全新独立预建空目录真实路径（无重合/符号链接/嵌套/隐藏文件且可写） | 待现场填写 |
| 旧版卡片是否依赖代理出口（若依赖，标明需等待后续 V2 代理配置/迁移能力） | 待现场填写 |
| 拟选用的 `MODE` 与 Compose 文件组合（按 `docs/03` 选型对照表填写） | 待现场填写 |

按 `docs/03-dual-reader-and-switch-rollback.md` 第四节的现场条件表先设置 `MODE`、`FILES` 与 `OLD_DIR`，完成 `.env` 填写（`chmod 600`）后，**务必先执行只读校验器**（不打印密码、缺项或变量覆盖直接拒绝；需要本机安装 Docker Compose v2）：

```bash
bash scripts/validate-v2-env.sh \
  --env-file deploy/.env \
  --mode "$MODE" \
  --old-data-dir "$OLD_DIR"
```

> 校验通过后请确认输出 `已核对部署文件 ...` 与你设置的 `FILES` 完全一致，且无 `VOWIFI_ADMIN_PASSWORD` 回显。若校验失败立即停下，不要强行启动容器。
