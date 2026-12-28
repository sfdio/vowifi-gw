# 03 · 双读卡器核验、维护窗口切换与回退方案

> **重要提醒**：绝不要让旧版 `vowifi-gw` 与新版 V2 同时运行并扫描/占用同一批读卡器。本指南不含一键停旧版或清库命令，所有启停操作均由你在确认无通话、无在途短信后手动执行。**不要把容器状态显示为 `exited` 当成读卡器已经被内核释放**，必须按第五节的方法复核设备占用。

---

## 一、PC/SC 共享模式 vs 独占自管模式

- **模式 A（推荐，`deploy/compose.yaml`）**：宿主机或独立容器提供 `pcscd`，以长语法 bind mount（`create_host_path: false`）挂载其 socket 目录至 `/run/pcscd`。内置入口脚本先复核 `/data` 状态，再严格检测 `[ -S /run/pcscd/pcscd.comm ]`，缺失即退出，**绝不偷偷启动第二套 `pcscd`**。
- **模式 B（备选，`deploy/compose.self-pcscd.yaml`，双台额外叠加 `deploy/compose.usb2.yaml`）**：仅当旧版自带 `pcscd` 且宿主机无独立服务时使用。USB 节点采用**宿主机与容器同址 1:1 映射**（`${VOWIFI_V2_USB_DEV_1}:${VOWIFI_V2_USB_DEV_1}`），已移除 `VOWIFI_V2_USB_DEV_*_REL` 回退；无 `privileged: true`，不盲目映射整个 `/dev/bus/usb`。已修复等待 `pcscd.comm` 的容器内变量转义（`$$i` 与 `$$((i + 1))`），保留 5 秒超时保护。
- **实际硬件可用性**：ESTK 与 9eSIM 在 fnOS 上的枚举、驱动兼容、双卡并行与热插拔表现均仍为**现场待测**项。

---

## 二、双读卡器（ESTK 与 9eSIM）顺序核对表

**顺序要求**：先**单独接入第一台**（ESTK）记录信息，再**单独接入第二台**（9eSIM）记录信息，最后**同时接入并调换 USB 口/重插**确认 `ReaderKey` 稳定、不会因枚举顺序变化而互换。**禁止用品牌名推断 EID；读不到 EID 时必须单列原因；空白 eUICC（`euicc_no_profile`）不得强行分配分机。**

| 物理插口位置 | 人工标识 | `ReaderKey`（界面查看） | 卡类型（SIM / eUICC） | ICCID 尾号（勿记录全号） | EID 尾号与状态（已验证/缓存/未知及原因） | 初始状态（应为待机） | 绑定测试分机 |
|---|---|---|---|---|---|---|---|
| 口 1（待填） | ESTK | 待现场填写 | 待填 | 待填 | 待填 | 待机（`auto_start=false`） | 待填（如 1001） |
| 口 2（待填） | 9eSIM | 待现场填写 | 待填 | 待填 | 待填 | 待机（`auto_start=false`） | 待填（如 1002） |
| 双机同插 + 换口复核 | 两者 | 是否各自跟随物理 USB 端口不互换：待填 | — | — | — | — | — |

### 模式 B（自管 `pcscd`）USB 热插拔 / 换口后重查设备与重建流程

USB 拔插、NAS 重启或更换插口后，Linux `/dev/bus/usb/BBB/DDD` 编号可能变化，容器内原映射将失效：

1. 先按第四节停止 V2 容器并确认无进程占用 USB 节点（`docker compose --env-file deploy/.env "${FILES[@]}" stop`）。
2. 在宿主机重新查询读卡器当前准确 `Bus` 与 `Device` 号：
   ```bash
   lsusb
   ls -la /dev/bus/usb/*/*
   ```
3. 核对单台还是双台：
   - 仅插 1 台：只保留 `VOWIFI_V2_USB_DEV_1=/dev/bus/usb/<BBB>/<DDD>`，注释/删除 `VOWIFI_V2_USB_DEV_2`，使用 `FILES=(-f deploy/compose.self-pcscd.yaml)`。
   - 同时插 2 台：填写不重复的 `VOWIFI_V2_USB_DEV_1` 与 `VOWIFI_V2_USB_DEV_2`，使用 `FILES=(-f deploy/compose.self-pcscd.yaml -f deploy/compose.usb2.yaml)`。
   - 不要再填写已弃用的 `VOWIFI_V2_USB_DEV_*_REL`。
4. 确认 `VOWIFI_V2_ALLOW_INIT_DB=false`（重开原库），**重新执行 `scripts/validate-v2-env.sh`**，确认输出的文件列表与 USB 节点数一致。
5. 使用同一组 `FILES` 重建容器：
   ```bash
   docker compose --env-file deploy/.env "${FILES[@]}" up -d --force-recreate
   ```
6. 登录后重新核对 `ReaderKey`、ICCID 尾号及 EID 验证状态，确认未因换口互换；未核对前不要拨号或发短信。

---

## 三、启动与源码关键行为说明（必读）

1. **首次建库与关闭初始化开关**
   - `VOWIFI_ARCH=v2` **缺省会启动 V1**，必须显式保留 `v2`。
   - 仅在已确认**完全空置（含隐藏文件）**、非符号链接、预先创建的 V2 目录首次启动时，将 `.env` 中 `VOWIFI_V2_ALLOW_INIT_DB` 临时设为 `true`。
   - 全部 3 份 Compose 模板已在**容器入口启动网关前再次核验 `/data`**：`true` 时存在任意文件/隐藏文件/符号链接即拒绝退出；`false` 时不存在非空常规文件 `/data/vowifi-gw-v2.db`（或为符号链接）即拒绝退出，库类型与 schema 由网关本身核验。
   - 启动并看到日志 `vowifi-gw v2 ready`（含 `sim_mode=false` 与正确 `db=/data/vowifi-gw-v2.db`）后，**立刻将 `VOWIFI_V2_ALLOW_INIT_DB` 改回 `false`，重新校验并重建容器**，确认重启后仍读取原测试库。
2. **新卡默认待机与 PIN 安全**
   - 源码核实（`internal/gateway/reader_manager.go:1979-2223`）：`ProbeSlot` 只读识别 `EF.ICCID`，**身份未验证前绝不提交 PIN**；陌生新卡首次识别默认进入 `standby`（`auto_start=false`）。
   - **关键提示（`internal/gateway/reader_manager.go:2964`）**：点击「手动启动」某张卡会持久化 `auto_start=true`。若不希望某张卡在下次重启自动拉起，请先在 WebUI 手动停止该卡（持久化 `auto_start=false`）。
3. **全新库代理策略 A 限制与等待条件（重要现状）**
   - 全新 V2 测试库**不会自动继承或迁移旧版线路、代理节点、密码或历史记录**。
   - 在基线提交 `ac4e04db` 中，V2 WebUI 的「**代理与出口**」页面为**只读预览**，尚不支持新建/导入代理节点。
   - 根据已确定的**代理策略 A**：`auto` 模式下若无匹配国家出口或代理故障，卡片会进入 **`waiting_proxy`**（**严禁静默回退直连**）。**`waiting_proxy` 不是读卡失败**，而是等待可用代理出口的预期保护状态。
   - 若某张测试卡的运营商允许直连，可在卡片档案将该卡代理模式显式改为 `direct` 进行联调；若某张卡必须依赖代理出口，则**必须等待后续阶段开放 V2 代理配置/迁移能力后**，再验证该卡的 VoWiFi 注册、通话与短信。

---

## 四、维护窗口切换步骤（按序手工执行）

### 4.1 现场选型对照表（校验、启动、重建、停机共用同一组 `FILES`）

在**同一个 Bash 会话**内按现场实际条件选择下列唯一一行；后续 `validate-v2-env.sh`、`up -d`、`up -d --force-recreate` 与 `stop` 必须始终使用同一组 `MODE`、`FILES` 与 `--env-file deploy/.env`。**禁止将网络和硬件模板随意混搭**；当前未提供「独立 TUN + 自管 USB」组合模板，userspace Tailscale 模式不可直接套用。

| 现场条件 | 设置 `MODE` 与 `FILES` | USB 变量要求 |
|---|---|---|
| 宿主机 Tailscale + 共享 `pcscd`（推荐） | `MODE=shared-pcscd; FILES=(-f deploy/compose.yaml)` | 无需填 USB 节点，填 `VOWIFI_V2_PCSCD_SOCKET_DIR` |
| 宿主机 Tailscale + 自管 `pcscd`（单台） | `MODE=self-pcscd; FILES=(-f deploy/compose.self-pcscd.yaml)` | 仅填 `VOWIFI_V2_USB_DEV_1` |
| 宿主机 Tailscale + 自管 `pcscd`（双台） | `MODE=self-pcscd; FILES=(-f deploy/compose.self-pcscd.yaml -f deploy/compose.usb2.yaml)` | 填不重复的 `VOWIFI_V2_USB_DEV_1` 与 `VOWIFI_V2_USB_DEV_2` |
| 独立内核 TUN Tailscale 容器 + 共享 `pcscd` | `MODE=tailscale-isolated; FILES=(-f deploy/compose.tailscale-isolated.yaml)` | 填 `VOWIFI_TAILSCALE_CONTAINER` 与 `VOWIFI_V2_PCSCD_SOCKET_DIR` |

> **防止宿主机环境变量覆盖**：`validate-v2-env.sh` 会调用本机 Docker Compose v2 对真实 `deploy/.env` 与对应 `FILES` 执行内存渲染（不落盘、不输出密码），逐项核对 `VOWIFI_IMAGE`、`VOWIFI_PULL_POLICY`、`VOWIFI_ARCH`、`/data` 挂载、`create_host_path: false`、初始化开关、网络模式、监听端口和 USB 映射。若当前 Shell 或 `.env` 存在同名变量冲突，校验将直接报错拦截。**切勿把含凭据的完整 `docker compose config` 输出对外粘贴**。

### 4.2 飞牛 fnOS Docker GUI 等价核对方法

若使用飞牛图形界面部署（而非上述 Bash CLI），必须在点击启动前人工核对下列每一项与选型表完全一致；**若飞牛 GUI 不支持多文件合并（如 `compose.self-pcscd.yaml` + `compose.usb2.yaml`）或会自动注入不同的环境变量，不要在 GUI 直接启动**，请改用 SSH 终端执行同一组 CLI 命令：

1. **文件路径与文件组合**：核对 Compose 项目引用的文件清单与选型表一致，未误选旧版项目名（本栈项目名为 `vowifi-gw-v2-test`，容器名为 `vowifi-gw-v2-test`）。
2. **环境变量覆写核查**：打开 GUI 的「环境变量 / 项目配置」，确认没有残留 `VOWIFI_IMAGE`、`VOWIFI_PULL_POLICY`、`VOWIFI_V2_DATA_DIR`、`VOWIFI_V2_ALLOW_INIT_DB`、`VOWIFI_TAILSCALE_CONTAINER`、`VOWIFI_V2_USB_DEV_*` 等与 `.env` 冲突的覆写项，且**未出现** 4 个禁用的模拟/不安全/预开变量。
3. **镜像与拉取策略**：确认镜像优先使用固定摘要 `ghcr.io/sfdio/vowifi-gw@sha256:<VERIFIED_DIGEST>`（绝非 `:latest` 或正式版本标签），`pull_policy` 为 `missing`（离线 `.tar` 方案为 `never`）；确认 `/data` 与 `/run/pcscd` 均采用 `bind` 长语法且 `create_host_path: false`（不会自动建出错误目录）。
4. **启动前目录状态**：在文件管理里确认预建 V2 目录非符号链接、可写；首次 `true` 时确认连隐藏文件也为空，重开 `false` 时确认非空 `vowifi-gw-v2.db` 已存在。
5. **创建后脱敏复核**：不要截图/粘贴含 `Env` 的详情页。仅核对容器「网络模式」「挂载源路径 → 目标路径」「设备映射」「重启策略（`no`）」。

### 4.3 GHCR 拉取升级与版本回退（推荐方式，不再在 NAS 编译源码）

阶段 3 测试镜像由 GitHub Actions 官方 `ubuntu-latest` 构建并发布至 GHCR（`linux/amd64`），标签为 `ghcr.io/sfdio/vowifi-gw:stage3-test` 与 `ghcr.io/sfdio/vowifi-gw:stage3-<短SHA>`（绝不覆盖 `:latest` 或旧版 V1 镜像）。

- **日常拉取与升级**（优先固定不可变 `@sha256:...` 摘要）：
  1. 确认当前无活跃通话、无在途短信；备份 V2 测试目录（`sqlite3 .backup` 或停机完整复制 `.db/.db-wal/.db-shm` 并留存 `sha256sum`）。
  2. 记录旧摘要（回退用），更新 `deploy/.env` 中的 `VOWIFI_IMAGE=ghcr.io/sfdio/vowifi-gw@sha256:<新摘要>`，保持 `VOWIFI_PULL_POLICY=missing` 与 `VOWIFI_V2_ALLOW_INIT_DB=false`。
  3. 重跑 `bash scripts/validate-v2-env.sh --env-file deploy/.env --mode "$MODE" --old-data-dir "$OLD_DIR"`。
  4. 执行 `docker compose --env-file deploy/.env "${FILES[@]}" pull` 后 `up -d --force-recreate`。
- **回退上一个 V2 镜像版本**：将 `deploy/.env` 的 `VOWIFI_IMAGE` 改回旧 `@sha256:<旧摘要>`，重跑校验后执行 `docker compose --env-file deploy/.env "${FILES[@]}" up -d --force-recreate`（若涉及数据库结构变更，必须先恢复对应时间点的 V2 库备份）。
- **离线备用构建**：若现场完全无 GHCR 访问条件，仍可保留使用 `scripts/build-image-amd64.sh`（授权 x86_64 构建机导出 `.tar` + `.sha256`，`.env` 设 `VOWIFI_IMAGE=vowifi-gw:stage3d-ac4e04db-amd64` 且 `VOWIFI_PULL_POLICY=never`）或 `scripts/build-on-nas.sh`（仅接受固定 Git 提交或 SHA-256 `5c1c6f08ae0b1def6ab85053238ccc0fcce3baf7226660677d3e9d2ea6daa62d` 的干净 tar）。两个脚本均拒绝 `:latest` 并阻止覆盖已有旧镜像/容器标签。

### 4.4 切换执行步骤

1. **切换前（旧版运行期间）**
   - 完成 `docs/01-precheck-checklist.md` 只读预检、确认可从 GHCR 拉取 `VOWIFI_IMAGE`（或已按离线备用方案导入 `.tar`）、填写 `deploy/.env`（`chmod 600`）。
   - 设置 `OLD_DIR`、`MODE`、`FILES`，执行：
     ```bash
     bash scripts/validate-v2-env.sh --env-file deploy/.env --mode "$MODE" --old-data-dir "$OLD_DIR"
     ```
   - 确认输出 `已核对部署文件 ...` 与所选 `FILES` 完全一致；确认已暂停任何自动更新/拉起旧版的 watchtower 或任务计划。
   - **告知使用者切换窗口内电话和短信会短暂中断。**
2. **正常停止旧版、确认读卡器释放并做一致性备份**
   - 确认旧版当前**无活跃通话、无在途短信发送**。
   - 按旧版原安装方式正常停止旧版容器（给足停止时间），并按第五节核实**容器退出且读卡器/USB 已真正释放**。
   - **SQLite 一致性备份（严禁在旧版运行中只复制 `.db` 主文件）**：
     - 若宿主机有 `sqlite3`：`sqlite3 <旧版.db> ".backup '<独立备份目录>/vowifi-v1-backup-<日期>.db'"`
     - 或在**旧版容器已完全停止**状态下，完整复制目录中的 `.db`、`.db-wal`、`.db-shm`（若有）至独立备份目录，并执行 `sha256sum` 留档。
   - 保留旧版原目录、原镜像与启动配置，**不迁移、不覆盖、不删卷、不清空历史**。
3. **启动 V2 独立测试栈**
   - 在已确认全新的空目录，临时设 `VOWIFI_V2_ALLOW_INIT_DB=true`，先重跑校验器，再执行：
     ```bash
     docker compose --env-file deploy/.env "${FILES[@]}" up -d
     ```
   - 查看日志确认：`vowifi-gw v2 ready`、`sim_mode=false`、`db=/data/vowifi-gw-v2.db`、无错误回退到 V1。
   - 登录 `http://<NAS_TS_IPV4>:18090`，确认**默认未开启 SIP 双向短信**、新卡处于待机状态、无模拟场景按钮。
   - 将 `.env` 的 `VOWIFI_V2_ALLOW_INIT_DB` 改回 `false`，**重新运行 `scripts/validate-v2-env.sh`**，确认通过后执行：
     ```bash
     docker compose --env-file deploy/.env "${FILES[@]}" up -d --force-recreate
     ```
     再次确认仍读取原 V2 测试库。
4. **逐卡启用与绑定测试分机**
   - 先确认物理读卡器与 ICCID 归属（核对第二节表格）。
   - 若目标卡依赖代理且当前 V2 尚无法配置对应代理节点，请保留 `auto`（预期 `waiting_proxy`）并记录待测，不要强行改 `direct`。
   - 手动启动第一张测试卡，观察运营商注册状态。
   - 在「SIP 与通话」→「SIP 分机管理」中创建**按 ICCID 绑定**的测试分机（例如 `1001`，独立强密码；先仅开语音，确认语音后再勾选短信收发权限）。
   - 第二张卡核对完毕后另建独立分机（例如 `1002`，独立密码）。**示例分机号不是预置账号，请按实际情况填写。** 保持按读卡器绑定的语音分机禁用短信权限。

---

## 五、立即停止测试条件、读卡器释放核验与回退方案

### 立即停止继续业务测试的信号
- 出现错卡、串号、读卡器枚举换口互换；
- SIM PIN 剩余尝试次数异常减少（立即停用避免锁卡）；
- 旧版容器被 watchtower/任务计划意外拉起；
- 出现重复投递、消息归属不清或未知状态异常增多。

### 读卡器真正释放核验（不要只看容器是否退出）

无论在「停旧版 → 起 V2」还是「停 V2 → 回退旧版」之前，均需核对读卡器硬件与 PC/SC 句柄确实无残留占用：

```bash
# 1. 确认目标容器已不在运行
docker ps --format 'table {{.Names}}\t{{.Status}}'
# 2. 检查是否仍有残留 pcscd 进程（共享模式下宿主机 pcscd 应保持正常，自管模式下不应残留旧容器的 pcscd）
pgrep -a pcscd || echo '无残留 pcscd'
# 3. 检查 USB 设备节点是否仍被进程打开（按实际 bus/dev 节点填写）
fuser -v /dev/bus/usb/<BBB>/<DDD> 2>&1 || true
lsof /dev/bus/usb/<BBB>/<DDD> 2>&1 || true
# 4. 共享模式下查看 socket 监听者与近期 pcscd 日志，确认无异常报错或断链残留
ss -xlp 2>/dev/null | grep pcscd || true
journalctl -u pcscd -n 30 --no-pager 2>/dev/null || true
```

> 若发现仍有进程持有设备节点（如僵死的 `pcscd` 或子进程 `lpac`），先查清来源并等其完全退出或按规范重启宿主机 `pcscd`，确认释放后再启动另一套栈。

### 手工回退步骤（保留现场供排查）
1. 停止 V2 容器（使用与启动完全相同的 `FILES`）：
   ```bash
   docker compose --env-file deploy/.env "${FILES[@]}" stop
   ```
   等待 20s 优雅退出，确认 `docker ps` 中已无 `vowifi-gw-v2-test`。
2. 按上方「读卡器真正释放核验」确认硬件与句柄已完全释放（尤其模式 B 自管 `pcscd` 时确认无残留 `pcscd` 或 USB 句柄占用）。
3. **保留 V2 独立测试目录**（数据库与日志）原样不动，便于后续分析；**V2 测试期记录不会自动回流旧版**，也不要把未确认结果的短信重新手动发一遍。
4. 按旧版**原本未改动**的 Compose/容器配置重新启动旧版。
5. **回退恢复核对**：确认旧版 Web 登录正常、原有线路/历史完整、读卡器重新识别成功，并在空闲时段做一次可控测试呼叫或状态确认。
