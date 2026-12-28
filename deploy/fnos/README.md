# vowifi-gw 阶段 3D · 飞牛 fnOS x86 NAS + Tailscale V2 部署包（GHCR 版）

本目录基于已通过独立复审（20/20）的《修复8.zip》整理并适配 **GHCR 直接拉取测试镜像**（不再需要在 NAS 上编译源码），完整保留 **D01–D03** 全部保护措施。

## 推荐用法：GHCR 固定摘要部署（支持确定性升级与回退）
- 镜像仓库：`ghcr.io/sfdio/vowifi-gw`（`linux/amd64`，由 GitHub Actions 官方 `ubuntu-latest` 构建并实拉校验）
- 自动构建标签（绝不覆盖 `:latest` 或正式版本标签）：
  - `ghcr.io/sfdio/vowifi-gw:stage3-test`
  - `ghcr.io/sfdio/vowifi-gw:stage3-<提交短SHA>`
- 正式联调建议在 `deploy/.env` 中固定不可变摘要：
  ```env
  VOWIFI_IMAGE=ghcr.io/sfdio/vowifi-gw@sha256:<经 Actions 验证的摘要>
  VOWIFI_PULL_POLICY=missing
  ```
- 升级或回退只需备份 V2 库后切换 `VOWIFI_IMAGE` 中的 `@sha256:...` 摘要，重跑 `scripts/validate-v2-env.sh`，再用同一组 `FILES` 执行 `docker compose --env-file deploy/.env "${FILES[@]}" up -d --force-recreate`。
- 离线备用方案：若现场无 GHCR 网络，仍保留 `scripts/build-image-amd64.sh` 与 `scripts/build-on-nas.sh`（将 `.env` 设为 `VOWIFI_IMAGE=vowifi-gw:stage3d-ac4e04db-amd64` 与 `VOWIFI_PULL_POLICY=never`）。

## D01–D03 保护措施（全部保留）
- **D01**：3 份主 Compose 均采用长语法 bind mount（`create_host_path: false`）与容器入口 `/data` 二次核验（`true` 禁非空含隐藏文件/符号链接，`false` 要非空常规 `vowifi-gw-v2.db`）；`validate-v2-env.sh` 强制 `--old-data-dir`、拒绝重复键、拒绝 `:latest`/正式版本标签、严格 `true/false`、内存核对真实 `docker compose config --format json`（含 `image`、`pull_policy`、防环境变量覆盖、零凭据输出）；`docs/03` 含飞牛 GUI 等价核对与读卡器释放核验。
- **D02**：自管 `pcscd` 模板修复 `$$i` 与 `$$((i + 1))` 等待循环（5s 超时），USB 同址 1:1 映射无 `REL` 回退，`compose.usb2.yaml` 显式支持双台并拒绝重复节点，含热插拔重查重建流程。
- **D03**：备用离线构建脚本仅接受固定 Git 提交或 SHA-256 匹配的干净归档，拒绝 `:latest` 并阻止覆盖已有旧镜像/容器标签。

## 全新库代理策略 A 限制提示
在当前基线 `ac4e04db` 中，V2 WebUI 的「**代理与出口**」仍为只读预览，尚不支持新建/导入代理节点。全新 V2 库不会自动继承旧版代理配置：`auto` 模式下无匹配出口会按策略 A 进入 `waiting_proxy`（严禁静默回退直连，这不是读卡失败）；仅允许直连的运营商可在卡片档案显式切换 `direct`。依赖代理出口的卡片必须等待后续阶段开放代理配置/迁移能力后再测 VoWiFi 注册、通话与短信。

## 目录说明
- `deploy/compose.yaml`：**推荐（模式 A）**：宿主机原生 Tailscale `network_mode: host` + 共享 `pcscd` socket（缺失即退出）
- `deploy/compose.self-pcscd.yaml`：备选（模式 B 单台）：1:1 USB 映射 + 容器自管 `pcscd`（无 `privileged`）
- `deploy/compose.usb2.yaml`：模式 B 双台叠加文件（仅与 `compose.self-pcscd.yaml` 叠加）
- `deploy/compose.tailscale-isolated.yaml`：备选网络拓扑（Tailscale 独立容器内核 TUN 模式）
- `deploy/.env.example`：环境变量示例（含 `VOWIFI_IMAGE` 与 `VOWIFI_PULL_POLICY`，无真实凭据）
- `scripts/nas-precheck-readonly.sh`：飞牛 fnOS 只读预检脚本（不改状态、不读卡、不输出凭据）
- `scripts/validate-v2-env.sh`：启动前 `.env` + Compose 最终渲染只读校验器（不输出凭据）
- `scripts/build-image-amd64.sh`：离线备用 — 授权 x86_64 构建机导出 `.tar` + `.sha256`
- `scripts/build-on-nas.sh`：离线备用 — NAS 本地固定提交/核验 tar 构建
- `docs/01-precheck-checklist.md`：预检单（飞牛 GUI + 可选只读命令 + 待填表）
- `docs/02-tailscale-firewall-and-media.md`：Tailscale 拓扑、RTP 通配监听防火墙清单（IPv4+IPv6）与单通排查
- `docs/03-dual-reader-and-switch-rollback.md`：`MODE`/`FILES` 选型表、GUI 核对、GHCR 升级/回退、热插拔重建与读卡器释放核验
- `docs/04-linphone-mobile-test-matrix.md`：手机 Android/iOS Linphone 配置与实测矩阵
