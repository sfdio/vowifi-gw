#!/usr/bin/env bash
# vowifi-gw 阶段 3D 飞牛 fnOS 只读预检脚本（纯静态检查）
# 安全红线：
# - 不启停/删除/修改任何容器、镜像、网络、防火墙、Tailscale 或 systemd 服务
# - 不调用 pcsc_scan / 不连接任何读卡器或 SIM 卡 / 不提交 PIN
# - 不读取 SQLite 数据库内容
# - 不输出密码、完整环境变量 Env、Tailscale 节点列表/密钥或完整设备序列号
set -uo pipefail

V2_DATA_DIR=""
WEB_PORT=18090
SIP_PORT=15068
RTP_START=22000
RTP_END=22099

usage() {
  cat <<'EOF'
用法：bash nas-precheck-readonly.sh [选项]
选项：
  --v2-data-dir <路径>   待创建的全新 V2 数据目录（做真实路径冲突与可写检查）
  --web-port <端口>      候选 Web 管理端口（默认 18090）
  --sip-port <端口>      候选 SIP TCP/UDP 端口（默认 15068）
  --rtp-start <端口>     候选 RTP 起始 UDP 端口（默认 22000）
  --rtp-end <端口>       候选 RTP 结束 UDP 端口（默认 22099）
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --v2-data-dir) V2_DATA_DIR="${2:-}"; shift 2 ;;
    --web-port)    WEB_PORT="${2:-}"; shift 2 ;;
    --sip-port)    SIP_PORT="${2:-}"; shift 2 ;;
    --rtp-start)   RTP_START="${2:-}"; shift 2 ;;
    --rtp-end)     RTP_END="${2:-}"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *)             echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
done

echo "============================================================"
echo "vowifi-gw 阶段 3D · 飞牛 fnOS 只读预检报告（不含凭据/敏感信息）"
echo "检查时间: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "============================================================"

echo
echo "[1] 系统架构与运行时"
echo "  uname -m : $(uname -m)"
if [ "$(uname -m)" != "x86_64" ]; then
  echo "  [WARN] 非 x86_64 架构，禁止直接导入 linux/amd64 镜像"
fi
if [ -r /etc/os-release ]; then
  grep -E '^(PRETTY_NAME|ID|VERSION_ID)=' /etc/os-release | sed 's/^/  /'
fi
if command -v docker >/dev/null 2>&1; then
  echo "  docker   : $(docker --version 2>/dev/null || echo '无法读取（可能需权限）')"
  echo "  compose  : $(docker compose version 2>/dev/null || echo '未安装或需权限')"
else
  echo "  docker   : [INFO] 当前环境未找到 docker 命令"
fi

echo
echo "[2] 现有 vowifi-gw 容器与防自动拉起检查（不含 Env）"
OLD_MOUNTS=()
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  FOUND=0
  while IFS= read -r cid; do
    [ -z "$cid" ] && continue
    FOUND=1
    docker inspect --format '  容器名: {{.Name}}
  ID(前12位): {{printf "%.12s" .Id}}
  镜像: {{.Config.Image}}
  镜像ID(前19位): {{printf "%.19s" .Image}}
  状态: {{.State.Status}}
  网络模式: {{.HostConfig.NetworkMode}}
  重启策略: {{.HostConfig.RestartPolicy.Name}}
  Compose项目: {{index .Config.Labels "com.docker.compose.project"}}
  Compose文件: {{index .Config.Labels "com.docker.compose.project.config_files"}}
  挂载列表:{{range .Mounts}}
    - {{.Type}} {{.Source}} -> {{.Destination}} (rw={{.RW}}){{end}}
  设备映射:{{range .HostConfig.Devices}}
    - {{.PathOnHost}} -> {{.PathInContainer}} ({{.CgroupPermissions}}){{end}}' "$cid"
    while IFS= read -r src; do
      [ -n "$src" ] && OLD_MOUNTS+=("$src")
    done < <(docker inspect --format '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' "$cid")
  done < <(docker ps -a --format '{{.ID}} {{.Names}} {{.Image}}' | awk 'tolower($2) ~ /vowifi/ || tolower($3) ~ /vowifi/ {print $1}')
  if [ "$FOUND" -eq 0 ]; then
    echo "  未发现名称或镜像包含 vowifi 的容器（请人工在飞牛界面确认）"
  fi

  echo "  可能的自动更新/守护容器（如 watchtower/ouroboros/diun）:"
  WATCHERS="$(docker ps -a --format '    {{.Names}} ({{.Image}}, {{.Status}})' | grep -iE 'watchtower|ouroboros|diun|autoheal' || true)"
  if [ -n "$WATCHERS" ]; then
    echo "$WATCHERS"
    echo "  [WARN] 切换前请确认上述工具不会自动拉起或更新旧版 vowifi-gw"
  else
    echo "    未发现常见自动更新容器"
  fi
else
  echo "  [INFO] docker 不可用或无权访问，请在飞牛 Docker 管理界面按文档手工登记"
fi

echo
echo "[3] Tailscale 宿主机网络命名空间检查（不输出节点清单/密钥）"
if command -v ip >/dev/null 2>&1; then
  TS_ADDRS="$(ip -4 addr show 2>/dev/null | awk '/inet 100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./ {print "    " $NF ": " $2}')"
  if [ -n "$TS_ADDRS" ]; then
    echo "  检测到宿主机 100.64.0.0/10 (CGNAT/Tailscale) 地址："
    echo "$TS_ADDRS"
    echo "  说明：若为 tailscale0 接口，优先使用 deploy/compose.yaml (network_mode: host)"
  else
    echo "  [WARN] 宿主机未发现 100.64.0.0/10 地址，Tailscale 可能位于独立容器或 userspace 模式"
  fi
fi
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  TS_CTN="$(docker ps --format '    {{.Names}} ({{.Image}})' | grep -i tailscale || true)"
  if [ -n "$TS_CTN" ]; then
    echo "  检测到运行中的 Tailscale 相关容器："
    echo "$TS_CTN"
    echo "  [INFO] 仅内核 TUN 模式可用 compose.tailscale-isolated.yaml；userspace 模式无法直接绑定 SIP/RTP UDP"
  fi
fi

echo
echo "[4] 候选端口占用检查（Web=${WEB_PORT}/tcp, SIP=${SIP_PORT}/udp+tcp, RTP=${RTP_START}-${RTP_END}/udp）"
if command -v ss >/dev/null 2>&1; then
  SOCKS="$(ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null || true)"
  check_single_port() {
    local proto="$1" port="$2"
    local hit
    hit="$(echo "$SOCKS" | awk -v pr="$proto" -v pt=":${port}$" 'tolower($1)==pr && $5 ~ pt {print "    [占用] " $1 " " $5 " " $7}')"
    if [ -n "$hit" ]; then
      echo "$hit"
    else
      echo "    [空闲] ${proto} :${port}"
    fi
  }
  check_single_port tcp "$WEB_PORT"
  check_single_port tcp "$SIP_PORT"
  check_single_port udp "$SIP_PORT"
  RTP_HITS="$(echo "$SOCKS" | awk -v s="$RTP_START" -v e="$RTP_END" 'tolower($1)=="udp" {n=split($5,a,":"); p=a[n]+0; if (p>=s && p<=e) print "    [占用] " $1 " " $5}')"
  if [ -n "$RTP_HITS" ]; then
    echo "$RTP_HITS"
  else
    echo "    [空闲] udp :${RTP_START}-${RTP_END}"
  fi
else
  echo "  [INFO] 未找到 ss 命令，请人工确认候选端口未被占用"
fi

echo
echo "[5] PC/SC 宿主机服务、socket 与 USB CCID 检查（不打开读卡器/不读卡）"
if command -v systemctl >/dev/null 2>&1; then
  echo "  pcscd.service : $(systemctl is-active pcscd 2>/dev/null || echo '未安装/未运行')"
  echo "  pcscd.socket  : $(systemctl is-active pcscd.socket 2>/dev/null || echo '未安装/未运行')"
fi
if [ -S /run/pcscd/pcscd.comm ]; then
  echo "  socket        : 存在 /run/pcscd/pcscd.comm"
  stat -c '    权限=%a(%A) uid=%u gid=%g' /run/pcscd/pcscd.comm 2>/dev/null || true
else
  echo "  socket        : [INFO] 宿主机未发现 /run/pcscd/pcscd.comm（若旧版容器自带 pcscd，停旧版后会消失）"
fi
[ -d /sys/bus/usb/devices ] && echo "  /sys/bus/usb  : 存在" || echo "  /sys/bus/usb  : [WARN] 不存在"
[ -d /dev/bus/usb ] && echo "  /dev/bus/usb  : 存在" || echo "  /dev/bus/usb  : [WARN] 不存在"
if command -v dpkg-query >/dev/null 2>&1; then
  CCID="$(dpkg-query -W -f='${Status} ${Version}' libccid 2>/dev/null || echo '未安装')"
  echo "  libccid       : ${CCID}"
fi
if command -v lsusb >/dev/null 2>&1; then
  echo "  USB 设备摘要（仅 Bus/Device/VID:PID 与名称，不含序列号）："
  lsusb 2>/dev/null | sed 's/^/    /'
fi

echo
echo "[6] V2 数据目录隔离与可写性检查"
if [ -z "$V2_DATA_DIR" ]; then
  echo "  [待填] 未传入 --v2-data-dir，请指定全新空目录后重跑本检查"
else
  if command -v realpath >/dev/null 2>&1; then
    V2_REAL="$(realpath -m "$V2_DATA_DIR")"
  else
    V2_REAL="$(readlink -f "$V2_DATA_DIR" 2>/dev/null || echo "$V2_DATA_DIR")"
  fi
  echo "  指定目录: $V2_DATA_DIR"
  echo "  真实路径: $V2_REAL"
  CONFLICT=0
  for old in "${OLD_MOUNTS[@]}"; do
    if command -v realpath >/dev/null 2>&1; then
      OLD_REAL="$(realpath -m "$old")"
    else
      OLD_REAL="$(readlink -f "$old" 2>/dev/null || echo "$old")"
    fi
    if [ "$V2_REAL" = "$OLD_REAL" ]; then
      echo "  [ERROR] 与旧版挂载目录完全相同: $OLD_REAL"
      CONFLICT=1
    elif [[ "$V2_REAL" == "$OLD_REAL/"* ]] || [[ "$OLD_REAL" == "$V2_REAL/"* ]]; then
      echo "  [ERROR] 与旧版挂载目录存在嵌套关系: $OLD_REAL"
      CONFLICT=1
    fi
  done
  if [ "$CONFLICT" -eq 0 ]; then
    echo "  路径隔离: 与已发现旧版挂载无重合/嵌套（若旧版路径未自动发现，仍需人工核对）"
  fi
  if [ -e "$V2_REAL" ]; then
    if [ -L "$V2_DATA_DIR" ]; then
      echo "  [WARN] 输入路径为符号链接，请确认目标并非旧版目录"
    fi
    if [ ! -d "$V2_REAL" ]; then
      echo "  [ERROR] 目标已存在且不是目录"
    else
      DB_FOUND="$(find "$V2_REAL" -maxdepth 2 -name '*.db*' 2>/dev/null | head -n 5 || true)"
      if [ -n "$DB_FOUND" ]; then
        echo "  [WARN] 目录中已存在数据库文件（首次初始化应使用完全空目录；重开现有 V2 库除外）："
        echo "$DB_FOUND" | sed 's/^/    /'
      else
        echo "  目录内容: 未发现 *.db* 文件"
      fi
      [ -w "$V2_REAL" ] && echo "  可写检查: 可写" || echo "  [ERROR] 当前用户对该目录不可写"
    fi
  else
    PARENT="$(dirname "$V2_REAL")"
    echo "  目录状态: 尚未创建（推荐提前手动创建空目录并核对权限）"
    [ -w "$PARENT" ] && echo "  父目录可写: 是 ($PARENT)" || echo "  [WARN] 父目录当前不可写 ($PARENT)"
  fi
fi

echo
echo "预检完成：未修改任何系统/容器/数据库状态。"
