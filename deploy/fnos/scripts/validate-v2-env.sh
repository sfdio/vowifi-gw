#!/usr/bin/env bash
# vowifi-gw 阶段 3D .env 配置只读校验器（不打印任何密码实值，不启动容器）
set -euo pipefail

ENV_FILE=""
MODE="shared-pcscd"
OLD_DATA_DIR=""

usage() {
  cat <<'EOF'
用法：bash validate-v2-env.sh --env-file <路径> [--mode shared-pcscd|self-pcscd|tailscale-isolated] --old-data-dir <旧版真实路径>
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --env-file)     ENV_FILE="${2:-}"; shift 2 ;;
    --mode)         MODE="${2:-}"; shift 2 ;;
    --old-data-dir) OLD_DATA_DIR="${2:-}"; shift 2 ;;
    -h|--help)      usage; exit 0 ;;
    *)              echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$MODE" in
  shared-pcscd|self-pcscd|tailscale-isolated) ;;
  *) echo "[ERROR] 无效 --mode: $MODE" >&2; exit 2 ;;
esac

if [ -z "$ENV_FILE" ] || [ ! -r "$ENV_FILE" ]; then
  echo "[ERROR] 无法读取 --env-file: ${ENV_FILE:-<空>}" >&2
  exit 1
fi

python3 - "$ENV_FILE" "$MODE" "$OLD_DATA_DIR" "$(dirname "$0")/../deploy" <<'PY'
import ipaddress, json, os, re, subprocess, sys
from pathlib import Path

env_path = Path(sys.argv[1])
mode = sys.argv[2]
old_dir = sys.argv[3].strip()
deploy = Path(sys.argv[4]).resolve()

errors = []
warnings = []
vals = {}
seen_keys = set()

for lineno, raw in enumerate(env_path.read_text(encoding="utf-8").splitlines(), 1):
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith("export "):
        line = line[7:].strip()
    if "=" not in line:
        errors.append(f"第 {lineno} 行格式无效（缺少 '='）")
        continue
    k, v = line.split("=", 1)
    k = k.strip()
    v = v.strip()
    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
        v = v[1:-1]
    if k in seen_keys:
        errors.append(f"第 {lineno} 行变量重复: {k}")
    seen_keys.add(k)
    vals[k] = v

def is_placeholder(v: str) -> bool:
    u = v.upper()
    return (not v) or ("REPLACE_WITH_" in u) or ("CHANGE_ME" in u) or ("<" in v and ">" in v)

# 1. 严禁出现的模拟/不安全/预开启变量（即便空值也不允许）
forbidden_vars = (
    "VOWIFI_V2_SIM_SCENARIO",
    "VOWIFI_V2_SIM_SIP_ENABLED",
    "VOWIFI_V2_ALLOW_INSECURE_LOCAL",
    "VOWIFI_V2_SIP_SMS_ENABLED",
)
for forbidden in forbidden_vars:
    if forbidden in seen_keys:
        errors.append(f"禁止在真实模式 .env 中设置 {forbidden}（连空值也请删除）")

# 弃用的 REL 变量提醒（D02 已改为同址 1:1 映射）
for deprecated in ("VOWIFI_V2_USB_DEV_1_REL", "VOWIFI_V2_USB_DEV_2_REL"):
    if deprecated in seen_keys:
        warnings.append(f"检测到已弃用变量 {deprecated}：USB 节点现采用宿主机与容器同址 1:1 映射，可安全删除")

# 1.5. GHCR 镜像与拉取策略校验（D01–D03 适配：禁止 :latest / 正式版本标签，优先固定 @sha256:... 摘要）
img_val = vals.get("VOWIFI_IMAGE", "")
pull_policy = vals.get("VOWIFI_PULL_POLICY", "missing")
if pull_policy not in ("missing", "never", "always"):
    errors.append(f"VOWIFI_PULL_POLICY 值无效（仅接受 missing / never / always）: {pull_policy}")

if is_placeholder(img_val):
    errors.append("VOWIFI_IMAGE 缺失或仍为占位符（请填写 ghcr.io/sfdio/vowifi-gw@sha256:...）")
elif img_val.endswith(":latest") or re.search(r":v[0-9]", img_val):
    errors.append(f"禁止使用 :latest 或正式版本标签，避免覆盖旧版 V1 镜像: {img_val}")
elif re.fullmatch(r"ghcr\.io/sfdio/vowifi-gw@sha256:[0-9a-f]{64}", img_val):
    pass
elif re.fullmatch(r"ghcr\.io/sfdio/vowifi-gw:stage3-(test|[0-9a-f]{7,40})", img_val):
    if img_val.endswith(":stage3-test"):
        warnings.append("VOWIFI_IMAGE 当前使用浮动标签 :stage3-test；正式联调与回退建议改为固定摘要 @sha256:...")
elif re.fullmatch(r"vowifi-gw:stage3[a-z0-9-]*-amd64", img_val):
    if pull_policy != "never":
        errors.append("使用离线本地镜像标签 vowifi-gw:stage3*-amd64 时必须设置 VOWIFI_PULL_POLICY=never")
else:
    errors.append(f"VOWIFI_IMAGE 格式不受支持（仅接受 GHCR 固定摘要、stage3 测试标签或离线 stage3*-amd64 本地标签）: {img_val}")

# 2. VOWIFI_ARCH 必须显式为 v2
if vals.get("VOWIFI_ARCH", "") != "v2":
    errors.append("VOWIFI_ARCH 必须显式设置为 v2（缺省会误启 V1）")

# 3. 管理员密码校验（严禁回显密码）
pw = vals.get("VOWIFI_ADMIN_PASSWORD", "")
if is_placeholder(pw):
    errors.append("VOWIFI_ADMIN_PASSWORD 缺失或仍为占位符")
elif len(pw) < 12:
    errors.append("VOWIFI_ADMIN_PASSWORD 长度不足 12 位，请使用强随机密码")

# 4. Tailscale IPv4 校验
ts_ip_raw = vals.get("VOWIFI_TAILSCALE_IPV4", "")
if is_placeholder(ts_ip_raw):
    errors.append("VOWIFI_TAILSCALE_IPV4 缺失或仍为占位符")
else:
    try:
        ip = ipaddress.IPv4Address(ts_ip_raw)
        if ip.is_unspecified or ip.is_loopback:
            errors.append(f"VOWIFI_TAILSCALE_IPV4 不得为通配或回环地址: {ts_ip_raw}")
        elif ip not in ipaddress.IPv4Network("100.64.0.0/10"):
            warnings.append(f"VOWIFI_TAILSCALE_IPV4 ({ts_ip_raw}) 不在 Tailscale 常见网段 100.64.0.0/10 内，请人工确认")
    except ValueError:
        errors.append(f"VOWIFI_TAILSCALE_IPV4 不是合法 IPv4 地址: {ts_ip_raw}")

adv_raw = vals.get("VOWIFI_SIP_ADVERTISE_IP", "")
if adv_raw:
    if is_placeholder(adv_raw):
        errors.append("VOWIFI_SIP_ADVERTISE_IP 仍为占位符")
    else:
        try:
            ipaddress.IPv4Address(adv_raw)
        except ValueError:
            errors.append(f"VOWIFI_SIP_ADVERTISE_IP 不是合法 IPv4 地址: {adv_raw}")

# 5. 端口范围与冲突校验
def parse_port(key, default):
    raw = vals.get(key, str(default)).strip()
    if not raw.isdigit():
        errors.append(f"{key} 必须为数字端口")
        return None
    p = int(raw)
    if p < 1 or p > 65535:
        errors.append(f"{key} 超出端口范围 1-65535: {p}")
        return None
    return p

web_p = parse_port("VOWIFI_WEB_PORT", 18090)
sip_p = parse_port("VOWIFI_SIP_PORT", 15068)
rtp_s = parse_port("VOWIFI_RTP_START", 22000)
rtp_e = parse_port("VOWIFI_RTP_END", 22099)
if web_p and sip_p and web_p == sip_p:
    errors.append("VOWIFI_WEB_PORT 与 VOWIFI_SIP_PORT 不得相同")
if rtp_s and rtp_e:
    if rtp_e <= rtp_s:
        errors.append("VOWIFI_RTP_END 必须大于 VOWIFI_RTP_START")
    if web_p and rtp_s <= web_p <= rtp_e:
        errors.append("VOWIFI_WEB_PORT 落在了 RTP 端口段内")
    if sip_p and rtp_s <= sip_p <= rtp_e:
        errors.append("VOWIFI_SIP_PORT 落在了 RTP 端口段内")

# 6. 初始化开关严格校验（仅允许小写 true 或 false）
init_raw = vals.get("VOWIFI_V2_ALLOW_INIT_DB", "false")
if init_raw not in ("true", "false"):
    errors.append("VOWIFI_V2_ALLOW_INIT_DB 值无效（仅接受小写 true 或 false）")
elif init_raw == "true":
    warnings.append("VOWIFI_V2_ALLOW_INIT_DB 当前为 true：仅限首次空目录建库；建库完成后请立即改回 false 并重建容器")

# 7. 旧版真实目录与 V2 目录严格隔离校验（无条件要求 --old-data-dir）
if not old_dir or not os.path.isabs(old_dir) or not os.path.isdir(old_dir):
    errors.append("请显式提供已存在的旧版真实数据目录 --old-data-dir（绝对路径）")

v2_dir = vals.get("VOWIFI_V2_DATA_DIR", "")
if is_placeholder(v2_dir):
    errors.append("VOWIFI_V2_DATA_DIR 缺失或仍为占位符")
elif not os.path.isabs(v2_dir):
    errors.append(f"VOWIFI_V2_DATA_DIR 必须为绝对路径: {v2_dir}")
else:
    if not os.path.isdir(v2_dir) or os.path.islink(v2_dir):
        errors.append("请预建独立可写目录，不能使用符号链接或不存在的路径")
    else:
        if not os.access(v2_dir, os.W_OK):
            errors.append(f"VOWIFI_V2_DATA_DIR 当前不可写: {v2_dir}")
        if init_raw == "true":
            if any(Path(v2_dir).iterdir()):
                errors.append("首次初始化要求空目录，包括隐藏文件")
        elif init_raw == "false":
            db = Path(v2_dir) / "vowifi-gw-v2.db"
            if db.is_symlink() or not db.is_file() or db.stat().st_size == 0:
                errors.append("重开需要已存在且非空的 V2 数据库文件 vowifi-gw-v2.db（库类型交由网关核验）")
        if old_dir and os.path.isabs(old_dir) and os.path.isdir(old_dir):
            if os.path.samefile(v2_dir, old_dir):
                errors.append("新旧目录指向同一对象")
    if old_dir and os.path.isabs(old_dir) and os.path.isdir(old_dir):
        v2_real = os.path.realpath(v2_dir)
        old_real = os.path.realpath(old_dir)
        if v2_real == old_real:
            errors.append(f"VOWIFI_V2_DATA_DIR 与旧版数据目录重合: {v2_real}")
        elif v2_real.startswith(old_real.rstrip("/") + "/") or old_real.startswith(v2_real.rstrip("/") + "/"):
            errors.append(f"VOWIFI_V2_DATA_DIR 与旧版数据目录存在嵌套关系: {v2_real} vs {old_real}")

# 8. 按模式校验硬件与网络变量
sock_dir = vals.get("VOWIFI_V2_PCSCD_SOCKET_DIR", "")
if mode in ("shared-pcscd", "tailscale-isolated"):
    if is_placeholder(sock_dir) or not os.path.isabs(sock_dir):
        errors.append("VOWIFI_V2_PCSCD_SOCKET_DIR 缺失或不是绝对路径")

names = [{
    "shared-pcscd": "compose.yaml",
    "self-pcscd": "compose.self-pcscd.yaml",
    "tailscale-isolated": "compose.tailscale-isolated.yaml",
}[mode]]
devs = []
if mode == "self-pcscd":
    devs = [vals.get("VOWIFI_V2_USB_DEV_1", "")]
    if "VOWIFI_V2_USB_DEV_2" in vals:
        names.append("compose.usb2.yaml")
        devs.append(vals["VOWIFI_V2_USB_DEV_2"])
    if len(set(devs)) != len(devs) or not all(re.fullmatch(r"/dev/bus/usb/[0-9]{3}/[0-9]{3}", v) for v in devs):
        errors.append("USB 节点必须有效（/dev/bus/usb/BBB/DDD）且不重复")

if mode == "tailscale-isolated":
    ts_ctn = vals.get("VOWIFI_TAILSCALE_CONTAINER", "")
    if is_placeholder(ts_ctn):
        errors.append("模式 tailscale-isolated 要求填写 VOWIFI_TAILSCALE_CONTAINER")

# 9. 使用真正的 Docker Compose v2 插值结果在内存中核对（禁止落盘或输出任何凭据）
summary_line = ""
if not errors:
    args = ["docker", "compose", "--env-file", str(env_path.resolve())]
    for n in names:
        args.extend(["-f", str(deploy / n)])
    try:
        proc = subprocess.run(args + ["config", "--format", "json"], capture_output=True, check=True)
        service = json.loads(proc.stdout)["services"]["vowifi-gw-v2"]
        env = service["environment"]
        mounts = {m["target"]: m for m in service["volumes"]}
        expected = {
            "VOWIFI_ARCH": "v2",
            "VOWIFI_DB_PATH": "/data/vowifi-gw-v2.db",
            "VOWIFI_DATA_DIR": "/data",
            "VOWIFI_V2_ALLOW_INIT_DB": init_raw,
            "VOWIFI_ADMIN_PASSWORD": pw,
            "VOWIFI_LISTEN_ADDR": f"{ts_ip_raw}:{web_p}",
            "VOWIFI_SIP_LISTEN_IP": ts_ip_raw,
            "VOWIFI_SIP_ADVERTISE_IP": adv_raw or ts_ip_raw,
            "VOWIFI_SIP_PORT": str(sip_p),
            "VOWIFI_RTP_START": str(rtp_s),
            "VOWIFI_RTP_END": str(rtp_e),
        }
        if any(env.get(k) != v for k, v in expected.items()):
            errors.append("Compose 实际参数与已校验值不符，请消除同名环境变量覆盖或插值差异")
        if any(forbidden in env for forbidden in forbidden_vars):
            errors.append("Compose 实际环境混入了禁用的模拟/不安全/预开变量")
        if service.get("image") != img_val:
            errors.append("Compose 实际镜像与 .env 不符，请消除同名环境变量 VOWIFI_IMAGE 覆盖")
        if service.get("pull_policy") != pull_policy:
            errors.append("Compose pull_policy 与 .env 不符，请消除同名环境变量 VOWIFI_PULL_POLICY 覆盖")
        if service.get("privileged") or service.get("ports"):
            errors.append("Compose 不得启用 privileged 或混用 ports 映射")
        expected_net = ("container:" + vals.get("VOWIFI_TAILSCALE_CONTAINER", "")) if mode == "tailscale-isolated" else "host"
        if service.get("network_mode") != expected_net:
            errors.append("Compose 网络模式不符")
        paths = {"/data": v2_dir}
        if mode != "self-pcscd":
            paths["/run/pcscd"] = sock_dir
        for target, src in paths.items():
            m = mounts[target]
            if m.get("type") != "bind" or os.path.realpath(m["source"]) != os.path.realpath(src) or m.get("bind", {}).get("create_host_path", False):
                errors.append("Compose 挂载不符，请检查宿主机环境覆盖和实际目录")
        if sorted((d["source"], d["target"]) for d in service.get("devices", [])) != sorted((d, d) for d in devs):
            errors.append("USB 映射与校验值不符")
        if not errors:
            summary_line = (
                f"COMPOSE_SUMMARY mode={mode} files={' + '.join(names)} "
                f"image={service.get('image')} pull_policy={service.get('pull_policy')} "
                f"network_mode={service.get('network_mode')} "
                f"listen={env.get('VOWIFI_LISTEN_ADDR')} sip={env.get('VOWIFI_SIP_LISTEN_IP')}:{env.get('VOWIFI_SIP_PORT')} "
                f"advertise={env.get('VOWIFI_SIP_ADVERTISE_IP')} rtp={env.get('VOWIFI_RTP_START')}-{env.get('VOWIFI_RTP_END')} "
                f"init={env.get('VOWIFI_V2_ALLOW_INIT_DB')} data_mount_create_host_path=false "
                f"usb_count={len(devs)} VOWIFI_ADMIN_PASSWORD=[REDACTED]"
            )
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        errors.append("无法校验 Compose 实际参数。请检查本机 Docker Compose v2、模式及输入")

for w in warnings:
    print(f"[WARN] {w}")
if errors:
    for e in errors:
        print(f"[ERROR] {e}", file=sys.stderr)
    print(f"VALIDATION=FAILED errors={len(errors)} warnings={len(warnings)}", file=sys.stderr)
    sys.exit(1)

print("已核对部署文件 " + " + ".join(names))
if summary_line:
    print(summary_line)
print(f"VALIDATION=OK mode={mode} warnings={len(warnings)} (未输出任何凭据值)")
PY
