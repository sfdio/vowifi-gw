#!/usr/bin/env bash
# vowifi-gw 阶段 3D 离线 Docker 镜像构建与导出脚本（供拥有已授权 Docker 的 x86_64 构建机使用）
# - 严格基于已验收提交 ac4e04dbb74767417e735cd0022cec9d1ad9794a 导出干净源码上下文（排除 .env、*.db、备份、日志）
# - 如需向离线 NAS 传源码归档，请使用：
#     git -C <repo> archive --format=tar ac4e04dbb74767417e735cd0022cec9d1ad9794a > vowifi-gw-ac4e04db.tar
#   固定 SHA-256：5c1c6f08ae0b1def6ab85053238ccc0fcce3baf7226660677d3e9d2ea6daa62d
# - 使用独立标签 vowifi-gw:stage3d-ac4e04db-amd64，检查并拒绝覆盖已有旧版/测试镜像标签
# - 仅使用本机 Docker 守护进程并保留 TLS 校验；严禁向未授权的外部构建服务发送源码
# - 自动校验架构、入口脚本、运行库、sing-box、lpac、pcscd、AMR 及 V2 优雅退出，再导出 .tar + .sha256
set -euo pipefail

EXPECT_COMMIT="ac4e04dbb74767417e735cd0022cec9d1ad9794a"
EXPECT_TREE="0a0c445171155e307c987edf60754768d872471a"
EXPECT_TAR_SHA256="5c1c6f08ae0b1def6ab85053238ccc0fcce3baf7226660677d3e9d2ea6daa62d"
IMAGE_TAG="vowifi-gw:stage3d-ac4e04db-amd64"
TAR_NAME="vowifi-gw-stage3d-ac4e04db-amd64.tar"

REPO_DIR="${1:-}"
OUT_DIR="${2:-$PWD/out}"

if [ -z "$REPO_DIR" ] || [ ! -d "$REPO_DIR/.git" ]; then
  echo "用法：bash build-image-amd64.sh <vowifi-gw本地Git仓库路径> [导出目录]" >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] 当前环境未安装 docker，请在已获授权的具备 Docker 的构建机执行本脚本" >&2
  exit 1
fi
if [[ "$IMAGE_TAG" == *:latest ]]; then
  echo "[ERROR] 禁止使用 :latest 标签覆盖旧版镜像" >&2
  exit 1
fi

ACTUAL_COMMIT="$(git -C "$REPO_DIR" rev-parse "$EXPECT_COMMIT")"
ACTUAL_TREE="$(git -C "$REPO_DIR" rev-parse "${EXPECT_COMMIT}^{tree}")"
if [ "$ACTUAL_COMMIT" != "$EXPECT_COMMIT" ] || [ "$ACTUAL_TREE" != "$EXPECT_TREE" ]; then
  echo "[ERROR] 基线 SHA/Tree 不匹配: commit=$ACTUAL_COMMIT tree=$ACTUAL_TREE" >&2
  exit 1
fi

# 检查现有旧镜像与已有测试标签，禁止覆盖旧版或正在被容器引用的标签。
EXISTING_VOWIFI="$(docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' 2>/dev/null | grep -i 'vowifi' || true)"
if [ -n "$EXISTING_VOWIFI" ]; then
  echo "当前构建机已有 vowifi 相关镜像（只读列出，绝不覆盖）："
  echo "$EXISTING_VOWIFI" | sed 's/^/  /'
fi
EXISTING_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE_TAG" 2>/dev/null || true)"
if [ -n "$EXISTING_ID" ]; then
  echo "[ERROR] 目标标签已存在（镜像ID=$EXISTING_ID），拒绝覆盖现有镜像：$IMAGE_TAG" >&2
  exit 1
fi
USED_BY="$(docker ps -a --format '{{.Image}}' 2>/dev/null | awk -v t="$IMAGE_TAG" '$0==t {print}' || true)"
if [ -n "$USED_BY" ]; then
  echo "[ERROR] 已有容器引用目标标签 $IMAGE_TAG，拒绝覆盖" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir -p "$OUT_DIR"

echo "[1/4] 从 Git 提交导出干净构建上下文并校验归档 SHA-256..."
git -C "$REPO_DIR" archive --format=tar "$EXPECT_COMMIT" > "$WORK_DIR/src.tar"
printf '%s  %s\n' "$EXPECT_TAR_SHA256" "$WORK_DIR/src.tar" | sha256sum --check --status || {
  echo "[ERROR] 导出归档 SHA-256 与预期不符（预期: $EXPECT_TAR_SHA256）" >&2
  exit 1
}
tar -xf "$WORK_DIR/src.tar" -C "$WORK_DIR"
rm -f "$WORK_DIR/src.tar"

echo "[2/4] 构建 linux/amd64 镜像（保留 TLS 校验）: $IMAGE_TAG"
docker build \
  --platform linux/amd64 \
  --pull \
  -t "$IMAGE_TAG" \
  "$WORK_DIR"

echo "[3/4] 校验镜像架构、入口脚本、依赖（pcsc / amrwb / lpac / sing-box）及 V2 优雅退出..."
IMG_ARCH="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMAGE_TAG")"
echo "  镜像平台: $IMG_ARCH"
if [ "$IMG_ARCH" != "linux/amd64" ]; then
  echo "[ERROR] 镜像平台非 linux/amd64: $IMG_ARCH" >&2
  exit 1
fi
docker run --rm --entrypoint /bin/sh "$IMAGE_TAG" -eu -c '
  ls -la /usr/local/bin/vowifi-gw /usr/local/bin/sing-box /usr/local/bin/lpac /usr/local/bin/entrypoint.sh
  sh -n /usr/local/bin/entrypoint.sh
  /usr/local/bin/sing-box version | head -n 2
  LPAC_APDU=stdio LPAC_HTTP=stdio /usr/local/bin/lpac version
  pcscd --version
  dpkg-query -W libpcsclite1 libccid libvo-amrwbenc0 libopencore-amrwb0
  ldd /usr/local/bin/vowifi-gw | grep -E "pcsclite|amr" || true
  TMP_DATA="$(mktemp -d)"
  trap "rm -rf \"$TMP_DATA\"" EXIT
  VOWIFI_ARCH=v2 \
  VOWIFI_DATA_DIR="$TMP_DATA" \
  VOWIFI_DB_PATH="$TMP_DATA/vowifi-gw-v2.db" \
  VOWIFI_V2_ALLOW_INIT_DB=true \
  VOWIFI_ADMIN_PASSWORD="ContainerSmokeCheckOnly99" \
  VOWIFI_LISTEN_ADDR="127.0.0.1:18090" \
  VOWIFI_SIP_LISTEN_IP="127.0.0.1" \
  VOWIFI_SIP_ADVERTISE_IP="127.0.0.1" \
  VOWIFI_SIP_PORT="15068" \
  VOWIFI_RTP_START="22000" \
  VOWIFI_RTP_END="22099" \
  /usr/local/bin/vowifi-gw >/tmp/v2-smoke.log 2>&1 &
  PID=$!
  i=0
  while [ ! -s "$TMP_DATA/vowifi-gw-v2.db" ] && [ "$i" -lt 25 ]; do
    sleep 0.2
    i=$((i + 1))
  done
  test -s "$TMP_DATA/vowifi-gw-v2.db"
  kill -TERM "$PID"
  wait "$PID"
  echo "CONTAINER_V2_GRACEFUL_EXIT=0"
'

echo "[4/4] 导出离线镜像包与校验值..."
docker save -o "$OUT_DIR/$TAR_NAME" "$IMAGE_TAG"
(cd "$OUT_DIR" && sha256sum "$TAR_NAME" > "${TAR_NAME}.sha256")
ls -lh "$OUT_DIR/$TAR_NAME" "$OUT_DIR/${TAR_NAME}.sha256"
echo "BUILD_EXPORT_OK=$OUT_DIR/$TAR_NAME"
echo "说明：确定版本干净源码归档 SHA-256 = $EXPECT_TAR_SHA256"
echo "提示：上传至飞牛 fnOS 后，可在 Docker -> 镜像 -> 导入离线镜像 中导入，不会覆盖旧镜像。"
