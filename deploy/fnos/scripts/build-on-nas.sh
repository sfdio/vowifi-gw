#!/usr/bin/env bash
# vowifi-gw 阶段 3D NAS 现场源码构建备用脚本（仅当无离线镜像 .tar 时在 fnOS x86_64 上执行）
# - 仅接受固定 Git 提交 ac4e04db（核验 commit 与 tree）或由该提交导出的确定版本干净 tar（核验 SHA-256）
# - 干净归档生成命令：
#     git -C <vowifi-gw仓库> archive --format=tar ac4e04dbb74767417e735cd0022cec9d1ad9794a > vowifi-gw-ac4e04db.tar
#   固定 SHA-256：
#     5c1c6f08ae0b1def6ab85053238ccc0fcce3baf7226660677d3e9d2ea6daa62d
# - 仅构建独立标签 vowifi-gw:stage3d-ac4e04db-amd64，检查已有镜像/容器标签并拒绝覆盖旧版，不启停任何容器
# - 保留 TLS 证书校验，严禁将源码发送到未授权的外部构建服务
set -euo pipefail

EXPECT_COMMIT="ac4e04dbb74767417e735cd0022cec9d1ad9794a"
EXPECT_TREE="0a0c445171155e307c987edf60754768d872471a"
EXPECT_TAR_SHA256="5c1c6f08ae0b1def6ab85053238ccc0fcce3baf7226660677d3e9d2ea6daa62d"
IMAGE_TAG="vowifi-gw:stage3d-ac4e04db-amd64"
SRC="${1:-}"

if [ -z "$SRC" ]; then
  echo "用法：bash build-on-nas.sh <核验过的源码 tar 或 git仓库路径>" >&2
  echo "干净归档导出：git -C <repo> archive --format=tar $EXPECT_COMMIT > vowifi-gw-ac4e04db.tar" >&2
  echo "预期 SHA-256：$EXPECT_TAR_SHA256" >&2
  exit 2
fi
if [ "$(uname -m)" != "x86_64" ]; then
  echo "[ERROR] 仅适用于 x86_64 飞牛 NAS（当前: $(uname -m)）" >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] 未找到 docker 命令" >&2
  exit 1
fi
if [[ "$IMAGE_TAG" == *:latest ]]; then
  echo "[ERROR] 禁止使用 :latest 标签覆盖旧版镜像" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# 先严格核验源码来源，再接触 Docker 命令；任何未核实目录直接拒绝。
if [ -d "$SRC/.git" ]; then
  C="$(git -C "$SRC" rev-parse "$EXPECT_COMMIT")"
  T="$(git -C "$SRC" rev-parse "${EXPECT_COMMIT}^{tree}")"
  if [ "$C" != "$EXPECT_COMMIT" ] || [ "$T" != "$EXPECT_TREE" ]; then
    echo "[ERROR] 提交/目录树不匹配: commit=$C tree=$T" >&2
    exit 1
  fi
  git -C "$SRC" archive --format=tar "$EXPECT_COMMIT" | tar -x -C "$WORK_DIR"
  BUILD_CTX="$WORK_DIR"
elif [ -f "$SRC" ]; then
  # 先复制，校验通过后仅解包同一份已固定的 Git 归档。
  cp -- "$SRC" "$WORK_DIR/src.tar"
  printf '%s  %s\n' "$EXPECT_TAR_SHA256" "$WORK_DIR/src.tar" | sha256sum --check --status || {
    echo "[ERROR] 源码 tar 不符合已核验的 ac4e04db 归档（预期 SHA-256: $EXPECT_TAR_SHA256）" >&2
    exit 1
  }
  BUILD_CTX="$WORK_DIR/clean"
  mkdir "$BUILD_CTX"
  tar -xf "$WORK_DIR/src.tar" -C "$BUILD_CTX"
else
  echo "[ERROR] 仅接受固定 Git 提交或经过校验的 tar（拒绝普通目录）" >&2
  exit 1
fi

# 检查现有旧镜像和已有测试标签，禁止覆盖旧版或正在被容器引用的标签。
EXISTING_VOWIFI="$(docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' 2>/dev/null | grep -i 'vowifi' || true)"
if [ -n "$EXISTING_VOWIFI" ]; then
  echo "当前本机已有 vowifi 相关镜像（只读列出，绝不覆盖）："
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

echo "正在构建独立测试镜像 $IMAGE_TAG（不覆盖旧版镜像，不启动容器，保留 TLS 校验）..."
docker build --platform linux/amd64 -t "$IMAGE_TAG" "$BUILD_CTX"
docker image inspect --format '平台={{.Os}}/{{.Architecture}} 镜像ID={{.Id}}' "$IMAGE_TAG"
echo "BUILD_ON_NAS_OK=$IMAGE_TAG"
