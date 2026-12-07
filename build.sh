#!/bin/sh
# 本地快路径：宿主机交叉编译 + 打包镜像，跳过 golang 构建容器。
#
#   ./build.sh
#
# 从零构建：
#   docker build -t ianua:0.1.0 .
set -eu
cd "$(dirname "$0")"

VERSION=${IANUA_VERSION:-0.1.0}

case "$(uname -m)" in
  arm64 | aarch64) ARCH=arm64 ;;
  *) ARCH=amd64 ;;
esac

echo "==> 构建前端 SPA (web/dist)"
(cd web && pnpm build)

echo "==> 交叉编译 linux/$ARCH (CGO_ENABLED=0)"
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH \
  go build -trimpath -ldflags="-s -w" -o ianua .

echo "==> 打包镜像 ianua:$VERSION"
mkdir -p .dockdata && touch .dockdata/.keep
docker build -q -f Dockerfile.prebuilt -t "ianua:$VERSION" -t ianua:latest .
rm -rf .dockdata

rm -f ianua
echo "==> 完成：$(docker images "ianua:$VERSION" --format '{{.Size}}')"
