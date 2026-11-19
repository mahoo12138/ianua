#!/bin/sh
# 本地快路径：宿主机交叉编译 + 只打包二进制，跳过 golang 镜像（2 秒完成）。
#
#   ./build.sh
#
# 想在任意机器（含 CI）上从零构建，直接用默认 Dockerfile：
#   docker build -t ianua:1.1.0 .
set -eu
cd "$(dirname "$0")"

VERSION=${IANUA_VERSION:-1.1.0}

case "$(uname -m)" in
  arm64 | aarch64) ARCH=arm64 ;;
  *) ARCH=amd64 ;;
esac

echo "==> 交叉编译 linux/$ARCH"
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH \
  go build -trimpath -ldflags="-s -w" -o ianua .

echo "==> 打包镜像 ianua:$VERSION"
# /data 属主标记：named volume 首挂时继承镜像内目录的所有权（非 root 可写）
mkdir -p .dockdata && touch .dockdata/.keep
docker build -q -f Dockerfile.prebuilt -t "ianua:$VERSION" -t ianua:latest .
rm -rf .dockdata

rm -f ianua
echo "==> 完成：$(docker images "ianua:$VERSION" --format '{{.Size}}')"
