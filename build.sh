#!/bin/sh
# 编译 ianua 并打出镜像。
# 不在 Docker 里编译：golang 镜像 800MB + build cache 数 GB，会撑爆本机磁盘。
set -eu
cd "$(dirname "$0")"

VERSION=1.1.0

case "$(uname -m)" in
  arm64 | aarch64) ARCH=arm64 ;;
  *) ARCH=amd64 ;;
esac

echo "==> 交叉编译 linux/$ARCH"
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH \
  go build -trimpath -ldflags="-s -w" -o ianua .

echo "==> 构建镜像 ianua:$VERSION"
docker build -q -t "ianua:$VERSION" -t ianua:latest .

rm -f ianua
echo "==> 完成：$(docker images "ianua:$VERSION" --format '{{.Size}}')"
