#!/bin/sh
# 开发模式:本地跑 ianua(模板热加载),Kratos/Hydra 用容器、端口发布到 localhost。
#
#   ./scripts/dev.sh
#
# - 后端起在独立 compose 项目 ianua-dev,数据在 ./data-dev,与正式栈完全隔离
# - ianua 跑在本机 :18099,IANUA_DEV=1 → 改 templates/ 刷新即见;改 .go 自动重建重启
# - Ctrl-C 只退出本地 ianua,后端容器保持运行(下次启动更快);想全停:
#   DATA_DIR=./data-dev docker compose -p ianua-dev -f compose.yaml -f compose.dev.yaml down
set -eu
cd "$(dirname "$0")/.."

# 沿用 .env 里的密钥与白名单(正式栈已存在时);密钥对本地 ianua 无用,只为 compose 插值
if [ -f .env ]; then
  set -a; . ./.env; set +a
fi

# ---------- 1) 后端容器(独立项目 + 独立数据目录) ----------
echo "==> 启动后端容器(项目 ianua-dev,数据 ./data-dev)"
DATA_DIR=./data-dev docker compose -p ianua-dev \
  -f compose.yaml -f compose.dev.yaml up -d kratos hydra mailpit

# ---------- 2) 本地 ianua ----------
export KRATOS_PUBLIC_URL=http://localhost:4433
export KRATOS_ADMIN_URL=http://localhost:4434
export HYDRA_ADMIN_URL=http://localhost:4445
export PUBLIC_BASE_URL=http://localhost:18099
export UI_CONFIG_PATH=./data-dev/ui.json
export IANUA_DEV=1
export LISTEN_ADDR=:18099

sum() {
  find . -maxdepth 1 -name '*.go' -o -path './templates/*' -type f |
    sort | xargs cat 2>/dev/null | cksum | cut -d' ' -f1
}

BIN=/tmp/ianua-dev
pid=""
build() { go build -o "$BIN" .; }

restart() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  "$BIN" &
  pid=$!
}

build || exit 1
restart

cleanup() {
  [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "==> 开发模式就绪"
echo "    门户      http://localhost:18099   (?theme=mc 预览像素主题)"
echo "    管理后台  http://localhost:18099/admin"
echo "    收信箱    http://localhost:13012"
echo "    改 templates/ → 刷新即见;改 *.go → 自动重建重启"
echo "    Ctrl-C 退出(后端容器保留)"

last=$(sum)
while :; do
  sleep 1
  cur=$(sum)
  if [ "$cur" != "$last" ]; then
    last=$cur
    echo "==> 检测到改动 $(date +%H:%M:%S)"
    if build; then
      restart
      echo "    已重启"
    else
      echo "    编译失败,保留旧进程;改完保存会自动重试"
    fi
  fi
done
