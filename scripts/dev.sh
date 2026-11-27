#!/bin/sh
# 本地开发模式：单进程直接运行 ianua（零外部依赖容器），改模板刷新即见，改 Go 代码自动重编译重启。
#
#   ./scripts/dev.sh
#
set -eu
cd "$(dirname "$0")/.."

if [ -f .env ]; then
  set -a; . ./.env; set +a
fi

mkdir -p ./data-dev ./data-dev/custom-templates

export IANUA_DEV=1
export LISTEN_ADDR="${LISTEN_ADDR:-:18099}"
export PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-http://localhost:18099}"
export OIDC_ISSUER="${OIDC_ISSUER:-$PUBLIC_BASE_URL}"
export DB_PATH="${DB_PATH:-./data-dev/ianua.db}"
export CUSTOM_TEMPLATES_DIR="${CUSTOM_TEMPLATES_DIR:-./data-dev/custom-templates}"
export MASTER_SECRET="${MASTER_SECRET:-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef}"

export S3_ENDPOINT S3_BUCKET S3_REGION S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY S3_PUBLIC_URL
export GATECHA_API_KEY GATECHA_PUBLIC_URL GATECHA_INTERNAL_URL
export SMTP_URI SMTP_FROM

sum() {
  find . -type f \( -name '*.go' -o -path './internal/*' -o -path './templates/*' \) |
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

echo "==> ianua v2 开发模式就绪（单进程 + SQLite）"
echo "    门户        $PUBLIC_BASE_URL   (?theme=mc 预览像素主题)"
echo "    管理后台    $PUBLIC_BASE_URL/admin"
echo "    OIDC 发现   $OIDC_ISSUER/.well-known/openid-configuration"
echo "    数据库      $DB_PATH"
echo "    自定义模板  $CUSTOM_TEMPLATES_DIR"
echo "    改 templates/ → 刷新即见；改 *.go → 自动重建重启"
echo "    前端 SPA    另开终端运行 (cd web && pnpm dev) 启用 HMR (http://localhost:5173)，或运行 pnpm build 更新内置资源"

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
      echo "    编译失败，保留旧进程；改完保存会自动重试"
    fi
  fi
done
