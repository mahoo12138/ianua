#!/bin/sh
# 生成 .env：复制模板并填入随机 MASTER_SECRET。
#
#   ./scripts/gen-env.sh            # 首次生成（.env 已存在则不动）
#   ./scripts/gen-env.sh --force    # 覆盖重建（会让现有加密凭据与签名句柄失效）
set -eu
cd "$(dirname "$0")/.."

if [ -f .env ] && [ "${1:-}" != "--force" ]; then
  echo ".env 已存在，未改动。要重新生成请加 --force"
  echo "（注意：换掉 MASTER_SECRET 会让已有加密凭据与 OIDC 句柄失效）"
  exit 1
fi

command -v openssl >/dev/null 2>&1 || {
  echo "需要 openssl 来生成随机密钥（macOS/Linux 默认都有）" >&2
  exit 1
}

cp .env.example .env

secret=$(openssl rand -hex 32)
perl -pi -e "s|^MASTER_SECRET=.*|MASTER_SECRET=${secret}|" .env
chmod 600 .env

cat <<'EOF'
已生成 .env（权限 600）。

接下来：
  1. 编辑 .env，设置 PUBLIC_BASE_URL（如 https://id.example.com）
  2. docker compose up -d --build
  3. 打开 <PUBLIC_BASE_URL>/ 注册首个账号（自动成为站点所有者）
EOF
