#!/bin/sh
# 生成 .env：复制模板并填入随机密钥。
#
#   ./scripts/gen-env.sh            # 首次生成（.env 已存在则不动）
#   ./scripts/gen-env.sh --force    # 覆盖重建（会让现有 session 与加密凭据失效）
set -eu
cd "$(dirname "$0")/.."

if [ -f .env ] && [ "${1:-}" != "--force" ]; then
  echo ".env 已存在，未改动。要重新生成请加 --force"
  echo "（注意：换掉 SECRETS_COOKIE 会让所有已登录会话失效，"
  echo "  换掉 SECRETS_CIPHER 会让已加密的凭据无法解密）"
  exit 1
fi

command -v openssl >/dev/null 2>&1 || {
  echo "需要 openssl 来生成随机密钥（macOS/Linux 默认都有）" >&2
  exit 1
}

cp .env.example .env

# 用 perl 而不是 sed -i：BSD sed 和 GNU sed 的 -i 参数不兼容
fill() {
  key="$1"
  bytes="$2"
  value=$(openssl rand -hex "$bytes")
  perl -pi -e "s|^${key}=.*|${key}=${value}|" .env
}

# cookie / system / salt 各 32 字节；cipher 必须是 16 字节（32 个 hex 字符）
fill SECRETS_COOKIE 32
fill SECRETS_CIPHER 16
fill SECRETS_SYSTEM 32
fill PAIRWISE_SALT 32

chmod 600 .env

cat <<'EOF'
已生成 .env（权限 600）。

接下来：
  1. 编辑 .env，填好 ID_DOMAIN / AUTH_DOMAIN / ADMIN_EMAILS
     （两个域名必须不同，且都已解析到本机）
  2. docker compose up -d --build
  3. 打开 https://<ID_DOMAIN>/ 完成注册
EOF
