# ianua

拉丁语「门」。**ianua** 是面向自托管生态与小团队的单二进制统一身份中心与 OpenID Connect（OIDC）身份提供方（IdP）：**纯 Go 静态编译（`CGO_ENABLED=0`）+ 内嵌 SQLite（`modernc.org/sqlite`）+ 内嵌 React SPA**，`FROM scratch` 极简镜像，零外部 CDN 依赖。

> [English README](README.md) · [更新日志 (CHANGELOG.md)](CHANGELOG.md) · [Headless 主题开发指南](docs/theme-sdk.md) · [常见自托管应用接入指南](docs/integrations.md) · [迭代路线图](docs/roadmap.md)

---

## 核心特性（`v0.2.0`）

- **单二进制 + 单 SQLite**：登录门户、个人身份中心、管理后台、OIDC Provider、SQLite 持久化与本地静态资源全部编译进单个静态可执行文件。
- **全形态登录与多因素认证**：
  - 支持密码登录（Argon2id + 防枚举计时均衡）、Passkey（WebAuthn 无密码与浏览器 Conditional UI）、邮箱无密码登录（6 位一次性验证码与单次确认链接），以及 **通用上游 OAuth2 / OIDC 联合登录**（内置 GitHub、Google 与通用 OIDC 预设，支持 OIDC 自动发现、PKCE 及无 UserInfo 时的 `id_token` 回退解析）。
  - **严格防账号接管策略**：上游 OAuth2 / OIDC 登录**绝不按邮箱静默自动合并已有账号**——仅支持在个人中心显式绑定/解绑（内置防锁定保护），或在允许注册/持有邀请链接时创建全新账号；管理员亦可在后台用户详情页查看与解绑外部账号并留存审计日志。
  - **两步验证（MFA）**：TOTP 身份验证器（二维码扫码 + 10 条一次性恢复码）、FIDO2 硬件安全密钥，以及敏感操作 15 分钟二次认证特权窗口。
- **标准 OIDC Provider（基于 `zitadel/oidc/v3`）**：
  - 支持 `authorization_code` + PKCE（`S256`）、`refresh_token` 轮换与重放家族吊销、`client_credentials`，提供 Discovery、JWKS（`RS256`）、Introspection、Revocation、UserInfo、End Session 端点。
  - **用户分组与按应用访问控制（ACL）**：通过标准 `groups` Claim 下发所属分组，并可按应用限制仅允许指定分组用户访问。
  - **常用自托管应用一键预设**：后台创建应用抽屉内置 Gitea/Forgejo、Memos、Beszel、Grafana、Outline 推荐配置。
- **现代化双语管理后台与个人中心**：
  - 基于 React 19 + Vite + Tailwind CSS v4 + Coss UI，支持中英双语与浅色/深色/跟随系统主题。
  - 个人中心支持资料与头像上传（本地或 S3）、安全换绑邮箱、活跃设备会话管理、已授权应用撤销、外部账号绑定/解绑与近 90 天个人安全活动记录。
- **6 套内置登录主题与 Headless Theme SDK v2**：
  - 内置 `default`、`material`、`aurora`、`split`、`mono`、`mc`（像素方块），支持全局切换及按 OIDC 应用单独覆盖主题。
  - 支持基于 `theme.json`、`window.IanuaAuth` 与内置 Web Components（`<ianua-captcha>`、`<ianua-passkey-button>`、`<ianua-oauth-buttons>`）开发完全自定义主题，支持 ZIP 导入导出及 `CUSTOM_TEMPLATES_DIR` 挂载 + `SIGHUP` 热重载。
- **动态配置中心与运维能力**：
  - 在后台「集成中心」动态配置上游 OAuth2/OIDC、SMTP、S3、GateCHA（ALTCHA PoW），密钥使用 AEAD 加密落库并支持一键连通性测试。
  - 支持 OIDC 签名密钥在线轮转（`Active` / `Verify Only`）、SQLite `VACUUM INTO` 在线热备份下载、90 天全站安全审计日志与受限注册邀请链接。

---

## 快速开始

### Docker Compose 启动

```sh
./scripts/gen-env.sh          # 生成 .env 并自动写入随机 32 字节 MASTER_SECRET（权限 600）
vi .env                       # 至少填写 PUBLIC_BASE_URL（如您的实际公网域名）
docker compose up -d --build
```

若本机已安装 Go 工具链，可通过交叉编译脚本快速打包 `FROM scratch` 镜像：

```sh
./build.sh
docker compose up -d
```

打开站点并注册第一个账号——**首个完成注册的账号会自动成为站点所有者**，无需预先配置 SMTP 或管理员环境变量，即可直接进入 `/admin` 管理用户、应用与集成。

### 本地邮件调试（可选 Mailpit）

```sh
docker compose --profile mailpit up -d --build
```

在 `.env` 或后台「集成中心 → SMTP」中配置：

```dotenv
SMTP_URI=smtp://test:test@mailpit:1025/?disable_starttls=true&skip_ssl_verify=true
SMTP_FROM=no-reply@example.com
```

### 内置 CLI 子命令

```sh
./ianua                                        # 启动 HTTP 服务
./ianua -health                                # scratch 容器内置健康检查探针
./ianua -version                               # 查看构建版本
./ianua backup -out /path/to/backup.db         # 执行在线 SQLite VACUUM INTO 热备份
./ianua reset-owner -email admin@example.com   # 紧急重置站点所有者
./ianua reset-password -email user@example.com # 紧急重置用户密码并吊销全部会话
```

---

## 核心配置项

完整环境变量说明见 [.env.example](.env.example)。SMTP、S3、GateCHA、站点策略、品牌与上游 OAuth2/OIDC 提供商均支持在 `/admin` 运行时动态管理。

| 变量 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `PUBLIC_BASE_URL` | ✅ | `https://id.example.com` | 浏览器访问的门户基址，同时作为默认 OIDC Issuer |
| `MASTER_SECRET` | ✅ | — | 64 位 hex（32 字节），通过 HKDF-SHA256 派生 AEAD / OIDC / 会话签名子密钥 |
| `OIDC_ISSUER` | | 同 `PUBLIC_BASE_URL` | 独立协议域（可选） |
| `UI_BASE_PATH` | | `/` | 门户与管理后台子路径挂载（OIDC 协议端点保持根路径以符合 RFC 8414） |
| `LISTEN_ADDR` | | `:3000` | HTTP 监听地址 |
| `SITE_NAME` | | `Mahoo ID` | 默认站点名称（可在后台「外观」动态定制） |
| `ADMIN_EMAILS` | | 空 | 逗号分隔的应急管理员邮箱白名单 |
| `TRUST_PROXY` | | `false` | 反向代理后开启，正确读取真实客户端 IP 与协议头 |
| `TRUSTED_PROXY_CIDRS` | | 空 | 开启 `TRUST_PROXY` 时仅信任的反向代理网段白名单（逗号分隔 CIDR） |
| `DB_PATH` | | `/data/ianua.db` | SQLite 数据库文件路径 |
| `CUSTOM_TEMPLATES_DIR` | | `/data/custom-templates` | 外部自定义主题/模板覆写目录 |
| `ALLOW_THEME_UPLOAD` | | `false` | 是否允许在后台 Web 端导入主题 `.zip` 包 |
| `OUTBOUND_ALLOW_CIDRS` | | 空 | 允许出站请求（OIDC 发现、SMTP/S3/GateCHA）访问的私网 CIDR 白名单（逗号分隔） |
| `ARGON2_MAX_CONCURRENCY` | | `2` | Argon2id 最大并发哈希数，防止高并发登录导致内存溢出（单次约 64MiB） |
| `SMTP_URI` / `SMTP_FROM` | | 空 | SMTP / SMTPS 初始配置 |
| `S3_*` | | 空 | S3 兼容对象存储初始配置（留空自动回退本地存储） |
| `GATECHA_*` | | 空 | GateCHA / ALTCHA PoW 人机验证初始配置 |

---

## 安全设计概览

- **密码存储**：Argon2id + 每用户独立随机盐，未知邮箱执行哑计算以防计时枚举。
- **静态加密**：数据库内所有敏感凭据（TOTP 密钥、SMTP/S3/GateCHA 凭据、上游 OAuth2 Client Secret、OIDC 私钥）均使用由 `MASTER_SECRET` 派生的 XChaCha20-Poly1305 AEAD 密钥加密。
- **会话与 CSRF**：HttpOnly + SameSite=Lax Cookie（HTTPS 下自动启用 `__Host-` 前缀）、滑动与绝对双过期时间、双提交 CSRF Token、`Origin` / `Sec-Fetch-Site` 校验与按路由滑动窗口限流。
- **SSRF 防护（`internal/safenet`）**：出站连接前校验解析后的真实 IP，默认拦截环回地址、链路本地地址与云元数据地址。
- **上游联合登录隔离**：强制 PKCE（`S256`）与 HttpOnly State Cookie，严格禁止按邮箱静默合并本地账号。

---

## 本地开发

```sh
# 后端单进程开发（支持模板热加载）
./scripts/dev.sh

# 前端 SPA 开发
cd web
pnpm install
pnpm dev
```

构建与全量测试：

```sh
cd web && pnpm build && cd ..
go test ./...
```

## 开源协议

[MIT](LICENSE)
