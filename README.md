# ianua

拉丁语「门」。面向自托管生态的单二进制统一身份中心与 OIDC 提供方（IdP）：**纯 Go 静态编译，单进程 + 单 SQLite**，`FROM scratch` 镜像，内置 5 套可切换登录主题、Passkey / FIDO2 / TOTP 与自包含管理后台。

---

## 为什么是 ianua v2

- **极简部署**：不再需要拼装外部协议服务器、多套示例 UI 与内部反代——一个二进制搞定门户 UI、认证逻辑、OIDC Provider、SQLite 持久化与管理后台。
- **开箱即用**：全中文界面，内置 5 套登录页主题（支持按应用绑定），首个注册的账号自动成为站点所有者。
- **无外网依赖**：管理后台基于本地托管的 MDUI 2（ESM），静态资源随二进制 `embed`，不依赖外部 CDN。
- **免重编译定制**：支持通过 `CUSTOM_TEMPLATES_DIR` 覆写主题、页面与邮件模板，并支持后台一键或 `SIGHUP` 原子热重载。

## 核心功能

- **完整自助认证流**：登录、注册、找回密码、邮箱验证、账户设置、OIDC 授权确认、登出确认。
- **无密码与两步验证**：
  - **Passkey（通行密钥）**：支持一键登录与浏览器 Conditional UI 自动填充。
  - **FIDO2 硬件安全密钥 & TOTP**：支持二维码扫码绑定、10 条一次性备用恢复码、敏感操作 15 分钟特权窗口与弹窗二次验证。
- **标准 OIDC Provider**（基于 `zitadel/oidc/v3`）：
  - 支持 `authorization_code` + PKCE（S256）、`refresh_token` 轮换与家族重放吊销、`client_credentials`。
  - 提供标准 Discovery、JWKS（RS256）、Introspection、Revocation、UserInfo 与 End Session 端点。
- **主题系统**：内置 `default`（Material You）、`aurora`、`split`、`mono`、`mc`（像素方块），支持按 OIDC 应用单独绑定主题及 `?theme=<name>` 在线预览。
- **管理后台（`/admin`）**：站点概览、用户与活跃会话/WebAuthn 凭据管理、OIDC 客户端 CRUD 与接入参数对照表、主题外观画廊、邮件发送日志、站点注册与邮箱验证策略开关。
- **安全与扩展能力**：Argon2id 密码哈希 + 防枚举计时均衡、滑动窗口限流、双提交 CSRF + `Origin` / `Sec-Fetch-Site` 校验、可选 GateCHA（ALTCHA PoW）人机验证、本地目录或 S3 兼容对象存储头像上传。

---

## 快速开始

### 准备

- 一个指向本机的域名（默认单域名即可，例如 `id.example.com`）
- 一层 TLS 反向代理（Caddy / Zoraxy / Nginx / Traefik，确保透传 `X-Forwarded-Proto`、`X-Forwarded-For`、`X-Real-IP`）
- Docker 与 Docker Compose

### 启动

```sh
git clone https://github.com/<you>/ianua.git && cd ianua

./scripts/gen-env.sh          # 生成 .env 并自动填入随机 MASTER_SECRET（权限 600）
vi .env                       # 至少填写 PUBLIC_BASE_URL（如 https://id.example.com）
docker compose up -d --build
```

如果本机已安装 Go 工具链，也可以走交叉编译快路径跳过 Docker 内的 Go 编译层：

```sh
./build.sh                    # 本机交叉编译并打包 FROM scratch 镜像
docker compose up -d
```

打开 `https://<你的域名>/` 并注册第一个账号——**首个完成注册的账号会自动成为站点所有者**（并默认视为已验证邮箱），无需预先配置环境变量或 SMTP；之后即可进入 `/admin` 管理用户、应用与站点策略。

### 本地邮件调试（可选 Mailpit）

```sh
docker compose --profile mailpit up -d --build
```

在 `.env` 中配置指向内置 Mailpit：

```dotenv
SMTP_URI=smtp://test:test@mailpit:1025/?disable_starttls=true&skip_ssl_verify=true
SMTP_FROM=no-reply@example.com
```

即可在 `http://localhost:13012` 查看发出的找回密码与邮箱验证邮件；使用真实邮箱（如 QQ 邮箱 465 隐式 TLS）时，使用 `smtps://` 并将用户名中的 `@` 编码为 `%40`：

```dotenv
SMTP_URI=smtps://you%40qq.com:授权码@smtp.qq.com:465/
SMTP_FROM=you@qq.com
```

---

## 域名与路径模式

ianua v2 默认**单域名即可运行**：`PUBLIC_BASE_URL` 同时作为门户访问地址与默认的 `OIDC_ISSUER`（OIDC 协议端点挂载在根路径，UI 与管理后台同样挂载在根路径）。

同时保留两项可选部署形态以兼容已有反代或子路径需求：

- **独立协议域（可选）**：若需要将协议地址与登录页拆分（例如 `PUBLIC_BASE_URL=https://id.example.com`、`OIDC_ISSUER=https://auth.example.com`），反代将两个域名指向同一 ianua 实例即可。
- **子路径挂载（可选）**：设置 `UI_BASE_PATH=/ui` 后，门户页面与 `/admin` 会整体挂载到 `/ui/*`，而 `/.well-known/openid-configuration`、`/oauth2/*`、`/userinfo` 仍保持在根路径，以严格符合 RFC 8414。

---

## 配置说明

全部通过 `.env` 配置（完整模板见 [.env.example](.env.example)）：

| 变量 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `PUBLIC_BASE_URL` | ✅ | `https://id.example.com` | 浏览器访问的门户基址，同时作为默认 OIDC Issuer |
| `MASTER_SECRET` | ✅ | — | 64 位 hex（32 字节），通过 `./scripts/gen-env.sh` 生成，用于派生 AEAD / OIDC / 会话签名子密钥。**换掉它 = 已加密凭据与会话失效** |
| `OIDC_ISSUER` | | 同 `PUBLIC_BASE_URL` | 仅在需要拆出独立协议域时填写 |
| `UI_BASE_PATH` | | `/` | 设如 `/ui` 可将门户与后台迁至子路径 |
| `LISTEN_ADDR` | | `:3000` | HTTP 监听地址 |
| `SITE_NAME` | | `ianua` | 站点显示名（页面标题、TOTP 发行者、WebAuthn RP 名称、发件人名） |
| `ADMIN_EMAILS` | | 空 | 逗号分隔的额外管理员邮箱白名单（用于多管理员共管或所有者应急恢复） |
| `REGISTRATION_ENABLED` | | `true` | 是否允许自助注册的初始策略默认值（可在后台「设置」动态覆盖） |
| `EMAIL_VERIFICATION_ENABLED` | | `false` | 是否开启邮箱验证的初始策略默认值（可在后台「设置」动态覆盖） |
| `TRUST_PROXY` | | `false`（compose 默认 `true`） | 反代后开启，以从 `X-Forwarded-For` / `X-Real-IP` 读取真实客户端 IP 用于限流 |
| `DB_PATH` | | `/data/ianua.db` | SQLite 数据库路径；本地头像默认存放在同级 `avatars/` 目录 |
| `CUSTOM_TEMPLATES_DIR` | | `/data/custom-templates` | 外部自定义模板目录，支持免重编译覆写主题、页面与邮件模板 |
| `HTTP_PORT` / `MAILPIT_PORT` | | `18086` / `13012` | Docker Compose 宿主机映射端口 |
| `SMTP_URI` / `SMTP_FROM` | | 空 | SMTP / SMTPS 连接串与发件人地址；留空时仅记日志不实际发信 |
| `S3_ENDPOINT` / `S3_BUCKET` / `S3_REGION` / `S3_ACCESS_KEY_ID` / `S3_SECRET_ACCESS_KEY` / `S3_PUBLIC_URL` | | 空 | S3 兼容头像存储；留空时自动回退本地 `<DB 目录>/avatars/` 存储 |
| `GATECHA_API_KEY` / `GATECHA_PUBLIC_URL` / `GATECHA_INTERNAL_URL` | | 空 | 自托管 GateCHA（ALTCHA PoW）人机验证，配齐后自动保护登录、注册与找回密码 |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_ORIGINS` | | 由 `PUBLIC_BASE_URL` 推导 | 覆盖 Passkey / WebAuthn 的 Relying Party ID 与允许源列表（逗号分隔） |

---

## 管理后台与站点所有权

访问 `/admin` 进入管理后台（鉴权复用当前登录会话，未登录会跳转登录，非管理员返回 403）：

| 页面 | 能力 |
|---|---|
| `/admin` | 站点概览：总用户数、活跃用户数、接入应用数、近期用户与邮件日志、站点所有权来源 |
| `/admin/identities` | 用户列表与按邮箱/昵称搜索，弹窗创建用户（可设初始密码） |
| `/admin/identities/{id}` | 修改资料、代传头像、启用/停用（同时立即注销会话与 OIDC 令牌）、重置密码、重置 MFA、移除 WebAuthn 凭据、管理活跃会话、转移所有权、删除账号 |
| `/admin/clients` | OIDC 客户端列表，侧滑抽屉接入新应用（`client_secret` 创建后仅展示一次） |
| `/admin/clients/{id}` | 接入参数复制对照表与端点清单、修改回调/Scope/授权类型/认证方式/跳过授权/专属主题、重置密钥 |
| `/admin/appearance` | 门户主题画廊、切换全局默认主题、在线预览、按应用配置主题、触发模板热重载 |
| `/admin/mail` | 查看最近 20 条邮件投递记录及失败原因 |
| `/admin/settings` | 动态开关「允许自助注册」与「开启邮箱验证」，查看外部自定义模板挂载状态与重载 |

### 站点所有权机制

站点所有者以用户 ID 记录在数据库中（修改邮箱不会丢失权限），共有三种产生方式：

- `bootstrap`：空站点第一个注册并登录的账号自动成为站点所有者。
- `adopt`：若数据库中已有账号但尚未记录所有者（或所有者记录被清理），启动时自动认领（优先匹配 `ADMIN_EMAILS`，否则取最早创建的活跃账号）。
- `manual`：管理员在目标用户的详情页点击「设为站点所有者」完成所有权转移。

所有者账号受保护，不可直接删除或停用；`ADMIN_EMAILS` 作为白名单应急出口保留，方便多管理员共管。

---

## 接入第三方 OIDC 应用

在后台「应用 → 接入新应用」创建客户端后，页面会直接给出完整「应用接入信息」对照表与一键复制按钮。

### 协议端点

- **Discovery**：`<OIDC_ISSUER>/.well-known/openid-configuration`
- **JWKS**：`<OIDC_ISSUER>/.well-known/jwks.json`
- **Authorization**：`<OIDC_ISSUER>/oauth2/auth`
- **Token**：`<OIDC_ISSUER>/oauth2/token`
- **UserInfo**：`<OIDC_ISSUER>/userinfo`
- **Introspection**：`<OIDC_ISSUER>/oauth2/introspect`
- **Revocation**：`<OIDC_ISSUER>/oauth2/revoke`
- **End Session**：`<OIDC_ISSUER>/oauth2/sessions/logout`

### 客户端认证方式

| 方式 | 适用场景 | 说明 |
|---|---|---|
| `client_secret_basic` | Grafana、Outline、多数后端应用 | 使用 HTTP Basic Auth 传递 `client_id` 与 `client_secret` |
| `client_secret_post` | Memos、部分 Go/Node 服务 | 在表单请求体中传递 `client_secret` |
| `none` | 纯前端 SPA、移动端、CLI | 公共客户端，强制配合 PKCE（S256）使用 |

### 输出 Claim

`userinfo` 与 `id_token` 根据授权范围返回以下标准 claim：

| Claim | 来源 | 说明 |
|---|---|---|
| `sub` | 用户 UUID | 永久稳定唯一标识 |
| `email` / `email_verified` | 用户邮箱与验证时间 | 关闭全局邮箱验证时 `email_verified` 默认为 `true`；开启时如实反映验证状态 |
| `name` / `nickname` | 用户昵称 | 选填字符串 |
| `preferred_username` | 用户邮箱 | 自动回退为邮箱 |
| `picture` | 用户头像 URL | 仅输出合法 `http(s)` 地址 |

以 **Memos** 为例，字段映射可填：`标识符 = sub`、`显示名称 = name`、`邮箱 = email`、`头像 = picture`。

---

## 头像存储

- **本地存储（默认）**：未配置 `S3_*` 时，上传的头像自动保存到 `<DB_PATH 同级目录>/avatars/{userID}/{hash}.{ext}`，通过 `/avatars/{userID}/{file}` 提供强缓存访问（`immutable`）。
- **S3 兼容存储（可选）**：配置 `S3_ENDPOINT`、`S3_BUCKET`、`S3_ACCESS_KEY_ID`、`S3_SECRET_ACCESS_KEY`（及可选 `S3_PUBLIC_URL`）后，自动切至 S3 / MinIO / R2 / OSS 上传。
- **安全校验与清理**：服务端限制单文件最大 2MB，按真实文件头字节嗅探格式（仅允许 jpg / png / webp / gif），采用内容哈希命名，并在更换或移除头像时自动清理属于该用户的旧文件。

---

## 门户主题与自定义模板

内置 5 套登录门户主题：`default`（Material You）、`aurora`（暗色极光）、`split`（分屏企业风）、`mono`（极简纸感）、`mc`（像素方块，内置 OFL 授权的 Fusion Pixel 字体）。

**主题选择优先级**：
1. URL 参数 `?theme=<name>`（仅预览，不落状态）
2. OIDC 应用绑定的专属主题（命中后会写入 30 分钟 `ianua_theme` Cookie，保证跳转注册/找回密码等后续页风格一致）
3. `ianua_theme` Cookie
4. 后台设置的全局默认主题

**免重编译外部覆写（`CUSTOM_TEMPLATES_DIR`）**：

在宿主机挂载目录（容器默认 `/data/custom-templates`）中按如下结构放置文件即可覆盖内置模板：

```text
custom-templates/
├── themes/<name>/
│   ├── theme.html     # 定义 head / foot 壳模板
│   ├── theme.json     # 可选元信息（label / desc / swatch）
│   └── assets/*       # 可选静态资源，通过 /themes-assets/<name>/<file> 访问
├── pages/*.html       # 可选覆写具体页面模板（如 login.html）
└── email/*.txt        # 可选覆写邮件模板（首行可带 Subject: ...）
```

修改后可在后台「外观 / 设置 → 重新加载模板」或向进程发送 `SIGHUP` 热重载；若新模板存在语法错误，系统会自动保留上一版可用快照，不影响线上服务。

---

## 本地开发与项目结构

### 单进程开发模式

```sh
./scripts/dev.sh
```

- 零外部容器依赖，单进程直接启动在 `:18099`，数据保存在 `./data-dev/ianua.db`。
- `IANUA_DEV=1` 下模板按请求实时从磁盘加载（改 `templates/` 刷新即见），`.go` 文件变更自动重编译重启。

### 代码结构

```text
.
├── main.go                 # 入口、依赖装配、优雅停机、SIGHUP 重载与 -health 探针
├── embed.go                # embed templates/ 与 static/
├── internal/
│   ├── auth/               # 注册/登录/会话/TOTP/恢复码/WebAuthn/限流与所有者治理
│   ├── captcha/            # GateCHA / ALTCHA PoW 服务端校验客户端
│   ├── config/             # 环境变量加载与 HKDF-SHA256 子密钥派生
│   ├── crypto/             # Argon2id、XChaCha20-Poly1305、HMAC 载荷签名与随机数
│   ├── mail/               # SMTP / SMTPS 客户端与邮件日志记录
│   ├── oidc/               # 基于 zitadel/oidc/v3 的 OIDC Provider、存储与 Claim 映射
│   ├── s3/                 # S3 兼容对象存储签名客户端与头像字节校验
│   ├── store/              # SQLite（modernc.org/sqlite）连接、嵌入迁移与后台清理循环
│   ├── ui/                 # 主题编译、自定义模板叠层快照与静态资源服务
│   └── web/                # HTTP 路由、CSRF/Origin 守卫、门户/OIDC/WebAuthn/后台处理器
├── templates/              # 内置 HTML 页面、5 套主题与纯文本邮件模板
├── static/                 # 管理后台 MDUI 2 资产与门户前端脚本（altcha / webauthn）
└── docs/
    ├── roadmap.md          # 后续迭代规划与架构路线图
    └── admin-design-system.md  # 管理后台设计令牌与 MDUI 2 规范
```

---

## 安全提示

- `.env` 与测试数据已加入 `.gitignore`，切勿将真实密钥提交到版本库。
- 首次部署后请立即访问站点注册首个账号以认领站点所有者；在初始化完成前避免将未受保护的实例暴露给不可信公网。
- 生产环境镜像基于 `FROM scratch`，以非特权用户（uid `10001`）运行，内建 `/ianua -health` 探针。
- 若部署在反向代理后，请务必开启 `TRUST_PROXY=true` 并确保反代正确传递 `X-Forwarded-Proto` 与客户端真实 IP。

## License

[MIT](LICENSE)
