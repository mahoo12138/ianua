# ianua 演进规划与架构路线图

本文档记录 `ianua` v2 下一阶段的产品定位、架构边界与分阶段迭代里程碑，用于指导后续版本持续演进。

---

## 1. 产品定位与演进原则

- **定位**：兼顾自身自托管生态（单人 / 小圈子多应用接入）的真实使用痛点，同时保持通用、轻量、干净的设计，作为可随时部署与开源发布的标杆项目演进。
- **核心约束不变**：单二进制（纯 Go `CGO_ENABLED=0`）、单 SQLite 数据库、零外链 CDN、`FROM scratch` 最小镜像。
- **当前明确不做**：反代 Forward Auth 端点暂不纳入本轮范围（聚焦 OIDC IdP、统一身份门户与用户/应用管理）。

---

## 2. 四大架构支柱

### 2.1 个人中心与管理后台统一为 SPA + `/api/v1/*`

- **前端工程**：将「个人中心（`/`）」与「管理后台（`/admin`）」合并为单一 SPA，技术栈选用 **Vite + React + TypeScript + Tailwind CSS + Coss UI（Base UI）**，按路由懒加载拆分 chunk，构建产物由 Go 二进制 `embed` 提供服务，保持单二进制交付。
- **后端接口**：统一沉淀 `/api/v1/*` JSON REST API，复用现有 `HttpOnly` `ianua_session` Cookie、CSRF Header（`X-CSRF-Token`）及 `Origin` / `Sec-Fetch-Site` 防护。
- **收益**：彻底把个人中心和后台从 440px 登录卡片与旧模板中解放出来，消除 `admin_*.html` 被重复编译进多套主题的历史包袱，同时剥离内联样式与脚本，为开启严格 CSP 扫清障碍。

### 2.2 认证流程页 Headless 主题机制

- **覆盖范围**：登录、注册、MFA、找回密码、邮箱验证、OIDC 授权确认、登出确认、错误页（8 个有状态认证流程）。
- **注入式 Runtime SDK + 轻量 Web Components 并存**：
  - 主题作者不限前端框架与布局（纯 HTML/CSS、React、Vue、Svelte、Canvas/Three.js 均可打包为静态目录接入），无需学习 Go `html/template`。
  - 服务端返回主题 HTML 时内嵌首屏上下文 `<script id="ianua-context" type="application/json">`（零额外首屏往返，原生契合密码管理器自动填充与 strict CSP），并注入 `window.IanuaAuth` Runtime SDK（封装 CSRF、WebAuthn/Conditional UI、GateCHA 挂载、表单提交与 OIDC 回调跳转）。
  - 同时内置轻量 Web Components（`<ianua-captcha>`、`<ianua-passkey-button>`、`<ianua-oauth-buttons>` 等），让纯 HTML/CSS 主题几乎零 JS 即可跑通完整认证流。
- **声明式按页回退**：主题通过 `theme.json` 声明 `api_version`、模式（`spa` | `multipage`）与支持的流程视图；未实现或未来新增的流程自动回退内置 `default` 主题；5 套内置主题同样运行在该契约之上。
- **安全边界**：主题资产仅允许管理员安装或上传，Session 与 MFA Cookie 始终保持 `HttpOnly`。

### 2.3 结构化错误码与双语 i18n 一体化

- `/api/v1/*` 从第一天起返回稳定、机器可读的结构化错误码（如 `invalid_credentials`、`group_access_denied`、`reauth_required`）与可翻译上下文，不再把展示文案硬编码在接口协议中。
- SPA、认证主题 SDK 与邮件模板同步内置 **`zh-CN` / `en-US`** 双语支持（默认跟随浏览器 `Accept-Language`，并允许手动切换）。

### 2.4 混合配置分层

- **环境变量（`.env`）**：保留启动期底层基础设施项（监听地址、`PUBLIC_BASE_URL` / `OIDC_ISSUER`、`UI_BASE_PATH`、`DB_PATH`、`MASTER_SECRET`、`TRUST_PROXY`）。
- **管理后台动态配置（SQLite AEAD 加密）**：站点策略、品牌外观、会话时长、SMTP、S3、GateCHA 与上游 OAuth2 Provider 支持在后台可视化配置，敏感密钥使用 `MASTER_SECRET` 派生的 AEAD 密钥加密入库；`.env` 显式配置项可作为初始默认值或只读覆盖。

---

## 3. 分阶段迭代路线图

采用**渐进式、每步可安全发布上线**的节奏推进：

```text
M0 (v2.0.1) ──► M1 (v2.1) ──► M2 (v2.2) ──► M3 (v2.3) ──► M4 (v2.4) ──► M5 (v2.5)
轻量维护与文档   API + SPA    主题 SDK+CSP  分组/ACL/启动台   免密/审计/运维  上游登录与开源
```

### Milestone 0：`v2.0.1` — 轻量维护与文档纠偏（✅ 已完成）

- 重写 [README.md](../README.md) 以对齐 v2 单进程单 SQLite 架构、单域/双域部署、主题、头像与本地开发模式，清除 v1（Ory Kratos + Hydra + nginx）遗留描述。
- 修复后台停用用户二次确认弹窗的过时文案（停用时实际已立即注销会话与 OIDC 令牌）。
- 在 `Store.CleanupExpired` 中补齐 `mail_logs` 过期清理（默认保留 30 天）。
- 用户修改邮箱时原子重置 `email_verified_at` 并失效旧邮箱的待验证一次性验证码。
- 将语义失真的 `PageData.S3Enabled` 更名为 `AvatarUploadEnabled`。

### Milestone 1：`v2.1` — `/api/v1/*` 错误码底座 + React/Coss UI SPA（✅ 已完成）

- **后端 `/api/v1/*`**：
  - 建立结构化错误码体系与统一 JSON 响应格式，解耦业务逻辑与页面模板。
  - 提供个人中心 API（`/api/v1/me/*`：资料、头像、改密、TOTP、恢复码、WebAuthn/Passkey、二次验证）与管理后台 API（`/api/v1/admin/*`：概览、用户与会话、OIDC 应用、外观、邮件日志、站点策略），并补齐列表分页与条件检索。
- **前端 SPA（`web/`）**：
  - 搭建 Vite + React + TypeScript + Tailwind + Coss UI 单一 SPA，按个人中心与管理后台懒加载拆包，`embed` 进 Go 二进制；更新 `build.sh` 与 `Dockerfile`。
  - 落地 `zh-CN` / `en-US` 双语字典与切换机制。
  - 移除 `static/admin/mdui/`、旧 `templates/admin_*.html`、`templates/settings.html`、`templates/welcome.html`，停止把后台页面重复编译进主题集。

### Milestone 2：`v2.2` — 认证流程 Headless 主题 SDK + Web Components + Strict CSP（✅ 已完成）

- **认证流程 JSON API（`/api/v1/auth/*`）**：覆盖登录、Passkey（含 Conditional UI）、MFA（TOTP / WebAuthn / 恢复码）、注册、找回密码、邮箱验证、OIDC 授权、登出与错误状态。
- **Runtime SDK 与 Web Components**：实现 `window.IanuaAuth` SDK、首屏 `<script id="ianua-context">` 注入与 `<ianua-captcha>` / `<ianua-passkey-button>` 等 Web Components；升级 `theme.json` 声明式能力与按页自动回退至 `default`。
- **迁移与品牌定制**：5 套内置主题迁移至新契约；后台支持品牌定制（站点名称、Logo、主色、页脚文案）与外部主题热重载 / 导入导出。
- **Strict CSP**：彻底移除内联脚本与内联样式依赖后，在响应头启用严格 `Content-Security-Policy`。

### Milestone 3：`v2.3` — 用户组、按应用 ACL、应用启动台、会话与邀请制（✅ 已完成）

- **权限分组与访问控制**：
  - 新增 `groups`、`user_groups`、`client_allowed_groups` 表及用户管理员角色字段（保留 `owner_id` 不可删除/停用保护与 `ADMIN_EMAILS` 紧急回退）。
  - OIDC Discovery 正式声明 `groups` scope，并在 `id_token` / `userinfo` 按配置输出 `groups` 数组 claim。
  - 应用支持配置访问策略（`all` 所有活跃用户 | `groups` 仅白名单分组），在 OIDC 授权、同意与 Refresh Token 换取阶段校验。
- **个人中心体验升级**：
  - 接通 `oidc_clients.client_uri` 与 `logo_uri`（支持图标上传与 `show_in_portal` 开关），个人中心首页提供按 ACL 过滤的应用启动台。
  - 自助安全管理：活跃设备/会话列表（UA/IP/AAL/当前设备标记/单条及全量撤销）与已授权应用管理（查看与撤销 `oidc_consents` 及对应令牌）。
- **会话生命周期与二次验证升级**：
  - 替换 24 小时固定有效期，支持后台可配的滑动续期（默认 7 天空闲过期 / 30 天绝对上限，写入节流避免频繁落盘）。
  - 敏感操作二次验证同时支持当前密码与已绑定 Passkey；开启邮箱验证时，修改邮箱需先验证新邮箱再正式生效。
- **邀请制注册**：新增 `invitations` 表，关闭公开注册后支持生成邀请链接（最大使用次数、过期时间、可选绑定邮箱并自动标为已验证、注册后自动加入指定分组）。

### Milestone 4：`v2.4` — 邮箱免密登录、安全审计、动态配置中心与运维工具（✅ 已完成）

- **邮箱免密登录**：支持通过邮箱验证码 / 魔法链接免密登录（复用 `one_time_codes`、SMTP 与 GateCHA），与 Passkey 共同构成无密码登录闭环。
- **安全审计日志**：新增 `audit_logs` 表，记录登录成败、MFA 变更与重置、改密改邮箱、应用密钥重置、用户状态与权限变更；支持后台检索与留存清理，个人中心提供「近期安全活动」。
- **混合配置中心**：后台可视化配置 SMTP、S3、GateCHA（密钥 AEAD 加密存库，`.env` 兜底/覆盖），提供「发送测试邮件」「测试 S3 上传」「GateCHA 连通性检测」。
- **密钥轮换与运维**：
  - 基于 `oidc_keys.status (active | verify_only)` 实现 JWKS 零停机轮换。
  - 后台一键下载基于 `VACUUM INTO` 的 SQLite 一致性热备份，并增加 `ianua backup`、`ianua reset-owner`、`ianua reset-password` CLI 子命令。

### Milestone 5：`v2.5` — 上游 OAuth2/OIDC 联合登录与开源发布工程化（✅ 已完成）

- **通用上游 OAuth2 / OIDC 登录**：
  - 新增 `oauth_providers`（后台可视化配置 + 密钥 AEAD 加密，内置 GitHub / Google / 通用 OIDC 预设）与 `external_identities` 表。
  - 安全策略：仅允许用户在个人中心显式绑定/解绑，或在开放注册 / 持有效邀请码时新建账号；**不做静默按邮箱自动合并已有账号**，杜绝账号接管风险；主题通过 `<ianua-oauth-buttons>` 与 SDK 自动适配。
- **开源工程化**：
  - 补全双语文档（`README.md` / `README_zh.md`、主题 Runtime SDK 开发文档、常见自托管应用如 Gitea / Memos / Beszel / Grafana / Outline 接入指南与预设）。
  - 配置 GitHub Actions：Go 单测 + SPA 构建校验 + Tag 自动构建多架构二进制（`linux/amd64`、`linux/arm64`）与 `ghcr.io` 多架构容器镜像。
