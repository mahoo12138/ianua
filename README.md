# ianua — 自建身份门户

统一登录入口 + OIDC IdP 的前端。Kratos 管用户身份（注册/登录/找回/MFA/passkey），
Hydra 发 OIDC token，`ianua` 是自建的 Go 单二进制，渲染全部页面（登录、注册、账户设置、
授权确认、登出、管理后台），**零第三方依赖**（标准库 + embed 模板）。

## 域名分工

| 域名 | 归谁 | 浏览器看到的首页 |
|---|---|---|
| `id.mahoo12138.cn` | 本服务（根路径）+ `/kratos/`（Kratos API） | 登录页，无前缀 |
| `auth.mahoo12138.cn` | Hydra，纯 OIDC 协议域 | issuer / discovery，根路径不承载页面 |

两条硬约束决定了这个分法：

1. **Hydra 的 issuer 必须占根路径**——RFC 8414 规定 discovery 在 `issuer + /.well-known/...`，
   且 issuer 会签进 id_token 的 `iss`。这个域因此没有位置留给 UI；好在 Hydra 只出现在
   OIDC 跳转里，跨域无妨。
2. **UI 必须和 Kratos 同域**——`ory_kratos_session` 是 host-only cookie，跨子域读不到。
   所以 UI 和 Kratos 一起放在 id 域。

> **部署位置**：本仓库只有源码。部署清单在 `/Users/mahoo/Documents/Apps/ianua/`
> （compose + kratos/hydra/nginx 配置），数据卷在 `/Users/mahoo/AppData/ianua`。
> 遵循 `Apps`（部署）/ `Projects`（源码）两层分离的约定。
>
> **前缀可迁移**：代码不硬编码前缀，全部从 `UI_BASE_PATH` 读，当前为 `/`（根路径）。
> 要挪回子路径只改环境变量与部署侧配置，这个仓库一行都不用动。

## 服务信息

| 项 | 值 |
|---|---|
| 组合 | Kratos(身份) + Hydra(OIDC) v26.2.0 + nginx 双域分流 + **ianua**(自建 UI) |
| 用户入口 | `https://id.mahoo12138.cn` |
| OIDC issuer | `https://auth.mahoo12138.cn`（保持不变，已配的客户端无需改动） |
| 分流 | id 域：`/kratos/` → Kratos（剥前缀）、`/ui/*` → 301 到根、其余 → ianua；auth 域：全部 → Hydra（`= /` 则 302 到 id 域） |
| Zoraxy | `id.*` 与 `auth.*` 都指向 `172.17.0.1:18086`（ianua-nginx），见 `set_upstream.py` |
| TLS | 复用通配证书 `*.mahoo12138.cn`，新子域无需单独申请 |
| 数据卷 | `AppData/ianua/{kratos,hydra}/db.sqlite`（SQLite WAL） |
| 收信 | QQ 邮箱 SMTP（`smtp.qq.com:465`，授权码认证）；mailpit 保留作调试 |
| 管理后台 | `https://id.mahoo12138.cn/admin`（Kratos 账号 + 邮箱白名单） |

## 端口

| 宿主 | 容器 | 用途 |
|---|---|---|
| 18086 | 80 | ianua-nginx，唯一对外的口（Zoraxy 上游） |
| 13012 | 8025 | mailpit 收件箱（调试用，已切真实 SMTP） |

Kratos / Hydra / ianua 均用 `expose` 只在 compose 内网，不映射宿主。

## 目录

```
ianua/
├── main.go                   # ★ 配置、路由、模板与静态资源 embed
├── kratos.go                 # Kratos API 客户端、browser flow 拉取、claims 摊平
├── hydra.go                  # Hydra login/consent/logout 三个 challenge 的桥接
├── render.go                 # ui.nodes → HTML（含中文字段标签、分组标题）
├── admin.go                  # ★ 管理后台：鉴权、用户/会话/OIDC 客户端/邮件
├── templates/                # _base / flow / consent / logout / welcome / error
│                             # _admin / admin_*（后台布局与各页面）
├── Dockerfile                # FROM scratch，只 COPY 二进制
├── build.sh                  # 本机交叉编译 + docker build
├── .dockerignore             # 镜像只带二进制，其余全排除
└── .gitignore                # 二进制 / SQLite / 本地环境文件
```

部署侧（不在本仓库）：

```
/Users/mahoo/Documents/Apps/ianua/
├── docker-compose.yml        # 6 个服务：kratos(-migrate) hydra(-migrate) ianua nginx mailpit
├── kratos/kratos.yml         # base_url 带 /kratos/、ui_url 指向 id 域、QQ SMTP
├── hydra/hydra.yml           # issuer 在 auth 根；login/consent/logout 指向 id 域
├── nginx/nginx.conf          # 两个 server 块：id 域（UI + Kratos）、auth 域（Hydra）
└── set_upstream.py           # 幂等确保两个域都指向 18086
```

## 自建 UI（ianua）

### 为什么不用官方 Node UI

官方 `kratos-selfservice-ui-node` + `hydra-login-consent-node` 只是**链路演示**：

- login 用的是硬编码假用户 `foo@bar.com/foobar`，不对接 Kratos 真实用户库；
- 两套 UI 各自占用 `/login`，无法在同一域名下共存；
- 运行时根本不契合家庭场景（见下方内存分析：两个 Node 进程吃掉整个栈 69% 的内存）。

### 技术选型

| 决策 | 原因 |
|---|---|
| Go + 标准库（零第三方依赖） | 与 Kratos/Hydra 同栈，`go build` 2 秒出 8.6MB 静态二进制 |
| `html/template` + `embed` | 模板/样式编译进二进制，单文件部署，无运行时资源路径问题 |
| **不在 Docker 里编译** | golang 镜像 800MB + build cache 数 GB，本机曾因此磁盘爆满导致 OrbStack 停摆；改成本机交叉编译后构建从 15 分钟降到 2 秒 |
| `FROM scratch` | 12.7MB 镜像，无 shell/libc，攻击面最小 |
| 浏览器直提 Kratos | 表单 `action` 直接用 Kratos 的 `ui.action`（`/kratos/self-service/login?flow=…`），不在 UI 里二次转发，错误回跳也由 Kratos 负责 |

### 路由与职责

| 路径 | 行为 |
|---|---|
| `/`、`/welcome` | 已登录：身份面板（姓名/邮箱/identity ID）+ 设置/登出入口；未登录：引导登录 |
| `/login` | 无 challenge → Kratos 登录 flow；带 `login_challenge` → Hydra 登录桥接 |
| `/registration`、`/recovery`、`/verification`、`/settings` | Kratos 对应 flow 的表单页（设置页带分组标题） |
| `/consent` | 展示 `requested_scope`（中文说明）→ accept / reject |
| `/logout` | Hydra `logout_challenge` → 确认页；无 challenge → 直接清 Kratos session |
| `/logout/done` | 登出中转：校验 `to` 为 http(s) 后跳回应用 |
| `/error` | 按 Kratos error id 取文案展示 |
| `/healthz` | 存活探针；`/ianua -health` 是给 scratch 镜像用的 healthcheck 模式 |

### 桥接流程（关键三段）

**1. Hydra login**（`/login?login_challenge=x`）

```
GET  hydra:4445/oauth2/auth/requests/login?login_challenge=x
  ├─ skip=true 且有 subject → 直接 accept（其他应用登录过，免登录）
  └─ 否则 GET kratos/sessions/whoami
        ├─ 有 session → accept(subject=identity.id, id_token=claims)
        └─ 无 session → 开 Kratos login flow，return_to=/login?login_challenge=x
                       用户提交后 Kratos 303 回本页 → 这次有 session → accept
PUT  hydra:4445/oauth2/auth/requests/login/accept  → {redirect_to}
```

**2. Hydra consent**（`/consent?consent_challenge=y`）

```
GET  hydra:4445/oauth2/auth/requests/consent?consent_challenge=y
     → skip=true 直接 accept；否则渲染 scope 列表
PUT  .../consent/accept  {grant_scope, grant_access_token_audience,
                          session:{id_token:claims, access_token:claims}}
```

**3. 登出**（`/logout?logout_challenge=z`）

```
GET  hydra:4445/oauth2/auth/requests/logout → 确认页
POST accept → redirect_to（应用指定的 post_logout_redirect_uri）
   ↓ 先清 Kratos：GET kratos/self-service/logout/browser?return_to=/logout/done?to=…
   ↓ Kratos 清 session cookie 后 303 回 /logout/done
   ↓ /logout/done 校验 to 再 302 到应用
```

### claims 映射

Kratos 的 `traits` 摊平成 OIDC claims：

| traits | claims |
|---|---|
| `identity.id` | `sub` |
| `email` | `email`、`preferred_username`、`email_verified: true` |
| `name.first` / `name.last`（对象） | `given_name` / `family_name` / `name`（拼成字符串） |

### 管理后台（`/admin`）

Ory 开源版**没有管理界面**，管理面只有 Admin API（Kratos `4434` / Hydra `4445`），
这两个端口都只在 compose 内网。所以后台做成 ianua 的一组页面，由它代调 Admin API：

| 页面 | 能力 |
|---|---|
| `/admin` | 概览：用户数、客户端数、最近用户与邮件 |
| `/admin/identities` | 用户列表 + 按登录标识精确搜索；新建用户（可直接设初始密码） |
| `/admin/identities/{id}` | 改邮箱/姓名、启用停用、重置密码（同时踢掉旧会话）、会话列表逐个或全部注销、删除 |
| `/admin/clients` | OIDC 客户端列表；新建后 `client_secret` 只显示一次 |
| `/admin/clients/{id}` | 改名/回调/scope/授权类型/公共客户端（PKCE）/跳过同意页；右侧给出该应用要填的 issuer 与端点 |
| `/admin/mail` | courier 队列最近 20 封（状态/用途/时间） |

**鉴权**：复用 Kratos session + `ADMIN_EMAILS` 邮箱白名单（`docker-compose.yml` 里配置）。
没有第二套密码。未登录 → 303 到 `/login?return_to=/admin`；登录了但不在白名单 → 403。

**写操作防护**：POST-only + 双提交 CSRF（`ianua_admin_csrf` cookie + 表单隐藏域）+ `Origin` 校验。
所有后台响应 `Cache-Control: no-store`，`X-Frame-Options: DENY`。

**口径说明**：`GET /admin/identities/{id}/sessions` 会把**已注销的会话**也返回（`active=false`），
后台只展示 `active` 的，否则「注销了但数量不变」会让人误判。

**密码**：Kratos Admin API 的 `credentials.password.config.password` 接受明文，由 Kratos 侧哈希，
因此不需要在 UI 里引 bcrypt 依赖。

### 通行密钥（Passkey）与安全密钥（WebAuthn）

v26 里 **`passkey` 是独立认证方法**，不再是 `webauthn.config.passwordless` 开关。两者都启用，职责不同：

| 方法 | 配置键 | 用途 | 凭据类型 |
|---|---|---|---|
| `passkey` | `selfservice.methods.passkey` | 第一因素，指纹/面容直接登录（discoverable credential） | `passkey` |
| `webauthn` | `selfservice.methods.webauthn` | 第二因素，硬件密钥 / 平台认证器 | `webauthn` |

```yaml
selfservice:
  methods:
    passkey:
      enabled: true
      config:
        rp:
          id: id.mahoo12138.cn            # 必须是页面所在域，换域会让已注册凭据全部失效
          display_name: mahoo12138.cn
          origins:
            - https://id.mahoo12138.cn
```

`identity.schema.json` 里还要把 `webauthn` 标成 identifier（登录时用邮箱关联身份）：

```json
"credentials": {
  "password": { "identifier": true },
  "webauthn": { "identifier": true }
}
```

**UI 侧要做的三件事**（都在 `render.go`）：

1. 渲染 `type=script` 节点 → `<script src=… integrity=…>`。脚本由 Kratos 提供，地址是
   `/kratos/.well-known/ory/webauthn.js`，走现有 `/kratos/` 前缀剥离规则，**nginx 不用改**。
2. 渲染 `group=passkey|webauthn` 的 `type=button` 节点，**必须保留 onclick**
   （`window.oryPasskeyLogin()` / `oryPasskeySettingsRegistration()` / `oryWebAuthnRegistration({…})`），
   丢了点击就没反应。
3. 渲染 `passkey_login` 隐藏域的 `onload`（`oryPasskeyLoginAutocompleteInit`），启动条件式 UI：
   光标进入邮箱框时浏览器直接弹出这台设备上的通行密钥。

**注册流程**：首次注册仍是邮箱 + 密码；登录后在账户设置里「添加通行密钥」绑定设备，
一个账号可绑多台，设备丢失时在设置页「移除通行密钥」即可。

### 构建

```sh
cd /Users/mahoo/Projects/ianua
./build.sh                     # 交叉编译 linux/arm64 + docker build → ianua:1.1.0

cd /Users/mahoo/Documents/Apps/ianua
docker compose up -d ianua     # 改了代码后只需这一步（镜像已在上面打好）
```

**compose 里不能写 `build:`**：Dockerfile 是 `FROM scratch` 只 `COPY ianua /ianua`，
二进制由 `build.sh` 编译后 `rm` 掉，`docker compose up --build` 会报
`failed to compute cache key: "/ianua": not found`。这与 havit 不同（它的 Dockerfile 多阶段自编译）。

改了模板/样式也要重新 `./build.sh`（资源是 embed 进二进制的）。

## 容器内存与镜像占用（2026-11-18 实测）

### UI 替换前后

| 项 | 官方 Node UI | 自建 ianua | 变化 |
|---|---|---|---|
| 容器数 | 2（kratos-ui + consent-ui） | 1 | −1 |
| 常驻内存 | 158.9 MiB（49.7 + 109.2） | **2.2 MiB**（空闲）/ 10.1 MiB（压测峰值） | **−98%** |
| 镜像体积 | 741 MB（398 + 343） | **12.7 MB** | **−98%** |
| 启动耗时 | 十几秒（Node 冷启动） | 毫秒级 | — |

### 整个 ory 栈（改造后，空闲 25s 采样）

| 容器 | 内存 | 镜像 |
|---|---|---|
| kratos | 44.1 MiB | 104 MB |
| hydra | 24.3 MiB | 71.3 MB |
| mailpit | 13.3 MiB | — |
| ianua | **2.2 MiB** | 12.7 MB |
| ianua-nginx | 1.6 MiB | 78.2 MB |
| **合计** | **≈85 MiB** | ≈266 MB |

改造前同口径约 **229 MiB**（其中 159 MiB 是两个 Node UI）。

### 观察

- **Kratos 是真正的大头**，与 UI 无关，它有三种状态：
  - 冷启动空闲：**30–44 MiB**
  - 跑过一轮完整 OIDC 流程后稳态：**≈160 MiB**
  - 反复压测（十几轮注册/登录/consent/token）：可涨到 **400 MiB 量级**，重启回 30 MiB。

  属 Go 堆未及时归还 + cgroup 计入页缓存，不是泄漏；11.7GB 的机器上不构成问题。
  想压低可给 `kratos` 加 `GOMEMLIMIT=256MiB` 环境变量强制更积极 GC（未默认加，避免牺牲吞吐）。
- **ianua 常态 2–6 MiB**：30 次新建登录 flow 后峰值 10 MiB，空闲 30–60 秒回落到 2–6 MiB。
  已加 `GOMEMLIMIT=64MiB` + `GOGC=60` 作为护栏。
- **物理存储可回收 741 MB**：旧的两个 Node 镜像已不再被引用，确认不再回滚后可
  `docker rmi oryd/kratos-selfservice-ui-node:v26.2.0 oryd/hydra-login-consent-node:v26.2.0`。

## 验收结果（2026-11-18）

| 项 | 结果 |
|---|---|
| 容器 | kratos / hydra / ianua / mailpit / ianua-nginx 全 healthy |
| OIDC discovery | issuer `https://auth.mahoo12138.cn`，端点全在 auth 根路径；UI 页面全在 `id.` 域 |
| 登录页 | `GET /login` 渲染中文表单（邮箱/密码），`action` 指向 `/kratos/self-service/login?flow=…` |
| 完整授权码流程 | authorize → 自建登录页 → Kratos 303 回 UI → 自动 accept → authorize → consent → code → token **全通** |
| id_token | `iss` / `aud` / `sub`(Kratos identity id) / `email` / `email_verified` / `name` / `given_name` / `family_name` **全部正确** |
| 登出 | Hydra logout → 确认页 → 清 Kratos session → 回应用，登出后 `/` 正确显示未登录 |
| 账户设置 | `/settings` 显示 个人资料 / 密码 / 备用恢复码 / 安全密钥 / 通行密钥 / 两步验证 六组 |
| 通行密钥注册 | 设置页「添加通行密钥」→ 浏览器 WebAuthn 注册 → 保存成功，服务端 `credentials.passkey` 落库 |
| 通行密钥登录 | 两种路径都实测通过：①条件式 UI（打开登录页浏览器直接提示，认证器自动确认）②点击「用通行密钥登录」。`sessions/whoami` 返回 `authentication_methods: passkey`、`aal1` |
| 通行密钥移除 | 设置页「移除通行密钥」→ 服务端凭据消失 |
| 移动端 | 390px 视口下卡片完整、无横向溢出；后台在 400px 下导航横排、表格容器内滚动 |
| 根路径 | `id.` 域 `GET /` 直接 200（登录页）；`auth.` 域 `GET /` → 302 回 id 域（Hydra 在根会 307 自环） |
| 旧链接 | `/ui/login` 等 → 301 到根路径对应页，老书签与旧邮件不 404 |
| 管理后台 | 五个页面全部 200；未登录 303 → `/login?return_to=/admin`；非白名单账号 403；缺 CSRF 的 POST 403 |
| 后台写操作 | 建用户 / 停用启用 / 重置密码（旧会话被踢）/ 删用户 / 注销单个会话 / 建改删 OIDC 客户端 **全部实测通过**；改名后 client_secret 仍可换 token（PUT 不会重置 secret） |
| 邮件投递 | QQ 邮箱 SMTP 实测 `status=sent`（`smtp.qq.com:465` 隐式 TLS），mailpit 收件箱 0 封 → 确认走的是外部 SMTP |
| 数据落盘 | 两个 SQLite 在 `AppData/ianua/`，WAL 模式；`down && up` 时间戳不变 |

测试用 client：`test-client` / `test-secret-123`（redirect `https://example.com/callback`）。
测试用户：`mahoo@mahoo12138.cn` / `Test1234!`（**上线前请改密码或删除**）。

## 双域分流是怎么做到的

Zoraxy 只做域名级透传：`id.*` 和 `auth.*` 都指向 `172.17.0.1:18086`，靠 `server_name` 分流。
栈内 `nginx/nginx.conf` 里是两个 `server` 块：

**id 域**（用户与 Kratos）

- `location /kratos/` → `rewrite` 剥掉前缀再 `proxy_pass http://kratos:4433`
  Kratos 的 `base_url` 配成 `https://id.mahoo12138.cn/kratos/`，它生成给浏览器的 URL 带前缀；
  浏览器请求 `/kratos/self-service/...` 时 nginx 剥掉前缀再转发。
- `location /ui/` → `rewrite ... permanent`，把单域时期的旧链接 301 到根路径
- `location /` → `proxy_pass http://ianua:3000`（不剥任何前缀，UI 就在根）

**auth 域**（纯协议）

- `location = /` → `return 302 https://id.mahoo12138.cn/`
- `location /` → `proxy_pass http://hydra:4444`（OIDC 端点必须在 issuer 根）

带变量的 `proxy_pass` 不能用 URI 段做 strip，所以前缀剥离一律用 `rewrite ... break`；
`resolver 127.0.0.11` + 变量式上游则是为了容器重建换 IP 后不 502。

## 常用命令

```sh
cd /Users/mahoo/Documents/Apps/ianua
docker compose ps
docker compose logs -f ianua kratos hydra
curl -s https://auth.mahoo12138.cn/.well-known/openid-configuration | jq .issuer
curl -s https://id.mahoo12138.cn/kratos/health/ready

# 新建 OIDC client
docker exec hydra hydra create oauth2-client --endpoint http://127.0.0.1:4445 \
  --id <id> --secret <secret> --grant-type authorization_code --grant-type refresh_token \
  --response-type code --redirect-uri <回调URL> --scope openid --scope profile --scope email

# 列用户
docker exec kratos kratos list identities --endpoint http://localhost:4434
```

## 待办

- [x] **自建统一 UI** 替换两个官方占位镜像
- [x] **管理后台** `/admin`（用户/会话/OIDC 客户端/邮件）
- [x] **通行密钥（passkey）**：登录页按钮 + 条件式 UI、设置页添加/移除，CDP 虚拟认证器实测通过
- [ ] 可选：让注册页直接支持"用通行密钥注册"（需给 schema 加 passkey identifier 并验证 Kratos 的注册 flow）
- [x] 修好邮件投递（`smtps://` → `smtp://…&disable_starttls=true`），找回/验证邮件现在真能进 Mailpit
- [x] **接真实 SMTP**：QQ 邮箱 `smtp.qq.com:465`（隐式 TLS + 授权码），实测 `status=sent`
- [x] **彻底改名** `oryui` → `ianua`（镜像/容器/服务/nginx 上游/数据目录一并）
- [x] **UI 搬到 `id.mahoo12138.cn`** 独立子域，根路径直达登录页，`/ui` 前缀取消（保留 301 兼容）
- [ ] 改掉测试用户密码（`mahoo@mahoo12138.cn` / `Test1234!`）
- [ ] 邮箱地址目前是 `pending`（Admin API 直建，未走验证），需要时在账户设置里验证一次
- [ ] 给现有自托管服务配 OIDC client（后台「应用 → 接入新应用」）
- [ ] 可选：删除旧 Node 镜像回收 741MB

## 踩坑记录

**Zoraxy 不做子路径分流**：它的 `VirtualDirectories` 字段虽能配子路径，但 strip 行为不明、Ory 对 URL 极敏感。
改为 Zoraxy 只做域名级透传（一条规则 → 18086），子路径分流全交给栈内 nginx。

**Ory base_url 带路径 ≠ 监听路径带前缀**：Kratos `base_url: .../kratos/` 只影响它生成给浏览器的 URL，
它自己仍监听根路径 `/self-service/...`、`/health/ready`。所以 nginx 必须 strip 前缀，
healthcheck 也必须用 `http://localhost:4433/health/ready`。

**★ CSRF cookie 必须透传给浏览器**：Kratos 用 double-submit 校验，`GET /self-service/*/browser` 会
`Set-Cookie: csrf_token_<hash>=…`（HttpOnly + Secure）。UI 由服务端代取 flow 时若不把这条 Set-Cookie
转发出去，用户提交表单必然 `security_csrf_violation(403)`。
`kratos.go` 里 `forwardCookies()` 就是干这个的——**这是整个 UI 最容易漏的一步**。

**flow.type 不是 flow 种类**：Kratos flow JSON 里 `type` 恒为 `browser`/`api`/`native`，
不是 login/registration。页面标题必须由调用方传入的 kind 决定，不能看 `f.type`。

**submit 按钮文案在 meta.label**：`type=submit` 节点的 `attributes.value` 是提交值（如 `password`、
`profile`），显示文案在 `meta.label.text`（如 `Sign in with password`）。取值取错了按钮会显示成 `password`。

**★ nginx 会缓存容器 IP**：默认 `proxy_pass http://hydra:4444` 只在 nginx **启动时**解析一次 DNS，
之后 `docker compose restart hydra` 换了 IP，反代立刻 502，且必须重启 nginx 才能恢复。
已在 `nginx.conf` 里用 `resolver 127.0.0.11 valid=10s` + 变量式 `proxy_pass http://$hydra_up` 治本；
注意变量式 proxy_pass **不支持 URI 段做前缀剥离**，strip 改由 `rewrite ^/kratos/(.*)$ /$1 break` 完成。

**cookie path 与 UI 前缀**：Kratos 的 `ory_kratos_session` 是 host-only、Path=/，所以 `/settings`
这类页面能直接读到浏览器 cookie 并转发给 Kratos；nginx 只 strip `/`，不改 Cookie 头。

**★ 邮件发送：`smtps://` 是隐式 TLS**：Mailpit 的 1025 是明文端口，配 `smtps://` 会
`tls: first record does not look like a TLS handshake`；改成 `smtp://` 后又报
`MandatoryStartTLS required`（Kratos 强制 STARTTLS）。正确写法是
`smtp://user:pass@mailpit:1025/?disable_starttls=true&skip_ssl_verify=true`。
错误只在 courier 日志里，页面上只表现为「邮件一直没来」——排查时先看 `docker logs kratos | grep -i smtp`。

**★ v26 的 passkey 不在 webauthn 里**：写成 `webauthn.config.passwordless: true` 只会得到
「Sign in with hardware key」（第二因素），登录 flow 里根本不会出现 `passkey_challenge`。
必须单独开 `selfservice.methods.passkey`。

**通行密钥按钮的 onclick 里带完整 JSON**：`oryWebAuthnRegistration({"publicKey":{…}})`。
校验内联脚本时不能只允许字母数字，否则按钮会被判成"无触发"；做法是只限定前缀
`window.ory`/`window.__ory`、禁止尖括号反引号反斜杠，再按 HTML 属性转义。

**条件式 UI 会"自动登录"，调试时别误判**：`passkey_login` 带
`onload=oryPasskeyLoginAutocompleteInit`，只要这台设备有该账号的通行密钥，打开 `/login`
就会在几百毫秒内完成登录并跳 `/welcome`。清完 cookie 再访问发现"cookie 又回来了"、
whoami 仍 200，其实是这次自动登录新建的会话。要测「未登录态」得在服务端撤销会话
（或禁用该初始化脚本）。

**passkey 绑域名**：`rp.id` 固定为页面所在域（现在是 `id.mahoo12138.cn`），换域会让已注册凭据
全部失效，用户需要重新绑定。本地 `localhost:18086` 也无法复用生产域上的凭据。

**Admin API 的列表端点返回裸数组**：`GET /admin/identities`、`/admin/courier/messages` 都是 `[...]`
而不是 `{identities:[...]}` / `{messages:[...]}`，按后者解码会静默得到空列表。

**courier 主题/正文默认脱敏**：非 dev 模式下 API 返回 `<redacted-unless-dev-mode>`，
所以后台邮件页按 `template_type` 显示用途（找回密码验证码/邮箱验证…），正文去 Mailpit 看。

**`{{with}}` 会改变 `.`**：`welcome.html` 里在 `{{with .Session.Identity}}` 内部用 `{{.Prefix}}`
会渲染中断（`can't evaluate field Prefix in type *main.Identity`），必须写 `{{$.Prefix}}` /
`{{$.IsAdmin}}`。这类错误只会在日志里出现，页面看起来「只渲染了一半」。

**cipher 必须 ≤32 字符**：Kratos `secrets.cipher` 是 32 字符上限，用 64 位 hex 会启动失败；cookie secret 可用 64。

**单域名是硬要求**：Kratos 要求 UI 和 API 在同一顶级域（cookie/CSRF），所以用 `auth` 一个域名 + 子路径。

**回滚**：`python3 set_upstream.py --rollback` 把 Zoraxy 上游改回废弃的 pocket-id(11411)。
