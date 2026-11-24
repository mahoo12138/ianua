# ianua

拉丁语「门」。给 [Ory Kratos](https://www.ory.sh/kratos/) + [Hydra](https://www.ory.sh/hydra/) 用的身份门户：
**一个 12.9 MB 的 Go 二进制**，替掉官方的两个 Node 示例 UI，外加一个管理后台。

零第三方 Go 依赖（标准库 + `html/template` + `embed`），`FROM scratch`，常驻内存 2–6 MiB。

---

## 为什么需要它

Ory 开源版只提供协议服务器，不提供界面。官方给的是两个 **示例** UI
（`kratos-selfservice-ui-node`、`hydra-login-consent-node`），能跑通流程，但：

| | 官方两个 Node UI | ianua |
|---|---|---|
| 容器数 | 2 | 1 |
| 常驻内存 | 158.9 MiB | **2–6 MiB** |
| 镜像体积 | 741 MB | **12.9 MB** |
| 管理后台 | 无 | 有 |
| Passkey | 无 | 有 |
| 改样式的代价 | 动 React 工程、重新打包 | 改一行 HTML、重编译 2 秒 |

而且它们只是"能跑"，不是"能用"：英文界面、没有账户设置页、没有 OIDC 客户端管理。
Ory 的管理面只有 Admin API（Kratos `:4434` / Hydra `:4445`），日常建用户、发客户端密钥都得敲 curl。

ianua 把这些都做成页面。

## 功能

- **完整自助流程**：登录、注册、找回密码、账户设置、授权确认、登出，全中文
- **三种第二因素/无密码**：Passkey（第一因素，指纹/面容）、WebAuthn 安全密钥（第二因素）、TOTP
- **内置登录页主题**：多套页面壳随时切换，还能给每个接入应用绑定专属主题（见下文「登录页主题」）
- **管理后台**：用户增删改查、会话注销、OIDC 客户端 CRUD、主题外观、邮件队列查看
- **两种部署形态**：UI 挂根路径（默认），或复用同一个域挂到子路径（`UI_BASE_PATH=/ui`）
- **仓库无密钥无域名**：所有环境相关的东西走环境变量，配置可以放心公开

## 快速开始

### 你需要

- 两个域名（**为什么必须是两个**见下一节），都解析到这台机器
- 一层 TLS 终结：Caddy / Nginx Proxy Manager / Traefik / Zoraxy 都行
- Docker + Docker Compose

### 四条命令

```sh
git clone https://github.com/<you>/ianua.git && cd ianua

./scripts/gen-env.sh          # 生成 .env 并填入随机密钥
vi .env                       # 至少填 ID_DOMAIN / AUTH_DOMAIN 两个域名
docker compose up -d --build
```

打开 `https://<ID_DOMAIN>/`，注册第一个账号 —— **它就是站点管理员**。
服务刚起来时库是空的，第一个完成注册并登录的账号自动成为站点所有者，
不需要提前配置任何邮箱；之后所有用户与应用的增删改都在 `/admin` 里做。

首次构建会拉 `golang:1.24-alpine`（约 250 MB，之后走缓存）。
不想让 Go 工具链占磁盘的话，用本机交叉编译的快路径：

```sh
./build.sh                    # 2 秒，产出同样的镜像
docker compose up -d
```

### 邮件

默认不发送注册验证邮件（`selfservice.flows.verification.enabled: false`）：
这是自部署门户，第一个账号即站点所有者，邮箱认证没有意义。
找回密码仍会发验证码，默认投递到内置 Mailpit：<http://localhost:13012>。
换成真实邮箱只需改 `.env`：

```dotenv
# 465 是隐式 TLS，所以用 smtps://；用户名里的 @ 编码成 %40
COURIER_SMTP_CONNECTION_URI=smtps://you%40qq.com:授权码@smtp.qq.com:465/
COURIER_SMTP_FROM_ADDRESS=you@qq.com
```

注册完直接打开 `https://<ID_DOMAIN>/admin` 就是后台——这个账号已经是站点所有者了。

---

## 为什么必须两个域名

这是整个项目最容易被问"为什么不合成一个域"的地方，原因是两条硬约束互相顶死：

```
   id.example.com  （用户看到）
     /            → ianua（登录页 / 后台）
     /kratos/     → Kratos public API

   auth.example.com（OIDC 协议域）
     /                     → Hydra
     /.well-known/openid-configuration
     /oauth2/auth   /oauth2/token   /userinfo
```

**约束一：UI 必须和 Kratos 同域。**
Kratos 的 `ory_kratos_session` 是 host-only cookie。`x.example.com` 写的 cookie，
`y.example.com` 读不到。UI 换到别的子域，用户明明登录成功了，页面却永远显示未登录。

**约束二：Hydra 的 issuer 必须占根路径。**
issuer 是 `https://auth.example.com`，OIDC 规范（RFC 8414）规定发现文档固定在
`<issuer>/.well-known/openid-configuration`。这个路径不能加前缀；而 issuer 会写进
id_token 的 `iss`、也会被所有客户端记在配置里——一旦改成 `/hydra/...` 这种带前缀的
issuer，所有已接入的应用全部失配。

所以：`auth.` 域被协议端点占满，放不下页面；`id.` 域承载 UI，而 UI 又需要把
Kratos 的 API 也放进同一域（`/kratos/` 前缀，由栈内 nginx 剥掉）。

**只有一个域名行不行？** 把 `ID_DOMAIN` 和 `AUTH_DOMAIN` 填成同一个值不行，
nginx 只会命中先声明的那个 server 块。真要单域，只能把 Hydra 的 issuer 挪到子路径，
那正是上面会打断所有客户端的做法。**两个域名是这条路的成本，不是设计失误。**

## 架构

```
                    443（TLS 由你的反代终结）
                          │
                  ┌───────┴────────┐
                  │ nginx:80（栈内）│  只做 Host 分流，不管证书
                  └───┬────────┬───┘
        id.example.com      auth.example.com
              │                  │
      ┌───────┴──────┐      ┌────┴─────┐
   /kratos/*         /*     /*    （全部）
      │              │      │
 ┌────▼────┐   ┌─────▼──┐  ┌▼───────┐
 │ Kratos  │   │ ianua  │  │ Hydra  │
 │ :4433   │◄──┤ :3000  ├─►│ :4444  │
 └────┬────┘   └────────┘  └───┬────┘
      │ :4434 admin            │ :4445 admin
      └────── SQLite（卷）──────┘
```

- `ianua` 自己**不存数据、不签 token**：它只渲染 Kratos 的 flow，在 Hydra 的
  login/consent/logout challenge 之间做桥接，session 始终由 Kratos 的 cookie 掌管。
- Admin API（`4434` / `4445`）不映射宿主，nginx 也没有任何路由指向它们。

## 配置

全部通过 `.env`（模板见 `.env.example`）：

| 变量 | 必填 | 说明 |
|---|---|---|
| `ID_DOMAIN` | ✅ | 门户域名，UI 与 Kratos 都在这 |
| `AUTH_DOMAIN` | ✅ | issuer 域名，必须是不同的主机名 |
| `SECRETS_COOKIE` | ✅ | 32 字节 hex。**换掉它 = 所有会话失效** |
| `SECRETS_CIPHER` | ✅ | 16 字节 hex（32 字符）。换掉 = 已加密凭据解不开 |
| `SECRETS_SYSTEM` | ✅ | Hydra 系统密钥 |
| `PAIRWISE_SALT` | ✅ | pairwise subject 的盐 |
| `ADMIN_EMAILS` | | 额外管理员白名单，逗号分隔。通常留空——管理员由站点所有者机制自动产生 |
| `SITE_NAME` | | 显示名（WebAuthn rp.display_name / TOTP 发行者 / 发件人名） |
| `COURIER_SMTP_*` | | 邮件；默认指向内置 mailpit |
| `UI_BASE_PATH` | | 默认 `/`。改成 `/ui` 就挂到子路径 |
| `UI_CONFIG_PATH` | | 主题选择落盘位置，容器内默认 `/data/ui.json`（named volume）。裸跑调试可设 `./data/ui.json` |
| `S3_ENDPOINT` | | 头像上传的 S3 兼容端点（AWS S3 / MinIO / R2 / OSS）。**全部 `S3_*` 留空 = 关闭上传，头像回退首字母** |
| `S3_BUCKET` | | 桶名；桶需允许匿名读取头像对象（链接会作为 `picture` claim 对外下发） |
| `S3_REGION` | | 默认 `us-east-1` |
| `S3_ACCESS_KEY_ID` / `S3_SECRET_ACCESS_KEY` | | 访问密钥 |
| `S3_PUBLIC_URL` | | 头像公开访问基址，省略时默认 `{endpoint}/{bucket}`；桶挂 CDN 时填 CDN 地址 |
| `HTTP_PORT` | | nginx 的宿主端口，默认 18086 |
| `DATA_DIR` | | SQLite 存放位置，默认 `./data` |

前四个由 `./scripts/gen-env.sh` 生成，不要自己编。

## 管理后台

`https://<ID_DOMAIN>/admin`。Ory 开源版没有管理界面，所以这组页面由 ianua 代调 Admin API。

| 页面 | 能力 |
|---|---|
| `/admin` | 概览：用户数、客户端数、最近用户与邮件 |
| `/admin/identities` | 用户列表 + 按标识精确搜索；新建用户（可设初始密码） |
| `/admin/identities/{id}` | 改资料、启用停用、重置密码（同时踢掉旧会话）、注销会话、删除 |
| `/admin/clients` | OIDC 客户端列表；新建后 `client_secret` 只显示一次 |
| `/admin/clients/{id}` | 改回调 / scope / 授权类型 / 公共客户端(PKCE) / 跳过同意页 / 登录页主题；侧栏给出该应用要填的 issuer 与端点；**重置密钥** |
| `/admin/appearance` | 登录页主题：切换全局默认、给每个应用绑定专属主题、在线预览 |
| `/admin/mail` | courier 队列最近 20 封 |

**管理员是怎么来的**：不需要提前配任何人。站点第一次启动时库里没有账号，第一个
完成注册并登录的人自动成为**站点所有者**，拥有后台全部权限。所有者记在
`/data/site.json`（与主题配置同卷），存的是 identity ID 而不是邮箱——改邮箱
不会丢掉管理权。

三种来源，后台概览会显示是哪一种：

| 来源 | 什么时候发生 |
|---|---|
| `bootstrap` | 空站点的第一个登录者 |
| `adopt` | 从老版本升级上来、还没有 `site.json`，启动时自动认领（优先 `ADMIN_EMAILS`，否则最早创建的启用账号） |
| `manual` | 在某个用户的详情页点「设为站点所有者」转移 |

换人不用改环境变量、不用重启：打开目标账号的详情页转移即可。转移后你自己若不
在 `ADMIN_EMAILS` 里，会立刻失去后台入口——这也是 owner 账号被误删时的应急出口。
`ADMIN_EMAILS` 现在还留着的作用就是这个：多管理员共管，或者所有者账号翻车时救命。

**鉴权**：复用 Kratos session + 所有者/白名单判定，没有第二套密码。
未登录 303 到 `/login?return_to=/admin`；登录了但不是管理员 → 403。

**写操作防护**：POST-only + 双提交 CSRF + `Origin` 校验；响应带
`Cache-Control: no-store`、`X-Frame-Options: DENY`。

### 前端：设计令牌 + MDUI

后台的样式全部来自 `static/admin/`，模板里不写颜色和间距数值：

```
static/admin/
├── tokens.css     设计令牌：色彩 / 字体 / 间距 / 圆角 / 阴影 / 层级 / 状态 + MDUI 映射
├── admin.css      布局与项目组件：面板、表格、标签、提示条、键值、空状态
├── admin.js       ES module 入口：setTheme / 复制 / 二次确认
└── mdui/          MDUI 2.1.5 的 ESM 构建与 CSS（自包含，不走 CDN）
```

- 组件库按 MDUI 文档的 **ES module** 方式引入：`mdui.js` 里
  `import { setTheme, snackbar, confirm } from './mdui/mdui.esm.js'`。
- 资源由二进制 embed，经 `/admin-assets/` 提供（内容哈希 ETag + 协商缓存），
  不依赖 unpkg —— 管理面不该因为外网不可达而变成一排点不动的按钮。
- 按钮、输入框、下拉、复选框、导航、对话框都用 MDUI；表格、面板这类
  MDUI 没有的用项目组件。
- 令牌怎么组织、MDUI 的坑（`display:block` 会压坏输入框、按钮胶囊要连
  host 一起改圆角、表单值走 `formdata` 事件）都写在
  [`docs/admin-design-system.md`](docs/admin-design-system.md)。

新增页面照抄任意一个 `templates/admin_*.html` 的结构即可，样式不用管。

## 接入第三方应用

后台「应用 → 接入新应用」建一个客户端，只勾 **authorization_code** 就够
（`refresh_token` 按需勾，用于离线访问）。`authorization_code` 是必选项，
即使一个都不勾也会自动带上。

新建页会先讲清顺序：**回调地址是从对方应用抄过来的**，不是在这里凭空想。
创建成功后同一个页面会变成一张「复制到对方应用」的对照表，Issuer / Client ID /
Client Secret / Scope / claim 名逐行列好，每行带复制按钮——照着粘进对方应用就
配完了，不用回头翻文档。

### 应用侧要填的四个值

| 项 | 值 |
|---|---|
| Issuer / 发现地址 | `https://<AUTH_DOMAIN>`（能自动发现时只填这个） |
| Client ID / Secret | 后台创建后显示一次；丢了用编辑页的「重置密钥」重新生成 |
| Scope | `openid profile email`（要离线访问再加 `offline_access`） |
| 回调地址 | 各应用自己的，必须与后台登记的完全一致 |

> **Issuer 是协议域，不是界面域。** 本项目把两者拆开了（见上面的双域说明）：
> 用户登录看到的是 `ID_DOMAIN`，而 `/oauth2/auth`、`/userinfo`、
> `/.well-known/openid-configuration` 全在 `AUTH_DOMAIN` 下。把 issuer 填成
> `ID_DOMAIN` 的话，点登录会直接 404。后台「复制到对方应用」里显示的
> Issuer 就是权威值——两个域不同时那里会额外标出「注意不是 …」。

> Secret 存的是 bcrypt 哈希，取不回原文。所以它不是"丢了"——对方应用里那份能用
> 就别管它；确实需要一份新的，点「重置密钥」，旧值立刻失效、新值只显示一次。

手动填端点时：

```text
Authorization  https://<AUTH_DOMAIN>/oauth2/auth
Token          https://<AUTH_DOMAIN>/oauth2/token
Userinfo       https://<AUTH_DOMAIN>/userinfo
Logout         https://<AUTH_DOMAIN>/oauth2/sessions/logout
```

### 授权能过、换 token 却报 invalid_client

后台建客户端时选的「客户端认证方式」必须和对方应用一致：

| 选项 | 密钥放在哪 | 典型应用 |
|---|---|---|
| `client_secret_basic` | HTTP Basic 头 | Grafana、Outline、多数 Java/PHP 栈 |
| `client_secret_post` | 请求体的 `client_secret` 字段 | memos、部分 Go 服务 |
| `none` | 不带密钥，走 PKCE | 纯前端 / 移动端 / CLI |

选错的症状很迷惑：**授权页正常打开、能点授权，换 token 那一步才失败**，报错原文
会直接点名，例如：

```text
The OAuth 2.0 Client supports client authentication method 'client_secret_basic',
but method 'client_secret_post' was requested.
```

去后台把这个应用的认证方式改成对方要的那个再保存即可，secret 不会因此失效。

### 能拿到的 claim

`userinfo` 与 `id_token` 返回同一组 claim（实测输出）：

| claim | 来源 | 示例 |
|---|---|---|
| `sub` | identity UUID，永久稳定 | `4114aeb6-36cb-4d7e-…` |
| `email` / `email_verified` | traits.email | `you@example.com` / `true` |
| `name` | traits.name（昵称，选填） | `小马` |
| `nickname` | 同 `name`，昵称模式下两者等值 | `小马` |
| `preferred_username` | 回退为邮箱 | `you@example.com` |
| `picture` | traits.picture（可选，后台可填） | `https://…/avatar.png` |

> **历史数据**：2026-11 之前 `name` 是 `{first,last}` 对象，旧账号由启动迁移
> 自动拍平成字符串（幂等，见 owner.go `migrateNicknames`）；拍平后的展示与
> 迁移前完全一致。对象形态读取的兼容分支仍在，迁移完成前 claim 不丢字段。

补字段的办法：在 `deploy/kratos/identity.schema.json` 的 traits 里加属性，
`claimsOf()` 会把 traits 原样摊平成 claim，不需要改 Go 代码。注意 schema 是
`additionalProperties: false`，不声明的字段写不进去。

> **改 schema 要重启 kratos**：schema 文件是只读挂载进 kratos 容器的，
> `docker compose up -d` 只会重建 ianua，需要再执行 `docker compose restart kratos`
> 才会加载新 schema。数据形态的迁移（如昵称化）由 ianua 启动时自动完成。

### 字段映射怎么填（以 memos 为例）

memos 的「字段映射」要填的是 **claim 名**，不是值。它的默认值正好对应本项目的输出：

| memos 字段 | 填 | 说明 |
|---|---|---|
| 标识符（Identifier）* | `sub` | 最稳。改用邮箱的话，邮箱一变账号就断 |
| 显示名称 | `name` | 没填昵称时为空，memos 会回退显示标识符 |
| 邮箱 | `email` | 直接用 |
| 头像链接（Avatar URL） | `picture` | 后台给用户填了头像 URL 才有值，否则对方用默认头像 |

> **注意**：memos 只读取 userinfo 里的**字符串**字段。本项目的 `name` 就是
> 字符串昵称，直接可用。

### 头像怎么维护

头像就是 identity 的 `traits.picture`，一个绝对 `http(s)` URL，配置了 `S3_*`
环境变量后支持直接上传（见「配置」一节）。

- **用户自助上传**：账户设置 → 个人资料，点击头像选图即传。服务端限 2MB，按真实字节嗅探类型
  （jpg / png / webp / gif），存进 S3 后把公开 URL 写入 `traits.picture`；
  替换或移除时自动清理旧对象（只清本站前缀且属于本人头像的 key）。对象 key 按
  内容哈希寻址，换图必然换 URL，浏览器与 CDN 的旧缓存自然失效。**未配置 S3 时**
  不出现上传组件（保留「头像链接」文本框），头像回退首字母。
- **移除**：账户设置 → 个人资料「移除头像」，或留空「头像链接」字段提交。
- **后台代上传**：用户详情页有「上传头像」按钮（S3 启用时显示），管理员可代用户传图；对象与链接归属于该用户。不再提供 URL 代填。
- **站内展示**：欢迎页、授权页、登出页、后台用户详情优先显示这张图；没填或加载
  失败则回退为昵称/邮箱首字母的圆形头像。登录/注册页**不放用户头像**（此时还没有身份），
  只保留品牌标记。
- **对外输出**：把 URL 原样作为 `picture` claim 交给第三方应用；不自动拼 Gravatar，
  避免把用户邮箱暴露给第三方图床。站内加载图片带 `referrerpolicy="no-referrer"`，
  只放行 `http/https`，图片挂了会自动回退首字母。

### 一个已知限制

Hydra 的 discovery 文档里 `scopes_supported` 只声明 `openid` / `offline` /
`offline_access`，这是 Ory 硬编码的，v26 的配置 schema 不接受
`oidc.scopes_supported`（设了会直接启动失败）。但 **`profile` / `email` 实际可用**：
scope 只是被记录下来，claim 由 consent 阶段提供。若某个客户端死板地按
discovery 校验 scope，把它的 scope 列表改成只写 `openid` 也能拿到同样多的 claim。

## 登录页主题

管理后台「外观」(`https://<ID_DOMAIN>/admin/appearance`)可以切换整套门户页面壳，并给单个应用指定专属主题。

内置主题（往 `templates/themes/<name>/theme.html` 丢一个新目录就能加一套）：

| 主题 | 风格 |
|---|---|
| `default` Material You | 品牌色种子推导的 M3 色板：28px 圆角卡片、填充式输入框、胶囊按钮、按压涟漪（默认） |
| `aurora` 暗色极光 | 深空渐变光晕 + 玻璃拟态卡片，恒为暗色 |
| `split` 分屏企业风 | 左侧品牌叙事区 + 右侧表单，窄屏折叠为顶栏 |
| `mono` 极简纸感 | 无卡片、细分割线、下划线输入框，纸面排版 |
| `mc` 像素方块 | Minecraft / Ore UI 风：像素中文字体、石板面板、草方块地平线与闪烁标语 |

主题可以自带静态资源（字体、图片），放在 `templates/themes/<name>/assets/`，浏览器通过
`/themes-assets/<name>/<file>` 访问并强缓存。`mc` 主题的像素字体为
[Fusion Pixel](https://github.com/TakWolf/fusion-pixel-font)（SIL OFL 1.1，可自由商用），随二进制 embed。

**作用范围**：登录、注册、找回、验证、设置、授权同意、登出、账户中心、错误页。管理后台不参与主题。

**选择优先级**：

1. URL 带 `?theme=<name>` —— 预览用，不落任何状态（后台画廊的「预览」按钮就是这个）
2. **应用绑定** —— 该 OIDC 应用发起的登录/授权页用绑定的主题；命中时会种一个 30 分钟的
   `ianua_theme` cookie，让登录后点「创建账号」「忘记密码」等后续页面保持同一套皮肤
3. `ianua_theme` cookie
4. 全局默认主题（后台「设为默认」切换）

**存储**：选择存成 JSON（`UI_CONFIG_PATH`，容器内 `/data/ui.json`，挂 named volume），
切换即时生效、重启保留；文件不可写时退化为仅内存生效（重启丢失），门户不受影响。
`client_secret`、用户数据等仍在 Kratos/Hydra 里，这里只存"哪个应用用哪套皮肤"。

## 开发

```sh
./scripts/dev.sh    # 开发模式:本地 ianua + 容器化 Kratos/Hydra,一键起
./build.sh          # 交叉编译 + 打镜像
```

开发模式(`scripts/dev.sh`)是为改模板/主题准备的:

- ianua 跑在本机 `:18099`,`IANUA_DEV=1` → **改 `templates/` 刷新即见**(逐请求重解析),改 `.go` 自动重建重启
- Kratos/Hydra 起在独立 compose 项目(`ianua-dev`),端口发布到本机回环,数据在 `./data-dev`,与正式栈完全隔离
- 表单直接 POST 到 `localhost:4433`,cookie 按 host 存在 localhost 上(端口不隔离 cookie),所以不需要 nginx
- 首次使用:打开 <http://localhost:13012> 收验证邮件,注册第一个账号即可进后台（它是站点所有者）
- 全停后端:`DATA_DIR=./data-dev docker compose -p ianua-dev -f compose.yaml -f compose.dev.yaml down`

正式运行时模板 `embed` 进二进制,改 HTML 仍要重新编译;compose.dev.yaml 只在开发时叠加,别用到正式栈。

| 文件 | 职责 |
|---|---|
| `main.go` | 配置、路由、模板函数、`UI_BASE_PATH` 归一化 |
| `kratos.go` | Kratos API 客户端、flow 拉取、claims 摊平、Set-Cookie 透传 |
| `hydra.go` | login / consent / logout 三个 challenge 的桥接 |
| `render.go` | `ui.nodes` → HTML（分组标题、中文字段名、passkey 脚本） |
| `themes.go` | 登录页主题：模板集加载、解析链（预览参数 → 应用绑定 → cookie → 默认） |
| `uiconfig.go` | 主题选择的 JSON 持久化（全局默认 + 每应用覆盖） |
| `admin.go` | 后台全部 handler |
| `templates/themes/<name>/theme.html` | 每套主题一个文件，只定义 `head`/`foot` 两个壳模板 |

## 实测占用

单实例、空闲 30 秒采样（macOS + OrbStack，arm64）：

| 容器 | 内存 | 镜像 |
|---|---|---|
| kratos | 44–57 MiB | 104 MB |
| hydra | 24 MiB | 71 MB |
| ianua | **2.6–4.9 MiB** | **12.9 MB** |
| nginx | 1.6–9 MiB | 78 MB |
| mailpit | 8–16 MiB | — |
| 合计 | **≈ 100 MiB** | ≈ 266 MB |

Kratos 才是大头，且占用跟请求量强相关：冷启动 30–44 MiB，跑完一轮完整 OIDC 流程
稳态约 160 MiB，反复压测可到 400 MiB（Go 堆未及时归还 + cgroup 计入页缓存，重启即
回落，不是泄漏）。想压住可以给 kratos 加 `GOMEMLIMIT=256MiB`。

## 踩坑记录

这些是实际调出来的，不是抄文档。改这个项目之前值得先读。

**★ CSRF cookie 必须透传给浏览器**
Kratos 用 double-submit 校验：`GET /self-service/*/browser` 会下发
`csrf_token_<hash>`（HttpOnly + Secure）。UI 在服务端代取 flow 时若不把这条
`Set-Cookie` 转发给浏览器，用户提交表单必然 `security_csrf_violation(403)`。
`kratos.go` 的 `forwardCookies()` 专门干这个，**这是最容易漏的一步**。

**★ nginx 会缓存容器 IP**
`proxy_pass http://hydra:4444` 只在 nginx **启动时**解析一次 DNS。之后
`docker compose restart hydra` 换了 IP，反代立刻 502，且必须重启 nginx 才恢复。
解法：`resolver 127.0.0.11 valid=10s` + 变量式上游 `proxy_pass $hydra_up`。
但变量式 `proxy_pass` **不能用 URI 段做前缀剥离**，strip 要改用
`rewrite ^/kratos/(.*)$ /$1 break`。

**base_url 带路径 ≠ 监听路径带前缀**
配 `base_url: https://id.example.com/kratos/` 只影响 Kratos 生成给浏览器的 URL，
它自己仍监听根路径（`/self-service/...`、`/health/ready`）。所以反代必须剥前缀，
healthcheck 也必须用 `http://localhost:4433/health/ready`。

**flow 的 `type` 不是 flow 种类**
flow JSON 里 `type` 恒为 `browser` / `api` / `native`，不是 login / registration。
页面标题得由调用方传进来的 kind 决定。

**submit 按钮的文案在 `meta.label`**
`type=submit` 节点的 `attributes.value` 是提交值（`password`、`profile`），
显示文案在 `meta.label.text`。取错按钮会显示成 `password`。

**★ v26 的 passkey 不在 webauthn 里**
写 `webauthn.config.passwordless: true` 只会得到"用硬件密钥登录"（第二因素），
登录 flow 里根本不会出现 `passkey_challenge`。必须单独开
`selfservice.methods.passkey`。两者可以同时启用，职责不同。

**通行密钥的 onclick 里带完整 JSON**
`oryWebAuthnRegistration({"publicKey":{…}})`。校验内联脚本时不能只允许字母数字，
否则按钮会被判成"无触发"而失效。做法：只限定前缀 `window.ory` / `window.__ory`，
禁止尖括号反引号反斜杠，再按 HTML 属性转义。

**条件式 UI 会「自动登录」，调试时别误判**
`passkey_login` 带 `onload=oryPasskeyLoginAutocompleteInit`。只要这台设备绑过该账号，
打开 `/login` 几百毫秒内就会自动完成登录。清完 cookie 再访问发现"cookie 又回来了"，
其实是这次自动登录新建的会话。要测未登录态，得在服务端撤销会话。

**passkey 与域名绑定**
`rp.id` 必须是页面所在域，凭据跟它绑死。换域名 = 所有人重新绑定。

**Admin API 的列表端点返回裸数组**
`GET /admin/identities`、`/admin/courier/messages` 返回 `[...]`，不是
`{identities:[...]}`。按后者解码会静默得到空列表。

**courier 正文默认脱敏**
非 dev 模式下正文是 `<redacted-unless-dev-mode>`，所以后台按 `template_type`
显示用途，要看正文去 Mailpit。

**`{{with}}` 会改变 `.`**
在 `{{with .Session.Identity}}` 内部用 `{{.Prefix}}` 会渲染中断，必须写 `{{$.Prefix}}`。
报错只在日志里，页面表现为"只渲染了一半"。

**`secrets.cipher` 必须正好 32 字符**
cipher 是 16 字节（32 hex 字符），写成 64 位 hex 会启动失败。`secrets.cookie` 才是 32 字节。

## 安全

- `.env` 已在 `.gitignore`，密钥只在本地；仓库里只有 `.env.example`
- **部署后请立刻注册第一个账号**：空站点的第一个登录者即成为管理员。若服务在
  注册完成前就公网可达，理论上可能被别人抢注；抢先一步即可，之后注册的都是普通用户
- Admin API 端口（4434 / 4445）不映射宿主、nginx 无路由，只在容器网络内
- 容器以非 root（uid 10001）运行，`FROM scratch` 无 shell
- 反代请确保传 `X-Forwarded-Proto`，否则 Kratos 生成的 URL 会退化成 http

## License

[MIT](LICENSE)
