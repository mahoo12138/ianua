# 管理后台设计体系

后台的样式只有两个来源：`static/admin/tokens.css`（令牌）与 `static/admin/admin.css`
（布局与组件）。页面模板里不写颜色、字号、间距的数值，只引用变量或组件类。

组件库是 [MDUI 2](https://www.mdui.org/zh-cn/docs/2/getting-started/installation#es-module)
的 ES module 构建，本地托管在 `static/admin/mdui/`，由二进制 embed 后经
`/admin-assets/` 提供，**不走 CDN**：管理面不该因为外部服务不可达而失效。

---

## 1. 原则

1. **一个品牌色**。蓝只用于主操作、选中态与链接，其余全部是中性灰。语义色
   （成功/危险/警告）只在表达状态时出现，不做装饰。
2. **靠描边分区，不靠阴影**。面板默认 `1px` 边框、无阴影；阴影只给真正浮起来的
   东西（对话框、下拉菜单）。这样一屏里十几张卡片也不会显脏。
3. **圆角严格对应 Material 3 形状刻度**：extra-small 4 / small 8 / medium 12 /
   large 16 / extra-large 28 / full。按钮与导航选中态用 full 胶囊，面板用 medium，
   对话框用 extra-large，不自己发明中间值。
4. **所有可交互元素共享一个焦点环**，键盘 Tab 过去必须看得见。
5. **文字对比度按 WCAG AA**：正文 ≥ 7:1（接近 AAA），次要文字 ≥ 4.5:1，
   输入框描边 ≥ 3:1。

---

## 2. 令牌

### 色彩

| 令牌 | 亮色 | 暗色 | 用途 |
|---|---|---|---|
| `--color-page` | `#f6f8fb` | `#0a0e14` | 页面底色 |
| `--color-surface` | `#ffffff` | `#141a23` | 面板、输入框 |
| `--color-surface-2` | `#f2f5fa` | `#101620` | 表头、代码块、hover |
| `--color-surface-3` | `#e9eef6` | `#1a2230` | 选中行、标签底 |
| `--color-border` | `#e2e7f0` | `#242e3c` | 面板分割线 |
| `--color-border-strong` | `#cdd5e2` | `#334052` | 原生控件描边 |
| `--color-fg` | `#131a22` | `#eef3fa` | 正文 |
| `--color-fg-2` | `#45525f` | `#b4bfcf` | 次要正文 |
| `--color-muted` | `#67707e` | `#8d99a9` | 说明、时间戳 |
| `--color-brand` | `#3869ad` | `#84aee8` | 主操作、链接、选中 |
| `--color-brand-soft` | `#e8f0fb` | `#16233a` | 选中底、focus 环内层 |
| `--color-success` / `-bg` | `#17694a` / `#e8f7ef` | `#5fd6a4` / `#10231b` | 启用、已发送 |
| `--color-danger` / `-bg` | `#b3261e` / `#fdeceb` | `#ff9a90` / `#2a1614` | 停用、删除 |
| `--color-warning` / `-bg` | `#8a5a00` / `#fff4e0` | `#f0c674` / `#241a06` | 待处理 |

### 字体

- 正文 `--font-sans`：**中文字体前置**的系统无衬线栈（`PingFang SC` →
  `Microsoft YaHei` → `Noto Sans SC` → …）。若让纯西文字体打头，部分
  Windows/Chromium 组合下中文会跳过整条回退链落到宋体。
- 等宽 `--font-mono`：只用于真正的代码型内容（ID、密钥、端点地址、原始 JSON）。
  表格时间戳、邮箱等 UI 文本一律用 `--font-sans` + `tabular-nums`，避免等宽字体
  被误读成衬线。
- MD3 刻度：页面标题 headline-small 24/32/400，面板标题 title-medium 16/24/500，
  按钮与导航 label-large 14/20/500，表格正文 body-medium 14/20/400。
- 字重只有四档：400 / 500 / 600 / 700。**不要用 650、680 这类值**（旧样式里的
  毛病，已经统一掉）。

### 间距

4px 基准，只取倍数：`--space-1` 4、`-2` 8、`-3` 12、`-4` 16、`-5` 20、`-6` 24、
`-8` 32、`-10` 40。

### 圆角与阴影

| 令牌 | 值 | 用于 |
|---|---|---|
| `--radius-sm` | 8px | 标签、代码块（M3 small） |
| `--radius-md` | 12px | 面板、卡片（M3 medium） |
| `--radius-lg` | 16px | 侧边抽屉、强调容器（M3 large） |
| `--radius-xl` | 28px | 对话框（M3 extra-large） |
| `--radius-full` | 999px | 按钮、导航选中指示器（M3 full） |
| `--shadow-1` | 0 1px 2px | 极轻的浮起 |
| `--shadow-2` | 0 4px 16px -4px | 下拉、悬浮卡 |
| `--shadow-3` | 0 20px 44px -20px | 对话框 |

### 层级

`--z-sticky` 10、`--z-nav` 20、`--z-dropdown` 100、`--z-dialog` 1000、
`--z-toast` 1100。业务代码不要自己写 `z-index` 数字。

### 状态

| 状态 | 表现 |
|---|---|
| hover | 背景切 `--color-surface-2`（表格行、导航项） |
| focus | `:focus-visible` → 2px 品牌色描边 + 2px offset；输入框另加 `--focus-ring` |
| active / selected | 品牌浅底 + 品牌色文字（导航 `active`、主题卡 `.on`） |
| disabled | `--state-disabled-opacity`（.5）+ `cursor: not-allowed` |
| danger | 红色文字 + 红色描边按钮，**不整块染红**面板 |

---

## 3. 布局

```
┌──────────────┬────────────────────────────────────────┐
│ 品牌          │ 页面标题                                │
│              │ 副标题（可选）                           │
│ 概览          │                                        │
│ 用户          │ ┌─ 面板 ─────────────────────────────┐ │
│ 应用          │ │ 标题            [操作]              │ │
│ 外观          │ ├────────────────────────────────────┤ │
│ 邮件          │ │ 内容                               │ │
│              │ └────────────────────────────────────┘ │
│ 账号 / 返回    │                                        │
└──────────────┴────────────────────────────────────────┘
  232px 固定        最大 1200px，内边距 32px
```

- 侧栏 `232px` 固定，`position: sticky`，`height: 100vh`。
- 内容区 `--content-max` 1200，`--content-pad` 32（窄屏 16）。
- 两列用 `.grid2`，`gap` 16，≤960px 折成单列。
- ≤760px 侧栏变顶部横向导航。

---

## 4. 交互模型

后台的操作分成"看"和"改"两类：**页面负责看，弹层负责改**。表单不再铺在页面上。

| 场景 | 组件 | 理由 |
|---|---|---|
| 新建用户、改资料、改密码 | `mdui-dialog`（居中） | 字段少，一屏能看完 |
| 接入新应用、编辑应用设置 | `mdui-dialog.drawer`（右侧） | 字段多，居中会挤；抽屉保留左侧列表上下文 |
| 删除、停用、注销会话 | `data-confirm` 二次确认 | 破坏性操作必须挡一下 |
| 详情、列表 | 页面 | 信息密度高，弹层反而累 |
| 搜索 | 面板头部 inline | 高频操作，不该多一次点击 |

约定：

- 打开/关闭只用 `data-open="id"` / `data-close="id"`，不写内联 `onclick`。
- 弹层里的提交按钮放 `.form-actions`（居中对话框）或 `.drawer-actions`（抽屉底部，
  始终贴底），不要塞进 MDUI 的 `slot="action"`——那会让按钮跟着内容高度跑。
- 一屏最多一个 `variant="filled"` 主操作。
- 表单提交失败时回列表并保持弹层打开（`?new=1&err=...`），不要让用户重新点开。

## 5. 动效

- **页面切换**：`@view-transition { navigation: auto; }`，侧栏与页头做同名 morph
  （`view-transition-name`），根节点 120ms 淡出 / 200ms 淡入上移。
  不支持的浏览器直接瞬切，不影响任何功能。
- **弹层**：用 MDUI 自带的进出场，抽屉额外加 220ms 的右侧滑入。
- **不做**逐元素的入场动画、hover 位移、滚动视差——后台是高频操作界面，
  动效只用来解释"什么变了"。
- 全部动效在 `prefers-reduced-motion: reduce` 下关闭。

## 6. 文案

- 界面不解释显而易见的事。"邮箱"下面不需要写"请输入邮箱"。
- 一个控件最多一句辅助说明；能用 placeholder 表达就不加 helper。
- 术语全站统一：应用 / 用户 / 会话 / 所有权，不混用"客户端""身份"。
- 删除、重置这类操作只说明**后果**（"旧密钥立即失效"），不写"确定要…吗"。

## 7. 页面骨架

每页都是同一个骨架，新增页面照着抄：

```html
{{define "admin_xxx.html"}}{{template "admin_head" .}}
  <section class="panel">
    <div class="panel-h"><h2>标题</h2><按钮/></div>
    <div class="panel-b">内容</div>
  </section>
{{template "admin_foot" .}}{{end}}
```

- `admin_head` 已包含 `<head>`、侧栏、页面标题与提示条（`.Msg` / `.ErrMsg`）。
- 页面只需要写 `panel`。
- 表格外面套 `.scroll`，表格用 `.tbl`；容器 `.panel-b` 想贴边就写 `style="padding:0"`。

---

## 8. 组件

| 组件 | 实现 | 说明 |
|---|---|---|
| 面板 | `.panel` + `.panel-h` + `.panel-b` | 后台的基本容器，默认无阴影 |
| 数据表 | `.tbl` + `.scroll` | 表头浅底、行高 48、hover 变色 |
| 状态标签 | `.tag` / `.tag.off` / `.tag.plain` / `.tag.warn` | 成功/危险/中性/警告 |
| 提示条 | `.flash` / `.flash.err` / `.flash.ok` | 页面顶部的一条结果反馈 |
| 键值对 | `.kv`（`dl` + `dt`/`dd`） | 详情页的信息陈列 |
| 空状态 | `.empty` | 一句话说明 + 下一步 |
| 统计卡 | `.cards` + `.stat`（`.k`/`.v`/`.n`） | 概览页 |
| 主题卡 | `.themes` + `.theme` | 外观页画廊 |
| 复制对照表 | `.copy-tbl` | 接入应用页 |
| 头像 | `{{template "avatar" .Traits}}` | 跨门户/后台复用：合法 `picture` 显示图片，否则首字母；加载失败自动回退 |
| 步骤说明 | `.steps` | 有序步骤，只在真是流程时用 |

### 按钮（MDUI）

```html
<mdui-button variant="filled" type="submit">保存</mdui-button>   <!-- 主操作，一屏一个 -->
<mdui-button variant="outlined" type="submit">次要操作</mdui-button>
<mdui-button variant="text" href="/admin/clients">返回</mdui-button>
```

- 主操作每屏最多一个「实心」，其余用描边或文字，避免一屏五个蓝按钮。
- 删除类：`variant="outlined"` + `style="color:var(--color-danger);border-color:var(--color-danger)"`。
- 危险操作**不用** `onclick="confirm(...)"`，统一写 `data-confirm` 属性（见下）。

### 表单（MDUI）

```html
<mdui-text-field variant="outlined" name="email" type="email" required
  label="邮箱" helper="作为登录标识"></mdui-text-field>

<mdui-select variant="outlined" name="theme" value="{{.ClientTheme}}">
  <mdui-menu-item value="">跟随全局默认</mdui-menu-item>
</mdui-select>

<mdui-checkbox name="refresh_token" value="1" checked>refresh_token</mdui-checkbox>
```

- 一律 `variant="outlined"`，与面板描边的视觉语言一致。
- 帮助文字用 `helper` 属性，不要自己在下面写 `<p class="hint">`（会重复间距）。
- **不要给 `<mdui-text-field>` 写 `display: block`**：会破坏组件内部的 flex 计算，
  标签、值、帮助文字会挤在一起。宽度用 `width: 100%` 或具体像素。
- MDUI 的表单值通过 `formdata` 事件注入，`name` 直接生效，不需要隐藏 input。
  再补隐藏域会造成同名字段重复。

### 弹窗与提示

```html
<!-- 危险操作：二次确认 -->
<mdui-button type="submit" data-confirm="旧密钥立即失效。"
  data-confirm-title="重置密钥？" data-confirm-ok="重置">重置密钥</mdui-button>

<!-- 复制：JS 统一处理 data-copy，成功后 snackbar 提示 -->
<mdui-button variant="text" type="button" data-copy="{{.Issuer}}">复制</mdui-button>
```

`static/admin/admin.js` 负责：
- `setTheme('auto')`：跟随系统明暗
- `[data-copy]` → 剪贴板 + snackbar
- `[data-confirm]` → MDUI 对话框，确认后提交所在表单（带按钮的 `name`/`value`）

---

## 9. MDUI 的接入方式

```html
<link rel="stylesheet" href="/admin-assets/mdui/mdui.css">
<link rel="stylesheet" href="/admin-assets/tokens.css">
<link rel="stylesheet" href="/admin-assets/admin.css">
<script type="module" src="/admin-assets/admin.js"></script>
```

`admin.js` 内 `import { setTheme, snackbar, confirm } from './mdui/mdui.esm.js'`，
这是 MDUI 的 ESM 构建（单文件、自含依赖）。要加组件（例如 dialog 直接写标签），
不需要额外 import —— ESM 构建已注册全部组件。

### 令牌映射

MDUI 组件读的是自己的一套 CSS 变量（`--mdui-color-*`、`--mdui-shape-corner-*`、
`--mdui-typescale-*`），`tokens.css` 末尾把它们映射到本项目令牌，所以改品牌色
只需改一处。注意：

- 颜色变量是 **`r,g,b` 三元组**，不是 hex（组件内部用 `rgb()` 消费）。
- **不要调用 `setColorScheme()`**：它会从一张图/一个色值动态派生整套 Material
  色板并写成内联样式，会把中性灰底染成蓝调，而且内联优先级高过这里。
- MDUI 2 没有组件级尺寸变量（`--mdui-comp-*` 基本不存在），组件高度是固定的。
  想改尺寸只能通过 `::part()`，例如 `mdui-button::part(button)`。

### 已知约束

| 约束 | 处理 |
|---|---|
| 组件未加载时是空壳 | 静态资源同源 embed，不依赖网络；失败时 `admin.js` 会弹 snackbar |
| 按钮默认胶囊形 | `mdui-button` 与 `::part(button)` 都设 `--radius-full`；导航项同理，圆角要落在 host 上，否则选中底色仍是直角 |
| 图标默认用 Material Icons 字体 | 后台**不加载图标字体**，用内联 `<svg slot="icon">`，避免多一个字体请求 |
| `mdui-list-item` 的 `href` | 支持，会渲染成 `<a>`；`active` 控制选中态 |
