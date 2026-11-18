package main

import (
	"fmt"
	"html/template"
	"strconv"
	"strings"
)

// labelZh 覆盖常见字段的中文标签；Kratos 自带的 meta.label 作为兜底
var labelZh = map[string]string{
	"identifier":                    "邮箱",
	"password":                      "密码",
	"code":                          "验证码",
	"totp_code":                     "动态验证码",
	"lookup_secret":                 "备用恢复码",
	"remember_me":                   "在此浏览器保持登录",
	"traits.email":                  "邮箱",
	"traits.name.first":             "名",
	"traits.name.last":              "姓",
	"method":                        "验证方式",
	"webauthn_register_displayname": "安全密钥名称",
}

// submitZh 把 Kratos 的英文按钮文案换成中文
var submitZh = map[string]string{
	"Sign in":                            "登录",
	"Log in":                             "登录",
	"Sign up":                            "创建账号",
	"Register":                           "注册",
	"Save":                               "保存",
	"Submit":                             "继续",
	"Continue":                           "继续",
	"Send":                               "发送验证码",
	"Send code":                          "发送验证码",
	"Confirm":                            "确认",
	"Verify":                             "验证",
	"Reset":                              "重置密码",
	"Recover":                            "找回密码",
	"Remove":                             "移除",
	"Link":                               "绑定",
	"Unlink":                             "解绑",
	"Add":                                "添加",
	"Disable":                            "停用",
	"Enable":                             "启用",
	"Resend code":                        "重新发送",
	"Use another":                        "换一种方式",
	"Generate new backup recovery codes": "生成新的备用恢复码",
	"Reveal backup recovery codes":       "查看备用恢复码",
	"Disable TOTP":                       "停用动态验证码",
	"Remove TOTP":                        "移除动态验证码",
	"Configure TOTP":                     "配置动态验证码",
	"Unlink TOTP":                        "解绑动态验证码",
}

// groupZh 用于设置页的分组标题。故意不含 default —— 那里只有 csrf 隐藏域
var groupZh = map[string]string{
	"profile":       "个人资料",
	"password":      "密码",
	"totp":          "两步验证",
	"lookup_secret": "备用恢复码",
	"webauthn":      "安全密钥",
	"passkey":       "通行密钥",
	"oidc":          "第三方登录",
	"code":          "验证码",
	"link":          "邮件链接",
}

// groupNote 区分「安全密钥」与「通行密钥」——两者都基于 WebAuthn，但用途不同，
// 不解释一句很容易被当成同一件事。
var groupNote = map[string]string{
	"webauthn": "登录时作为密码之后的第二步验证，需要硬件密钥或设备生物识别。",
	"passkey":  "用指纹、面容或设备锁屏直接登录，不需要输入密码。建议在常用设备上各添加一个。",
}

// renderNodes 把 Kratos 的 ui.nodes 渲染成 HTML 控件。
// kind 用于决定是否插入分组标题（只有设置页需要，登录页会显得啰嗦）。
func renderNodes(nodes []Node, kind string) template.HTML {
	// 先算出哪些分组真的有可见控件，避免只含隐藏域的组留下空标题
	visible := map[string]bool{}
	for _, n := range nodes {
		if n.Type == "script" {
			continue
		}
		if n.Type == "input" && attrStr(n.Attributes, "type") == "hidden" {
			continue
		}
		visible[n.Group] = true
	}

	var b strings.Builder
	var anchors []Node
	lastGroup := ""
	hasPasskey := visible["passkey"]
	for _, n := range nodes {
		if kind == "settings" && n.Group != "" && n.Group != lastGroup {
			if title, ok := groupZh[n.Group]; ok && visible[n.Group] {
				fmt.Fprintf(&b, `<h2 class="grp">%s</h2>`, title)
				if note, ok := groupNote[n.Group]; ok {
					fmt.Fprintf(&b, `<p class="grp-note">%s</p>`, note)
				}
			}
			lastGroup = n.Group
		}
		// 登录页：通行密钥按钮和密码表单之间加一条分隔，避免两个按钮贴在一起看不出是两种方式
		if kind != "settings" && hasPasskey && n.Group == "password" && n.Group != lastGroup && visible["password"] {
			b.WriteString(`<div class="or"><span>或</span></div>`)
			lastGroup = n.Group
		}
		switch n.Type {
		case "input":
			renderInput(&b, n)
		case "submit":
			renderSubmit(&b, n)
		case "anchor":
			anchors = append(anchors, n)
		case "text":
			if txt := attrStr(n.Attributes, "text"); txt != "" {
				fmt.Fprintf(&b, `<p class="hint">%s</p>`, template.HTMLEscapeString(txt))
			}
		case "img":
			if src := attrStr(n.Attributes, "src"); src != "" {
				fmt.Fprintf(&b, `<div class="qr"><img src="%s" alt="二维码"></div>`, template.HTMLEscapeString(src))
			}
		case "script":
			renderScriptTag(&b, n)
		}
	}
	if len(anchors) > 0 {
		b.WriteString(`<nav class="links">`)
		for _, a := range anchors {
			href := attrStr(a.Attributes, "href")
			label := "继续"
			if t := attrStr(a.Attributes, "title"); t != "" {
				label = t
			} else if t := attrStr(a.Attributes, "name"); t != "" {
				label = t
			}
			fmt.Fprintf(&b, `<a href="%s">%s</a>`,
				template.HTMLEscapeString(href), template.HTMLEscapeString(label))
		}
		b.WriteString(`</nav>`)
	}
	return template.HTML(b.String())
}

func renderInput(b *strings.Builder, n Node) {
	typ := attrStr(n.Attributes, "type")
	name := attrStr(n.Attributes, "name")
	value := attrStr(n.Attributes, "value")
	id := "f_" + strings.NewReplacer(".", "_", "[", "_", "]", "").Replace(name)

	// 隐藏域（csrf_token、passkey_challenge 等）原样输出。
	// passkey_login / passkey_create_data 这类节点带 onload，语义是"页面就绪后执行"，
	// 用来启动条件式 UI（输入邮箱时浏览器直接弹通行密钥）。
	if typ == "hidden" {
		fmt.Fprintf(b, `<input type="hidden" name="%s" value="%s">`,
			template.HTMLEscapeString(name), template.HTMLEscapeString(value))
		if onload := triggerExpr(n, "onload"); onload != "" {
			// webauthn.js 是 async 加载的，可能还没就绪，因此先挂事件回调兜底
			fmt.Fprintf(b, `<script>(function(){var f=function(){%s};if(window.__oryWebAuthnInitialized){f()}else{window.addEventListener("oryWebAuthnInitialized",f,{once:true})}})()</script>`, onload)
		}
		return
	}

	if typ == "submit" {
		renderSubmit(b, n)
		return
	}

	// 通行密钥的触发按钮是 type=button + onclick，必须保留 onclick 才能启动 WebAuthn
	if typ == "button" {
		renderTriggerButton(b, n)
		return
	}

	label := labelOf(n, name)
	msg := nodeMessages(n)

	// 勾选项单独排版
	if typ == "checkbox" {
		checked := ""
		if value == "true" || attrBool(n.Attributes, "checked") {
			checked = " checked"
		}
		fmt.Fprintf(b, `<label class="check" for="%s"><input type="checkbox" id="%s" name="%s" value="true"%s%s><span>%s</span></label>`,
			id, id, template.HTMLEscapeString(name), checked, disabledAttr(n.Attributes), label)
		if msg != "" {
			fmt.Fprintf(b, `<p class="note err">%s</p>`, msg)
		}
		return
	}

	if typ == "" {
		typ = "text"
	}
	if typ == "text" && strings.Contains(strings.ToLower(name), "email") {
		typ = "email"
	}
	if typ == "text" && strings.Contains(strings.ToLower(name), "identifier") {
		typ = "email"
	}

	var extra strings.Builder
	for _, k := range []string{"placeholder", "autocomplete", "pattern", "maxlength", "minlength", "inputmode"} {
		if v := attrStr(n.Attributes, k); v != "" {
			fmt.Fprintf(&extra, ` %s="%s"`, k, template.HTMLEscapeString(v))
		}
	}
	if attrBool(n.Attributes, "required") {
		extra.WriteString(" required")
	}
	if attrBool(n.Attributes, "disabled") {
		extra.WriteString(" disabled")
	}
	if attrBool(n.Attributes, "autofocus") {
		extra.WriteString(" autofocus")
	}
	// 验证码类字段用一次性密码键盘
	if typ == "text" && (strings.Contains(name, "code") || strings.Contains(name, "totp")) {
		extra.WriteString(` inputmode="numeric" autocomplete="one-time-code"`)
	}

	fmt.Fprintf(b, `<div class="field"><label class="label" for="%s">%s</label>`, id, label)
	fmt.Fprintf(b, `<input class="input" id="%s" type="%s" name="%s" value="%s"%s>`,
		id, template.HTMLEscapeString(typ), template.HTMLEscapeString(name),
		template.HTMLEscapeString(value), extra.String())
	if msg != "" {
		fmt.Fprintf(b, `<p class="note err">%s</p>`, msg)
	}
	b.WriteString(`</div>`)
}

func renderSubmit(b *strings.Builder, n Node) {
	// 显示文案在 meta.label（如 "Sign in"），attributes.value 只是提交值（如 "password"）
	text := ""
	if n.Meta.Label != nil && n.Meta.Label.Text != "" {
		text = n.Meta.Label.Text
	}
	if text == "" {
		text = attrStr(n.Attributes, "value")
	}
	if zh, ok := submitZh[text]; ok {
		text = zh
	} else {
		// Kratos 的按钮文案多为 "Sign in with password" / "Sign up with <method>" 形式
		switch {
		// 更具体的前缀要先判断，否则会被下面的 "Sign in" 泛化成"登录"
		case strings.HasPrefix(text, "Sign in with passkey"):
			text = "用通行密钥登录"
		case strings.HasPrefix(text, "Sign in with hardware key"), strings.HasPrefix(text, "Sign in with security key"):
			text = "用安全密钥登录"
		case strings.HasPrefix(text, "Sign in"):
			text = "登录"
		case strings.HasPrefix(text, "Sign up"):
			text = "创建账号"
		case strings.HasPrefix(text, "Send"):
			text = "发送验证码"
		case strings.HasPrefix(text, "Remove passkey"):
			// 原始文案是 `Remove passkey "unnamed"`，带凭据名，精确匹配不到
			text = "移除通行密钥"
		case strings.HasPrefix(text, "Remove security key"):
			text = "移除安全密钥"
		case strings.HasPrefix(text, "Add passkey"):
			text = "添加通行密钥"
		case strings.HasPrefix(text, "Add security key"):
			text = "添加安全密钥"
		}
	}
	if text == "" {
		text = "继续"
	}
	name := attrStr(n.Attributes, "name")
	value := attrStr(n.Attributes, "value")
	fmt.Fprintf(b, `<button class="btn" type="submit"%s>%s</button>`,
		submitAttrs(name, value), template.HTMLEscapeString(text))
}

// keyIcon 用于通行密钥按钮，避免引入图标库
const keyIcon = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="3.5"/><path d="M10.2 12.8 20 3m-3.2 3.2 2.4 2.4M14.4 6l2 2"/></svg>`

// renderTriggerButton 渲染 type=button 的控件。
// Kratos 的通行密钥按钮把动作放在 onclick（window.oryPasskeyLogin 等），
// 所以这里必须保留 onclick，否则点击后什么都不会发生。
func renderTriggerButton(b *strings.Builder, n Node) {
	onclick := triggerExpr(n, "onclick")
	label := labelOf(n, attrStr(n.Attributes, "name"))
	attrs := ` type="button"`
	if onclick != "" {
		// onclick 里可能带完整 JSON 参数，必须按 HTML 属性转义后再拼
		attrs += fmt.Sprintf(` onclick="%s"`, template.HTMLEscapeString(onclick))
	}
	if attrBool(n.Attributes, "disabled") {
		attrs += " disabled"
	}
	fmt.Fprintf(b, `<button class="btn ghost keybtn"%s>%s<span>%s</span></button>`,
		attrs, keyIcon, label)
}

// renderScriptTag 输出 Kratos 提供的脚本节点（WebAuthn / passkey 的浏览器侧实现）。
func renderScriptTag(b *strings.Builder, n Node) {
	src := attrStr(n.Attributes, "src")
	if src == "" {
		return
	}
	var extra strings.Builder
	if attrBool(n.Attributes, "async") {
		extra.WriteString(" async")
	}
	if v := attrStr(n.Attributes, "crossorigin"); v != "" {
		fmt.Fprintf(&extra, ` crossorigin="%s"`, template.HTMLEscapeString(v))
	}
	if v := attrStr(n.Attributes, "integrity"); v != "" {
		fmt.Fprintf(&extra, ` integrity="%s"`, template.HTMLEscapeString(v))
	}
	if v := attrStr(n.Attributes, "referrerpolicy"); v != "" {
		fmt.Fprintf(&extra, ` referrerpolicy="%s"`, template.HTMLEscapeString(v))
	}
	fmt.Fprintf(b, `<script src="%s"%s></script>`, template.HTMLEscapeString(src), extra.String())
}

// triggerExpr 取出节点上的触发表达式：优先内联的 onclick/onload，
// 其次用 onclickTrigger/onloadTrigger 里的函数名拼出调用。
func triggerExpr(n Node, kind string) string {
	if v := attrStr(n.Attributes, kind); v != "" && isOryTrigger(v) {
		return v
	}
	if t := attrStr(n.Attributes, kind+"Trigger"); t != "" {
		if call := "window." + t + "()"; isOryTrigger(call) {
			return call
		}
	}
	return ""
}

// isOryTrigger 校验 Kratos 下发的内联触发表达式。
// 只接受 window.oryXxx(...) / window.__oryXxx(...) 形态，其余一律丢弃，
// 避免把 flow 数据当脚本内容注入页面。参数里允许出现 JSON（安全密钥注册会带
// 完整的 publicKey 配置），但禁止尖括号、反引号、反斜杠和控制字符。
func isOryTrigger(s string) bool {
	if !strings.HasPrefix(s, "window.ory") && !strings.HasPrefix(s, "window.__ory") {
		return false
	}
	if !strings.HasSuffix(s, ")") {
		return false
	}
	for _, r := range s {
		switch {
		case r < 0x20:
			return false
		case r == '<' || r == '>' || r == '`' || r == '\\':
			return false
		}
	}
	return true
}

func submitAttrs(name, value string) string {
	var s strings.Builder
	if name != "" {
		fmt.Fprintf(&s, ` name="%s"`, template.HTMLEscapeString(name))
	}
	if value != "" {
		fmt.Fprintf(&s, ` value="%s"`, template.HTMLEscapeString(value))
	}
	return s.String()
}

func labelOf(n Node, name string) string {
	if zh, ok := labelZh[name]; ok {
		return zh
	}
	if n.Meta.Label != nil && n.Meta.Label.Text != "" {
		return template.HTMLEscapeString(translateLabel(n.Meta.Label.Text))
	}
	return template.HTMLEscapeString(name)
}

// translateLabel 把 Kratos 常见英文 label 翻成中文
func translateLabel(s string) string {
	m := map[string]string{
		"E-Mail":              "邮箱",
		"Email":               "邮箱",
		"Password":            "密码",
		"Repeat Password":     "确认密码",
		"Confirm Password":    "确认密码",
		"First Name":          "名",
		"Last Name":           "姓",
		"Code":                "验证码",
		"Verification Code":   "验证码",
		"Recovery Code":       "恢复码",
		"Authentication code": "动态验证码",
		"Remember me":         "在此浏览器保持登录",

		// 通行密钥 / 安全密钥
		"Sign in with passkey":      "用通行密钥登录",
		"Sign up with passkey":      "用通行密钥注册",
		"Add passkey":               "添加通行密钥",
		"Register passkey":          "注册通行密钥",
		"Remove passkey":            "移除通行密钥",
		"Sign in with hardware key": "用安全密钥登录",
		"Sign in with security key": "用安全密钥登录",
		"Sign up with hardware key": "用安全密钥注册",
		"Add security key":          "添加安全密钥",
		"Register security key":     "注册安全密钥",
		"Remove security key":       "移除安全密钥",
		"Authenticator":             "认证器",
		"Passkey":                   "通行密钥",
		"Use another authenticator": "换一个认证器",
		"Continue with passkey":     "用通行密钥继续",
		"Verify with passkey":       "用通行密钥验证",
		"Name of the security key":  "安全密钥名称",
	}
	if zh, ok := m[s]; ok {
		return zh
	}
	return s
}

func nodeMessages(n Node) string {
	var parts []string
	for _, m := range n.Messages {
		if m.Text != "" {
			parts = append(parts, template.HTMLEscapeString(m.Text))
		}
	}
	return strings.Join(parts, "；")
}

func disabledAttr(a map[string]any) string {
	if attrBool(a, "disabled") {
		return " disabled"
	}
	return ""
}

func attrStr(a map[string]any, k string) string {
	v, ok := a[k]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case map[string]any:
		if s, ok := t["text"].(string); ok {
			return s
		}
	}
	return ""
}

func attrBool(a map[string]any, k string) bool {
	v, ok := a[k]
	if !ok {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t == "true" || t == "1"
	case float64:
		return t != 0
	}
	return false
}
