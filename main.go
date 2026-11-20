// ianua —— Ory Kratos + Hydra 的自建统一身份门户
//
// 单二进制、零第三方依赖、模板与样式全部 embed。
// 职责边界：
//   - 只负责渲染页面 + 在 Kratos(身份) 与 Hydra(OAuth2) 之间做流程桥接
//   - 不存任何用户数据，不签发 token，session 仍由 Kratos cookie 掌管
//
// 部署形态（id.mahoo12138.cn 承载本 UI 与 Kratos，auth.mahoo12138.cn 只留 Hydra）：
//
//	id.mahoo12138.cn/           → 本服务（根路径，无前缀）
//	id.mahoo12138.cn/kratos/    → Kratos（nginx 剥前缀）
//	auth.mahoo12138.cn/         → Hydra（OIDC issuer 在根，不能加前缀）
//
// 路径约定（nginx 直接透传根路径，所以这里监听根路径）：
//
//	/login   /registration   /recovery   /verification   /settings
//	/consent /logout         /error      /welcome        /healthz
//	/admin   /admin/identities  /admin/clients  /admin/mail
package main

import (
	"embed"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed all:templates
var embedTemplates embed.FS

var (
	kratosURL = env("KRATOS_PUBLIC_URL", "http://kratos:4433")
	hydraURL  = env("HYDRA_ADMIN_URL", "http://hydra:4445")
	siteBase  = strings.TrimRight(env("PUBLIC_BASE_URL", "https://id.mahoo12138.cn"), "/")
	// Hydra 的 issuer，也就是 OIDC 的"本体"地址：/oauth2/auth、/userinfo、
	// /.well-known/openid-configuration 全挂在它下面。
	//
	// 同域部署时它就等于 siteBase；本项目默认拆成两个域（UI 占 id.、协议占
	// auth.，因为 issuer 必须独占根路径），这时必须显式设置——否则后台会把
	// UI 地址当成 issuer 展示给用户，用户照着填进应用，点登录就会打到
	// id.x/oauth2/auth 上直接 404（踩过）。
	hydraIssuer = strings.TrimRight(env("HYDRA_ISSUER", siteBase), "/")
	// 浏览器侧看到的 UI 前缀。当前 UI 独占 id 子域根路径，故为空串；
	// 若要搬回子路径（如单域名下的 /ui），设 UI_BASE_PATH=/ui 即可，代码无需改动。
	basePath = normalizeBase(os.Getenv("UI_BASE_PATH"))
	listen   = env("LISTEN_ADDR", ":3000")

	// tplFS 正式运行 = embed(改模板需重编译);IANUA_DEV=1 时 = 磁盘(配合
	// render() 的逐请求重解析,改 theme.html 刷新即见,见 scripts/dev.sh)。
	tplFS   fs.FS
	devMode bool

	templateFuncs template.FuncMap
	reloadMu      sync.Mutex

	client = &http.Client{
		Timeout: 15 * time.Second,
		// 不自动跟随跳转：Kratos 的 browser 端点用 303 把 flow id 交给我们
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

// uiURL 拼出浏览器可访问的 UI 地址（用于 Kratos return_to）
func uiURL(pathAndQuery string) string { return siteBase + basePath + pathAndQuery }

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// normalizeBase 把 UI_BASE_PATH 规范成「无尾斜杠的前缀」。
// 空串、"/" 都表示 UI 挂在站点根；"ui" 和 "/ui/" 都规范成 "/ui"。
// 单独实现而不复用 env()，是因为 env() 会把空串当「未设置」而回退默认值，
// 导致无法用环境变量把前缀显式置空。
func normalizeBase(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == "/" {
		return ""
	}
	return "/" + strings.Trim(v, "/")
}

// PageData 是所有模板共用的渲染数据
type PageData struct {
	Title      string
	Subtitle   string
	Kind       string   // login / registration / settings / consent / logout / error
	Flow       *Flow    // Kratos flow（表单页）
	Session    *Session // 当前 Kratos session（可能为 nil）
	Identity   map[string]any
	Members    []string
	Nodes      template.HTML // 已渲染好的表单控件
	Messages   []Msg
	Error      string
	Challenge  string
	Scopes     []ScopeItem
	ClientName string
	ClientID   string
	Subject    string
	RedirectTo string
	Prefix     string // 浏览器侧的 UI 前缀，模板里拼链接用
	At         string
	Theme      string // 本页使用的主题（render 按它选模板集），空 = default

	// ---- 管理后台字段 ----
	Nav          string
	CSRF         string
	AdminEmail   string
	Issuer       string
	SiteBase     string // UI 所在域，用于提示 issuer 与 UI 不同域的情况
	Query        string
	Msg          string
	ErrMsg       string
	Secret       string
	Ident        *adminIdentity
	Identities   []adminIdentity
	Sessions     []adminSession
	Clients      []oidcClient
	Client       *oidcClient
	Msgs         []courierMsg
	Counts       map[string]int
	Form         url.Values
	IsAdmin      bool
	Themes       []themeInfo       // 外观页画廊 / client 表单下拉的候选项
	DefaultTheme string            // 当前全局默认主题名
	ClientThemes map[string]string // 外观页：应用 → 已绑定主题
	ClientTheme  string            // client 表单：当前编辑应用的绑定值（空 = 跟随默认）

	// ---- 站点所有者（管理员来源，见 owner.go） ----
	OwnerID           string
	OwnerEmail        string
	OwnerClaimMode    string // adopt / bootstrap / manual
	OwnerClaimedAt    string
	OpenPanel         string // 进入页面时自动打开的对话框/抽屉 id（来自 ?new=1）
	IsOwner           bool   // 当前登录者是不是站点所有者
	SiteUninitialized bool   // 站点还没认领，第一个登录者将成为管理员
	IdentIsOwner      bool   // 用户详情页：这个账号是不是站点所有者
	IdentIsAdmin      bool   // 用户详情页：这个账号有没有后台权限（所有者或白名单）
}

// ScopeItem 是 consent 页展示的一行授权范围
type ScopeItem struct {
	Name  string
	Label string
	Desc  string
}

func main() {
	health := flag.Bool("health", false, "probe local /healthz and exit")
	flag.Parse()

	devMode = os.Getenv("IANUA_DEV") != ""
	if devMode {
		tplFS = os.DirFS(".")
		staticFS = os.DirFS(".")
		log.Printf("开发模式:模板与静态资源从磁盘实时加载,改 templates/ 或 static/ 刷新即见(无需重启)")
	} else {
		tplFS = embedTemplates
	}

	templateFuncs = template.FuncMap{
		"initial": func(v any) string {
			s, _ := v.(string)
			if s == "" {
				return "?"
			}
			return strings.ToUpper(string([]rune(s)[0]))
		},
		"displayName": nameOf,
		"trait":       traitField,
		"namepart":    traitNamePart,
		"short":       shortID,
		"fmtTime":     fmtTime,
		"join":        joinStr,
		"json":        jsonPreview,
		"has":         hasStr,
		"shortURL":    shortURL,
		"mailLabel":   mailLabel,
		"mailSubject": mailSubject,
		"addrStatus":  addrStatus,
		"mailStatus":  mailStatus,
		"themeLabel":  themeLabel,
		// randomOf 供主题做彩蛋文案(如 mc 主题每次渲染随机换一条闪语)
		"randomOf": func(items ...string) string { return items[rand.Intn(len(items))] },
		// assetURL 拼主题资源地址并自动带内容哈希(?v=),文件一变浏览器立刻重新拉取
		"assetURL": assetURL,
	}
	if err := loadThemeSets(templateFuncs); err != nil {
		log.Fatalf("加载主题模板: %v", err)
	}
	loadUIConfig()
	loadSiteState()
	// 所有者账号被直接删掉时（绕过后台），清空记录让站点能重新认领
	clearOwnerIfGone()
	// 认领既有账号（老部署升级上来时 site.json 还不存在）。
	// 放后台跑：Kratos 没起来或慢，不该拖住门户启动。
	go adoptExistingOwner()

	if *health {
		os.Exit(probe())
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleIndex)
	mux.HandleFunc("/login", handleLogin)
	mux.HandleFunc("/registration", func(w http.ResponseWriter, r *http.Request) { handleFlowPage(w, r, "registration") })
	mux.HandleFunc("/recovery", func(w http.ResponseWriter, r *http.Request) { handleFlowPage(w, r, "recovery") })
	mux.HandleFunc("/verification", func(w http.ResponseWriter, r *http.Request) { handleFlowPage(w, r, "verification") })
	mux.HandleFunc("/settings", func(w http.ResponseWriter, r *http.Request) { handleFlowPage(w, r, "settings") })
	mux.HandleFunc("/consent", handleConsent)
	mux.HandleFunc("/logout", handleLogout)
	mux.HandleFunc("/logout/done", handleLogoutDone)
	mux.HandleFunc("/error", handleErrorPage)

	// ---- 管理后台（/admin） ----
	mux.HandleFunc("GET /admin", requireAdmin(adminDashboard))
	mux.HandleFunc("GET /admin/identities", requireAdmin(adminIdentities))
	mux.HandleFunc("GET /admin/identities/new", requireAdmin(adminIdentityNew))
	mux.HandleFunc("POST /admin/identities", adminAction(adminIdentityCreate))
	mux.HandleFunc("GET /admin/identities/{id}", requireAdmin(adminIdentityDetail))
	mux.HandleFunc("POST /admin/identities/{id}/traits", adminAction(adminIdentityTraits))
	mux.HandleFunc("POST /admin/identities/{id}/password", adminAction(adminIdentityPassword))
	mux.HandleFunc("POST /admin/identities/{id}/state", adminAction(adminIdentityState))
	mux.HandleFunc("POST /admin/identities/{id}/delete", adminAction(adminIdentityDelete))
	mux.HandleFunc("POST /admin/identities/{id}/sessions/revoke-all", adminAction(adminSessionsRevokeAll))
	mux.HandleFunc("POST /admin/sessions/{id}/revoke", adminAction(adminSessionRevoke))
	mux.HandleFunc("GET /admin/appearance", requireAdmin(adminAppearance))
	mux.HandleFunc("POST /admin/appearance", adminAction(adminAppearanceSetDefault))
	// 站点所有者转移（管理员来源见 owner.go）
	mux.HandleFunc("POST /admin/owner", adminAction(adminSetOwner))
	mux.HandleFunc("GET /admin/clients", requireAdmin(adminClients))
	mux.HandleFunc("GET /admin/clients/new", requireAdmin(adminClientNew))
	mux.HandleFunc("POST /admin/clients", adminAction(adminClientCreate))
	mux.HandleFunc("GET /admin/clients/{id}", requireAdmin(adminClientEdit))
	mux.HandleFunc("POST /admin/clients/{id}", adminAction(adminClientUpdate))
	mux.HandleFunc("POST /admin/clients/{id}/theme", adminAction(adminClientTheme))
	mux.HandleFunc("POST /admin/clients/{id}/delete", adminAction(adminClientDelete))
	mux.HandleFunc("GET /admin/mail", requireAdmin(adminMail))
	mux.HandleFunc("GET /themes-assets/{theme}/{file}", handleThemeAsset)
	// 管理后台的静态资源：MDUI + 设计令牌 + 后台样式与交互（自包含，不走 CDN）
	mux.HandleFunc("GET /admin-assets/", handleAdminAssets)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintln(w, "ok")
	})

	srv := &http.Server{
		Addr:              listen,
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("ianua listening on %s (kratos=%s hydra=%s site=%s%s issuer=%s)", listen, kratosURL, hydraURL, siteBase, basePath, hydraIssuer)
	log.Fatal(srv.ListenAndServe())
}

func probe() int {
	c := &http.Client{Timeout: 3 * time.Second}
	r, err := c.Get("http://127.0.0.1" + listen + "/healthz")
	if err != nil {
		return 1
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return 1
	}
	return 0
}

// securityHeaders 给所有响应加上登录页该有的防护
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store, must-revalidate")
		next.ServeHTTP(w, r)
	})
}

func render(w http.ResponseWriter, name string, data *PageData) {
	if data.At == "" {
		data.At = time.Now().Format("2006-01-02 15:04")
	}
	data.Prefix = basePath
	// 未认领的站点要在登录/注册页明确告知：第一个账号就是管理员，
	// 否则用户不知道现在该干什么（也提醒部署者尽快注册，别让陌生人抢走）
	data.SiteUninitialized = siteUninitialized()
	if devMode {
		// 开发模式逐请求重解析:改模板保存刷新即见;解析失败沿用上一版可渲染的模板
		reloadMu.Lock()
		if err := loadThemeSets(templateFuncs); err != nil {
			log.Printf("dev 模板热加载失败,沿用旧模板: %v", err)
		}
		reloadMu.Unlock()
	}
	// 未知主题回退 default，页面永远可渲染
	set, ok := themeSets[data.Theme]
	if !ok {
		set = themeSets["default"]
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := set.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func cookieOf(r *http.Request) string { return r.Header.Get("Cookie") }

// handleIndex：已登录展示账户面板，未登录引导登录
// 同时服务 "/" 与 Kratos default_browser_return_url 指向的 "/welcome"
func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/welcome" {
		http.NotFound(w, r)
		return
	}
	s := whoami(cookieOf(r))
	d := &PageData{Title: "身份中心", Kind: "welcome", Session: s}
	d.Theme = pickTheme(w, r, "")
	if s != nil && s.Identity != nil {
		// 站点还没有所有者时，登录者在这里拿到管理权（见 owner.go）。
		// 注册完成后的默认跳转正是 /welcome，所以第一个注册的人会走到这里。
		maybeClaimOwnership(s)
		d.Identity = s.Identity.Traits
		d.Members = []string{s.Identity.ID}
		d.IsAdmin = isAdminIdentity(s.Identity)
		d.IsOwner = isSiteOwner(s.Identity)
	}
	render(w, "welcome.html", d)
}

// handleFlowPage 是 Kratos 五个 self-service flow 的通用处理器
func handleFlowPage(w http.ResponseWriter, r *http.Request, kind string) {
	var (
		flow *Flow
		err  error
	)
	if id := r.URL.Query().Get("flow"); id != "" {
		flow, err = getFlow(w, kind, id, cookieOf(r))
	} else {
		flow, err = startFlow(w, kind, cookieOf(r), r.URL.Query().Get("return_to"))
	}
	if err != nil {
		log.Printf("%s flow: %v", kind, err)
		// settings 未登录时 Kratos 直接 4xx，引导去登录
		if kind == "settings" {
			http.Redirect(w, r, uiURL("/login"), http.StatusSeeOther)
			return
		}
		render(w, "error.html", &PageData{Title: "流程出错", Kind: "error", Error: err.Error(), Theme: pickTheme(w, r, "")})
		return
	}
	d := flowPageData(flow, kind, "")
	d.Theme = pickTheme(w, r, "")
	render(w, "flow.html", d)
}

// flowPageData 把 Kratos flow 转成模板数据。
// 注意：Kratos 的 flow.type 恒为 "browser"/"api"，不是 flow 种类，
// 所以种类必须由调用方传入（kind），不能用 f.Type。
func flowPageData(f *Flow, kind, clientName string) *PageData {
	d := &PageData{
		Kind:       kind,
		Flow:       f,
		Session:    f.Session,
		ClientName: clientName,
		Messages:   f.UI.Messages,
		Nodes:      renderNodes(f.UI.Nodes, kind),
	}
	switch kind {
	case "login":
		d.Title = "登录"
	case "registration":
		d.Title = "创建账号"
	case "settings":
		d.Title = "账户设置"
	case "recovery":
		d.Title = "找回密码"
	case "verification":
		d.Title = "验证邮箱"
	default:
		d.Title = "身份验证"
	}
	if clientName != "" {
		d.Subtitle = "继续前往 " + clientName
	}
	if f.Identity != nil {
		d.Identity = f.Identity.Traits
	}
	return d
}

func handleErrorPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	msg := "认证流程出现未知错误。"
	if id != "" {
		if e := getError(id); e != nil {
			if e.Reason != "" {
				msg = e.Message + "（" + e.Reason + "）"
			} else if e.Message != "" {
				msg = e.Message
			}
		}
	}
	render(w, "error.html", &PageData{Title: "出错了", Kind: "error", Error: msg, Subject: id, Theme: pickTheme(w, r, "")})
}

// redirectSafe 只允许 http/https 绝对地址，防开放重定向
func redirectSafe(w http.ResponseWriter, r *http.Request, to string) {
	u, err := url.Parse(to)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		http.Redirect(w, r, uiURL("/"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}
