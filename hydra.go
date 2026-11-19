package main

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
)

// ---------- Hydra Admin API 数据 ----------

type hydraClient struct {
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
	LogoURI    string `json:"logo_uri"`
	ClientURI  string `json:"client_uri"`
}

type hydraLoginReq struct {
	Skip       bool        `json:"skip"`
	Subject    string      `json:"subject"`
	Client     hydraClient `json:"client"`
	RequestURL string      `json:"request_url"`
}

type hydraConsentReq struct {
	Skip                         bool        `json:"skip"`
	Subject                      string      `json:"subject"`
	RequestedScope               []string    `json:"requested_scope"`
	RequestedAccessTokenAudience []string    `json:"requested_access_token_audience"`
	Client                       hydraClient `json:"client"`
}

type hydraLogoutReq struct {
	Subject    string      `json:"subject"`
	SID        string      `json:"sid"`
	Client     hydraClient `json:"client"`
	RequestURL string      `json:"request_url"`
}

func hp(p string) string { return hydraURL + p }

func hydraGet(path string, q url.Values, out any) error {
	r, err := call("GET", hp(path)+"?"+q.Encode(), "", nil)
	if err != nil {
		return err
	}
	if r.code != 200 {
		return fmt.Errorf("hydra %d: %s", r.code, truncate(string(r.body), 160))
	}
	return r.decode(out)
}

func hydraPut(path string, q url.Values, payload any, out any) error {
	r, err := call("PUT", hp(path)+"?"+q.Encode(), "", payload)
	if err != nil {
		return err
	}
	if r.code != 200 {
		return fmt.Errorf("hydra %d: %s", r.code, truncate(string(r.body), 160))
	}
	if out == nil {
		return nil
	}
	return r.decode(out)
}

// ---------- 登录：Hydra login challenge <-> Kratos session ----------

// handleLogin 同时承担两个入口：
//
//	/login?login_challenge=xxx  Hydra 把登录外包给我们
//	/login?flow=xxx             Kratos 自己的登录 flow（含报错回跳）
//	/login                      Kratos 登出后的落地页
func handleLogin(w http.ResponseWriter, r *http.Request) {
	ch := r.URL.Query().Get("login_challenge")
	if ch == "" {
		handleFlowPage(w, r, "login")
		return
	}

	var req hydraLoginReq
	if err := hydraGet("/oauth2/auth/requests/login", url.Values{"login_challenge": {ch}}, &req); err != nil {
		log.Printf("hydra login request: %v", err)
		render(w, "error.html", &PageData{Title: "登录请求失效", Kind: "error", Error: "这个登录链接已过期或已被使用，请回到应用重新发起登录。", Theme: pickTheme(w, r, "")})
		return
	}

	sess := whoami(cookieOf(r))

	// 情形 1：Hydra 那边已有登录态（其他应用登录过）→ 直接放行
	if req.Skip && req.Subject != "" {
		var claims map[string]any
		if sess != nil && sess.Identity != nil {
			claims = claimsOf(sess.Identity)
		}
		if to, err := acceptLogin(ch, req.Subject, claims); err == nil {
			redirectSafe(w, r, to)
			return
		} else {
			log.Printf("accept skip login: %v", err)
		}
	}

	// 情形 2：本浏览器有 Kratos session → 用这个身份放行
	if sess != nil && sess.Identity != nil {
		if to, err := acceptLogin(ch, sess.Identity.ID, claimsOf(sess.Identity)); err == nil {
			redirectSafe(w, r, to)
			return
		} else {
			log.Printf("accept login: %v", err)
		}
	}

	// 情形 3：需要真实登录 → 开 Kratos login flow，登录完回到本页
	back := uiURL("/login?login_challenge=" + url.QueryEscape(ch))
	flow, err := startFlow(w, "login", cookieOf(r), back)
	if err != nil {
		log.Printf("start login flow: %v", err)
		render(w, "error.html", &PageData{Title: "无法开始登录", Kind: "error", Error: err.Error(), Theme: pickTheme(w, r, "")})
		return
	}

	d := flowPageData(flow, "login", req.Client.ClientName)
	d.Challenge = ch
	d.ClientID = req.Client.ClientID
	// 该应用绑定了专属主题时，种 ianua_theme cookie，注册/找回等后续页保持同一套皮肤
	d.Theme = pickTheme(w, r, req.Client.ClientID)
	render(w, "flow.html", d)
}

// acceptLogin 把身份告诉 Hydra，拿回要跳转的地址
func acceptLogin(challenge, subject string, claims map[string]any) (string, error) {
	body := map[string]any{
		"subject":      subject,
		"remember":     true,
		"remember_for": 86400,
		"amr":          []string{"pwd"},
	}
	if len(claims) > 0 {
		body["id_token"] = claims
	}
	var out struct {
		RedirectTo string `json:"redirect_to"`
	}
	if err := hydraPut("/oauth2/auth/requests/login/accept", url.Values{"login_challenge": {challenge}}, body, &out); err != nil {
		return "", err
	}
	return out.RedirectTo, nil
}

// ---------- 授权同意 ----------

func handleConsent(w http.ResponseWriter, r *http.Request) {
	ch := r.URL.Query().Get("consent_challenge")
	if ch == "" {
		http.Redirect(w, r, uiURL("/"), http.StatusSeeOther)
		return
	}

	var req hydraConsentReq
	if err := hydraGet("/oauth2/auth/requests/consent", url.Values{"consent_challenge": {ch}}, &req); err != nil {
		log.Printf("hydra consent request: %v", err)
		render(w, "error.html", &PageData{Title: "授权请求失效", Kind: "error", Error: "这个授权请求已过期，请回到应用重新发起。", Theme: pickTheme(w, r, "")})
		return
	}

	sess := whoami(cookieOf(r))
	subject := req.Subject
	var id *Identity
	if sess != nil && sess.Identity != nil {
		subject = sess.Identity.ID
		id = sess.Identity
	}

	// skip：该 client 之前已授权过，不再打扰
	if req.Skip || r.FormValue("decision") == "accept" {
		if subject == "" {
			render(w, "error.html", &PageData{Title: "缺少身份", Kind: "error", Error: "无法确认当前登录的用户，请先登录。"})
			return
		}
		to, err := acceptConsent(ch, subject, req, claimsOf(id))
		if err != nil {
			log.Printf("accept consent: %v", err)
			render(w, "error.html", &PageData{Title: "授权失败", Kind: "error", Error: err.Error()})
			return
		}
		redirectSafe(w, r, to)
		return
	}

	if r.Method == http.MethodPost && r.FormValue("decision") == "reject" {
		var out struct {
			RedirectTo string `json:"redirect_to"`
		}
		body := map[string]any{"error": "access_denied", "error_description": "用户拒绝了授权请求"}
		if err := hydraPut("/oauth2/auth/requests/consent/reject", url.Values{"consent_challenge": {ch}}, body, &out); err != nil {
			render(w, "error.html", &PageData{Title: "操作失败", Kind: "error", Error: err.Error()})
			return
		}
		redirectSafe(w, r, out.RedirectTo)
		return
	}

	d := &PageData{
		Title:      "授权访问",
		Subtitle:   describeClient(req.Client),
		Kind:       "consent",
		Challenge:  ch,
		ClientName: clientLabel(req.Client),
		ClientID:   req.Client.ClientID,
		Scopes:     scopeItems(req.RequestedScope),
		Session:    sess,
		Theme:      pickTheme(w, r, req.Client.ClientID),
	}
	if id != nil {
		d.Identity = id.Traits
	}
	render(w, "consent.html", d)
}

func acceptConsent(ch, subject string, req hydraConsentReq, claims map[string]any) (string, error) {
	scopes := req.RequestedScope
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}
	body := map[string]any{
		"grant_scope":                 scopes,
		"grant_access_token_audience": req.RequestedAccessTokenAudience,
		"remember":                    true,
		"remember_for":                86400,
		"session": map[string]any{
			"id_token":     claims,
			"access_token": claims,
		},
	}
	var out struct {
		RedirectTo string `json:"redirect_to"`
	}
	if err := hydraPut("/oauth2/auth/requests/consent/accept", url.Values{"consent_challenge": {ch}}, body, &out); err != nil {
		return "", err
	}
	return out.RedirectTo, nil
}

// ---------- 登出 ----------

func handleLogout(w http.ResponseWriter, r *http.Request) {
	ch := r.URL.Query().Get("logout_challenge")

	// A. Hydra 发起的前端登出
	if ch != "" {
		var req hydraLogoutReq
		if err := hydraGet("/oauth2/auth/requests/logout", url.Values{"logout_challenge": {ch}}, &req); err != nil {
			log.Printf("hydra logout request: %v", err)
			render(w, "error.html", &PageData{Title: "登出请求失效", Kind: "error", Error: "这个登出链接已过期，请回到应用重新操作。", Theme: pickTheme(w, r, "")})
			return
		}
		if r.Method == http.MethodPost {
			var out struct {
				RedirectTo string `json:"redirect_to"`
			}
			if err := hydraPut("/oauth2/auth/requests/logout/accept", url.Values{"logout_challenge": {ch}}, map[string]any{}, &out); err != nil {
				render(w, "error.html", &PageData{Title: "登出失败", Kind: "error", Error: err.Error()})
				return
			}
			finishLogout(w, r, out.RedirectTo)
			return
		}
		render(w, "logout.html", &PageData{
			Title:      "退出登录",
			Kind:       "logout",
			Challenge:  ch,
			ClientName: clientLabel(req.Client),
			ClientID:   req.Client.ClientID,
			Subject:    req.Subject,
			Session:    whoami(cookieOf(r)),
			Theme:      pickTheme(w, r, req.Client.ClientID),
		})
		return
	}

	// B. 直接访问 /logout（比如从账户面板点退出）
	finishLogout(w, r, uiURL("/"))
}

// finishLogout 先清 Kratos session，再跳向应用指定的地址
func finishLogout(w http.ResponseWriter, r *http.Request, to string) {
	if to == "" {
		to = uiURL("/")
	}
	done := uiURL("/logout/done?to=" + url.QueryEscape(to))
	if u := kratosLogoutURL(cookieOf(r), done); u != "" {
		http.Redirect(w, r, u, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, done, http.StatusSeeOther)
}

func handleLogoutDone(w http.ResponseWriter, r *http.Request) {
	redirectSafe(w, r, r.URL.Query().Get("to"))
}

// ---------- 展示辅助 ----------

func clientLabel(c hydraClient) string {
	if c.ClientName != "" {
		return c.ClientName
	}
	if c.ClientID != "" {
		return c.ClientID
	}
	return "应用"
}

func describeClient(c hydraClient) string {
	if c.ClientURI != "" {
		u, err := url.Parse(c.ClientURI)
		if err == nil && u.Host != "" {
			return "来自 " + u.Host + " 的请求"
		}
	}
	return "第三方应用请求访问你的账户"
}

var scopeText = map[string][2]string{
	"openid":         {"确认身份", "让应用知道你是同一个账号"},
	"profile":        {"基本资料", "昵称、头像等公开信息"},
	"email":          {"邮箱地址", "你的邮箱及是否已验证"},
	"offline":        {"长期授权", "在你离开后仍可访问（刷新令牌）"},
	"offline_access": {"长期授权", "在你离开后仍可访问（刷新令牌）"},
	"phone":          {"手机号", "你绑定的手机号码"},
	"address":        {"地址信息", "你保存的联系地址"},
	"groups":         {"用户组", "你所属的组与角色"},
}

func scopeItems(scopes []string) []ScopeItem {
	out := make([]ScopeItem, 0, len(scopes))
	for _, s := range scopes {
		if t, ok := scopeText[s]; ok {
			out = append(out, ScopeItem{Name: s, Label: t[0], Desc: t[1]})
			continue
		}
		out = append(out, ScopeItem{Name: s, Label: s, Desc: "应用自定义的权限范围"})
	}
	return out
}
