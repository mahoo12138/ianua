package main

// admin.go —— 管理后台（/admin）
//
// 设计取舍：
//   - Ory 开源版没有管理界面，管理面只有 Admin API（Kratos 4434 / Hydra 4445）。
//     这两个端口都不暴露公网，所以后台只能由本进程（容器网络内）代理访问。
//   - 鉴权不另建账号体系：复用 Kratos session，再叠一层管理员判定。
//     管理员 = 站点所有者（第一个注册/登录的账号，见 owner.go）或 ADMIN_EMAILS
//     白名单里的账号。前者让新部署开箱可用，后者用于应急和多管理员。
//   - 所有写操作走 POST + 双提交 CSRF token + Origin 校验。

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	kratosAdminURL = env("KRATOS_ADMIN_URL", "http://kratos:4434")
	// 留空是默认：管理员由「站点所有者」机制产生（见 owner.go）。
	// 只有需要额外加人、或 owner 账号被误删时，才在这里补邮箱（逗号分隔）。
	adminEmails = splitSet(env("ADMIN_EMAILS", ""))
)

func splitSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, v := range strings.Split(s, ",") {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			out[v] = true
		}
	}
	return out
}

func ka(p string) string { return kratosAdminURL + p }

func adminAPI(method, path string, payload any) (*apiResp, error) {
	return call(method, ka(path), "", payload)
}

func okCode(c int) bool { return c >= 200 && c < 300 }

// ---------- 数据 ----------

type adminIdentity struct {
	ID                  string         `json:"id"`
	SchemaID            string         `json:"schema_id"`
	State               string         `json:"state"`
	Traits              map[string]any `json:"traits"`
	CreatedAt           string         `json:"created_at"`
	UpdatedAt           string         `json:"updated_at"`
	VerifiableAddresses []struct {
		Value  string `json:"value"`
		Via    string `json:"via"`
		Status string `json:"status"`
	} `json:"verifiable_addresses"`
	Credentials map[string]struct {
		Type        string   `json:"type"`
		Identifiers []string `json:"identifiers"`
	} `json:"credentials"`
}

type adminSession struct {
	ID        string    `json:"id"`
	Active    bool      `json:"active"`
	IssuedAt  string    `json:"issued_at"`
	ExpiresAt string    `json:"expires_at"`
	AAL       string    `json:"authenticator_assurance_level"`
	Identity  *Identity `json:"identity"`
}

type oidcClient struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientSecret            string   `json:"client_secret"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
	Audience                []string `json:"audience"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	SkipConsent             bool     `json:"skip_consent"`
	CreatedAt               string   `json:"created_at"`
}

type courierMsg struct {
	ID           string `json:"id"`
	Type         string `json:"type"`
	TemplateType string `json:"template_type"`
	Recipient    string `json:"recipient"`
	Subject      string `json:"subject"`
	Status       string `json:"status"`
	CreatedAt    string `json:"created_at"`
}

// ---------- 鉴权 ----------

func identityEmail(id *Identity) string {
	if id == nil {
		return ""
	}
	e, _ := id.Traits["email"].(string)
	return strings.ToLower(strings.TrimSpace(e))
}

func isAdminEmail(email string) bool { return adminEmails[strings.ToLower(email)] }

// requireAdmin 要求：有效 Kratos session + 管理员身份。
//
// 进到这里先给「站点还没所有者」的情况一次认领机会：新部署时第一个登录的人
// 就此成为管理员，不必再手改环境变量。已认领的站点这一步只读内存。
func requireAdmin(h func(http.ResponseWriter, *http.Request, *Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := whoami(cookieOf(r))
		if s == nil || s.Identity == nil {
			back := basePath + r.URL.Path
			if r.URL.RawQuery != "" {
				back += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, uiURL("/login?return_to="+url.QueryEscape(back)), http.StatusSeeOther)
			return
		}
		maybeClaimOwnership(s)
		if !isAdminIdentity(s.Identity) {
			// 站点还没有所有者时，措辞要给出下一步，而不是一句"白名单"
			msg := "当前登录账号（" + identityEmail(s.Identity) + "）不是本站管理员。"
			if siteUninitialized() {
				msg = "本站还没有确定管理员。请先在门户注册一个账号，第一个登录的账号会自动成为站点所有者。"
			} else {
				ownerID, ownerEmail := siteOwner()
				if ownerEmail != "" {
					msg += "管理员是 " + ownerEmail + "；如需换人，可在该账号的用户详情页转移所有权。"
				}
				_ = ownerID
			}
			d := &PageData{
				Title:    "无权访问",
				Subtitle: "管理后台仅限管理员",
				Kind:     "error",
				Error:    msg,
			}
			w.WriteHeader(http.StatusForbidden)
			render(w, "error.html", d)
			return
		}
		h(w, r, s)
	}
}

// adminAction 包裹写操作：方法 + Origin + CSRF 三重校验
func adminAction(h func(http.ResponseWriter, *http.Request, *Session)) http.HandlerFunc {
	return requireAdmin(func(w http.ResponseWriter, r *http.Request, s *Session) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != siteBase {
			http.Error(w, "origin mismatch", http.StatusForbidden)
			return
		}
		if !csrfOK(r) {
			http.Error(w, "csrf token mismatch（刷新页面后重试）", http.StatusForbidden)
			return
		}
		h(w, r, s)
	})
}

const adminCSRFCookie = "ianua_admin_csrf"

func csrfToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(adminCSRFCookie); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	v := hex.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{
		Name: adminCSRFCookie, Value: v, Path: basePath + "/admin",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		MaxAge: 8 * 3600,
	})
	return v
}

func csrfOK(r *http.Request) bool {
	c, err := r.Cookie(adminCSRFCookie)
	if err != nil || c.Value == "" {
		return false
	}
	f := r.PostFormValue("csrf")
	if len(f) != len(c.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(f), []byte(c.Value)) == 1
}

// adminPage 负责把每个后台页面共用的字段填好
func adminPage(w http.ResponseWriter, r *http.Request, s *Session, nav, title string) *PageData {
	ownerID, ownerEmail := siteOwner()
	claimMode, claimedAt := siteOwnerClaimMode()
	d := &PageData{
		Title:      title,
		Nav:        nav,
		AdminEmail: identityEmail(s.Identity),
		CSRF:       csrfToken(w, r),
		Issuer:     hydraIssuer,
		SiteBase:   siteBase,
		Session:    s,
		Msg:        r.URL.Query().Get("msg"),
		ErrMsg:     r.URL.Query().Get("err"),

		OwnerID:        ownerID,
		OwnerEmail:     ownerEmail,
		OwnerClaimMode: claimMode,
		OwnerClaimedAt: claimedAt,
		IsOwner:        s.Identity != nil && s.Identity.ID == ownerID,
	}
	return d
}

// flash 生成带提示的回跳地址。
// 调用方传的是 basePath 开头的路径（如 /admin/identities），
// 这里不能再套 uiURL，否则会重复拼前缀。
func flash(path, key, val string) string {
	return path + "?" + key + "=" + url.QueryEscape(val)
}

// ---------- 概览 ----------

func adminDashboard(w http.ResponseWriter, r *http.Request, s *Session) {
	d := adminPage(w, r, s, "dashboard", "概览")
	ids, err := listIdentities("", 200)
	if err != nil {
		d.ErrMsg = err.Error()
	}
	clients, err := listClients("")
	if err != nil {
		d.ErrMsg = err.Error()
	}
	msgs, err := listMail()
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Counts = map[string]int{
		"identities": len(ids),
		"active":     countActive(ids),
		"clients":    len(clients),
		"mail":       len(msgs),
	}
	if len(ids) > 5 {
		ids = ids[:5]
	}
	if len(msgs) > 4 {
		msgs = msgs[:4]
	}
	d.Identities = ids
	d.Msgs = msgs
	render(w, "admin_dashboard.html", d)
}

func countActive(ids []adminIdentity) int {
	n := 0
	for _, i := range ids {
		if i.State == "active" {
			n++
		}
	}
	return n
}

// ---------- 用户 ----------

func listIdentities(q string, size int) ([]adminIdentity, error) {
	vs := url.Values{"page_size": {strconv.Itoa(size)}}
	if q != "" {
		vs.Set("credentials_identifier", q)
	}
	res, err := adminAPI("GET", "/admin/identities?"+vs.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if !okCode(res.code) {
		return nil, kratosErrFrom(res)
	}
	// 注意：Kratos 这个端点返回的是裸数组，不是 {identities:[...]}
	var out []adminIdentity
	if err := res.decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func getIdentity(id string) (*adminIdentity, error) {
	res, err := adminAPI("GET", "/admin/identities/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	if !okCode(res.code) {
		return nil, kratosErrFrom(res)
	}
	var out adminIdentity
	if err := res.decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func adminIdentities(w http.ResponseWriter, r *http.Request, s *Session) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	d := adminPage(w, r, s, "identities", "用户")
	d.Query = q
	ids, err := listIdentities(q, 100)
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Identities = ids
	if r.URL.Query().Get("new") != "" {
		d.OpenPanel = "new-identity"
	}
	render(w, "admin_identities.html", d)
}

// adminIdentityNew 不再单独成页：回到列表并打开「新建用户」对话框。
// 表单短，用对话框比跳页更符合管理后台的操作节奏。
func adminIdentityNew(w http.ResponseWriter, r *http.Request, s *Session) {
	http.Redirect(w, r, flash(basePath+"/admin/identities", "new", "1"), http.StatusSeeOther)
}

func adminIdentityCreate(w http.ResponseWriter, r *http.Request, s *Session) {
	email := strings.TrimSpace(r.PostFormValue("email"))
	first := strings.TrimSpace(r.PostFormValue("first"))
	last := strings.TrimSpace(r.PostFormValue("last"))
	picture := strings.TrimSpace(r.PostFormValue("picture"))
	pw := r.PostFormValue("password")

	if email == "" || !strings.Contains(email, "@") {
		http.Redirect(w, r, basePath+"/admin/identities?new=1&err="+url.QueryEscape("邮箱格式不对"), http.StatusSeeOther)
		return
	}
	if pw != "" && len(pw) < 8 {
		http.Redirect(w, r, basePath+"/admin/identities?new=1&err="+url.QueryEscape("密码至少 8 位"), http.StatusSeeOther)
		return
	}

	traits := map[string]any{"email": email}
	if first != "" || last != "" {
		traits["name"] = map[string]any{"first": first, "last": last}
	}
	if picture != "" {
		traits["picture"] = picture
	}
	body := map[string]any{"schema_id": "default", "traits": traits}
	if pw != "" {
		body["credentials"] = map[string]any{
			"password": map[string]any{"config": map[string]any{"password": pw}},
		}
	}

	res, err := adminAPI("POST", "/admin/identities", body)
	if err != nil || !okCode(res.code) {
		if err == nil {
			err = kratosErrFrom(res)
		}
		log.Printf("create identity: %v", err)
		http.Redirect(w, r, basePath+"/admin/identities?new=1&err="+url.QueryEscape("创建失败："+err.Error()), http.StatusSeeOther)
		return
	}
	var id adminIdentity
	_ = res.decode(&id)
	http.Redirect(w, r, flash(basePath+"/admin/identities/"+id.ID, "msg", "用户已创建"), http.StatusSeeOther)
}

func adminIdentityDetail(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	d := adminPage(w, r, s, "identities", "用户详情")
	ident, err := getIdentity(id)
	if err != nil {
		d.Title = "用户不存在"
		d.ErrMsg = err.Error()
		render(w, "admin_identity.html", d)
		return
	}
	d.Ident = ident
	d.Title = traitEmail(ident.Traits)
	// 详情页要告诉操作者这个账号现在是什么角色，以及能不能接管站点
	d.IdentIsOwner = ident.ID == d.OwnerID
	d.IdentIsAdmin = d.IdentIsOwner || isAdminEmail(traitEmail(ident.Traits))
	sessions, err := listSessions(id)
	if err != nil {
		d.ErrMsg = err.Error()
	}
	// Kratos 会把已注销的会话也列出来（active=false），这里只展示仍然有效的，
	// 否则「注销了但数量没变」会让人以为没生效。
	active := make([]adminSession, 0, len(sessions))
	for _, x := range sessions {
		if x.Active {
			active = append(active, x)
		}
	}
	d.Sessions = active
	render(w, "admin_identity.html", d)
}

func listSessions(id string) ([]adminSession, error) {
	res, err := adminAPI("GET", "/admin/identities/"+url.PathEscape(id)+"/sessions", nil)
	if err != nil {
		return nil, err
	}
	if !okCode(res.code) {
		return nil, kratosErrFrom(res)
	}
	var out []adminSession
	if err := res.decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// updateIdentity 是 Kratos PUT /admin/identities/{id} 的唯一入口。
// 注意：PUT 是整体替换，schema_id / state / traits 必须全带，漏一个就会被清空。
func updateIdentity(id string, traits map[string]any, state string, creds map[string]any) error {
	body := map[string]any{
		"schema_id": "default",
		"state":     state,
		"traits":    traits,
	}
	if creds != nil {
		body["credentials"] = creds
	}
	res, err := adminAPI("PUT", "/admin/identities/"+url.PathEscape(id), body)
	if err != nil {
		return err
	}
	if !okCode(res.code) {
		return kratosErrFrom(res)
	}
	return nil
}

func adminIdentityState(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	state := r.PostFormValue("state")
	if state != "active" && state != "inactive" {
		http.Error(w, "bad state", http.StatusBadRequest)
		return
	}
	ident, err := getIdentity(id)
	if err != nil {
		http.Redirect(w, r, flash(basePath+"/admin/identities", "err", err.Error()), http.StatusSeeOther)
		return
	}
	// 停用所有者等于把自己锁在门外：Kratos 不允许停用的账号登录，
	// 而后台又把管理权绑在这个账号上。要停也得先转移所有权。
	if state == "inactive" && id == siteOwnerID() {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err",
			"这是站点所有者账号，停用后没人能进后台。请先转移所有权。"), http.StatusSeeOther)
		return
	}
	if err := updateIdentity(id, ident.Traits, state, nil); err != nil {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	label := map[string]string{"active": "已启用", "inactive": "已停用"}[state]
	http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "msg", "账号"+label), http.StatusSeeOther)
}

func adminIdentityPassword(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	pw := r.PostFormValue("password")
	if len(pw) < 8 {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", "密码至少 8 位"), http.StatusSeeOther)
		return
	}
	ident, err := getIdentity(id)
	if err != nil {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	creds := map[string]any{
		"password": map[string]any{"config": map[string]any{"password": pw}},
	}
	if err := updateIdentity(id, ident.Traits, ident.State, creds); err != nil {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	// 改了密码就把旧会话全踢掉，避免旧 token 继续有效
	revokeAll(id)
	http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "msg", "密码已重置，旧会话已全部注销"), http.StatusSeeOther)
}

func adminIdentityTraits(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	email := strings.TrimSpace(r.PostFormValue("email"))
	first := strings.TrimSpace(r.PostFormValue("first"))
	last := strings.TrimSpace(r.PostFormValue("last"))
	picture := strings.TrimSpace(r.PostFormValue("picture"))
	if email == "" || !strings.Contains(email, "@") {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", "邮箱格式不对"), http.StatusSeeOther)
		return
	}
	ident, err := getIdentity(id)
	if err != nil {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	traits := map[string]any{"email": email}
	if first != "" || last != "" {
		traits["name"] = map[string]any{"first": first, "last": last}
	}
	if picture != "" {
		traits["picture"] = picture
	}
	// 保留 schema 里其它自定义字段
	for k, v := range ident.Traits {
		if k == "email" || k == "name" || k == "picture" {
			continue
		}
		traits[k] = v
	}
	if err := updateIdentity(id, traits, ident.State, nil); err != nil {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "msg", "资料已更新"), http.StatusSeeOther)
}

func adminIdentityDelete(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	if identityEmail(s.Identity) == "" {
		http.Error(w, "bad caller", http.StatusForbidden)
		return
	}
	// 站点所有者不能删：删完 owner_id 指向不存在的账号，谁都进不来后台。
	// 正确顺序是先把所有权转给别人，再来删这个账号。（这条要在"不能删自己"之前，
	// 否则所有者删自己时提示的是另一回事）
	if id == siteOwnerID() {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err",
			"这是站点所有者账号，删除会让后台无人可进。请先在另一个账号的详情页点「设为站点所有者」，再回来删除。"), http.StatusSeeOther)
		return
	}
	// 不许删掉自己，否则后台立刻锁死
	if s.Identity.ID == id {
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", "不能删除当前登录的账号"), http.StatusSeeOther)
		return
	}
	res, err := adminAPI("DELETE", "/admin/identities/"+url.PathEscape(id), nil)
	if err != nil || !okCode(res.code) {
		if err == nil {
			err = kratosErrFrom(res)
		}
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flash(basePath+"/admin/identities", "msg", "用户已删除"), http.StatusSeeOther)
}

func revokeAll(identityID string) {
	ss, err := listSessions(identityID)
	if err != nil {
		return
	}
	for _, x := range ss {
		if !x.Active {
			continue
		}
		_, _ = adminAPI("DELETE", "/admin/sessions/"+url.PathEscape(x.ID), nil)
	}
}

func adminSessionRevoke(w http.ResponseWriter, r *http.Request, s *Session) {
	sid := r.PathValue("id")
	back := r.PostFormValue("identity")
	res, err := adminAPI("DELETE", "/admin/sessions/"+url.PathEscape(sid), nil)
	if err != nil || !okCode(res.code) {
		if err == nil {
			err = kratosErrFrom(res)
		}
		http.Redirect(w, r, flash(basePath+"/admin/identities/"+back, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flash(basePath+"/admin/identities/"+back, "msg", "会话已注销"), http.StatusSeeOther)
}

func adminSessionsRevokeAll(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	revokeAll(id)
	http.Redirect(w, r, flash(basePath+"/admin/identities/"+id, "msg", "该用户的所有会话已注销"), http.StatusSeeOther)
}

// ---------- 应用（OIDC 客户端） ----------

func listClients(name string) ([]oidcClient, error) {
	vs := url.Values{"page_size": {"100"}}
	if name != "" {
		vs.Set("client_name", name)
	}
	res, err := call("GET", hp("/admin/clients")+"?"+vs.Encode(), "", nil)
	if err != nil {
		return nil, err
	}
	if res.code != 200 {
		return nil, fmt.Errorf("hydra %d: %s", res.code, truncate(string(res.body), 160))
	}
	var out []oidcClient
	if err := res.decode(&out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

func getClient(id string) (*oidcClient, error) {
	res, err := call("GET", hp("/admin/clients/"+url.PathEscape(id)), "", nil)
	if err != nil {
		return nil, err
	}
	if res.code != 200 {
		return nil, fmt.Errorf("hydra %d: %s", res.code, truncate(string(res.body), 160))
	}
	var out oidcClient
	if err := res.decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func adminClients(w http.ResponseWriter, r *http.Request, s *Session) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	d := adminPage(w, r, s, "clients", "应用")
	d.Query = q
	cs, err := listClients(q)
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Clients = cs
	// 列表页内嵌的「接入新应用」抽屉需要一份空白客户端做默认值
	d.Client = &oidcClient{
		Scope:                   "openid profile email",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "client_secret_basic",
	}
	d.Themes = themeList()
	if r.URL.Query().Get("new") != "" {
		d.OpenPanel = "new-client"
	}
	render(w, "admin_clients.html", d)
}

// adminClientNew 回到列表并打开「接入新应用」抽屉：字段较多，用侧边面板
// 而不是居中对话框，避免小屏上把内容压成一条缝。
func adminClientNew(w http.ResponseWriter, r *http.Request, s *Session) {
	http.Redirect(w, r, flash(basePath+"/admin/clients", "new", "1"), http.StatusSeeOther)
}

func adminClientEdit(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	d := adminPage(w, r, s, "clients", "编辑应用")
	c, err := getClient(id)
	if err != nil {
		d.ErrMsg = err.Error()
	} else {
		d.Client = c
		d.Title = c.ClientName
		if d.Title == "" {
			d.Title = c.ClientID
		}
		d.ClientTheme = uiCfgClientTheme(c.ClientID)
	}
	d.Themes = themeList()
	render(w, "admin_client_form.html", d)
}

// authMethodFromForm 读表单里的「客户端认证方式」。
// 这一项决定对方应用怎么把密钥交上来：
//
//	client_secret_basic  密钥放 HTTP Basic 头（OIDC 默认）
//	client_secret_post   密钥放请求体（memos 等 Go 应用常用）
//	none                 公共客户端，无密钥，走 PKCE
//
// 选错的表现很有迷惑性：授权页能打开、点完授权才在换 token 时被拒，
// 报 "The OAuth 2.0 Client supports 'client_secret_basic', but
// 'client_secret_post' was requested"。
func authMethodFromForm(r *http.Request) string {
	switch m := r.PostFormValue("auth_method"); m {
	case "client_secret_basic", "client_secret_post", "none":
		return m
	}
	// 兼容旧表单（只有 public 复选框）
	if r.PostFormValue("public") != "" {
		return "none"
	}
	return "client_secret_basic"
}

// clientBody 把表单拼成 Hydra 需要的结构。
// 注意：PUT 是整体替换，字段必须全带，否则 Hydra 会清空没传的项。
func clientBody(r *http.Request, withID string) map[string]any {
	// authorization_code 在表单里是 disabled 的"必选"项，浏览器不会提交它；
	// 所以必须在这里无条件带上，否则只要用户勾了 refresh_token 就会把它丢掉
	// （Hydra 收到一个不含 authorization_code 的 client，OIDC 登录会被直接拒绝）。
	grants := []string{"authorization_code"}
	for _, g := range []string{"refresh_token", "client_credentials"} {
		if r.PostFormValue("grant_"+g) != "" {
			grants = append(grants, g)
		}
	}
	method := authMethodFromForm(r)
	body := map[string]any{
		"client_name":                strings.TrimSpace(r.PostFormValue("client_name")),
		"grant_types":                grants,
		"response_types":             []string{"code"},
		"scope":                      strings.Join(splitLines(r.PostFormValue("scope")), " "),
		"redirect_uris":              splitLines(r.PostFormValue("redirect_uris")),
		"post_logout_redirect_uris":  splitLines(r.PostFormValue("post_logout_redirect_uris")),
		"token_endpoint_auth_method": method,
		"skip_consent":               r.PostFormValue("skip_consent") != "",
	}
	if withID != "" {
		body["client_id"] = withID
	}
	return body
}

func adminClientCreate(w http.ResponseWriter, r *http.Request, s *Session) {
	// 新建表单在列表页的抽屉里，失败时报错回列表并保持抽屉打开
	fail := func(msg string) {
		http.Redirect(w, r, basePath+"/admin/clients?new=1&err="+url.QueryEscape(msg), http.StatusSeeOther)
	}
	body := clientBody(r, "")
	uris, _ := body["redirect_uris"].([]string)
	if len(uris) == 0 {
		fail("至少填一个回调地址")
		return
	}
	res, err := call("POST", hp("/admin/clients"), "", body)
	if err != nil || res.code != 201 && res.code != 200 {
		if err == nil {
			err = fmt.Errorf("hydra %d: %s", res.code, truncate(string(res.body), 240))
		}
		fail("创建失败：" + err.Error())
		return
	}
	var c oidcClient
	if err := res.decode(&c); err != nil {
		fail(err.Error())
		return
	}
	d := adminPage(w, r, s, "clients", "应用")
	if terr := setClientTheme(c.ClientID, r.PostFormValue("theme")); terr != nil {
		log.Printf("save client theme %s: %v", c.ClientID, terr)
	}
	d.Client = &c
	d.Title = c.ClientName
	d.Secret = c.ClientSecret
	d.Msg = "创建成功。client_secret 只在这里显示一次，请立即保存。"
	render(w, "admin_client_form.html", d)
}

func adminClientUpdate(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	body := clientBody(r, id)

	// 重置密钥：Hydra 的 PUT 是整体替换，只有显式带上 client_secret 才会换新值，
	// 不带就保留原来的（所以普通保存不会把已有密钥弄坏）。
	resetSecret := r.PostFormValue("action") == "reset_secret"
	newSecret := ""
	if resetSecret {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			http.Redirect(w, r, flash(basePath+"/admin/clients/"+id, "err", "生成密钥失败："+err.Error()), http.StatusSeeOther)
			return
		}
		newSecret = hex.EncodeToString(buf)
		body["client_secret"] = newSecret
	}

	res, err := call("PUT", hp("/admin/clients/"+url.PathEscape(id)), "", body)
	if err != nil || res.code != 200 {
		if err == nil {
			err = fmt.Errorf("hydra %d: %s", res.code, truncate(string(res.body), 240))
		}
		http.Redirect(w, r, flash(basePath+"/admin/clients/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	if terr := setClientTheme(id, r.PostFormValue("theme")); terr != nil {
		http.Redirect(w, r, flash(basePath+"/admin/clients/"+id, "err", "应用已保存，但主题写入失败："+terr.Error()), http.StatusSeeOther)
		return
	}

	// 新密钥只在这里显示一次：直接渲染页面而不是重定向，
	// 避免把 secret 塞进 URL（会留在浏览器历史与 nginx 访问日志里）。
	if resetSecret {
		var c oidcClient
		d := adminPage(w, r, s, "clients", "编辑应用")
		if err := res.decode(&c); err == nil && c.ClientID != "" {
			d.Client = &c
		} else {
			d.Client = &oidcClient{ClientID: id, ClientName: r.PostFormValue("client_name")}
		}
		d.Title = d.Client.ClientName
		if d.Title == "" {
			d.Title = id
		}
		d.Secret = newSecret
		d.Msg = "密钥已重置。新密钥只显示这一次，请立即填进应用配置。"
		d.ClientTheme = uiCfgClientTheme(id)
		d.Themes = themeList()
		render(w, "admin_client_form.html", d)
		return
	}

	http.Redirect(w, r, flash(basePath+"/admin/clients/"+id, "msg", "已保存"), http.StatusSeeOther)
}

func adminClientDelete(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	res, err := call("DELETE", hp("/admin/clients/"+url.PathEscape(id)), "", nil)
	if err != nil || !okCode(res.code) {
		if err == nil {
			err = fmt.Errorf("hydra %d: %s", res.code, truncate(string(res.body), 160))
		}
		http.Redirect(w, r, flash(basePath+"/admin/clients", "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flash(basePath+"/admin/clients", "msg", "应用已删除"), http.StatusSeeOther)
}

// ---------- 站点所有者 ----------

// adminSetOwner 把站点所有权交给指定账号。
// 转移后自己若不在 ADMIN_EMAILS 里就会立刻失去后台权限——这是预期的，
// 页面上按钮带了二次确认。
func adminSetOwner(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PostFormValue("identity_id")
	back := basePath + "/admin/identities/" + id
	ident, err := getIdentity(id)
	if err != nil {
		http.Redirect(w, r, flash(back, "err", "找不到该账号："+err.Error()), http.StatusSeeOther)
		return
	}
	if err := transferOwner(ident); err != nil {
		http.Redirect(w, r, flash(back, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flash(back, "msg", "站点所有权已转给 "+traitEmail(ident.Traits)), http.StatusSeeOther)
}

// ---------- 外观（登录页主题） ----------

func adminAppearance(w http.ResponseWriter, r *http.Request, s *Session) {
	d := adminPage(w, r, s, "appearance", "外观")
	d.Subtitle = "门户登录页主题，可为每个应用单独指定"
	d.Themes = themeList()
	d.DefaultTheme = defaultTheme()
	d.ClientThemes = uiCfgClientThemes()
	cs, err := listClients("")
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Clients = cs
	render(w, "admin_appearance.html", d)
}

func adminAppearanceSetDefault(w http.ResponseWriter, r *http.Request, s *Session) {
	t := r.PostFormValue("theme")
	if !validTheme(t) {
		http.Redirect(w, r, flash(basePath+"/admin/appearance", "err", "未知主题"), http.StatusSeeOther)
		return
	}
	if err := setDefaultTheme(t); err != nil {
		// 内存里已生效，只是落盘失败：重启会丢，如实告知
		http.Redirect(w, r, flash(basePath+"/admin/appearance", "err", "已临时生效，但写入配置文件失败："+err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flash(basePath+"/admin/appearance", "msg", "默认主题已切换为「"+themeLabel(t)+"」"), http.StatusSeeOther)
}

func adminClientTheme(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	t := r.PostFormValue("theme")
	if t != "" && !validTheme(t) {
		http.Redirect(w, r, flash(basePath+"/admin/appearance", "err", "未知主题"), http.StatusSeeOther)
		return
	}
	if err := setClientTheme(id, t); err != nil {
		http.Redirect(w, r, flash(basePath+"/admin/appearance", "err", "写入配置文件失败："+err.Error()), http.StatusSeeOther)
		return
	}
	if t == "" {
		http.Redirect(w, r, flash(basePath+"/admin/appearance", "msg", "该应用将跟随全局默认主题"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flash(basePath+"/admin/appearance", "msg", "已为应用绑定主题「"+themeLabel(t)+"」"), http.StatusSeeOther)
}

// ---------- 邮件 ----------

func listMail() ([]courierMsg, error) {
	res, err := adminAPI("GET", "/admin/courier/messages?page_size=20", nil)
	if err != nil {
		return nil, err
	}
	if !okCode(res.code) {
		return nil, kratosErrFrom(res)
	}
	// 同样是裸数组
	var out []courierMsg
	if err := res.decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func adminMail(w http.ResponseWriter, r *http.Request, s *Session) {
	d := adminPage(w, r, s, "mail", "邮件")
	msgs, err := listMail()
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Msgs = msgs
	render(w, "admin_mail.html", d)
}

// ---------- 模板辅助 ----------

// splitLines 支持换行或逗号分隔，顺手去空、去重
func splitLines(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ' '
	})
	seen := map[string]bool{}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

func traitEmail(t map[string]any) string {
	if t == nil {
		return ""
	}
	s, _ := t["email"].(string)
	return s
}

// traitField 供模板用：{{trait .Traits "email"}}
func traitField(t map[string]any, key string) string {
	if t == nil {
		return ""
	}
	s, _ := t[key].(string)
	return s
}

func traitNamePart(t map[string]any, part string) string {
	if t == nil {
		return ""
	}
	nm, ok := t["name"].(map[string]any)
	if !ok {
		return ""
	}
	s, _ := nm[part].(string)
	return s
}

func fmtTime(s string) string {
	if s == "" {
		return "—"
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04")
}

func shortID(s string) string {
	if len(s) <= 8 {
		return s
	}
	return s[:8]
}

func joinStr(v []string) string { return strings.Join(v, ", ") }

// jsonPreview 用于把 traits 原样展示给管理员看
func jsonPreview(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

// clientFromForm 用于创建失败时回填表单（避免用户重填）
func clientFromForm(r *http.Request) *oidcClient {
	grants := []string{"authorization_code"} // 必选，与 clientBody 保持一致
	for _, g := range []string{"refresh_token", "client_credentials"} {
		if r.PostFormValue("grant_"+g) != "" {
			grants = append(grants, g)
		}
	}
	method := authMethodFromForm(r)
	return &oidcClient{
		ClientName:              strings.TrimSpace(r.PostFormValue("client_name")),
		RedirectURIs:            splitLines(r.PostFormValue("redirect_uris")),
		PostLogoutRedirectURIs:  splitLines(r.PostFormValue("post_logout_redirect_uris")),
		GrantTypes:              grants,
		ResponseTypes:           []string{"code"},
		Scope:                   strings.Join(splitLines(r.PostFormValue("scope")), " "),
		TokenEndpointAuthMethod: method,
		SkipConsent:             r.PostFormValue("skip_consent") != "",
	}
}

func hasStr(v []string, s string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}

// shortURL 用于表格里压缩长回调地址，保留头尾便于核对域名与路径
func shortURL(u string) string {
	if len(u) <= 58 {
		return u
	}
	return u[:30] + "…" + u[len(u)-24:]
}

// 邮件主题在非 dev 模式下会被 Kratos 抹成 <redacted-unless-dev-mode>，
// 所以用模板类型给管理员一个可读的用途标签。
var mailLabels = map[string]string{
	"recovery_code_valid":     "找回密码验证码",
	"recovery_code_invalid":   "找回密码（错误）",
	"recovery_valid":          "找回密码链接",
	"verification_code_valid": "邮箱验证码",
	"verification_valid":      "邮箱验证链接",
	"login_code_valid":        "登录验证码",
	"registration_code_valid": "注册验证码",
	"registration_valid":      "注册验证链接",
}

func mailLabel(t string) string {
	if v, ok := mailLabels[t]; ok {
		return v
	}
	if t == "" {
		return "—"
	}
	return t
}

func mailSubject(subject, ttype string) string {
	if subject == "" || strings.HasPrefix(subject, "<redacted") {
		return mailLabel(ttype)
	}
	return subject
}

// addrStatus 把 Kratos 的地址校验状态翻成中文
func addrStatus(s string) string {
	switch s {
	case "completed", "verified":
		return "已验证"
	case "pending":
		return "待验证"
	case "sent":
		return "已发送"
	}
	return s
}

func mailStatus(s string) string {
	switch s {
	case "sent":
		return "已发送"
	case "queued":
		return "排队中"
	case "abandoned":
		return "已放弃"
	case "failed":
		return "失败"
	}
	return s
}
