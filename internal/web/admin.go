package web

import (
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	icrypto "ianua/internal/crypto"
	is3 "ianua/internal/s3"
	"ianua/internal/store"
	"ianua/internal/ui"
)

func (s *Server) requireAdmin(h func(http.ResponseWriter, *http.Request, *store.Session, *store.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, user := s.currentSession(r)
		if sess == nil || user == nil {
			http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.currentPathWithQuery(r))), http.StatusSeeOther)
			return
		}
		if !s.Auth.IsAdmin(r.Context(), user) {
			msg := "当前登录账号（" + user.Email + "）不具备本站管理权限。"
			if _, ownerEmail, _, _ := s.Auth.SiteOwner(r.Context()); ownerEmail != "" {
				msg += "当前站点所有者：" + ownerEmail + "。如需变更，请在目标账号的详情页转移所有权。"
			}
			d := s.newPageData(w, r, "无权访问", "error")
			d.Subtitle = "仅限站点所有者与白名单管理员访问"
			d.Error = msg
			w.WriteHeader(http.StatusForbidden)
			s.UI.Render(w, "error.html", d)
			return
		}
		h(w, r, sess, user)
	}
}

func (s *Server) adminAction(h func(http.ResponseWriter, *http.Request, *store.Session, *store.User)) http.HandlerFunc {
	return s.requireAdmin(func(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
		if !s.verifyWriteGuard(w, r) {
			return
		}
		h(w, r, sess, user)
	})
}

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User, nav, title string) *ui.PageData {
	ownerID, ownerEmail, claimMode, claimedAt := s.Auth.SiteOwner(r.Context())
	return &ui.PageData{
		Title:          title,
		SiteName:       s.Cfg.SiteName,
		Nav:            nav,
		AdminEmail:     user.Email,
		CSRF:           s.csrfToken(w, r),
		Issuer:         s.Cfg.OIDCIssuer,
		SiteBase:       s.Cfg.PublicBaseURL,
		Session:        &ui.SessionView{ID: sess.ID, Identity: s.userView(user)},
		Msg:            r.URL.Query().Get("msg"),
		ErrMsg:         r.URL.Query().Get("err"),
		OwnerID:        ownerID,
		OwnerEmail:     ownerEmail,
		OwnerClaimMode: claimMode,
		OwnerClaimedAt: claimedAt,
		IsOwner:        user.ID == ownerID,
	}
}

func flashURL(path, key, val string) string {
	return path + "?" + key + "=" + url.QueryEscape(val)
}

func (s *Server) toAdminUser(r *http.Request, u *store.User) ui.AdminUser {
	creds, _ := s.Store.GetUserCredentialTypes(r.Context(), u)
	status := "pending"
	if u.EmailVerifiedAt != nil {
		status = "verified"
	}
	return ui.AdminUser{
		ID:        u.ID,
		State:     u.State,
		Email:     u.Email,
		Name:      u.Name,
		Picture:   u.Picture,
		EmailVerified: u.EmailVerifiedAt != nil,
		Traits: map[string]any{
			"email":   u.Email,
			"name":    u.Name,
			"picture": u.Picture,
		},
		CreatedAt:   u.CreatedAt.Format(time.RFC3339),
		UpdatedAt:   u.UpdatedAt.Format(time.RFC3339),
		Credentials: creds,
		VerifiableAddresses: []ui.AdminAddress{
			{Value: u.Email, Via: "email", Status: status},
		},
	}
}

func toAdminClient(c *store.OIDCClient) ui.AdminClient {
	return ui.AdminClient{
		ClientID:                c.ClientID,
		ClientName:              c.ClientName,
		RedirectURIs:            c.RedirectURIs,
		PostLogoutRedirectURIs:  c.PostLogoutRedirectURIs,
		GrantTypes:              c.GrantTypes,
		ResponseTypes:           c.ResponseTypes,
		Scope:                   c.Scope,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		SkipConsent:             c.SkipConsent,
		Theme:                   c.Theme,
		CreatedAt:               c.CreatedAt.Format(time.RFC3339),
	}
}

// ---------- Dashboard ----------

func (s *Server) adminDashboard(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	ctx := r.Context()
	d := s.adminPage(w, r, sess, user, "dashboard", "概览")

	totalUsers, activeUsers, err := s.Store.CountUsers(ctx)
	if err != nil {
		d.ErrMsg = err.Error()
	}
	users, _ := s.Store.ListUsers(ctx, "", 5)
	clients, _ := s.Store.ListClients(ctx, "")
	mails, _ := s.Store.ListMailLogs(ctx, 20)

	d.Counts = map[string]int{
		"identities": totalUsers,
		"active":     activeUsers,
		"clients":    len(clients),
		"mail":       len(mails),
	}
	d.Identities = make([]ui.AdminUser, 0, len(users))
	for _, u := range users {
		d.Identities = append(d.Identities, s.toAdminUser(r, u))
	}
	if len(mails) > 4 {
		mails = mails[:4]
	}
	d.Msgs = make([]ui.AdminMailLog, 0, len(mails))
	for _, m := range mails {
		d.Msgs = append(d.Msgs, ui.AdminMailLog{
			ID:           m.ID,
			Recipient:    m.Recipient,
			TemplateType: m.TemplateType,
			Subject:      m.Subject,
			Status:       m.Status,
			ErrorMsg:     m.ErrorMsg,
			CreatedAt:    m.CreatedAt.Format(time.RFC3339),
		})
	}
	s.UI.Render(w, "admin_dashboard.html", d)
}

// ---------- Identities (Users) ----------

func (s *Server) adminIdentities(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	d := s.adminPage(w, r, sess, user, "identities", "用户")
	d.Query = q
	users, err := s.Store.ListUsers(r.Context(), q, 100)
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Identities = make([]ui.AdminUser, 0, len(users))
	for _, u := range users {
		d.Identities = append(d.Identities, s.toAdminUser(r, u))
	}
	if r.URL.Query().Get("new") != "" {
		d.OpenPanel = "new-identity"
	}
	s.UI.Render(w, "admin_identities.html", d)
}

func (s *Server) adminIdentityNew(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities", "new", "1"), http.StatusSeeOther)
}

func (s *Server) adminIdentityCreate(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	u, err := s.Auth.AdminCreateUser(
		r.Context(),
		r.PostFormValue("email"),
		r.PostFormValue("name"),
		r.PostFormValue("password"),
	)
	if err != nil {
		http.Redirect(w, r, s.Cfg.BasePath+"/admin/identities?new=1&err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+u.ID, "msg", "用户创建成功。"), http.StatusSeeOther)
}

func (s *Server) adminIdentityDetail(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	d := s.adminPage(w, r, sess, user, "identities", "用户详情")
	u, err := s.Store.GetUserByID(r.Context(), id)
	if err != nil {
		d.Title = "用户不存在"
		d.ErrMsg = "未找到该用户。"
		s.UI.Render(w, "admin_identity.html", d)
		return
	}
	au := s.toAdminUser(r, u)
	d.Ident = &au
	d.Title = u.Email
	d.S3Enabled = true
	d.IdentIsOwner = u.ID == d.OwnerID
	d.IdentIsAdmin = d.IdentIsOwner || s.Cfg.AdminEmails[strings.ToLower(u.Email)]
	d.IdentHasMFA = s.Auth.HasMFA(r.Context(), u.ID)
	if waCreds, err := s.Auth.ListWebAuthnCredentials(r.Context(), u.ID); err == nil {
		d.IdentWebAuthnCreds = toWebAuthnCredViews(waCreds)
	}

	sessions, _ := s.Store.ListActiveSessionsByUser(r.Context(), id)
	d.Sessions = make([]ui.AdminSession, 0, len(sessions))
	for _, x := range sessions {
		d.Sessions = append(d.Sessions, ui.AdminSession{
			ID:        x.ID,
			IssuedAt:  x.AuthenticatedAt.Format(time.RFC3339),
			ExpiresAt: x.ExpiresAt.Format(time.RFC3339),
			AAL:       x.AAL,
			IP:        x.IP,
		})
	}
	s.UI.Render(w, "admin_identity.html", d)
}

func (s *Server) adminIdentityTraits(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	target, err := s.Store.GetUserByID(r.Context(), id)
	if err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities", "err", "用户不存在。"), http.StatusSeeOther)
		return
	}
	err = s.Auth.UpdateProfile(r.Context(), target, r.PostFormValue("email"), r.PostFormValue("name"), target.Picture, true)
	if err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "msg", "用户资料已更新。"), http.StatusSeeOther)
}

func (s *Server) adminAvatarUpload(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.originMatches(r) {
		http.Error(w, "origin mismatch", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, is3.MaxFormBytes)
	if !s.csrfOK(r) {
		http.Error(w, "安全校验失败，请刷新页面后重试。", http.StatusForbidden)
		return
	}

	id := r.PathValue("id")
	back := s.Cfg.BasePath + "/admin/identities/" + id
	target, err := s.Store.GetUserByID(r.Context(), id)
	if err != nil {
		http.Redirect(w, r, flashURL(back, "err", "用户不存在。"), http.StatusSeeOther)
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		http.Redirect(w, r, flashURL(back, "err", "请选择头像图片文件。"), http.StatusSeeOther)
		return
	}
	defer file.Close()
	data, ctype, ext, errMsg := is3.ReadAvatarImage(file)
	if errMsg != "" {
		http.Redirect(w, r, flashURL(back, "err", errMsg), http.StatusSeeOther)
		return
	}

	oldPicture := target.Picture
	newURL, err := s.saveAvatar(target.ID, data, ctype, ext)
	if err != nil {
		http.Redirect(w, r, flashURL(back, "err", "头像存储失败，请稍后重试。"), http.StatusSeeOther)
		return
	}
	if err := s.Store.UpdateUserPicture(r.Context(), target.ID, newURL); err != nil {
		http.Redirect(w, r, flashURL(back, "err", err.Error()), http.StatusSeeOther)
		return
	}
	s.removeOldAvatar(target.ID, oldPicture, newURL)
	http.Redirect(w, r, flashURL(back, "msg", "头像已更新。"), http.StatusSeeOther)
}

func (s *Server) adminIdentityPassword(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	if err := s.Auth.AdminResetPassword(r.Context(), id, r.PostFormValue("password")); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "msg", "密码已重置，该账号的全部会话已注销。"), http.StatusSeeOther)
}

func (s *Server) adminIdentityMFAReset(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	if err := s.Auth.AdminResetMFA(r.Context(), id); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "msg", "已重置该用户的两步验证并撤销其全部会话。"), http.StatusSeeOther)
}

func (s *Server) adminIdentityWebAuthnDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	credID := r.PathValue("credID")
	if err := s.Auth.AdminDeleteWebAuthnCredential(r.Context(), id, credID); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "msg", "已移除该密钥并注销该用户的活跃会话。"), http.StatusSeeOther)
}

func (s *Server) adminIdentityState(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	state := r.PostFormValue("state")
	if state != "active" && state != "inactive" {
		http.Error(w, "bad state", http.StatusBadRequest)
		return
	}
	ownerID, _, _, _ := s.Auth.SiteOwner(r.Context())
	if state == "inactive" && id == ownerID {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err",
			"该账号为站点所有者，停用后将无法登录管理后台。请先转移站点所有权。"), http.StatusSeeOther)
		return
	}
	if err := s.Store.UpdateUserState(r.Context(), id, state); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	if state == "inactive" {
		_ = s.Store.RevokeAllUserSessions(r.Context(), id)
		_ = s.Store.RevokeTokensByUser(r.Context(), id)
	}
	label := map[string]string{"active": "启用", "inactive": "停用"}[state]
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "msg", "账号已"+label+"。"), http.StatusSeeOther)
}

func (s *Server) adminIdentityDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	ownerID, _, _, _ := s.Auth.SiteOwner(r.Context())
	if id == ownerID {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err",
			"该账号为站点所有者，删除后将无人能够登录管理后台。请先在另一账号的详情页选择「设为站点所有者」，再删除该账号。"), http.StatusSeeOther)
		return
	}
	if user.ID == id {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err", "无法删除当前登录的账号。"), http.StatusSeeOther)
		return
	}
	if err := s.Store.DeleteUser(r.Context(), id); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities", "msg", "用户已删除。"), http.StatusSeeOther)
}

func (s *Server) adminSessionRevoke(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	sid := r.PathValue("id")
	back := r.PostFormValue("identity")
	if err := s.Store.RevokeSession(r.Context(), sid); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+back, "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+back, "msg", "会话已注销。"), http.StatusSeeOther)
}

func (s *Server) adminSessionsRevokeAll(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	_ = s.Store.RevokeAllUserSessions(r.Context(), id)
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/identities/"+id, "msg", "该用户的全部会话已注销。"), http.StatusSeeOther)
}

func (s *Server) adminSetOwner(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PostFormValue("identity_id")
	back := s.Cfg.BasePath + "/admin/identities/" + id
	if err := s.Auth.TransferOwner(r.Context(), id); err != nil {
		http.Redirect(w, r, flashURL(back, "err", err.Error()), http.StatusSeeOther)
		return
	}
	target, _ := s.Store.GetUserByID(r.Context(), id)
	email := id
	if target != nil {
		email = target.Email
	}
	http.Redirect(w, r, flashURL(back, "msg", "站点所有权已转移至 "+email+"。"), http.StatusSeeOther)
}

// ---------- OIDC Clients ----------

func (s *Server) adminClients(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	d := s.adminPage(w, r, sess, user, "clients", "应用")
	d.Query = q
	cs, err := s.Store.ListClients(r.Context(), q)
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Clients = make([]ui.AdminClient, 0, len(cs))
	for _, c := range cs {
		d.Clients = append(d.Clients, toAdminClient(c))
	}
	d.Client = &ui.AdminClient{
		Scope:                   "openid profile email",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "client_secret_basic",
	}
	d.Themes = s.UI.ThemeList()
	if r.URL.Query().Get("new") != "" {
		d.OpenPanel = "new-client"
	}
	s.UI.Render(w, "admin_clients.html", d)
}

func (s *Server) adminClientNew(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/clients", "new", "1"), http.StatusSeeOther)
}

func (s *Server) adminClientEdit(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	d := s.adminPage(w, r, sess, user, "clients", "编辑应用")
	c, err := s.Store.GetClient(r.Context(), id)
	if err != nil {
		d.ErrMsg = "未找到该应用。"
	} else {
		ac := toAdminClient(c)
		d.Client = &ac
		d.Title = c.ClientName
		if d.Title == "" {
			d.Title = c.ClientID
		}
		d.ClientTheme = c.Theme
	}
	d.Themes = s.UI.ThemeList()
	s.UI.Render(w, "admin_client_form.html", d)
}

func authMethodFromForm(r *http.Request) string {
	switch m := r.PostFormValue("auth_method"); m {
	case "client_secret_basic", "client_secret_post", "none":
		return m
	}
	if r.PostFormValue("public") != "" {
		return "none"
	}
	return "client_secret_basic"
}

func clientFromFormInput(r *http.Request, id string) *store.OIDCClient {
	grants := []string{"authorization_code"}
	for _, g := range []string{"refresh_token", "client_credentials"} {
		if r.PostFormValue("grant_"+g) != "" {
			grants = append(grants, g)
		}
	}
	scope := strings.Join(splitLines(r.PostFormValue("scope")), " ")
	if scope == "" {
		scope = "openid profile email"
	}
	return &store.OIDCClient{
		ClientID:                id,
		ClientName:              strings.TrimSpace(r.PostFormValue("client_name")),
		RedirectURIs:            splitLines(r.PostFormValue("redirect_uris")),
		PostLogoutRedirectURIs:  splitLines(r.PostFormValue("post_logout_redirect_uris")),
		GrantTypes:              grants,
		ResponseTypes:           []string{"code"},
		Scope:                   scope,
		TokenEndpointAuthMethod: authMethodFromForm(r),
		SkipConsent:             r.PostFormValue("skip_consent") != "",
		Theme:                   strings.TrimSpace(r.PostFormValue("theme")),
	}
}

func (s *Server) adminClientCreate(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	fail := func(msg string) {
		http.Redirect(w, r, s.Cfg.BasePath+"/admin/clients?new=1&err="+url.QueryEscape(msg), http.StatusSeeOther)
	}
	c := clientFromFormInput(r, uuid.NewString())
	if len(c.RedirectURIs) == 0 {
		fail("请至少填写一个回调地址。")
		return
	}
	if c.Theme != "" && !s.UI.ValidTheme(c.Theme) {
		c.Theme = ""
	}
	var rawSecret string
	if c.TokenEndpointAuthMethod != "none" {
		sec, err := icrypto.RandomHex(32)
		if err != nil {
			fail("生成密钥失败。")
			return
		}
		hash, err := icrypto.HashPassword(sec)
		if err != nil {
			fail("生成密钥失败。")
			return
		}
		rawSecret = sec
		c.ClientSecretHash = hash
	}
	if err := s.Store.CreateClient(r.Context(), c); err != nil {
		fail("创建应用失败：" + err.Error())
		return
	}

	d := s.adminPage(w, r, sess, user, "clients", c.ClientName)
	if d.Title == "" {
		d.Title = c.ClientID
	}
	ac := toAdminClient(c)
	d.Client = &ac
	d.ClientTheme = c.Theme
	d.Themes = s.UI.ThemeList()
	d.Secret = rawSecret
	if rawSecret != "" {
		d.Msg = "应用创建成功。Client Secret 仅在此处显示一次，请立即保存。"
	} else {
		d.Msg = "公共客户端（PKCE）创建成功。"
	}
	s.UI.Render(w, "admin_client_form.html", d)
}

func (s *Server) adminClientUpdate(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	c := clientFromFormInput(r, id)
	if len(c.RedirectURIs) == 0 {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/clients/"+id, "err", "请至少填写一个回调地址。"), http.StatusSeeOther)
		return
	}
	if c.Theme != "" && !s.UI.ValidTheme(c.Theme) {
		c.Theme = ""
	}
	resetSecret := r.PostFormValue("action") == "reset_secret"
	var newSecret string
	if resetSecret && c.TokenEndpointAuthMethod != "none" {
		sec, err := icrypto.RandomHex(32)
		if err != nil {
			http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/clients/"+id, "err", "生成密钥失败。"), http.StatusSeeOther)
			return
		}
		hash, err := icrypto.HashPassword(sec)
		if err != nil {
			http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/clients/"+id, "err", "生成密钥失败。"), http.StatusSeeOther)
			return
		}
		newSecret = sec
		c.ClientSecretHash = hash
	}
	if err := s.Store.UpdateClient(r.Context(), c); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/clients/"+id, "err", err.Error()), http.StatusSeeOther)
		return
	}
	if resetSecret && newSecret != "" {
		d := s.adminPage(w, r, sess, user, "clients", c.ClientName)
		if d.Title == "" {
			d.Title = id
		}
		ac := toAdminClient(c)
		d.Client = &ac
		d.ClientTheme = c.Theme
		d.Themes = s.UI.ThemeList()
		d.Secret = newSecret
		d.Msg = "密钥已重置。新密钥仅显示一次，请立即填入应用配置。"
		s.UI.Render(w, "admin_client_form.html", d)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/clients/"+id, "msg", "应用设置已保存。"), http.StatusSeeOther)
}

func (s *Server) adminClientDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	if err := s.Store.DeleteClient(r.Context(), id); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/clients", "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/clients", "msg", "应用已删除。"), http.StatusSeeOther)
}

// ---------- Appearance & Templates ----------

func (s *Server) adminAppearance(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	d := s.adminPage(w, r, sess, user, "appearance", "外观")
	d.Subtitle = "门户登录页主题，可按应用单独设置"
	d.Themes = s.UI.ThemeList()
	d.DefaultTheme = s.defaultTheme(r.Context())
	d.ClientThemes, _ = s.Store.ListClientThemes(r.Context())
	cs, err := s.Store.ListClients(r.Context(), "")
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Clients = make([]ui.AdminClient, 0, len(cs))
	for _, c := range cs {
		d.Clients = append(d.Clients, toAdminClient(c))
	}
	s.UI.Render(w, "admin_appearance.html", d)
}

func (s *Server) adminAppearanceSetDefault(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	t := r.PostFormValue("theme")
	if !s.UI.ValidTheme(t) {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/appearance", "err", "主题不存在。"), http.StatusSeeOther)
		return
	}
	if err := s.Store.SetSetting(r.Context(), store.SettingDefaultTheme, t); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/appearance", "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/appearance", "msg", "默认主题已切换为「"+s.UI.ThemeLabel(t)+"」。"), http.StatusSeeOther)
}

func (s *Server) adminClientTheme(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := r.PathValue("id")
	t := r.PostFormValue("theme")
	if t != "" && !s.UI.ValidTheme(t) {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/appearance", "err", "主题不存在。"), http.StatusSeeOther)
		return
	}
	if err := s.Store.UpdateClientTheme(r.Context(), id, t); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/appearance", "err", err.Error()), http.StatusSeeOther)
		return
	}
	if t == "" {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/appearance", "msg", "该应用将使用全局默认主题。"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/appearance", "msg", "已为应用设置主题「"+s.UI.ThemeLabel(t)+"」。"), http.StatusSeeOther)
}

func (s *Server) adminReloadTemplates(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	back := s.Cfg.BasePath + "/admin/appearance"
	if ref := r.Header.Get("Referer"); strings.Contains(ref, "/admin/settings") {
		back = s.Cfg.BasePath + "/admin/settings"
	}
	if err := s.UI.Reload(); err != nil {
		log.Printf("template reload failed: %v", err)
		http.Redirect(w, r, flashURL(back, "err", "模板重载失败（已保留旧版）："+err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(back, "msg", "模板与主题已重新加载。"), http.StatusSeeOther)
}

// ---------- Mail & Site Settings ----------

func (s *Server) adminMail(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	d := s.adminPage(w, r, sess, user, "mail", "邮件")
	mails, err := s.Store.ListMailLogs(r.Context(), 20)
	if err != nil {
		d.ErrMsg = err.Error()
	}
	d.Msgs = make([]ui.AdminMailLog, 0, len(mails))
	for _, m := range mails {
		d.Msgs = append(d.Msgs, ui.AdminMailLog{
			ID:           m.ID,
			Recipient:    m.Recipient,
			TemplateType: m.TemplateType,
			Subject:      m.Subject,
			Status:       m.Status,
			ErrorMsg:     m.ErrorMsg,
			CreatedAt:    m.CreatedAt.Format(time.RFC3339),
		})
	}
	s.UI.Render(w, "admin_mail.html", d)
}

func (s *Server) adminSettings(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	d := s.adminPage(w, r, sess, user, "settings", "系统设置")
	d.AdminRegEnabled = s.Auth.RegistrationEnabled(r.Context())
	d.AdminEmailVerify = s.Auth.EmailVerificationEnabled(r.Context())
	dir, active, loadedAt := s.UI.Status()
	d.CustomTemplatesDir = dir
	d.CustomTemplatesActive = active
	d.TemplatesLoadedAt = loadedAt
	s.UI.Render(w, "admin_settings.html", d)
}

func (s *Server) adminSettingsSave(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	regEnabled := r.PostFormValue("registration_enabled") != ""
	verifyEnabled := r.PostFormValue("email_verification_enabled") != ""
	if err := s.Auth.SetSitePolicy(r.Context(), regEnabled, verifyEnabled); err != nil {
		http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/settings", "err", err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, flashURL(s.Cfg.BasePath+"/admin/settings", "msg", "站点策略已保存。"), http.StatusSeeOther)
}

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
