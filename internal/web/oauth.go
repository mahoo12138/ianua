package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/op"
	"ianua/internal/store"
	"ianua/internal/ui"
)

const consentRememberTTL = 30 * 24 * time.Hour

func (s *Server) handleConsent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	authReqID := strings.TrimSpace(r.URL.Query().Get("auth_req"))
	if authReqID == "" && r.Method == http.MethodPost {
		authReqID = strings.TrimSpace(r.PostFormValue("auth_req"))
	}
	if authReqID == "" {
		http.Redirect(w, r, s.Cfg.UIURL("/"), http.StatusSeeOther)
		return
	}

	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?auth_req="+url.QueryEscape(authReqID)), http.StatusSeeOther)
		return
	}

	ar, err := s.Store.GetAuthRequest(ctx, authReqID)
	if err != nil {
		d := s.newPageData(w, r, "授权请求失效", "error")
		d.Error = "该授权请求已过期或无效，请返回应用重新发起登录。"
		s.renderAuthPage(w, r, "error.html", d)
		return
	}
	client, err := s.Store.GetClient(ctx, ar.ClientID)
	if err != nil {
		d := s.newPageData(w, r, "应用不存在", "error")
		d.Error = "未找到请求授权的 OIDC 客户端。"
		s.renderAuthPage(w, r, "error.html", d)
		return
	}

	if !s.checkClientAccess(ctx, user.ID, client.ClientID) {
		s.renderClientAccessDenied(w, r, ar, client)
		return
	}

	if r.Method == http.MethodGet {
		forceConsent := slices.Contains(ar.Prompt, "consent")
		if !forceConsent {
			if client.SkipConsent || s.hasValidConsent(r, user.ID, client.ClientID, ar.Scopes) {
				s.completeAndCallback(w, r, sess, ar)
				return
			}
			if slices.Contains(ar.Prompt, "none") {
				s.redirectOIDCError(w, r, ar, "consent_required", "end-user consent required")
				return
			}
		}

		uv := s.userView(user)
		d := s.newPageData(w, r, "授权访问", "consent")
		d.Subtitle = describeOIDCClient(client)
		d.AuthReqID = ar.ID
		d.ClientName = clientDisplayLabel(client)
		d.ClientID = client.ClientID
		if logoURI, ok := validateLogoURI(client.LogoURI); ok {
			d.ClientLogoURI = logoURI
		}
		d.Scopes = scopeItems(ar.Scopes)
		d.Session = &ui.SessionView{ID: sess.ID, Identity: uv}
		d.Identity = uv.Traits
		d.Theme = s.pickTheme(w, r, client.ClientID)
		s.renderAuthPage(w, r, "consent.html", d)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}

	if r.PostFormValue("decision") == "reject" {
		s.redirectOIDCError(w, r, ar, "access_denied", "user denied authorization request")
		return
	}

	scopes := ar.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}
	_ = s.Store.UpsertConsent(ctx, user.ID, client.ClientID, scopes, time.Now().UTC().Add(consentRememberTTL))
	s.completeAndCallback(w, r, sess, ar)
}

func (s *Server) hasValidConsent(r *http.Request, userID, clientID string, requested []string) bool {
	granted, ok, err := s.Store.GetValidConsent(r.Context(), userID, clientID)
	if err != nil || !ok {
		return false
	}
	for _, sc := range requested {
		if !slices.Contains(granted, sc) {
			return false
		}
	}
	return true
}

func (s *Server) checkClientAccess(ctx context.Context, userID, clientID string) bool {
	allowed, err := s.Store.UserAllowedForClient(ctx, userID, clientID)
	return err == nil && allowed
}

func (s *Server) renderClientAccessDenied(w http.ResponseWriter, r *http.Request, ar *store.OIDCAuthRequest, client *store.OIDCClient) {
	if ar != nil && slices.Contains(ar.Prompt, "none") {
		s.redirectOIDCError(w, r, ar, "access_denied", "user is not in an allowed group")
		return
	}
	d := s.newPageData(w, r, "无权访问", "error")
	if client != nil {
		d.Subtitle = clientDisplayLabel(client)
		d.Theme = s.pickTheme(w, r, client.ClientID)
	}
	d.ErrCode = "group_access_denied"
	d.Error = "您当前所属分组无权访问此应用（" + clientDisplayLabel(client) + "），请联系管理员开通权限。"
	s.renderAuthPageStatus(w, r, http.StatusForbidden, "error.html", d)
}

func (s *Server) completeAndCallback(w http.ResponseWriter, r *http.Request, sess *store.Session, ar *store.OIDCAuthRequest) {
	if !s.checkClientAccess(r.Context(), sess.UserID, ar.ClientID) {
		client, _ := s.Store.GetClient(r.Context(), ar.ClientID)
		s.renderClientAccessDenied(w, r, ar, client)
		return
	}
	scopes := ar.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}
	if err := s.Store.CompleteAuthRequest(r.Context(), ar.ID, sess.UserID, sess.ID, sess.AuthenticatedAt, sess.AMR, sess.AAL, scopes); err != nil {
		d := s.newPageData(w, r, "授权失败", "error")
		d.Error = err.Error()
		s.renderAuthPage(w, r, "error.html", d)
		return
	}
	ctx := op.ContextWithIssuer(r.Context(), s.Cfg.OIDCIssuer)
	cb := op.AuthCallbackURL(s.OIDCProvider)(ctx, ar.ID)
	http.Redirect(w, r, cb, http.StatusSeeOther)
}

func (s *Server) redirectOIDCError(w http.ResponseWriter, r *http.Request, ar *store.OIDCAuthRequest, errCode, desc string) {
	_ = s.Store.DeleteAuthRequest(r.Context(), ar.ID)
	u, err := url.Parse(ar.RedirectURI)
	if err != nil {
		d := s.newPageData(w, r, "授权拒绝", "error")
		d.Error = desc
		s.renderAuthPage(w, r, "error.html", d)
		return
	}
	q := u.Query()
	q.Set("error", errCode)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if ar.State != "" {
		q.Set("state", ar.State)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func describeOIDCClient(c *store.OIDCClient) string {
	if c != nil && c.ClientURI != "" {
		if u, err := url.Parse(c.ClientURI); err == nil && u.Host != "" {
			return "来自 " + u.Host + " 的请求"
		}
	}
	return "第三方应用请求访问您的账户"
}

var scopeText = map[string][2]string{
	"openid":         {"确认身份", "用于确认您为同一账号"},
	"profile":        {"基本资料", "昵称、头像等公开信息"},
	"email":          {"邮箱地址", "您的邮箱地址及验证状态"},
	"offline":        {"长期授权", "在您离开后仍可访问（刷新令牌）"},
	"offline_access": {"长期授权", "在您离开后仍可访问（刷新令牌）"},
	"phone":          {"手机号", "您绑定的手机号码"},
	"address":        {"地址信息", "您保存的联系地址"},
	"groups":         {"用户组", "您所属的组与角色"},
}

func scopeItems(scopes []string) []ui.ScopeItem {
	out := make([]ui.ScopeItem, 0, len(scopes))
	for _, s := range scopes {
		if t, ok := scopeText[s]; ok {
			out = append(out, ui.ScopeItem{Name: s, Label: t[0], Desc: t[1]})
			continue
		}
		out = append(out, ui.ScopeItem{Name: s, Label: s, Desc: "应用自定义的权限范围"})
	}
	return out
}
