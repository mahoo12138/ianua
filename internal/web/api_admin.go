package web

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"ianua/internal/auth"
	icrypto "ianua/internal/crypto"
	is3 "ianua/internal/s3"
	"ianua/internal/store"
)

type apiAdminUserDTO struct {
	ID            string   `json:"id"`
	State         string   `json:"state"`
	Role          string   `json:"role"`
	Email         string   `json:"email"`
	Name          string   `json:"name"`
	Picture       string   `json:"picture"`
	EmailVerified bool     `json:"email_verified"`
	Credentials   []string `json:"credentials"`
	IsOwner       bool     `json:"is_owner"`
	IsAdmin       bool     `json:"is_admin"`
	CreatedAt     string   `json:"created_at"`
	UpdatedAt     string   `json:"updated_at"`
}

type apiAdminSessionDTO struct {
	ID                string `json:"id"`
	IssuedAt          string `json:"issued_at"`
	LastSeenAt        string `json:"last_seen_at"`
	ExpiresAt         string `json:"expires_at"`
	AbsoluteExpiresAt string `json:"absolute_expires_at"`
	AAL               string `json:"aal"`
	IP                string `json:"ip"`
	UserAgent         string `json:"user_agent"`
}

type apiAdminClientDTO struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	SkipConsent             bool     `json:"skip_consent"`
	Theme                   string   `json:"theme"`
	ClientURI               string   `json:"client_uri"`
	LogoURI                 string   `json:"logo_uri"`
	Description             string   `json:"description"`
	ShowInPortal            bool     `json:"show_in_portal"`
	AccessPolicy            string   `json:"access_policy"`
	AllowedGroupIDs         []string `json:"allowed_group_ids"`
	CreatedAt               string   `json:"created_at"`
	UpdatedAt               string   `json:"updated_at"`
}

type apiMailLogDTO struct {
	ID           string `json:"id"`
	Recipient    string `json:"recipient"`
	TemplateType string `json:"template_type"`
	Subject      string `json:"subject"`
	Status       string `json:"status"`
	ErrorMsg     string `json:"error_msg"`
	CreatedAt    string `json:"created_at"`
}

func (s *Server) toAPIAdminUser(r *http.Request, u *store.User, ownerID string) apiAdminUserDTO {
	creds, _ := s.Store.GetUserCredentialTypes(r.Context(), u)
	if creds == nil {
		creds = []string{}
	}
	isOwner := ownerID != "" && u.ID == ownerID
	role := u.Role
	if role == "" {
		role = "user"
	}
	return apiAdminUserDTO{
		ID:            u.ID,
		State:         u.State,
		Role:          role,
		Email:         u.Email,
		Name:          u.Name,
		Picture:       u.Picture,
		EmailVerified: u.EmailVerifiedAt != nil,
		Credentials:   creds,
		IsOwner:       isOwner,
		IsAdmin:       isOwner || role == "admin" || s.Auth.IsEnvAdmin(u),
		CreatedAt:     u.CreatedAt.Format(time.RFC3339),
		UpdatedAt:     u.UpdatedAt.Format(time.RFC3339),
	}
}

func toAPIAdminClient(c *store.OIDCClient, allowedGroupIDs ...string) apiAdminClientDTO {
	ru := c.RedirectURIs
	if ru == nil {
		ru = []string{}
	}
	pl := c.PostLogoutRedirectURIs
	if pl == nil {
		pl = []string{}
	}
	gt := c.GrantTypes
	if gt == nil {
		gt = []string{}
	}
	rt := c.ResponseTypes
	if rt == nil {
		rt = []string{}
	}
	policy := c.AccessPolicy
	if policy == "" {
		policy = "all"
	}
	gids := allowedGroupIDs
	if gids == nil {
		gids = []string{}
	}
	return apiAdminClientDTO{
		ClientID:                c.ClientID,
		ClientName:              c.ClientName,
		RedirectURIs:            ru,
		PostLogoutRedirectURIs:  pl,
		GrantTypes:              gt,
		ResponseTypes:           rt,
		Scope:                   c.Scope,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		SkipConsent:             c.SkipConsent,
		Theme:                   c.Theme,
		ClientURI:               c.ClientURI,
		LogoURI:                 c.LogoURI,
		Description:             c.Description,
		ShowInPortal:            c.ShowInPortal,
		AccessPolicy:            policy,
		AllowedGroupIDs:         gids,
		CreatedAt:               c.CreatedAt.Format(time.RFC3339),
		UpdatedAt:               c.UpdatedAt.Format(time.RFC3339),
	}
}

func toAPIMailLog(m *store.MailLog) apiMailLogDTO {
	return apiMailLogDTO{
		ID:           m.ID,
		Recipient:    m.Recipient,
		TemplateType: m.TemplateType,
		Subject:      m.Subject,
		Status:       m.Status,
		ErrorMsg:     m.ErrorMsg,
		CreatedAt:    m.CreatedAt.Format(time.RFC3339),
	}
}

func (s *Server) handleAPIAdminDashboard(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	ctx := r.Context()
	ownerID, ownerEmail, claimMode, claimedAt := s.Auth.SiteOwner(ctx)

	totalUsers, activeUsers, err := s.Store.CountUsers(ctx)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	clientsTotal, err := s.Store.CountClients(ctx)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	mailTotal, mailFailed, err := s.Store.CountMailLogs(ctx)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}

	users, _ := s.Store.ListUsers(ctx, "", 5)
	recentUsers := make([]apiAdminUserDTO, 0, len(users))
	for _, u := range users {
		recentUsers = append(recentUsers, s.toAPIAdminUser(r, u, ownerID))
	}

	mails, _ := s.Store.ListMailLogs(ctx, 5)
	recentMail := make([]apiMailLogDTO, 0, len(mails))
	for _, m := range mails {
		recentMail = append(recentMail, toAPIMailLog(m))
	}

	s.writeJSON(w, http.StatusOK, map[string]any{
		"owner": map[string]any{
			"id":         ownerID,
			"email":      ownerEmail,
			"claim_mode": claimMode,
			"claimed_at": claimedAt,
		},
		"is_owner": user.ID == ownerID,
		"counts": map[string]int{
			"users_total":   totalUsers,
			"users_active":  activeUsers,
			"clients_total": clientsTotal,
			"mail_total":    mailTotal,
			"mail_failed":   mailFailed,
		},
		"recent_users": recentUsers,
		"recent_mail":  recentMail,
	})
}

// ---------- Admin Users ----------

func (s *Server) handleAPIAdminUsersList(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	ctx := r.Context()
	q, page, pageSize := parsePagination(r)
	users, total, err := s.Store.ListUsersPaged(ctx, q, page, pageSize)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	ownerID, _, _, _ := s.Auth.SiteOwner(ctx)
	items := make([]apiAdminUserDTO, 0, len(users))
	for _, u := range users {
		items = append(items, s.toAPIAdminUser(r, u, ownerID))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *Server) handleAPIAdminUsersCreate(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	u, err := s.Auth.AdminCreateUser(r.Context(), body.Email, body.Name, body.Password)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.user.create", "success", "user", u.ID, map[string]any{"email": u.Email})
	ownerID, _, _, _ := s.Auth.SiteOwner(r.Context())
	s.writeJSON(w, http.StatusCreated, map[string]any{
		"user": s.toAPIAdminUser(r, u, ownerID),
	})
}

func (s *Server) handleAPIAdminUserDetail(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	u, err := s.Store.GetUserByID(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	ownerID, ownerEmail, _, _ := s.Auth.SiteOwner(ctx)
	dto := s.toAPIAdminUser(r, u, ownerID)

	sessions, _ := s.Store.ListActiveSessionsByUser(ctx, id)
	sessList := make([]apiAdminSessionDTO, 0, len(sessions))
	for _, x := range sessions {
		sessList = append(sessList, apiAdminSessionDTO{
			ID:                x.ID,
			IssuedAt:          x.AuthenticatedAt.Format(time.RFC3339),
			LastSeenAt:        x.LastSeenAt.Format(time.RFC3339),
			ExpiresAt:         x.ExpiresAt.Format(time.RFC3339),
			AbsoluteExpiresAt: x.AbsoluteExpiresAt.Format(time.RFC3339),
			AAL:               x.AAL,
			IP:                x.IP,
			UserAgent:         x.UserAgent,
		})
	}

	var waCreds []apiWebAuthnCredDTO
	if creds, err := s.Auth.ListWebAuthnCredentials(ctx, u.ID); err == nil {
		waCreds = toAPIWebAuthnCreds(creds)
	} else {
		waCreds = []apiWebAuthnCredDTO{}
	}

	userGroups, _ := s.Store.ListUserGroups(ctx, u.ID)
	userGroupDTOs := make([]apiGroupDTO, 0, len(userGroups))
	for _, g := range userGroups {
		userGroupDTOs = append(userGroupDTOs, toAPIGroupDTO(g))
	}
	allGroups, _ := s.Store.ListGroups(ctx)
	allGroupDTOs := make([]apiGroupDTO, 0, len(allGroups))
	for _, g := range allGroups {
		allGroupDTOs = append(allGroupDTOs, toAPIGroupDTO(g))
	}

	extList, _ := s.Store.ListExternalIdentitiesByUser(ctx, u.ID)
	extDTOs := make([]apiExternalIdentityDTO, 0, len(extList))
	for _, e := range extList {
		extDTOs = append(extDTOs, apiExternalIdentityDTO{
			ID:              e.ID,
			ProviderID:      e.ProviderID,
			ProviderSlug:    e.ProviderSlug,
			ProviderName:    e.ProviderName,
			ProviderKind:    e.ProviderKind,
			ProviderIcon:    e.ProviderIcon,
			ProviderSubject: e.ProviderSubject,
			ProviderEmail:   e.ProviderEmail,
			AccountName:     e.AccountName,
			AccountAvatar:   e.AccountAvatar,
			CreatedAt:       e.CreatedAt.Format(time.RFC3339),
			LastUsedAt:      e.LastUsedAt.Format(time.RFC3339),
		})
	}

	s.writeJSON(w, http.StatusOK, map[string]any{
		"user":                  dto,
		"avatar_upload_enabled": true,
		"has_mfa":               s.Auth.HasMFA(ctx, u.ID),
		"admin_via_env":         s.Auth.IsEnvAdmin(u),
		"groups":                userGroupDTOs,
		"all_groups":            allGroupDTOs,
		"sessions":              sessList,
		"webauthn_credentials":  waCreds,
		"external_identities":   extDTOs,
		"owner": map[string]any{
			"id":    ownerID,
			"email": ownerEmail,
		},
	})
}

func (s *Server) handleAPIAdminUserRole(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requireOwner(w, r, actor) {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	var body struct {
		Role string `json:"role"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	role := strings.TrimSpace(body.Role)
	if id == actor.ID && role != "admin" {
		s.writeAPIError(w, http.StatusBadRequest, "self_demote_forbidden", "无法取消当前登录管理员的管理权限。")
		return
	}
	if err := s.Auth.AdminSetUserRole(ctx, id, role); err != nil {
		s.writeDomainError(w, err)
		return
	}
	u, err := s.Store.GetUserByID(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	ownerID, _, _, _ := s.Auth.SiteOwner(ctx)
	s.audit(r, actor, "admin.user.role", "success", "user", u.ID, map[string]any{"role": role})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"user": s.toAPIAdminUser(r, u, ownerID),
	})
}

func (s *Server) handleAPIAdminUserGroupsSet(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	if _, ok := s.requireManageableTargetUser(w, r, actor, id); !ok {
		return
	}
	var body struct {
		GroupIDs []string `json:"group_ids"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	if err := s.Store.SetUserGroups(ctx, id, body.GroupIDs); err != nil {
		s.writeDomainError(w, err)
		return
	}
	groups, err := s.Store.ListUserGroups(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	out := make([]apiGroupDTO, 0, len(groups))
	for _, g := range groups {
		out = append(out, toAPIGroupDTO(g))
	}
	s.audit(r, actor, "admin.user.groups", "success", "user", id, map[string]any{"group_count": len(out)})
	s.writeJSON(w, http.StatusOK, map[string]any{"groups": out})
}

func (s *Server) handleAPIAdminUserPatch(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	target, ok := s.requireManageableTargetUser(w, r, actor, id)
	if !ok {
		return
	}
	var body struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	if normEmail, err := auth.ValidateEmail(body.Email); err == nil && !strings.EqualFold(strings.TrimSpace(target.Email), normEmail) {
		if !s.requirePrivileged(w, sess) {
			return
		}
		if s.Auth.IsReservedAdminEmail(normEmail) && !s.Auth.IsOwner(ctx, actor) {
			s.writeDomainError(w, auth.ErrOwnerRequired)
			return
		}
	}
	if err := s.Auth.UpdateProfile(ctx, target, body.Email, body.Name, target.Picture, true); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.user.update", "success", "user", target.ID, map[string]any{"email": target.Email})
	ownerID, _, _, _ := s.Auth.SiteOwner(ctx)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"user": s.toAPIAdminUser(r, target, ownerID),
	})
}

func (s *Server) handleAPIAdminUserAvatarUpload(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	if !s.originMatches(r) {
		s.writeAPIError(w, http.StatusForbidden, "origin_mismatch", "请求来源校验失败。")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, is3.MaxFormBytes)
	if !s.csrfOK(r) {
		s.writeAPIError(w, http.StatusForbidden, "csrf_invalid", "安全校验失败，请刷新页面后重试。")
		return
	}

	ctx := r.Context()
	id := r.PathValue("id")
	target, ok := s.requireManageableTargetUser(w, r, actor, id)
	if !ok {
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_avatar", "请选择头像图片文件。")
		return
	}
	defer file.Close()

	data, ctype, ext, errMsg := is3.ReadAvatarImage(file)
	if errMsg != "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_avatar", errMsg)
		return
	}

	oldPicture := target.Picture
	newURL, err := s.saveAvatar(target.ID, data, ctype, ext)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "internal_error", "头像存储失败，请稍后重试。")
		return
	}
	if err := s.Store.UpdateUserPicture(ctx, target.ID, newURL); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.removeOldAvatar(target.ID, oldPicture, newURL)
	s.audit(r, actor, "admin.user.avatar_update", "success", "user", target.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"picture": newURL})
}

func (s *Server) handleAPIAdminUserPassword(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	id := r.PathValue("id")
	if _, ok := s.requireManageableTargetUser(w, r, actor, id); !ok {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	if err := s.Auth.AdminResetPassword(r.Context(), id, body.Password); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.user.password_reset", "success", "user", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminUserMFAReset(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	id := r.PathValue("id")
	if _, ok := s.requireManageableTargetUser(w, r, actor, id); !ok {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	if err := s.Auth.AdminResetMFA(r.Context(), id); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.user.mfa_reset", "success", "user", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminUserWebAuthnDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	id := r.PathValue("id")
	if _, ok := s.requireManageableTargetUser(w, r, actor, id); !ok {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	credID := r.PathValue("credID")
	if err := s.Auth.AdminDeleteWebAuthnCredential(r.Context(), id, credID); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.user.webauthn_delete", "success", "user", id, map[string]any{"cred_id": credID})
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminUserConnectionDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	id := r.PathValue("id")
	if _, ok := s.requireManageableTargetUser(w, r, actor, id); !ok {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	connID := strings.TrimSpace(r.PathValue("connID"))
	if err := s.Store.DeleteExternalIdentity(r.Context(), id, connID); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.user.oauth_unbind", "success", "user", id, map[string]any{"connection_id": connID})
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminUserState(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	if _, ok := s.requireManageableTargetUser(w, r, actor, id); !ok {
		return
	}
	var body struct {
		State string `json:"state"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	if body.State != "active" && body.State != "inactive" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_state", "状态值仅支持 active 或 inactive。")
		return
	}
	ownerID, _, _, _ := s.Auth.SiteOwner(ctx)
	if body.State == "inactive" && id == ownerID {
		s.writeAPIError(w, http.StatusBadRequest, "owner_protected", "该账号为站点所有者，停用后将无法登录管理后台。请先转移站点所有权。")
		return
	}
	if err := s.Store.UpdateUserState(ctx, id, body.State); err != nil {
		s.writeDomainError(w, err)
		return
	}
	if body.State == "inactive" {
		_ = s.Store.RevokeAllUserSessions(ctx, id)
		_ = s.Store.RevokeTokensByUser(ctx, id)
	}
	s.audit(r, actor, "admin.user.state", "success", "user", id, map[string]any{"state": body.State})
	s.writeJSON(w, http.StatusOK, map[string]any{"state": body.State})
}

func (s *Server) handleAPIAdminUserDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	if _, ok := s.requireManageableTargetUser(w, r, user, id); !ok {
		return
	}
	ownerID, _, _, _ := s.Auth.SiteOwner(ctx)
	if id == ownerID {
		s.writeAPIError(w, http.StatusBadRequest, "owner_protected", "该账号为站点所有者，删除后将无人能够登录管理后台。请先转移站点所有权。")
		return
	}
	if user.ID == id {
		s.writeAPIError(w, http.StatusBadRequest, "self_delete_forbidden", "无法删除当前登录的账号。")
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	if err := s.Store.DeleteUser(ctx, id); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "admin.user.delete", "success", "user", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminUserSessionsRevokeAll(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	id := r.PathValue("id")
	if _, ok := s.requireManageableTargetUser(w, r, actor, id); !ok {
		return
	}
	if err := s.Store.RevokeAllUserSessions(r.Context(), id); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.user.sessions_revoke", "success", "user", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminSessionRevoke(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	ctx := r.Context()
	sid := r.PathValue("id")
	targetSess, err := s.Store.GetSessionByID(ctx, sid)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	if _, ok := s.requireManageableTargetUser(w, r, actor, targetSess.UserID); !ok {
		return
	}
	if err := s.Store.RevokeSession(ctx, sid); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.session.revoke", "success", "session", sid, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminOwnerTransfer(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requireOwner(w, r, actor) {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	var body struct {
		UserID string `json:"user_id"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	targetID := strings.TrimSpace(body.UserID)
	if err := s.Auth.TransferOwner(r.Context(), actor, targetID); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.owner.transfer", "success", "user", targetID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- Admin Clients ----------

type apiClientInput struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	Scope                   string   `json:"scope"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	SkipConsent             bool     `json:"skip_consent"`
	Theme                   string   `json:"theme"`
	ClientURI               string   `json:"client_uri"`
	LogoURI                 *string  `json:"logo_uri"`
	Description             string   `json:"description"`
	ShowInPortal            *bool    `json:"show_in_portal"`
	AccessPolicy            string   `json:"access_policy"`
	AllowedGroupIDs         []string `json:"allowed_group_ids"`
}

func clientLogoOwnerKey(clientID string) string {
	return "client-" + icrypto.SHA256Hex(clientID)[:16]
}

func validateHTTPURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", true
	}
	if len(s) > 512 {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	return s, true
}

func validateLogoURI(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", true
	}
	if len(s) > 512 {
		return "", false
	}
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") {
		return s, true
	}
	return validateHTTPURL(s)
}

func cleanURIList(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ' '
		}) {
			p := strings.TrimSpace(part)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

var (
	oidcCustomSchemeRe   = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,63}$`)
	oidcForbiddenSchemes = map[string]bool{
		"javascript": true,
		"data":       true,
		"vbscript":   true,
		"file":       true,
		"blob":       true,
		"about":      true,
		"mailto":     true,
		"tel":        true,
	}
)

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func validateOIDCRedirectURI(raw string, allowInsecureHTTP, allowNativeCustomScheme bool) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 1024 || strings.ContainsAny(s, " \t\r\n") || strings.Contains(s, "#") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if oidcForbiddenSchemes[scheme] {
		return false
	}
	switch scheme {
	case "https":
		return u.Host != "" && u.User == nil
	case "http":
		if u.Host == "" || u.User != nil {
			return false
		}
		return allowInsecureHTTP || isLoopbackHost(u.Hostname())
	default:
		if !allowNativeCustomScheme {
			return false
		}
		return oidcCustomSchemeRe.MatchString(scheme) && (u.Host != "" || u.Path != "")
	}
}

func (s *Server) buildClientFromAPIInput(in apiClientInput, id string, existing *store.OIDCClient) (*store.OIDCClient, int, string, string) {
	redirects := cleanURIList(in.RedirectURIs)
	if len(redirects) == 0 {
		return nil, http.StatusBadRequest, "invalid_redirect_uris", "请至少填写一个回调地址。"
	}
	postLogouts := cleanURIList(in.PostLogoutRedirectURIs)

	grants := []string{"authorization_code"}
	for _, g := range in.GrantTypes {
		if (g == "refresh_token" || g == "client_credentials") && !slices.Contains(grants, g) {
			grants = append(grants, g)
		}
	}

	authMethod := strings.TrimSpace(in.TokenEndpointAuthMethod)
	switch authMethod {
	case "client_secret_basic", "client_secret_post", "none":
	default:
		authMethod = "client_secret_basic"
	}

	allowHTTP := s.Cfg.DevMode || s.Cfg.IsInsecureIssuer()
	isPublicNative := authMethod == "none"
	for _, uri := range redirects {
		if !validateOIDCRedirectURI(uri, allowHTTP, isPublicNative) {
			return nil, http.StatusBadRequest, "invalid_redirect_uris", "回调地址无效：禁止包含 # 片段或危险协议，生产环境仅支持 https://（或本地回环 http://localhost / 127.0.0.1）。"
		}
	}
	for _, uri := range postLogouts {
		if !validateOIDCRedirectURI(uri, allowHTTP, isPublicNative) {
			return nil, http.StatusBadRequest, "invalid_redirect_uris", "登出后跳转地址无效：禁止包含 # 片段或危险协议，生产环境仅支持 https://（或本地回环 http://）。"
		}
	}

	scope := strings.Join(cleanURIList([]string{in.Scope}), " ")
	if scope == "" {
		scope = "openid profile email"
	}

	theme := strings.TrimSpace(in.Theme)
	if theme != "" && !s.UI.ValidTheme(theme) {
		return nil, http.StatusBadRequest, "invalid_theme", "主题不存在。"
	}

	clientURI, ok := validateHTTPURL(in.ClientURI)
	if !ok {
		return nil, http.StatusBadRequest, "invalid_request", "应用主页 URL 无效（需为 http:// 或 https://）。"
	}

	logoURI := ""
	if existing != nil {
		logoURI = existing.LogoURI
	}
	if in.LogoURI != nil {
		l, ok := validateLogoURI(*in.LogoURI)
		if !ok {
			return nil, http.StatusBadRequest, "invalid_request", "应用图标 URL 无效。"
		}
		logoURI = l
	}

	desc := strings.TrimSpace(in.Description)
	if utf8.RuneCountInString(desc) > 200 {
		desc = string([]rune(desc)[:200])
	}

	showInPortal := true
	if existing != nil {
		showInPortal = existing.ShowInPortal
	}
	if in.ShowInPortal != nil {
		showInPortal = *in.ShowInPortal
	}

	policy := strings.TrimSpace(in.AccessPolicy)
	if policy != "groups" {
		policy = "all"
	}

	return &store.OIDCClient{
		ClientID:                id,
		ClientName:              strings.TrimSpace(in.ClientName),
		RedirectURIs:            redirects,
		PostLogoutRedirectURIs:  postLogouts,
		GrantTypes:              grants,
		ResponseTypes:           []string{"code"},
		Scope:                   scope,
		TokenEndpointAuthMethod: authMethod,
		SkipConsent:             in.SkipConsent,
		Theme:                   theme,
		ClientURI:               clientURI,
		LogoURI:                 logoURI,
		AccessPolicy:            policy,
		ShowInPortal:            showInPortal,
		Description:             desc,
	}, 0, "", ""
}

func (s *Server) handleAPIAdminClientsList(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	ctx := r.Context()
	q, page, pageSize := parsePagination(r)
	clients, total, err := s.Store.ListClientsPaged(ctx, q, page, pageSize)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]apiAdminClientDTO, 0, len(clients))
	for _, c := range clients {
		gids, _ := s.Store.ListClientAllowedGroupIDs(ctx, c.ClientID)
		items = append(items, toAPIAdminClient(c, gids...))
	}
	allGroups, _ := s.Store.ListGroups(ctx)
	groupDTOs := make([]apiGroupDTO, 0, len(allGroups))
	for _, g := range allGroups {
		groupDTOs = append(groupDTOs, toAPIGroupDTO(g))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"items":      items,
		"total":      total,
		"page":       page,
		"page_size":  pageSize,
		"issuer":     s.Cfg.OIDCIssuer,
		"site_base":  s.Cfg.PublicBaseURL,
		"all_groups": groupDTOs,
	})
}

func (s *Server) handleAPIAdminClientsCreate(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var in apiClientInput
	if !s.decodeJSONBody(w, r, 32<<10, &in) {
		return
	}
	c, status, code, msg := s.buildClientFromAPIInput(in, uuid.NewString(), nil)
	if code != "" {
		s.writeAPIError(w, status, code, msg)
		return
	}

	var rawSecret string
	if c.TokenEndpointAuthMethod != "none" {
		sec, err := icrypto.RandomHex(32)
		if err != nil {
			s.writeAPIError(w, http.StatusInternalServerError, "internal_error", "生成密钥失败。")
			return
		}
		hash, err := icrypto.HashPasswordContext(r.Context(), sec)
		if err != nil {
			s.writeDomainError(w, err)
			return
		}
		rawSecret = sec
		c.ClientSecretHash = hash
	}
	ctx := r.Context()
	if err := s.Store.CreateClient(ctx, c); err != nil {
		s.writeDomainError(w, err)
		return
	}
	if len(in.AllowedGroupIDs) > 0 {
		_ = s.Store.SetClientAllowedGroups(ctx, c.ClientID, in.AllowedGroupIDs)
	}
	gids, _ := s.Store.ListClientAllowedGroupIDs(ctx, c.ClientID)
	s.audit(r, actor, "admin.client.create", "success", "client", c.ClientID, map[string]any{"client_name": c.ClientName})
	s.writeJSON(w, http.StatusCreated, map[string]any{
		"client":        toAPIAdminClient(c, gids...),
		"client_secret": rawSecret,
	})
}

func (s *Server) handleAPIAdminClientDetail(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	c, err := s.Store.GetClient(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	gids, _ := s.Store.ListClientAllowedGroupIDs(ctx, id)
	allGroups, _ := s.Store.ListGroups(ctx)
	groupDTOs := make([]apiGroupDTO, 0, len(allGroups))
	for _, g := range allGroups {
		groupDTOs = append(groupDTOs, toAPIGroupDTO(g))
	}
	issuer := s.Cfg.OIDCIssuer
	s.writeJSON(w, http.StatusOK, map[string]any{
		"client":     toAPIAdminClient(c, gids...),
		"all_groups": groupDTOs,
		"issuer":     issuer,
		"site_base":  s.Cfg.PublicBaseURL,
		"endpoints": map[string]string{
			"discovery":     issuer + "/.well-known/openid-configuration",
			"jwks":          issuer + "/.well-known/jwks.json",
			"authorization": issuer + "/oauth2/auth",
			"token":         issuer + "/oauth2/token",
			"userinfo":      issuer + "/userinfo",
			"introspection": issuer + "/oauth2/introspect",
			"revocation":    issuer + "/oauth2/revoke",
			"end_session":   issuer + "/oauth2/sessions/logout",
		},
		"themes": s.UI.ThemeList(),
	})
}

func (s *Server) handleAPIAdminClientPatch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	existing, err := s.Store.GetClient(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	var in apiClientInput
	if !s.decodeJSONBody(w, r, 32<<10, &in) {
		return
	}
	c, status, code, msg := s.buildClientFromAPIInput(in, id, existing)
	if code != "" {
		s.writeAPIError(w, status, code, msg)
		return
	}
	if err := s.Store.UpdateClient(ctx, c); err != nil {
		s.writeDomainError(w, err)
		return
	}
	if in.AllowedGroupIDs != nil {
		if err := s.Store.SetClientAllowedGroups(ctx, id, in.AllowedGroupIDs); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	updated, err := s.Store.GetClient(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	gids, _ := s.Store.ListClientAllowedGroupIDs(ctx, id)
	s.audit(r, actor, "admin.client.update", "success", "client", id, map[string]any{"client_name": updated.ClientName})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"client": toAPIAdminClient(updated, gids...),
	})
}

func (s *Server) handleAPIAdminClientLogoUpload(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	if !s.originMatches(r) {
		s.writeAPIError(w, http.StatusForbidden, "origin_mismatch", "请求来源校验失败。")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, is3.MaxFormBytes)
	if !s.csrfOK(r) {
		s.writeAPIError(w, http.StatusForbidden, "csrf_invalid", "安全校验失败，请刷新页面后重试。")
		return
	}

	ctx := r.Context()
	id := r.PathValue("id")
	existing, err := s.Store.GetClient(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_avatar", "请选择应用图标图片文件。")
		return
	}
	defer file.Close()

	data, ctype, ext, errMsg := is3.ReadAvatarImage(file)
	if errMsg != "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_avatar", errMsg)
		return
	}

	ownerKey := clientLogoOwnerKey(id)
	oldLogo := existing.LogoURI
	newURL, err := s.saveAvatar(ownerKey, data, ctype, ext)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "internal_error", "图标存储失败，请稍后重试。")
		return
	}
	if err := s.Store.UpdateClientLogo(ctx, id, newURL); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.removeOldAvatar(ownerKey, oldLogo, newURL)
	s.audit(r, actor, "admin.client.logo_update", "success", "client", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"logo_uri": newURL})
}

func (s *Server) handleAPIAdminClientLogoDelete(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	existing, err := s.Store.GetClient(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	if existing.LogoURI == "" {
		s.writeJSON(w, http.StatusOK, map[string]any{"logo_uri": ""})
		return
	}
	oldLogo := existing.LogoURI
	if err := s.Store.UpdateClientLogo(ctx, id, ""); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.removeOldAvatar(clientLogoOwnerKey(id), oldLogo, "")
	s.audit(r, actor, "admin.client.logo_delete", "success", "client", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"logo_uri": ""})
}

func (s *Server) handleAPIAdminClientSecretReset(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requirePrivileged(w, sess) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	c, err := s.Store.GetClient(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	if c.TokenEndpointAuthMethod == "none" {
		s.writeAPIError(w, http.StatusBadRequest, "client_public_no_secret", "公共客户端（PKCE）不使用密钥。")
		return
	}
	sec, err := icrypto.RandomHex(32)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "internal_error", "生成密钥失败。")
		return
	}
	hash, err := icrypto.HashPasswordContext(ctx, sec)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	c.ClientSecretHash = hash
	if err := s.Store.UpdateClient(ctx, c); err != nil {
		s.writeDomainError(w, err)
		return
	}
	gids, _ := s.Store.ListClientAllowedGroupIDs(ctx, id)
	s.audit(r, actor, "admin.client.secret_reset", "success", "client", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"client":        toAPIAdminClient(c, gids...),
		"client_secret": sec,
	})
}

func (s *Server) handleAPIAdminClientThemePatch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	id := r.PathValue("id")
	var body struct {
		Theme string `json:"theme"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	t := strings.TrimSpace(body.Theme)
	if t != "" && !s.UI.ValidTheme(t) {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_theme", "主题不存在。")
		return
	}
	if err := s.Store.UpdateClientTheme(r.Context(), id, t); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.client.theme", "success", "client", id, map[string]any{"theme": t})
	s.writeJSON(w, http.StatusOK, map[string]any{"theme": t})
}

func (s *Server) handleAPIAdminClientDelete(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	ctx := r.Context()
	id := r.PathValue("id")
	existing, _ := s.Store.GetClient(ctx, id)
	if err := s.Store.DeleteClient(ctx, id); err != nil {
		s.writeDomainError(w, err)
		return
	}
	if existing != nil && existing.LogoURI != "" {
		s.removeOldAvatar(clientLogoOwnerKey(id), existing.LogoURI, "")
	}
	s.audit(r, actor, "admin.client.delete", "success", "client", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- Admin Appearance, Templates, Mail & Settings ----------

func (s *Server) handleAPIAdminAppearance(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	ctx := r.Context()
	cs, err := s.Store.ListClients(ctx, "")
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	clients := make([]apiAdminClientDTO, 0, len(cs))
	for _, c := range cs {
		clients = append(clients, toAPIAdminClient(c))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"default_theme":        s.defaultTheme(ctx),
		"branding":             s.branding(ctx),
		"themes":               s.UI.ThemeList(),
		"clients":              clients,
		"theme_upload_enabled": s.Cfg.AllowThemeUpload,
	})
}

func (s *Server) handleAPIAdminDefaultThemePatch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		Theme string `json:"theme"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	t := strings.TrimSpace(body.Theme)
	if !s.UI.ValidTheme(t) {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_theme", "主题不存在。")
		return
	}
	if err := s.Store.SetSetting(r.Context(), store.SettingDefaultTheme, t); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.theme.default", "success", "theme", t, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"default_theme": t})
}

func (s *Server) handleAPIAdminTemplatesReload(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	if err := s.UI.Reload(); err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "template_reload_failed", "模板重载失败（已保留旧版）："+err.Error())
		return
	}
	dir, active, loadedAt := s.UI.Status()
	s.audit(r, actor, "admin.templates.reload", "success", "templates", "site", nil)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"custom_templates_dir":    dir,
		"custom_templates_active": active,
		"templates_loaded_at":     loadedAt,
	})
}

func (s *Server) handleAPIAdminMailList(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	q, page, pageSize := parsePagination(r)
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	mails, total, err := s.Store.ListMailLogsPaged(r.Context(), q, status, page, pageSize)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]apiMailLogDTO, 0, len(mails))
	for _, m := range mails {
		items = append(items, toAPIMailLog(m))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *Server) handleAPIAdminSettingsGet(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	ctx := r.Context()
	dir, active, loadedAt := s.UI.Status()
	idleH, maxH := s.Auth.SessionPolicy(ctx)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"registration_enabled":       s.Auth.RegistrationEnabled(ctx),
		"email_verification_enabled": s.Auth.EmailVerificationEnabled(ctx),
		"email_login_enabled":        s.Auth.EmailLoginEnabled(ctx),
		"session_idle_hours":         idleH,
		"session_max_hours":          maxH,
		"custom_templates_dir":       dir,
		"custom_templates_active":    active,
		"templates_loaded_at":        loadedAt,
	})
}

func (s *Server) handleAPIAdminSettingsPatch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		RegistrationEnabled      bool  `json:"registration_enabled"`
		EmailVerificationEnabled bool  `json:"email_verification_enabled"`
		EmailLoginEnabled        *bool `json:"email_login_enabled"`
		SessionIdleHours         *int  `json:"session_idle_hours"`
		SessionMaxHours          *int  `json:"session_max_hours"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	ctx := r.Context()
	curIdle, curMax := s.Auth.SessionPolicy(ctx)
	nextIdle := curIdle
	nextMax := curMax
	if body.SessionIdleHours != nil {
		nextIdle = *body.SessionIdleHours
	}
	if body.SessionMaxHours != nil {
		nextMax = *body.SessionMaxHours
	}
	if body.SessionIdleHours != nil || body.SessionMaxHours != nil {
		if err := s.Auth.SetSessionPolicy(ctx, nextIdle, nextMax); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	if err := s.Auth.SetSitePolicy(ctx, body.RegistrationEnabled, body.EmailVerificationEnabled); err != nil {
		s.writeDomainError(w, err)
		return
	}
	if body.EmailLoginEnabled != nil {
		if err := s.Auth.SetEmailLoginEnabled(ctx, *body.EmailLoginEnabled); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	idleH, maxH := s.Auth.SessionPolicy(ctx)
	emailLogin := s.Auth.EmailLoginEnabled(ctx)
	s.audit(r, actor, "admin.settings.update", "success", "settings", "site", map[string]any{
		"registration_enabled":       body.RegistrationEnabled,
		"email_verification_enabled": body.EmailVerificationEnabled,
		"email_login_enabled":        emailLogin,
		"session_idle_hours":         idleH,
		"session_max_hours":          maxH,
	})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"registration_enabled":       body.RegistrationEnabled,
		"email_verification_enabled": body.EmailVerificationEnabled,
		"email_login_enabled":        emailLogin,
		"session_idle_hours":         idleH,
		"session_max_hours":          maxH,
	})
}
