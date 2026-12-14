package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ianua/internal/auth"
	"ianua/internal/captcha"
	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
)

type apiErrorBody struct {
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
}

type apiErrorResp struct {
	Error apiErrorBody `json:"error"`
}

func (s *Server) writeAPIError(w http.ResponseWriter, status int, code, msg string) {
	s.writeJSON(w, status, apiErrorResp{
		Error: apiErrorBody{
			Code:    code,
			Message: msg,
		},
	})
}

func (s *Server) writeAPIErrorFields(w http.ResponseWriter, status int, code, msg string, fields map[string]string) {
	s.writeJSON(w, status, apiErrorResp{
		Error: apiErrorBody{
			Code:    code,
			Message: msg,
			Fields:  fields,
		},
	})
}

func (s *Server) writeDomainError(w http.ResponseWriter, err error) {
	status, code, msg := mapDomainError(err)
	s.writeAPIError(w, status, code, msg)
}

func mapDomainError(err error) (status int, code, msg string) {
	switch {
	case errors.Is(err, auth.ErrRateLimited):
		return http.StatusTooManyRequests, "rate_limited", err.Error()
	case errors.Is(err, icrypto.ErrArgon2Busy):
		return http.StatusServiceUnavailable, "service_busy", err.Error()
	case errors.Is(err, auth.ErrPrivilegedRequired):
		return http.StatusForbidden, "reauth_required", err.Error()
	case errors.Is(err, auth.ErrInvalidCredentials):
		return http.StatusBadRequest, "invalid_credentials", err.Error()
	case errors.Is(err, auth.ErrRegistrationDisabled):
		return http.StatusForbidden, "registration_disabled", err.Error()
	case errors.Is(err, auth.ErrRegistrationFailed):
		return http.StatusBadRequest, "registration_failed", err.Error()
	case errors.Is(err, auth.ErrInvalidCode):
		return http.StatusBadRequest, "invalid_code", err.Error()
	case errors.Is(err, auth.ErrMFAChallengeInvalid):
		return http.StatusUnauthorized, "mfa_challenge_invalid", err.Error()
	case errors.Is(err, captcha.ErrCaptchaUnfinished):
		return http.StatusBadRequest, "captcha_unfinished", err.Error()
	case errors.Is(err, captcha.ErrCaptchaFailed):
		return http.StatusBadRequest, "captcha_failed", err.Error()
	case errors.Is(err, captcha.ErrCaptchaUnavailable):
		return http.StatusServiceUnavailable, "captcha_unavailable", err.Error()
	case errors.Is(err, auth.ErrCurrentPasswordInvalid):
		return http.StatusBadRequest, "current_password_invalid", err.Error()
	case errors.Is(err, auth.ErrInvalidEmail):
		return http.StatusBadRequest, "invalid_email", err.Error()
	case errors.Is(err, auth.ErrEmailExists), errors.Is(err, store.ErrEmailExists):
		return http.StatusConflict, "email_exists", auth.ErrEmailExists.Error()
	case errors.Is(err, auth.ErrWeakPassword):
		return http.StatusBadRequest, "weak_password", err.Error()
	case errors.Is(err, auth.ErrInvalidName):
		return http.StatusBadRequest, "invalid_name", err.Error()
	case errors.Is(err, auth.ErrInvalidPicture):
		return http.StatusBadRequest, "invalid_picture", err.Error()
	case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
		return http.StatusConflict, "totp_already_enabled", err.Error()
	case errors.Is(err, auth.ErrTOTPNotEnabled):
		return http.StatusBadRequest, "totp_not_enabled", err.Error()
	case errors.Is(err, auth.ErrMFACodeInvalid):
		return http.StatusBadRequest, "mfa_code_invalid", err.Error()
	case errors.Is(err, auth.ErrWebAuthnCloned):
		return http.StatusBadRequest, "webauthn_cloned", err.Error()
	case errors.Is(err, auth.ErrWebAuthnChallengeInvalid):
		return http.StatusBadRequest, "webauthn_challenge_invalid", err.Error()
	case errors.Is(err, auth.ErrWebAuthnKindInvalid):
		return http.StatusBadRequest, "webauthn_kind_invalid", err.Error()
	case errors.Is(err, auth.ErrWebAuthnInvalid):
		return http.StatusBadRequest, "webauthn_invalid", err.Error()
	case errors.Is(err, auth.ErrInvalidOwner):
		return http.StatusBadRequest, "invalid_owner", err.Error()
	case errors.Is(err, auth.ErrInactiveOwner):
		return http.StatusBadRequest, "inactive_owner", err.Error()
	case errors.Is(err, auth.ErrInvalidSessionPolicy):
		return http.StatusBadRequest, "invalid_session_policy", err.Error()
	case errors.Is(err, auth.ErrInvalidRole):
		return http.StatusBadRequest, "invalid_role", err.Error()
	case errors.Is(err, auth.ErrOwnerProtected):
		return http.StatusBadRequest, "owner_protected", err.Error()
	case errors.Is(err, auth.ErrOwnerRequired):
		return http.StatusForbidden, "owner_required", err.Error()
	case errors.Is(err, auth.ErrReservedAdminEmail):
		return http.StatusForbidden, "reserved_admin_email", err.Error()
	case errors.Is(err, auth.ErrEmailUnchanged):
		return http.StatusBadRequest, "email_unchanged", err.Error()
	case errors.Is(err, auth.ErrEmailChangeVerifyRequired):
		return http.StatusBadRequest, "email_change_verification_required", err.Error()
	case errors.Is(err, auth.ErrInvitationInvalid):
		return http.StatusBadRequest, "invitation_invalid", err.Error()
	case errors.Is(err, auth.ErrInvitationEmailMismatch):
		return http.StatusBadRequest, "invitation_email_mismatch", err.Error()
	case errors.Is(err, auth.ErrNoPasskeys):
		return http.StatusBadRequest, "no_passkeys", err.Error()
	case errors.Is(err, auth.ErrEmailLoginDisabled):
		return http.StatusForbidden, "email_login_disabled", err.Error()
	case errors.Is(err, auth.ErrOAuthProviderDisabled):
		return http.StatusBadRequest, "oauth_provider_disabled", err.Error()
	case errors.Is(err, auth.ErrOAuthStateInvalid):
		return http.StatusBadRequest, "oauth_state_invalid", err.Error()
	case errors.Is(err, auth.ErrOAuthEmailConflict):
		return http.StatusConflict, "oauth_email_conflict", err.Error()
	case errors.Is(err, auth.ErrOAuthEmailRequired):
		return http.StatusBadRequest, "oauth_email_required", err.Error()
	case errors.Is(err, auth.ErrOAuthSignupDisabled):
		return http.StatusForbidden, "oauth_signup_disabled", err.Error()
	case errors.Is(err, auth.ErrExternalIdentityTaken):
		return http.StatusConflict, "external_identity_taken", err.Error()
	case errors.Is(err, auth.ErrLastLoginMethod):
		return http.StatusBadRequest, "last_login_method", err.Error()
	case errors.Is(err, store.ErrOAuthSlugExists):
		return http.StatusConflict, "oauth_slug_exists", "该提供商标识（Slug）已存在。"
	case errors.Is(err, store.ErrActiveKeyProtected):
		return http.StatusBadRequest, "active_key_protected", "当前正在使用的签名密钥不可删除，请先执行轮换。"
	case errors.Is(err, store.ErrGroupExists):
		return http.StatusConflict, "group_exists", "该分组名称已存在。"
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "not_found", "资源不存在。"
	default:
		return http.StatusInternalServerError, "internal_error", "系统内部错误。"
	}
}

func (s *Server) apiAuth(h func(http.ResponseWriter, *http.Request, *store.Session, *store.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, user := s.currentSession(r)
		if sess == nil || user == nil {
			s.writeAPIError(w, http.StatusUnauthorized, "unauthenticated", "登录会话已失效，请重新登录。")
			return
		}
		h(w, r, sess, user)
	}
}

func (s *Server) apiAdmin(h func(http.ResponseWriter, *http.Request, *store.Session, *store.User)) http.HandlerFunc {
	return s.apiAuth(func(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
		if !s.Auth.IsAdmin(r.Context(), user) {
			s.writeAPIError(w, http.StatusForbidden, "forbidden", "当前账号不具备管理权限。")
			return
		}
		h(w, r, sess, user)
	})
}

func (s *Server) apiWriteGuard(w http.ResponseWriter, r *http.Request) bool {
	if !s.originMatches(r) {
		s.writeAPIError(w, http.StatusForbidden, "origin_mismatch", "请求来源校验失败。")
		return false
	}
	if !s.csrfOK(r) {
		s.writeAPIError(w, http.StatusForbidden, "csrf_invalid", "安全校验失败，请刷新页面后重试。")
		return false
	}
	return true
}

func (s *Server) apiPublicMutation(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.apiWriteGuard(w, r) {
			return
		}
		h(w, r)
	}
}

func (s *Server) apiAuthMutation(h func(http.ResponseWriter, *http.Request, *store.Session, *store.User)) http.HandlerFunc {
	return s.apiAuth(func(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
		if !s.apiWriteGuard(w, r) {
			return
		}
		h(w, r, sess, user)
	})
}

func (s *Server) apiAdminMutation(h func(http.ResponseWriter, *http.Request, *store.Session, *store.User)) http.HandlerFunc {
	return s.apiAdmin(func(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
		if !s.apiWriteGuard(w, r) {
			return
		}
		h(w, r, sess, user)
	})
}

func (s *Server) requirePrivileged(w http.ResponseWriter, sess *store.Session) bool {
	if !s.Auth.IsPrivileged(sess) {
		s.writeDomainError(w, auth.ErrPrivilegedRequired)
		return false
	}
	return true
}

func (s *Server) requireOwner(w http.ResponseWriter, r *http.Request, actor *store.User) bool {
	if !s.Auth.IsOwner(r.Context(), actor) {
		s.writeDomainError(w, auth.ErrOwnerRequired)
		return false
	}
	return true
}

// requireManageableTargetUser enforces role hierarchy on user-targeted admin mutations:
// - The site owner can manage all users.
// - Non-owner admins cannot modify the site owner or any other admin account.
func (s *Server) requireManageableTargetUser(w http.ResponseWriter, r *http.Request, actor *store.User, targetID string) (*store.User, bool) {
	ctx := r.Context()
	target, err := s.Store.GetUserByID(ctx, targetID)
	if err != nil {
		s.writeDomainError(w, err)
		return nil, false
	}
	if s.Auth.IsOwner(ctx, actor) {
		return target, true
	}
	if s.Auth.IsOwner(ctx, target) {
		s.writeAPIError(w, http.StatusForbidden, "owner_required", "仅站点所有者可操作站点所有者账号。")
		return nil, false
	}
	if target.ID != actor.ID && s.Auth.IsAdmin(ctx, target) {
		s.writeAPIError(w, http.StatusForbidden, "owner_required", "仅站点所有者可操作其他管理员账号。")
		return nil, false
	}
	return target, true
}

func (s *Server) decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "请求体格式无效。")
		return false
	}
	return true
}

func parsePagination(r *http.Request) (q string, page, pageSize int) {
	vals := r.URL.Query()
	q = strings.TrimSpace(vals.Get("q"))
	page = 1
	pageSize = 20
	if p, err := strconv.Atoi(vals.Get("page")); err == nil && p > 0 {
		page = p
	}
	if ps, err := strconv.Atoi(vals.Get("page_size")); err == nil && ps > 0 {
		pageSize = ps
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return q, page, pageSize
}

type apiUserDTO struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	Picture       string `json:"picture"`
	EmailVerified bool   `json:"email_verified"`
	Role          string `json:"role"`
	IsAdmin       bool   `json:"is_admin"`
	IsOwner       bool   `json:"is_owner"`
	HasPassword   bool   `json:"has_password"`
	HasPasskey    bool   `json:"has_passkey"`
}

type apiSessionDTO struct {
	ID              string `json:"id"`
	AAL             string `json:"aal"`
	Privileged      bool   `json:"privileged"`
	PrivilegedUntil string `json:"privileged_until"`
}

func (s *Server) toAPIUserDTO(r *http.Request, u *store.User) apiUserDTO {
	ctx := r.Context()
	role := u.Role
	if role == "" {
		role = "user"
	}
	return apiUserDTO{
		ID:            u.ID,
		Email:         u.Email,
		Name:          u.Name,
		Picture:       u.Picture,
		EmailVerified: u.EmailVerifiedAt != nil,
		Role:          role,
		IsAdmin:       s.Auth.IsAdmin(ctx, u),
		IsOwner:       s.Auth.IsOwner(ctx, u),
		HasPassword:   u.PasswordHash != "",
		HasPasskey:    s.Auth.HasPasskey(ctx, u.ID),
	}
}

func (s *Server) toAPISessionDTO(sess *store.Session) apiSessionDTO {
	return apiSessionDTO{
		ID:              sess.ID,
		AAL:             sess.AAL,
		Privileged:      s.Auth.IsPrivileged(sess),
		PrivilegedUntil: s.Auth.PrivilegedUntil(sess).Format(time.RFC3339),
	}
}

func (s *Server) handleAPIBootstrap(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	csrf := s.csrfToken(w, r)
	branding := s.branding(ctx)
	resp := map[string]any{
		"csrf_token":                 csrf,
		"site_name":                  branding.SiteName,
		"branding":                   branding,
		"base_path":                  s.Cfg.BasePath,
		"public_base_url":            s.Cfg.PublicBaseURL,
		"oidc_issuer":                s.Cfg.OIDCIssuer,
		"site_uninitialized":         s.Auth.SiteUninitialized(ctx),
		"registration_enabled":       s.Auth.RegistrationEnabled(ctx),
		"email_verification_enabled": s.Auth.EmailVerificationEnabled(ctx),
		"authenticated":              false,
	}
	if sess, user := s.currentSession(r); sess != nil && user != nil {
		resp["authenticated"] = true
		resp["user"] = s.toAPIUserDTO(r, user)
		resp["session"] = s.toAPISessionDTO(sess)
	}
	s.writeJSON(w, http.StatusOK, resp)
}
