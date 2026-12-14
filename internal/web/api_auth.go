package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/zitadel/oidc/v3/pkg/op"
	"ianua/internal/auth"
	"ianua/internal/store"
	"ianua/internal/ui"
)

func (s *Server) renderAuthPage(w http.ResponseWriter, r *http.Request, pageName string, d *ui.PageData) {
	s.renderAuthPageStatus(w, r, http.StatusOK, pageName, d)
}

func (s *Server) renderAuthPageStatus(w http.ResponseWriter, r *http.Request, status int, pageName string, d *ui.PageData) {
	d.Prefix = s.Cfg.BasePath
	d.ContextJSON = ui.MarshalContextJSON(s.buildAuthContext(r, d))
	s.UI.RenderStatus(w, status, pageName, d)
}

func (s *Server) buildAuthContext(r *http.Request, d *ui.PageData) ui.AuthContext {
	flow := d.Kind
	if flow == "" {
		flow = "login"
	}
	base := s.Cfg.BasePath
	errText := d.ErrMsg
	if errText == "" {
		errText = d.Error
	}

	var sessionUser *ui.AuthUserDTO
	if d.Session != nil && d.Session.Identity != nil {
		u := d.Session.Identity
		name := strings.TrimSpace(u.Name)
		if name == "" {
			name = u.Email
		}
		initial := "?"
		if runes := []rune(name); len(runes) > 0 {
			initial = strings.ToUpper(string(runes[0]))
		}
		sessionUser = &ui.AuthUserDTO{
			ID:            u.ID,
			Email:         u.Email,
			Name:          u.Name,
			Picture:       u.Picture,
			Initial:       initial,
			EmailVerified: u.EmailVerifiedAt != nil,
		}
	}

	params := map[string]any{
		"email":            d.Email,
		"name":             d.Name,
		"auth_req":         d.AuthReqID,
		"return_to":        d.ReturnTo,
		"reauth":           d.Reauth,
		"recovery_step":    d.RecoveryStep,
		"email_verified":   d.EmailVerified,
		"mfa_mode":         d.MFAMode,
		"mfa_has_totp":     d.MFAHasTOTP,
		"mfa_has_webauthn": d.MFAHasWebAuthn,
		"mfa_has_recovery": d.MFAHasRecovery,
		"client_name":      d.ClientName,
		"client_id":        d.ClientID,
		"client_logo_uri":  d.ClientLogoURI,
		"oidc_logout":      d.OIDCLogoutToken,
		"invite":           d.InviteToken,
		"invite_valid":     d.InviteValid,
		"invite_email":     d.InviteEmail,
		"invite_note":      d.InviteNote,
		"login_mode":       d.LoginMode,
		"magic_token":      d.MagicToken,
	}
	if len(d.Scopes) > 0 {
		params["scopes"] = d.Scopes
	} else {
		params["scopes"] = []ui.ScopeItem{}
	}

	return ui.AuthContext{
		APIVersion: 2,
		Flow:       flow,
		Locale:     d.Locale,
		BasePath:   base,
		CSRFToken:  d.CSRF,
		Theme:      d.Theme,
		Branding:   d.Branding,
		Policy: ui.AuthPolicyContext{
			SiteUninitialized:        d.SiteUninitialized,
			RegistrationEnabled:      d.RegistrationEnabled,
			EmailVerificationEnabled: d.EmailVerificationEnabled,
			EmailLoginEnabled:        d.EmailLoginEnabled,
		},
		Captcha: ui.AuthCaptchaContext{
			Enabled:      d.CaptchaEnabled,
			ChallengeURL: d.CaptchaChallenge,
		},
		Passkey: ui.AuthPasskeyContext{
			Enabled: d.PasskeyEnabled && !d.Reauth,
		},
		OAuthProviders: s.buildAuthOAuthProviders(r, flow, d),
		Params:         params,
		State: ui.AuthStateContext{
			Title:        d.Title,
			Subtitle:     d.Subtitle,
			Msg:          d.Msg,
			ErrorMessage: errText,
			ErrorCode:    d.ErrCode,
			ErrorSubject: d.Subject,
			SessionUser:  sessionUser,
		},
		URLs: map[string]string{
			"home":         base + "/",
			"login":        base + "/login",
			"registration": base + "/registration",
			"recovery":     base + "/recovery",
			"verification": base + "/verification",
			"mfa":          base + "/mfa",
			"consent":      base + "/consent",
			"logout":       base + "/logout",
		},
	}
}

func (s *Server) handleAPIAuthFlow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	kind := strings.TrimSpace(q.Get("kind"))
	switch kind {
	case "login", "registration", "mfa", "recovery", "verification", "consent", "logout", "error":
	case "":
		kind = "login"
	default:
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "不支持的认证流程类型。")
		return
	}

	d := s.newPageData(w, r, "", kind)
	d.AuthReqID = strings.TrimSpace(q.Get("auth_req"))
	d.ReturnTo = s.safeReturnTo(q.Get("return_to"))
	d.Msg = q.Get("msg")
	d.ErrMsg = q.Get("err")
	sess, user := s.currentSession(r)

	switch kind {
	case "login":
		d.Title = "登录"
		d.Reauth = q.Get("reauth") == "1"
		d.PasskeyEnabled = !d.Reauth
		if d.Reauth {
			if sess == nil || user == nil {
				s.writeAPIError(w, http.StatusUnauthorized, "unauthenticated", "登录会话已失效，请重新登录。")
				return
			}
			d.Title = "确认身份"
			d.Subtitle = "请输入当前密码以继续敏感操作"
			d.Email = user.Email
		} else if d.AuthReqID != "" {
			ar, err := s.Store.GetAuthRequest(ctx, d.AuthReqID)
			if err != nil {
				s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "该登录请求已过期或无效。")
				return
			}
			if c, err := s.Store.GetClient(ctx, ar.ClientID); err == nil {
				d.ClientName = clientDisplayLabel(c)
				d.ClientID = c.ClientID
				d.Subtitle = "继续前往 " + d.ClientName
				d.Theme = s.pickTheme(w, r, c.ClientID)
			}
		} else if d.SiteUninitialized {
			d.Title = "开始使用"
		}
		if !d.Reauth {
			mode := strings.TrimSpace(q.Get("mode"))
			switch mode {
			case "magic":
				if s.Auth.EmailLoginEnabled(ctx) {
					d.Title = "邮件快捷登录"
					d.LoginMode = "magic"
					d.MagicToken = strings.TrimSpace(q.Get("token"))
					d.PasskeyEnabled = false
				} else if d.ErrMsg == "" {
					d.ErrMsg = auth.ErrEmailLoginDisabled.Error()
				}
			case "email":
				if s.Auth.EmailLoginEnabled(ctx) {
					d.Title = "邮箱无密码登录"
					d.LoginMode = "email"
					d.PasskeyEnabled = false
					if q.Get("step") == "confirm" {
						d.RecoveryStep = "confirm"
						d.Email = strings.TrimSpace(q.Get("email"))
					} else {
						d.RecoveryStep = "request"
					}
				} else if d.ErrMsg == "" {
					d.ErrMsg = auth.ErrEmailLoginDisabled.Error()
				}
			}
		}
	case "registration":
		d.Title = "创建账号"
		if d.SiteUninitialized {
			d.Title = "开始使用"
		}
		if inviteTok := strings.TrimSpace(q.Get("invite")); inviteTok != "" {
			d.InviteToken = inviteTok
			if inv, err := s.Auth.ValidateInvitation(ctx, inviteTok); err == nil {
				d.InviteValid = true
				d.InviteEmail = inv.Email
				d.InviteNote = inv.Note
				if inv.Email != "" {
					d.Email = inv.Email
				}
			} else if d.ErrMsg == "" {
				d.ErrMsg = err.Error()
			}
		}
	case "mfa":
		d.Title = "两步验证"
		rawTok := s.readMFACookie(r)
		ch, u, err := s.Auth.GetMFAChallenge(ctx, rawTok)
		if err != nil {
			s.clearMFACookie(w)
			s.writeDomainError(w, err)
			return
		}
		d.Subtitle = u.Email
		d.MFAHasTOTP = s.Auth.IsTOTPEnabled(ctx, u.ID)
		d.MFAHasWebAuthn = s.Auth.HasWebAuthnMFA(ctx, u.ID)
		d.MFAHasRecovery = s.Auth.RemainingRecoveryCodes(ctx, u.ID) > 0
		d.MFAMode = strings.TrimSpace(q.Get("mode"))
		if ch.OIDCReqID != "" {
			if ar, err := s.Store.GetAuthRequest(ctx, ch.OIDCReqID); err == nil {
				d.Theme = s.pickTheme(w, r, ar.ClientID)
			}
		}
	case "recovery":
		d.Title = "找回密码"
		step := q.Get("step")
		if step != "confirm" {
			step = "request"
		}
		d.RecoveryStep = step
	case "verification":
		if sess == nil || user == nil {
			s.writeAPIError(w, http.StatusUnauthorized, "unauthenticated", "登录会话已失效，请重新登录。")
			return
		}
		d.Title = "验证邮箱"
		d.Email = user.Email
		d.EmailVerified = user.EmailVerifiedAt != nil
	case "consent":
		if sess == nil || user == nil {
			s.writeAPIError(w, http.StatusUnauthorized, "unauthenticated", "登录会话已失效，请重新登录。")
			return
		}
		if d.AuthReqID == "" {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "缺少 auth_req 参数。")
			return
		}
		ar, err := s.Store.GetAuthRequest(ctx, d.AuthReqID)
		if err != nil {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "该授权请求已过期或无效。")
			return
		}
		c, err := s.Store.GetClient(ctx, ar.ClientID)
		if err != nil {
			s.writeAPIError(w, http.StatusNotFound, "not_found", "未找到请求授权的 OIDC 客户端。")
			return
		}
		if !s.checkClientAccess(ctx, user.ID, c.ClientID) {
			s.writeAPIError(w, http.StatusForbidden, "group_access_denied", "您当前所属分组无权访问此应用（"+clientDisplayLabel(c)+"），请联系管理员开通权限。")
			return
		}
		uv := s.userView(user)
		d.Title = "授权访问"
		d.Subtitle = describeOIDCClient(c)
		d.ClientName = clientDisplayLabel(c)
		d.ClientID = c.ClientID
		if logoURI, ok := validateLogoURI(c.LogoURI); ok {
			d.ClientLogoURI = logoURI
		}
		d.Scopes = scopeItems(ar.Scopes)
		d.Session = &ui.SessionView{ID: sess.ID, Identity: uv}
		d.Theme = s.pickTheme(w, r, c.ClientID)
	case "logout":
		d.Title = "退出登录"
		d.OIDCLogoutToken = strings.TrimSpace(q.Get("oidc_logout"))
		if d.OIDCLogoutToken != "" {
			if payload, ok := s.OIDCStorage.DecodeLogoutToken(d.OIDCLogoutToken); ok && payload.ClientID != "" {
				if c, err := s.Store.GetClient(ctx, payload.ClientID); err == nil {
					d.ClientName = clientDisplayLabel(c)
					d.ClientID = c.ClientID
					d.Theme = s.pickTheme(w, r, c.ClientID)
				}
			}
		}
		if sess != nil && user != nil {
			d.Session = &ui.SessionView{ID: sess.ID, Identity: s.userView(user)}
		}
	case "error":
		d.Title = "发生错误"
		d.Error = q.Get("msg")
		if d.Error == "" {
			d.Error = "认证过程中发生未知错误。"
		}
		d.Subject = q.Get("subject")
	}

	s.writeJSON(w, http.StatusOK, s.buildAuthContext(r, d))
}

func (s *Server) handleAPIAuthLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		AuthReq  string `json:"auth_req"`
		ReturnTo string `json:"return_to"`
		Reauth   bool   `json:"reauth"`
		Altcha   string `json:"altcha"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	if s.Captcha.Enabled() {
		if err := s.Captcha.Verify(body.Altcha); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}

	ctx := r.Context()
	authReqID := strings.TrimSpace(body.AuthReq)
	returnTo := s.safeReturnTo(body.ReturnTo)

	if body.Reauth {
		sess, user := s.currentSession(r)
		if sess == nil || user == nil {
			s.writeAPIError(w, http.StatusUnauthorized, "unauthenticated", "登录会话已失效，请重新登录。")
			return
		}
		if err := s.Auth.ReauthenticatePassword(ctx, sess, user, body.Password, s.clientIP(r)); err != nil {
			s.audit(r, user, "auth.reauth", "failure", "user", user.ID, map[string]any{"err": err.Error()})
			s.writeDomainError(w, err)
			return
		}
		s.audit(r, user, "auth.reauth", "success", "user", user.ID, nil)
		target := returnTo
		if target == "" {
			target = s.Cfg.BasePath + "/settings"
		}
		s.writeJSON(w, http.StatusOK, map[string]any{
			"status":   "authenticated",
			"redirect": target,
		})
		return
	}

	res, err := s.Auth.LoginPasswordFor(ctx, body.Email, body.Password, s.clientIP(r), r.UserAgent(), returnTo, authReqID)
	if err != nil {
		s.audit(r, nil, "auth.login.password", "failure", "user", "", map[string]any{"email": strings.TrimSpace(body.Email), "err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, res.User, "auth.login.password", "success", "user", res.User.ID, map[string]any{"mfa_required": res.MFARequired})
	if res.MFARequired {
		csrf := s.clearSessionCookie(w)
		s.setMFACookie(w, res.RawMFAToken)
		s.writeJSON(w, http.StatusOK, map[string]any{
			"status":     "mfa_required",
			"redirect":   s.Cfg.BasePath + "/mfa",
			"csrf_token": csrf,
		})
		return
	}
	s.clearMFACookie(w)
	csrf := s.setSessionCookie(w, r, res.RawSessionToken)
	target := s.postLoginTargetPath(res.NeedsVerification, authReqID, returnTo)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"status":             "authenticated",
		"needs_verification": res.NeedsVerification,
		"redirect":           target,
		"csrf_token":         csrf,
	})
}

func (s *Server) handleAPIAuthEmailLoginRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		AuthReq  string `json:"auth_req"`
		ReturnTo string `json:"return_to"`
		Altcha   string `json:"altcha"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	if s.Captcha.Enabled() {
		if err := s.Captcha.Verify(body.Altcha); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	authReqID := strings.TrimSpace(body.AuthReq)
	returnTo := s.safeReturnTo(body.ReturnTo)
	matched, err := s.Auth.RequestEmailLogin(r.Context(), body.Email, authReqID, returnTo, s.clientIP(r))
	if err != nil {
		s.audit(r, nil, "auth.login.email_request", "failure", "user", "", map[string]any{"email": strings.TrimSpace(body.Email), "err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	st := "success"
	if !matched {
		st = "failure"
	}
	s.audit(r, nil, "auth.login.email_request", st, "user", "", map[string]any{"email": strings.TrimSpace(body.Email), "matched": matched})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"step":  "confirm",
		"email": strings.TrimSpace(body.Email),
	})
}

func (s *Server) handleAPIAuthEmailLoginConfirm(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Code     string `json:"code"`
		Token    string `json:"token"`
		AuthReq  string `json:"auth_req"`
		ReturnTo string `json:"return_to"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	ctx := r.Context()
	authReqID := strings.TrimSpace(body.AuthReq)
	returnTo := s.safeReturnTo(body.ReturnTo)

	var (
		res    *auth.AuthResult
		err    error
		action = "auth.login.email_code"
	)
	if tok := strings.TrimSpace(body.Token); tok != "" {
		action = "auth.login.email_magic"
		res, err = s.Auth.ConfirmEmailMagicToken(ctx, tok, s.clientIP(r), r.UserAgent(), returnTo, authReqID)
	} else {
		res, err = s.Auth.ConfirmEmailLoginCode(ctx, body.Email, body.Code, s.clientIP(r), r.UserAgent(), returnTo, authReqID)
	}
	if err != nil {
		s.audit(r, nil, action, "failure", "user", "", map[string]any{"email": strings.TrimSpace(body.Email), "err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, res.User, action, "success", "user", res.User.ID, map[string]any{"mfa_required": res.MFARequired})
	if res.MFARequired {
		csrf := s.clearSessionCookie(w)
		s.setMFACookie(w, res.RawMFAToken)
		s.writeJSON(w, http.StatusOK, map[string]any{
			"status":     "mfa_required",
			"redirect":   s.Cfg.BasePath + "/mfa",
			"csrf_token": csrf,
		})
		return
	}
	s.clearMFACookie(w)
	csrf := s.setSessionCookie(w, r, res.RawSessionToken)
	target := s.postLoginTargetPath(res.NeedsVerification, authReqID, returnTo)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"status":             "authenticated",
		"needs_verification": res.NeedsVerification,
		"redirect":           target,
		"csrf_token":         csrf,
	})
}

func (s *Server) postLoginTargetPath(needsVerification bool, authReqID, returnTo string) string {
	if needsVerification {
		to := s.Cfg.BasePath + "/verification"
		if authReqID != "" {
			to += "?auth_req=" + url.QueryEscape(authReqID)
		}
		return to
	}
	if authReqID != "" {
		return s.Cfg.BasePath + "/consent?auth_req=" + url.QueryEscape(authReqID)
	}
	if safe := s.safeReturnTo(returnTo); safe != "" {
		return safe
	}
	return s.Cfg.BasePath + "/welcome"
}

func (s *Server) handleAPIAuthPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	chID, opts, err := s.Auth.BeginPasskeyLogin(r.Context(), s.clientIP(r))
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"publicKey":    opts.Response,
	})
}

func (s *Server) handleAPIAuthPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var body waLoginFinishReq
	if !s.decodeJSONBody(w, r, maxWebAuthnJSONBytes, &body) {
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body.Credential))
	if err != nil {
		s.writeDomainError(w, auth.ErrWebAuthnInvalid)
		return
	}
	res, err := s.Auth.FinishPasskeyLogin(r.Context(), strings.TrimSpace(body.ChallengeID), s.clientIP(r), r.UserAgent(), parsed)
	if err != nil {
		s.audit(r, nil, "auth.login.passkey", "failure", "user", "", map[string]any{"err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, res.User, "auth.login.passkey", "success", "user", res.User.ID, nil)
	s.clearMFACookie(w)
	csrf := s.setSessionCookie(w, r, res.RawSessionToken)
	redirect := s.postLoginTargetPath(res.NeedsVerification, strings.TrimSpace(body.AuthReq), body.ReturnTo)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"status":             "authenticated",
		"needs_verification": res.NeedsVerification,
		"redirect":           redirect,
		"csrf_token":         csrf,
	})
}

func (s *Server) finishAPIAuthMFA(w http.ResponseWriter, r *http.Request, done *auth.MFACompleteResult) {
	s.clearMFACookie(w)
	csrf := s.setSessionCookie(w, r, done.RawSessionToken)
	needsVerif := s.Auth.EmailVerificationEnabled(r.Context()) && done.User.EmailVerifiedAt == nil
	redirect := s.postLoginTargetPath(needsVerif, done.OIDCReqID, done.ReturnTo)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"status":             "authenticated",
		"needs_verification": needsVerif,
		"redirect":           redirect,
		"csrf_token":         csrf,
	})
}

func (s *Server) handleAPIAuthMFATOTP(w http.ResponseWriter, r *http.Request) {
	rawTok := s.readMFACookie(r)
	if rawTok == "" {
		s.clearMFACookie(w)
		s.writeDomainError(w, auth.ErrMFAChallengeInvalid)
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	done, err := s.Auth.CompleteMFATOTP(r.Context(), rawTok, body.Code, s.clientIP(r), r.UserAgent())
	if err != nil {
		s.audit(r, nil, "auth.mfa.totp", "failure", "mfa", "", map[string]any{"err": err.Error()})
		if errors.Is(err, auth.ErrMFAChallengeInvalid) {
			s.clearMFACookie(w)
		}
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, done.User, "auth.mfa.totp", "success", "user", done.User.ID, nil)
	s.finishAPIAuthMFA(w, r, done)
}

func (s *Server) handleAPIAuthMFARecovery(w http.ResponseWriter, r *http.Request) {
	rawTok := s.readMFACookie(r)
	if rawTok == "" {
		s.clearMFACookie(w)
		s.writeDomainError(w, auth.ErrMFAChallengeInvalid)
		return
	}
	var body struct {
		RecoveryCode string `json:"recovery_code"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	done, err := s.Auth.CompleteMFARecoveryCode(r.Context(), rawTok, body.RecoveryCode, s.clientIP(r), r.UserAgent())
	if err != nil {
		s.audit(r, nil, "auth.mfa.recovery", "failure", "mfa", "", map[string]any{"err": err.Error()})
		if errors.Is(err, auth.ErrMFAChallengeInvalid) {
			s.clearMFACookie(w)
		}
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, done.User, "auth.mfa.recovery", "success", "user", done.User.ID, nil)
	s.finishAPIAuthMFA(w, r, done)
}

func (s *Server) handleAPIAuthMFAWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	rawTok := s.readMFACookie(r)
	chID, opts, err := s.Auth.BeginMFAWebAuthn(r.Context(), rawTok, s.clientIP(r))
	if err != nil {
		if errors.Is(err, auth.ErrMFAChallengeInvalid) {
			s.clearMFACookie(w)
		}
		s.writeDomainError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"publicKey":    opts.Response,
	})
}

func (s *Server) handleAPIAuthMFAWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	rawTok := s.readMFACookie(r)
	var body waMFABeginFinishReq
	if !s.decodeJSONBody(w, r, maxWebAuthnJSONBytes, &body) {
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body.Credential))
	if err != nil {
		s.writeDomainError(w, auth.ErrWebAuthnInvalid)
		return
	}
	done, err := s.Auth.CompleteMFAWebAuthn(r.Context(), rawTok, strings.TrimSpace(body.ChallengeID), s.clientIP(r), r.UserAgent(), parsed)
	if err != nil {
		s.audit(r, nil, "auth.mfa.webauthn", "failure", "mfa", "", map[string]any{"err": err.Error()})
		if errors.Is(err, auth.ErrMFAChallengeInvalid) {
			s.clearMFACookie(w)
		}
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, done.User, "auth.mfa.webauthn", "success", "user", done.User.ID, nil)
	s.finishAPIAuthMFA(w, r, done)
}

func (s *Server) handleAPIAuthRegistration(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
		AuthReq  string `json:"auth_req"`
		ReturnTo string `json:"return_to"`
		Invite   string `json:"invite"`
		Altcha   string `json:"altcha"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	if s.Captcha.Enabled() {
		if err := s.Captcha.Verify(body.Altcha); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	res, err := s.Auth.RegisterWithInvite(r.Context(), body.Invite, body.Email, body.Name, body.Password, s.clientIP(r), r.UserAgent())
	if err != nil {
		s.audit(r, nil, "auth.register", "failure", "user", "", map[string]any{"email": strings.TrimSpace(body.Email), "err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, res.User, "auth.register", "success", "user", res.User.ID, map[string]any{"invited": strings.TrimSpace(body.Invite) != ""})
	csrf := s.setSessionCookie(w, r, res.RawSessionToken)
	redirect := s.postLoginTargetPath(res.NeedsVerification, strings.TrimSpace(body.AuthReq), body.ReturnTo)
	s.writeJSON(w, http.StatusCreated, map[string]any{
		"status":             "authenticated",
		"needs_verification": res.NeedsVerification,
		"redirect":           redirect,
		"csrf_token":         csrf,
	})
}

func (s *Server) handleAPIAuthRecoveryRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email  string `json:"email"`
		Altcha string `json:"altcha"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	if s.Captcha.Enabled() {
		if err := s.Captcha.Verify(body.Altcha); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	if err := s.Auth.RequestRecovery(r.Context(), body.Email, s.clientIP(r)); err != nil {
		s.audit(r, nil, "auth.recovery.request", "failure", "user", "", map[string]any{"email": strings.TrimSpace(body.Email), "err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, nil, "auth.recovery.request", "success", "user", "", map[string]any{"email": strings.TrimSpace(body.Email)})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"step":  "confirm",
		"email": strings.TrimSpace(body.Email),
	})
}

func (s *Server) handleAPIAuthRecoveryConfirm(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	if err := s.Auth.ConfirmRecovery(r.Context(), body.Email, body.Code, body.Password); err != nil {
		s.audit(r, nil, "auth.recovery.confirm", "failure", "user", "", map[string]any{"email": strings.TrimSpace(body.Email), "err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, nil, "auth.recovery.confirm", "success", "user", "", map[string]any{"email": strings.TrimSpace(body.Email)})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": s.Cfg.BasePath + "/login?msg=" + url.QueryEscape("密码已重置，请使用新密码登录。"),
	})
}

func (s *Server) handleAPIAuthVerificationResend(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	if err := s.Auth.RequestVerification(r.Context(), user, s.clientIP(r)); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "auth.verification.resend", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAuthVerificationConfirm(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	var body struct {
		Code    string `json:"code"`
		AuthReq string `json:"auth_req"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	if err := s.Auth.ConfirmVerification(r.Context(), user, body.Code); err != nil {
		s.audit(r, user, "auth.verification.confirm", "failure", "user", user.ID, map[string]any{"err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "auth.verification.confirm", "success", "user", user.ID, nil)
	redirect := s.Cfg.BasePath + "/welcome?msg=" + url.QueryEscape("邮箱验证成功。")
	if arID := strings.TrimSpace(body.AuthReq); arID != "" {
		redirect = s.Cfg.BasePath + "/consent?auth_req=" + url.QueryEscape(arID)
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": redirect,
	})
}

func (s *Server) handleAPIAuthConsent(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body struct {
		AuthReq  string `json:"auth_req"`
		Decision string `json:"decision"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	ctx := r.Context()
	authReqID := strings.TrimSpace(body.AuthReq)
	if authReqID == "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "缺少 auth_req 参数。")
		return
	}
	ar, err := s.Store.GetAuthRequest(ctx, authReqID)
	if err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "该授权请求已过期或无效。")
		return
	}
	client, err := s.Store.GetClient(ctx, ar.ClientID)
	if err != nil {
		s.writeAPIError(w, http.StatusNotFound, "not_found", "未找到请求授权的 OIDC 客户端。")
		return
	}

	if body.Decision == "reject" {
		_ = s.Store.DeleteAuthRequest(ctx, ar.ID)
		s.audit(r, user, "auth.consent.reject", "success", "client", client.ClientID, nil)
		redirect := s.Cfg.BasePath + "/error?msg=" + url.QueryEscape("user denied authorization request")
		if u, err := url.Parse(ar.RedirectURI); err == nil {
			q := u.Query()
			q.Set("error", "access_denied")
			q.Set("error_description", "user denied authorization request")
			if ar.State != "" {
				q.Set("state", ar.State)
			}
			u.RawQuery = q.Encode()
			redirect = u.String()
		}
		s.writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"redirect": redirect,
		})
		return
	}

	if body.Decision != "accept" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "decision 必须为 accept 或 reject。")
		return
	}
	if !s.checkClientAccess(ctx, user.ID, client.ClientID) {
		s.writeAPIError(w, http.StatusForbidden, "group_access_denied", "您当前所属分组无权访问此应用（"+clientDisplayLabel(client)+"），请联系管理员开通权限。")
		return
	}

	scopes := ar.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}
	_ = s.Store.UpsertConsent(ctx, user.ID, client.ClientID, scopes, time.Now().UTC().Add(consentRememberTTL))
	if err := s.Store.CompleteAuthRequest(ctx, ar.ID, sess.UserID, sess.ID, sess.AuthenticatedAt, sess.AMR, sess.AAL, scopes); err != nil {
		s.writeDomainError(w, err)
		return
	}
	cbCtx := op.ContextWithIssuer(ctx, s.Cfg.OIDCIssuer)
	cb := op.AuthCallbackURL(s.OIDCProvider)(cbCtx, ar.ID)
	s.audit(r, user, "auth.consent.accept", "success", "client", client.ClientID, map[string]any{"scopes": scopes})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": cb,
	})
}

func (s *Server) handleAPIAuthLogout(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OIDCLogout string `json:"oidc_logout"`
	}
	if r.ContentLength != 0 {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body)
	}
	_, actor := s.currentSession(r)
	if rawSess := s.readSessionCookie(r); rawSess != "" {
		_ = s.Auth.LogoutSession(r.Context(), rawSess)
	}
	if actor != nil {
		s.audit(r, actor, "auth.logout", "success", "user", actor.ID, nil)
	}
	csrf := s.clearSessionCookie(w)
	s.clearMFACookie(w)

	redirect := s.Cfg.BasePath + "/"
	if tok := strings.TrimSpace(body.OIDCLogout); tok != "" {
		if payload, ok := s.OIDCStorage.DecodeLogoutToken(tok); ok {
			if payload.UserID != "" {
				_ = s.Store.RevokeTokensByClientAndUser(r.Context(), payload.ClientID, payload.UserID)
			}
			if payload.RedirectURI != "" {
				if valid := s.validateOIDCLogoutRedirect(r.Context(), payload.ClientID, payload.RedirectURI); valid != "" {
					redirect = valid
				}
			}
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"redirect":   redirect,
		"csrf_token": csrf,
	})
}

// handleAPIAuthCaptchaChallenge proxies ALTCHA PoW challenge requests to GateCHA server-side
// so GATECHA_API_KEY is never leaked to browsers or templates.
func (s *Server) handleAPIAuthCaptchaChallenge(w http.ResponseWriter, r *http.Request) {
	if s.Captcha == nil || !s.Captcha.Enabled() {
		s.writeAPIError(w, http.StatusNotFound, "captcha_disabled", "当前站点未启用人机验证。")
		return
	}
	if !s.Auth.Limiter.Allow("captcha:ip:"+s.clientIP(r), 60, 15*time.Minute) {
		s.writeDomainError(w, auth.ErrRateLimited)
		return
	}
	raw, err := s.Captcha.FetchChallenge(r.Context())
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "captcha_unavailable", "验证服务暂时不可用，请稍后重试。")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
