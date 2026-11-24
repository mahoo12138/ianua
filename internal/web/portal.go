package web

import (
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"ianua/internal/auth"
	is3 "ianua/internal/s3"
	"ianua/internal/store"
	"ianua/internal/ui"
)

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/welcome" {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	sess, user := s.currentSession(r)

	d := s.newPageData(w, r, "身份中心", "welcome")
	d.Msg = r.URL.Query().Get("msg")
	d.ErrMsg = r.URL.Query().Get("err")
	if sess != nil && user != nil {
		uv := s.userView(user)
		d.Session = &ui.SessionView{ID: sess.ID, Identity: uv}
		d.Identity = uv.Traits
		d.IsAdmin = s.Auth.IsAdmin(ctx, user)
		d.IsOwner = s.Auth.IsOwner(ctx, user)
		d.EmailVerified = user.EmailVerifiedAt != nil
	}
	s.UI.Render(w, "welcome.html", d)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.getLogin(w, r)
	case http.MethodPost:
		s.postLogin(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	authReqID := strings.TrimSpace(q.Get("auth_req"))
	returnTo := s.safeReturnTo(q.Get("return_to"))
	reauth := q.Get("reauth") == "1"

	sess, user := s.currentSession(r)

	if reauth {
		if sess == nil || user == nil {
			http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings")), http.StatusSeeOther)
			return
		}
		d := s.newPageData(w, r, "确认身份", "login")
		d.Subtitle = "请输入当前密码以继续敏感操作"
		d.Email = user.Email
		d.Reauth = true
		if returnTo != "" {
			d.ReturnTo = returnTo
		} else {
			d.ReturnTo = s.Cfg.BasePath + "/settings"
		}
		s.UI.Render(w, "login.html", d)
		return
	}

	var clientName string
	var themeOverride string
	if authReqID != "" {
		ar, err := s.Store.GetAuthRequest(ctx, authReqID)
		if err != nil {
			d := s.newPageData(w, r, "登录请求失效", "error")
			d.Error = "该登录请求已过期或无效，请返回应用重新发起登录。"
			s.UI.Render(w, "error.html", d)
			return
		}
		if c, err := s.Store.GetClient(ctx, ar.ClientID); err == nil {
			clientName = clientDisplayLabel(c)
			themeOverride = s.pickTheme(w, r, c.ClientID)
		}

		// If user already has an active session that satisfies prompt/max_age, skip login form.
		if sess != nil && user != nil && !slices.Contains(ar.Prompt, "login") {
			maxAgeOK := ar.MaxAge == nil || time.Since(sess.AuthenticatedAt) <= time.Duration(*ar.MaxAge)*time.Second
			if maxAgeOK {
				if s.Auth.EmailVerificationEnabled(ctx) && user.EmailVerifiedAt == nil {
					http.Redirect(w, r, s.Cfg.UIURL("/verification?auth_req="+url.QueryEscape(authReqID)), http.StatusSeeOther)
					return
				}
				http.Redirect(w, r, s.Cfg.UIURL("/consent?auth_req="+url.QueryEscape(authReqID)), http.StatusSeeOther)
				return
			}
		}

		if slices.Contains(ar.Prompt, "none") {
			s.redirectOIDCError(w, r, ar, "login_required", "user authentication required")
			return
		}
	} else if sess != nil && user != nil {
		s.redirectAuthenticated(w, r, user, "", returnTo)
		return
	}

	title := "登录"
	if s.Auth.SiteUninitialized(ctx) {
		title = "开始使用"
	}
	d := s.newPageData(w, r, title, "login")
	if themeOverride != "" {
		d.Theme = themeOverride
	}
	if clientName != "" {
		d.Subtitle = "继续前往 " + clientName
	}
	d.AuthReqID = authReqID
	d.ReturnTo = returnTo
	d.PasskeyEnabled = true
	d.Msg = q.Get("msg")
	d.ErrMsg = q.Get("err")
	s.UI.Render(w, "login.html", d)
}

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	if !s.verifyWriteGuard(w, r) {
		return
	}
	ctx := r.Context()
	email := r.PostFormValue("email")
	password := r.PostFormValue("password")
	authReqID := strings.TrimSpace(r.PostFormValue("auth_req"))
	returnTo := s.safeReturnTo(r.PostFormValue("return_to"))
	reauth := r.PostFormValue("reauth") == "1"

	renderErr := func(msg string) {
		title := "登录"
		if reauth {
			title = "确认身份"
		} else if s.Auth.SiteUninitialized(ctx) {
			title = "开始使用"
		}
		d := s.newPageData(w, r, title, "login")
		if authReqID != "" {
			if ar, err := s.Store.GetAuthRequest(ctx, authReqID); err == nil {
				if c, err := s.Store.GetClient(ctx, ar.ClientID); err == nil {
					d.Subtitle = "继续前往 " + clientDisplayLabel(c)
					d.Theme = s.pickTheme(w, r, c.ClientID)
				}
			}
		}
		d.Email = email
		d.AuthReqID = authReqID
		d.ReturnTo = returnTo
		d.Reauth = reauth
		d.PasskeyEnabled = !reauth
		d.ErrMsg = msg
		s.UI.Render(w, "login.html", d)
	}

	if s.Captcha.Enabled() {
		if err := s.Captcha.Verify(r.PostFormValue("altcha")); err != nil {
			renderErr(err.Error())
			return
		}
	}

	if reauth {
		sess, user := s.currentSession(r)
		if sess == nil || user == nil {
			http.Redirect(w, r, s.Cfg.UIURL("/login"), http.StatusSeeOther)
			return
		}
		if err := s.Auth.ReauthenticatePassword(ctx, sess, user, password); err != nil {
			renderErr(err.Error())
			return
		}
		if returnTo != "" {
			s.redirectSafe(w, r, returnTo)
			return
		}
		http.Redirect(w, r, s.Cfg.UIURL("/settings"), http.StatusSeeOther)
		return
	}

	res, err := s.Auth.LoginPasswordFor(ctx, email, password, s.clientIP(r), r.UserAgent(), returnTo, authReqID)
	if err != nil {
		renderErr(err.Error())
		return
	}
	if res.MFARequired {
		s.clearSessionCookie(w)
		s.setMFACookie(w, res.RawMFAToken)
		http.Redirect(w, r, s.Cfg.UIURL("/mfa"), http.StatusSeeOther)
		return
	}
	s.clearMFACookie(w)
	s.setSessionCookie(w, res.RawSessionToken)
	s.redirectAfterLogin(w, r, res.NeedsVerification, authReqID, returnTo)
}

func (s *Server) postLoginTargetURL(needsVerification bool, authReqID, returnTo string) string {
	if needsVerification {
		to := "/verification"
		if authReqID != "" {
			to += "?auth_req=" + url.QueryEscape(authReqID)
		}
		return s.Cfg.UIURL(to)
	}
	if authReqID != "" {
		return s.Cfg.UIURL("/consent?auth_req=" + url.QueryEscape(authReqID))
	}
	if safe := s.safeReturnTo(returnTo); safe != "" {
		return safe
	}
	return s.Cfg.UIURL("/welcome")
}

func (s *Server) redirectAfterLogin(w http.ResponseWriter, r *http.Request, needsVerification bool, authReqID, returnTo string) {
	target := s.postLoginTargetURL(needsVerification, authReqID, returnTo)
	s.redirectSafe(w, r, target)
}

func (s *Server) handleMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rawTok := ""
	if c, err := r.Cookie(MFACookie); err == nil {
		rawTok = c.Value
	}

	renderMFAPage := func(ch *store.MFAChallenge, u *store.User, mode, errMsg string) {
		hasTOTP := s.Auth.IsTOTPEnabled(ctx, u.ID)
		hasWA := s.Auth.HasWebAuthnMFA(ctx, u.ID)
		hasRC := s.Auth.RemainingRecoveryCodes(ctx, u.ID) > 0

		switch mode {
		case "webauthn":
			if !hasWA {
				mode = ""
			}
		case "recovery":
			if !hasRC {
				mode = ""
			}
		case "totp":
			if !hasTOTP {
				mode = ""
			}
		default:
			mode = ""
		}
		if mode == "" {
			switch {
			case hasTOTP:
				mode = "totp"
			case hasWA:
				mode = "webauthn"
			case hasRC:
				mode = "recovery"
			default:
				mode = "totp"
			}
		}

		d := s.newPageData(w, r, "两步验证", "mfa")
		d.Subtitle = u.Email
		d.MFAMode = mode
		d.MFAHasTOTP = hasTOTP
		d.MFAHasWebAuthn = hasWA
		d.MFAHasRecovery = hasRC
		d.ErrMsg = errMsg
		if ch.OIDCReqID != "" {
			if ar, err := s.Store.GetAuthRequest(ctx, ch.OIDCReqID); err == nil {
				d.Theme = s.pickTheme(w, r, ar.ClientID)
			}
		}
		s.UI.Render(w, "mfa.html", d)
	}

	redirectMissing := func(msg string) {
		s.clearMFACookie(w)
		http.Redirect(w, r, s.Cfg.UIURL("/login?err="+url.QueryEscape(msg)), http.StatusSeeOther)
	}

	switch r.Method {
	case http.MethodGet:
		ch, u, err := s.Auth.GetMFAChallenge(ctx, rawTok)
		if err != nil {
			redirectMissing(auth.ErrMFAChallengeInvalid.Error())
			return
		}
		renderMFAPage(ch, u, r.URL.Query().Get("mode"), "")

	case http.MethodPost:
		if !s.verifyWriteGuard(w, r) {
			return
		}
		if rawTok == "" {
			redirectMissing(auth.ErrMFAChallengeInvalid.Error())
			return
		}
		mode := r.PostFormValue("mode")
		if mode != "recovery" {
			mode = "totp"
		}
		var (
			done *auth.MFACompleteResult
			err  error
		)
		if mode == "recovery" {
			done, err = s.Auth.CompleteMFARecoveryCode(ctx, rawTok, r.PostFormValue("recovery_code"), s.clientIP(r), r.UserAgent())
		} else {
			done, err = s.Auth.CompleteMFATOTP(ctx, rawTok, r.PostFormValue("code"), s.clientIP(r), r.UserAgent())
		}
		if err != nil {
			if errors.Is(err, auth.ErrMFAChallengeInvalid) {
				redirectMissing(err.Error())
				return
			}
			ch, u, lerr := s.Auth.GetMFAChallenge(ctx, rawTok)
			if lerr != nil {
				redirectMissing(auth.ErrMFAChallengeInvalid.Error())
				return
			}
			renderMFAPage(ch, u, mode, err.Error())
			return
		}

		s.clearMFACookie(w)
		s.setSessionCookie(w, done.RawSessionToken)
		needsVerif := s.Auth.EmailVerificationEnabled(ctx) && done.User.EmailVerifiedAt == nil
		s.redirectAfterLogin(w, r, needsVerif, done.OIDCReqID, done.ReturnTo)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) redirectAuthenticated(w http.ResponseWriter, r *http.Request, user *store.User, authReqID, returnTo string) {
	if s.Auth.EmailVerificationEnabled(r.Context()) && user.EmailVerifiedAt == nil {
		to := "/verification"
		if authReqID != "" {
			to += "?auth_req=" + url.QueryEscape(authReqID)
		}
		http.Redirect(w, r, s.Cfg.UIURL(to), http.StatusSeeOther)
		return
	}
	if authReqID != "" {
		http.Redirect(w, r, s.Cfg.UIURL("/consent?auth_req="+url.QueryEscape(authReqID)), http.StatusSeeOther)
		return
	}
	if returnTo != "" {
		s.redirectSafe(w, r, returnTo)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/welcome"), http.StatusSeeOther)
}

func (s *Server) handleRegistration(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		authReqID := strings.TrimSpace(q.Get("auth_req"))
		returnTo := s.safeReturnTo(q.Get("return_to"))
		if sess, user := s.currentSession(r); sess != nil && user != nil {
			s.redirectAuthenticated(w, r, user, authReqID, returnTo)
			return
		}
		d := s.newPageData(w, r, "创建账号", "registration")
		d.AuthReqID = authReqID
		d.ReturnTo = returnTo
		d.ErrMsg = q.Get("err")
		s.UI.Render(w, "registration.html", d)
	case http.MethodPost:
		if !s.verifyWriteGuard(w, r) {
			return
		}
		email := r.PostFormValue("email")
		name := r.PostFormValue("name")
		password := r.PostFormValue("password")
		authReqID := strings.TrimSpace(r.PostFormValue("auth_req"))
		returnTo := s.safeReturnTo(r.PostFormValue("return_to"))

		renderErr := func(msg string) {
			d := s.newPageData(w, r, "创建账号", "registration")
			d.Email = email
			d.Name = name
			d.AuthReqID = authReqID
			d.ReturnTo = returnTo
			d.ErrMsg = msg
			s.UI.Render(w, "registration.html", d)
		}

		if s.Captcha.Enabled() {
			if err := s.Captcha.Verify(r.PostFormValue("altcha")); err != nil {
				renderErr(err.Error())
				return
			}
		}

		res, err := s.Auth.Register(r.Context(), email, name, password, s.clientIP(r), r.UserAgent())
		if err != nil {
			renderErr(err.Error())
			return
		}
		s.setSessionCookie(w, res.RawSessionToken)

		if res.NeedsVerification {
			to := "/verification"
			if authReqID != "" {
				to += "?auth_req=" + url.QueryEscape(authReqID)
			}
			http.Redirect(w, r, s.Cfg.UIURL(to), http.StatusSeeOther)
			return
		}
		if authReqID != "" {
			http.Redirect(w, r, s.Cfg.UIURL("/consent?auth_req="+url.QueryEscape(authReqID)), http.StatusSeeOther)
			return
		}
		if returnTo != "" {
			s.redirectSafe(w, r, returnTo)
			return
		}
		http.Redirect(w, r, s.Cfg.UIURL("/welcome"), http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleRecovery(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		d := s.newPageData(w, r, "找回密码", "recovery")
		d.RecoveryStep = "request"
		s.UI.Render(w, "recovery.html", d)
	case http.MethodPost:
		if !s.verifyWriteGuard(w, r) {
			return
		}
		step := r.PostFormValue("step")
		email := r.PostFormValue("email")
		if step == "confirm" {
			code := r.PostFormValue("code")
			pw := r.PostFormValue("password")
			if err := s.Auth.ConfirmRecovery(r.Context(), email, code, pw); err != nil {
				d := s.newPageData(w, r, "找回密码", "recovery")
				d.RecoveryStep = "confirm"
				d.Email = email
				d.ErrMsg = err.Error()
				s.UI.Render(w, "recovery.html", d)
				return
			}
			http.Redirect(w, r, s.Cfg.UIURL("/login?msg="+url.QueryEscape("密码已重置，请使用新密码登录。")), http.StatusSeeOther)
			return
		}

		// Step 1: Request recovery code (protected by GateCHA)
		renderReqErr := func(msg string) {
			d := s.newPageData(w, r, "找回密码", "recovery")
			d.RecoveryStep = "request"
			d.Email = email
			d.ErrMsg = msg
			s.UI.Render(w, "recovery.html", d)
		}
		if s.Captcha.Enabled() {
			if err := s.Captcha.Verify(r.PostFormValue("altcha")); err != nil {
				renderReqErr(err.Error())
				return
			}
		}
		if err := s.Auth.RequestRecovery(r.Context(), email, s.clientIP(r)); err != nil {
			renderReqErr(err.Error())
			return
		}
		d := s.newPageData(w, r, "找回密码", "recovery")
		d.RecoveryStep = "confirm"
		d.Email = strings.TrimSpace(email)
		s.UI.Render(w, "recovery.html", d)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleVerification(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.currentPathWithQuery(r))), http.StatusSeeOther)
		return
	}
	authReqID := strings.TrimSpace(r.URL.Query().Get("auth_req"))
	if r.Method == http.MethodGet {
		d := s.newPageData(w, r, "验证邮箱", "verification")
		d.Email = user.Email
		d.EmailVerified = user.EmailVerifiedAt != nil
		d.AuthReqID = authReqID
		s.UI.Render(w, "verification.html", d)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}

	d := s.newPageData(w, r, "验证邮箱", "verification")
	d.Email = user.Email
	action := r.PostFormValue("action")
	if action == "resend" {
		if err := s.Auth.RequestVerification(r.Context(), user, s.clientIP(r)); err != nil {
			d.ErrMsg = err.Error()
		} else {
			d.Msg = "验证码已重新发送，请注意查收。"
		}
		d.EmailVerified = user.EmailVerifiedAt != nil
		s.UI.Render(w, "verification.html", d)
		return
	}

	if err := s.Auth.ConfirmVerification(r.Context(), user, r.PostFormValue("code")); err != nil {
		d.ErrMsg = err.Error()
		s.UI.Render(w, "verification.html", d)
		return
	}
	if authReqID != "" {
		http.Redirect(w, r, s.Cfg.UIURL("/consent?auth_req="+url.QueryEscape(authReqID)), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/welcome?msg="+url.QueryEscape("邮箱验证成功。")), http.StatusSeeOther)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings")), http.StatusSeeOther)
		return
	}
	s.renderSettings(w, r, sess, user, r.URL.Query().Get("tab"), r.URL.Query().Get("msg"), r.URL.Query().Get("err"), nil)
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User, tab, msg, errMsg string, newRecoveryCodes []string) {
	ctx := r.Context()
	uv := s.userView(user)
	d := s.newPageData(w, r, "账户设置", "settings")
	d.Session = &ui.SessionView{ID: sess.ID, Identity: uv}
	d.Identity = uv.Traits
	d.Email = user.Email
	d.Name = user.Name
	d.Privileged = s.Auth.IsPrivileged(sess)
	d.SettingsTab = tab
	d.Msg = msg
	d.ErrMsg = errMsg
	d.NewRecoveryCodes = newRecoveryCodes
	d.TOTPEnabled = s.Auth.IsTOTPEnabled(ctx, user.ID)
	if d.TOTPEnabled {
		d.RecoveryCodesLeft = s.Auth.RemainingRecoveryCodes(ctx, user.ID)
	} else if setup, err := s.Auth.GetPendingTOTPEnroll(ctx, user); err == nil {
		d.TOTPPending = true
		d.TOTPSecret = setup.Secret
		d.TOTPQRDataURI = template.URL(setup.QRDataURI)
	}
	if creds, err := s.Auth.ListWebAuthnCredentials(ctx, user.ID); err == nil {
		for _, cv := range toWebAuthnCredViews(creds) {
			if cv.Kind == auth.WebAuthnKindPasskey {
				d.Passkeys = append(d.Passkeys, cv)
			} else {
				d.SecurityKeys = append(d.SecurityKeys, cv)
			}
		}
	}
	s.UI.Render(w, "settings.html", d)
}

func (s *Server) redirectReauthMFA(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, s.Cfg.UIURL("/login?reauth=1&return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings?tab=mfa")), http.StatusSeeOther)
}

func (s *Server) handleSettingsReauth(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		s.writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":    "登录会话已失效，请重新登录。",
			"redirect": s.Cfg.UIURL("/login?return_to=" + url.QueryEscape(s.Cfg.BasePath+"/settings")),
		})
		return
	}
	if !s.verifyJSONWriteGuard(w, r) {
		return
	}
	if !s.Auth.Limiter.Allow("reauth:ip:"+s.clientIP(r), 30, 15*time.Minute) ||
		!s.Auth.Limiter.Allow("reauth:user:"+user.ID, 10, 15*time.Minute) {
		s.writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": auth.ErrRateLimited.Error()})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式无效。"})
		return
	}
	if body.Password == "" {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请输入当前密码。"})
		return
	}
	if err := s.Auth.ReauthenticatePassword(r.Context(), sess, user, body.Password); err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "当前密码不正确。"})
			return
		}
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSettingsTOTPBegin(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings?tab=mfa")), http.StatusSeeOther)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}
	if _, err := s.Auth.BeginTOTPEnroll(r.Context(), sess, user); err != nil {
		if errors.Is(err, auth.ErrPrivilegedRequired) {
			s.redirectReauthMFA(w, r)
			return
		}
		s.renderSettings(w, r, sess, user, "mfa", "", err.Error(), nil)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/settings?tab=mfa"), http.StatusSeeOther)
}

func (s *Server) handleSettingsTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings?tab=mfa")), http.StatusSeeOther)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}
	codes, err := s.Auth.ConfirmTOTPEnroll(r.Context(), sess, user, r.PostFormValue("code"))
	if err != nil {
		if errors.Is(err, auth.ErrPrivilegedRequired) {
			s.redirectReauthMFA(w, r)
			return
		}
		s.renderSettings(w, r, sess, user, "mfa", "", err.Error(), nil)
		return
	}
	s.renderSettings(w, r, sess, user, "mfa", "已启用身份验证器，请立即保存下方备用恢复码。", "", codes)
}

func (s *Server) handleSettingsTOTPRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings?tab=mfa")), http.StatusSeeOther)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}
	codes, err := s.Auth.RegenerateRecoveryCodes(r.Context(), sess, user)
	if err != nil {
		if errors.Is(err, auth.ErrPrivilegedRequired) {
			s.redirectReauthMFA(w, r)
			return
		}
		s.renderSettings(w, r, sess, user, "mfa", "", err.Error(), nil)
		return
	}
	s.renderSettings(w, r, sess, user, "mfa", "已重新生成 10 条备用恢复码，旧恢复码已失效。", "", codes)
}

func (s *Server) handleSettingsTOTPDisable(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings?tab=mfa")), http.StatusSeeOther)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}
	if err := s.Auth.DisableTOTP(r.Context(), sess, user); err != nil {
		if errors.Is(err, auth.ErrPrivilegedRequired) {
			s.redirectReauthMFA(w, r)
			return
		}
		s.renderSettings(w, r, sess, user, "mfa", "", err.Error(), nil)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/settings?tab=mfa&msg="+url.QueryEscape("已关闭身份验证器。")), http.StatusSeeOther)
}

func (s *Server) handleSettingsProfile(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings")), http.StatusSeeOther)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}
	err := s.Auth.UpdateProfile(
		r.Context(),
		user,
		r.PostFormValue("email"),
		r.PostFormValue("name"),
		r.PostFormValue("picture"),
		true,
	)
	if err != nil {
		http.Redirect(w, r, s.Cfg.BasePath+"/settings?tab=profile&err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.Cfg.BasePath+"/settings?tab=profile&msg="+url.QueryEscape("个人资料已更新。"), http.StatusSeeOther)
}

func (s *Server) handleSettingsPassword(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings")), http.StatusSeeOther)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}
	_, newTok, err := s.Auth.ChangePassword(
		r.Context(),
		sess,
		user,
		r.PostFormValue("current_password"),
		r.PostFormValue("new_password"),
		s.clientIP(r),
		r.UserAgent(),
	)
	if err != nil {
		http.Redirect(w, r, s.Cfg.BasePath+"/settings?tab=password&err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	s.setSessionCookie(w, newTok)
	http.Redirect(w, r, s.Cfg.BasePath+"/settings?tab=password&msg="+url.QueryEscape("登录密码已更新。"), http.StatusSeeOther)
}

func (s *Server) handleAvatarUpload(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings")), http.StatusSeeOther)
		return
	}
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

	back := s.Cfg.BasePath + "/settings"
	file, _, err := r.FormFile("file")
	if err != nil {
		http.Redirect(w, r, back+"?err="+url.QueryEscape("请选择头像图片文件。"), http.StatusSeeOther)
		return
	}
	defer file.Close()
	data, ctype, ext, errMsg := is3.ReadAvatarImage(file)
	if errMsg != "" {
		http.Redirect(w, r, back+"?err="+url.QueryEscape(errMsg), http.StatusSeeOther)
		return
	}

	oldPicture := user.Picture
	newURL, err := s.saveAvatar(user.ID, data, ctype, ext)
	if err != nil {
		http.Redirect(w, r, back+"?err="+url.QueryEscape("头像存储失败，请稍后重试。"), http.StatusSeeOther)
		return
	}
	if err := s.Store.UpdateUserPicture(r.Context(), user.ID, newURL); err != nil {
		http.Redirect(w, r, back+"?err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	s.removeOldAvatar(user.ID, oldPicture, newURL)
	http.Redirect(w, r, back+"?msg="+url.QueryEscape("头像已更新。"), http.StatusSeeOther)
}

func (s *Server) handleAvatarRemove(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings")), http.StatusSeeOther)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}
	back := s.Cfg.BasePath + "/settings"
	if user.Picture == "" {
		http.Redirect(w, r, back+"?msg="+url.QueryEscape("当前未设置头像。"), http.StatusSeeOther)
		return
	}
	oldPicture := user.Picture
	if err := s.Store.UpdateUserPicture(r.Context(), user.ID, ""); err != nil {
		http.Redirect(w, r, back+"?err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	s.removeOldAvatar(user.ID, oldPicture, "")
	http.Redirect(w, r, back+"?msg="+url.QueryEscape("头像已移除，已回退为首字母头像。"), http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		oidcLogout := strings.TrimSpace(r.URL.Query().Get("oidc_logout"))
		d := s.newPageData(w, r, "退出登录", "logout")
		d.OIDCLogoutToken = oidcLogout
		if oidcLogout != "" {
			if payload, ok := s.OIDCStorage.DecodeLogoutToken(oidcLogout); ok && payload.ClientID != "" {
				if c, err := s.Store.GetClient(r.Context(), payload.ClientID); err == nil {
					d.ClientName = clientDisplayLabel(c)
					d.ClientID = c.ClientID
					d.Theme = s.pickTheme(w, r, c.ClientID)
				}
			}
		}
		if sess, user := s.currentSession(r); sess != nil && user != nil {
			d.Session = &ui.SessionView{ID: sess.ID, Identity: s.userView(user)}
		}
		s.UI.Render(w, "logout.html", d)

	case http.MethodPost:
		if !s.verifyWriteGuard(w, r) {
			return
		}
		if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
			_ = s.Auth.LogoutSession(r.Context(), c.Value)
		}
		s.clearSessionCookie(w)
		s.clearMFACookie(w)

		if tok := strings.TrimSpace(r.PostFormValue("oidc_logout")); tok != "" {
			if payload, ok := s.OIDCStorage.DecodeLogoutToken(tok); ok {
				if payload.UserID != "" {
					_ = s.Store.RevokeTokensByClientAndUser(r.Context(), payload.ClientID, payload.UserID)
				}
				if payload.RedirectURI != "" {
					s.redirectSafe(w, r, payload.RedirectURI)
					return
				}
			}
		}
		http.Redirect(w, r, s.Cfg.UIURL("/"), http.StatusSeeOther)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleErrorPage(w http.ResponseWriter, r *http.Request) {
	msg := r.URL.Query().Get("msg")
	if msg == "" {
		msg = "认证过程中发生未知错误。"
	}
	d := s.newPageData(w, r, "发生错误", "error")
	d.Error = msg
	s.UI.Render(w, "error.html", d)
}

func clientDisplayLabel(c *store.OIDCClient) string {
	if c == nil {
		return "应用"
	}
	if c.ClientName != "" {
		return c.ClientName
	}
	if c.ClientID != "" {
		return c.ClientID
	}
	return "应用"
}
