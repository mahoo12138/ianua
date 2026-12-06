package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"ianua/internal/auth"
	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
	"ianua/internal/ui"
)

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
		s.renderAuthPage(w, r, "login.html", d)
		return
	}

	var clientName string
	var themeOverride string
	if authReqID != "" {
		ar, err := s.Store.GetAuthRequest(ctx, authReqID)
		if err != nil {
			d := s.newPageData(w, r, "登录请求失效", "error")
			d.Error = "该登录请求已过期或无效，请返回应用重新发起登录。"
			s.renderAuthPage(w, r, "error.html", d)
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
	if d.ClientName == "" && clientName != "" {
		d.ClientName = clientName
	}
	d.AuthReqID = authReqID
	d.ReturnTo = returnTo
	d.PasskeyEnabled = true
	d.Msg = q.Get("msg")
	d.ErrMsg = q.Get("err")

	mode := strings.TrimSpace(q.Get("mode"))
	switch mode {
	case "magic":
		if !s.Auth.EmailLoginEnabled(ctx) {
			if d.ErrMsg == "" {
				d.ErrMsg = auth.ErrEmailLoginDisabled.Error()
			}
		} else {
			d.Title = "邮件快捷登录"
			d.LoginMode = "magic"
			d.MagicToken = strings.TrimSpace(q.Get("token"))
			d.PasskeyEnabled = false
		}
	case "email":
		if !s.Auth.EmailLoginEnabled(ctx) {
			if d.ErrMsg == "" {
				d.ErrMsg = auth.ErrEmailLoginDisabled.Error()
			}
		} else {
			d.Title = "邮箱无密码登录"
			d.LoginMode = "email"
			d.PasskeyEnabled = false
			if q.Get("step") == "confirm" {
				d.RecoveryStep = "confirm"
				d.Email = strings.TrimSpace(q.Get("email"))
			} else {
				d.RecoveryStep = "request"
			}
		}
	}
	s.renderAuthPage(w, r, "login.html", d)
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
	mode := strings.TrimSpace(r.PostFormValue("mode"))
	step := strings.TrimSpace(r.PostFormValue("step"))

	renderModeErr := func(loginMode, recStep, msg string) {
		title := "登录"
		if reauth {
			title = "确认身份"
		} else if loginMode == "magic" {
			title = "邮件快捷登录"
		} else if loginMode == "email" {
			title = "邮箱无密码登录"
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
		d.LoginMode = loginMode
		d.RecoveryStep = recStep
		d.MagicToken = strings.TrimSpace(r.PostFormValue("token"))
		d.PasskeyEnabled = !reauth && loginMode == ""
		d.ErrMsg = msg
		s.renderAuthPage(w, r, "login.html", d)
	}
	renderErr := func(msg string) {
		renderModeErr("", "", msg)
	}

	if !reauth && mode == "magic" {
		res, err := s.Auth.ConfirmEmailMagicToken(ctx, r.PostFormValue("token"), s.clientIP(r), r.UserAgent(), returnTo, authReqID)
		if err != nil {
			s.audit(r, nil, "auth.login.email_magic", "failure", "auth", "", map[string]any{"err": err.Error()})
			renderModeErr("magic", "", err.Error())
			return
		}
		s.audit(r, res.User, "auth.login.email_magic", "success", "user", res.User.ID, map[string]any{"mfa_required": res.MFARequired})
		if res.MFARequired {
			s.clearSessionCookie(w)
			s.setMFACookie(w, res.RawMFAToken)
			http.Redirect(w, r, s.Cfg.UIURL("/mfa"), http.StatusSeeOther)
			return
		}
		s.clearMFACookie(w)
		s.setSessionCookie(w, r, res.RawSessionToken)
		s.redirectAfterLogin(w, r, res.NeedsVerification, authReqID, returnTo)
		return
	}

	if !reauth && mode == "email" {
		if step == "confirm" {
			res, err := s.Auth.ConfirmEmailLoginCode(ctx, email, r.PostFormValue("code"), s.clientIP(r), r.UserAgent(), returnTo, authReqID)
			if err != nil {
				s.audit(r, nil, "auth.login.email_code", "failure", "user", "", map[string]any{"email": strings.TrimSpace(email), "err": err.Error()})
				renderModeErr("email", "confirm", err.Error())
				return
			}
			s.audit(r, res.User, "auth.login.email_code", "success", "user", res.User.ID, map[string]any{"mfa_required": res.MFARequired})
			if res.MFARequired {
				s.clearSessionCookie(w)
				s.setMFACookie(w, res.RawMFAToken)
				http.Redirect(w, r, s.Cfg.UIURL("/mfa"), http.StatusSeeOther)
				return
			}
			s.clearMFACookie(w)
			s.setSessionCookie(w, r, res.RawSessionToken)
			s.redirectAfterLogin(w, r, res.NeedsVerification, authReqID, returnTo)
			return
		}
		if s.Captcha.Enabled() {
			if err := s.Captcha.Verify(r.PostFormValue("altcha")); err != nil {
				renderModeErr("email", "request", err.Error())
				return
			}
		}
		matched, err := s.Auth.RequestEmailLogin(ctx, email, authReqID, returnTo, s.clientIP(r))
		if err != nil {
			s.audit(r, nil, "auth.login.email_request", "failure", "user", "", map[string]any{"email": strings.TrimSpace(email), "err": err.Error()})
			renderModeErr("email", "request", err.Error())
			return
		}
		st := "success"
		if !matched {
			st = "failure"
		}
		s.audit(r, nil, "auth.login.email_request", st, "user", "", map[string]any{"email": strings.TrimSpace(email), "matched": matched})
		d := s.newPageData(w, r, "邮箱无密码登录", "login")
		d.LoginMode = "email"
		d.RecoveryStep = "confirm"
		d.Email = strings.TrimSpace(email)
		d.AuthReqID = authReqID
		d.ReturnTo = returnTo
		d.PasskeyEnabled = false
		d.Msg = "如果该邮箱已注册，我们已发送 6 位登录验证码及快捷登录链接。"
		s.renderAuthPage(w, r, "login.html", d)
		return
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
		if err := s.Auth.ReauthenticatePassword(ctx, sess, user, password, s.clientIP(r)); err != nil {
			s.audit(r, user, "auth.reauth", "failure", "user", user.ID, map[string]any{"err": err.Error()})
			if errors.Is(err, icrypto.ErrArgon2Busy) {
				w.Header().Set("Retry-After", "5")
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			renderErr(err.Error())
			return
		}
		s.audit(r, user, "auth.reauth", "success", "user", user.ID, nil)
		if returnTo != "" {
			s.redirectSafe(w, r, returnTo)
			return
		}
		http.Redirect(w, r, s.Cfg.UIURL("/settings"), http.StatusSeeOther)
		return
	}

	res, err := s.Auth.LoginPasswordFor(ctx, email, password, s.clientIP(r), r.UserAgent(), returnTo, authReqID)
	if err != nil {
		s.audit(r, nil, "auth.login.password", "failure", "user", "", map[string]any{"email": strings.TrimSpace(email), "err": err.Error()})
		if errors.Is(err, icrypto.ErrArgon2Busy) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		renderErr(err.Error())
		return
	}
	s.audit(r, res.User, "auth.login.password", "success", "user", res.User.ID, map[string]any{"mfa_required": res.MFARequired})
	if res.MFARequired {
		s.clearSessionCookie(w)
		s.setMFACookie(w, res.RawMFAToken)
		http.Redirect(w, r, s.Cfg.UIURL("/mfa"), http.StatusSeeOther)
		return
	}
	s.clearMFACookie(w)
	s.setSessionCookie(w, r, res.RawSessionToken)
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
		s.renderAuthPage(w, r, "mfa.html", d)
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
			s.audit(r, nil, "auth.mfa."+mode, "failure", "mfa", "", map[string]any{"err": err.Error()})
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

		s.audit(r, done.User, "auth.mfa."+mode, "success", "user", done.User.ID, nil)
		s.clearMFACookie(w)
		s.setSessionCookie(w, r, done.RawSessionToken)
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
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		authReqID := strings.TrimSpace(q.Get("auth_req"))
		returnTo := s.safeReturnTo(q.Get("return_to"))
		inviteTok := strings.TrimSpace(q.Get("invite"))
		if sess, user := s.currentSession(r); sess != nil && user != nil {
			s.redirectAuthenticated(w, r, user, authReqID, returnTo)
			return
		}
		d := s.newPageData(w, r, "创建账号", "registration")
		d.AuthReqID = authReqID
		d.ReturnTo = returnTo
		d.ErrMsg = q.Get("err")
		if inviteTok != "" {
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
		s.renderAuthPage(w, r, "registration.html", d)
	case http.MethodPost:
		if !s.verifyWriteGuard(w, r) {
			return
		}
		email := r.PostFormValue("email")
		name := r.PostFormValue("name")
		password := r.PostFormValue("password")
		authReqID := strings.TrimSpace(r.PostFormValue("auth_req"))
		returnTo := s.safeReturnTo(r.PostFormValue("return_to"))
		inviteTok := strings.TrimSpace(r.PostFormValue("invite"))

		renderErr := func(msg string) {
			d := s.newPageData(w, r, "创建账号", "registration")
			d.Email = email
			d.Name = name
			d.AuthReqID = authReqID
			d.ReturnTo = returnTo
			d.ErrMsg = msg
			if inviteTok != "" {
				d.InviteToken = inviteTok
				if inv, err := s.Auth.ValidateInvitation(ctx, inviteTok); err == nil {
					d.InviteValid = true
					d.InviteEmail = inv.Email
					d.InviteNote = inv.Note
				}
			}
			s.renderAuthPage(w, r, "registration.html", d)
		}

		if s.Captcha.Enabled() {
			if err := s.Captcha.Verify(r.PostFormValue("altcha")); err != nil {
				renderErr(err.Error())
				return
			}
		}

		res, err := s.Auth.RegisterWithInvite(ctx, inviteTok, email, name, password, s.clientIP(r), r.UserAgent())
		if err != nil {
			s.audit(r, nil, "auth.register", "failure", "user", "", map[string]any{"email": strings.TrimSpace(email), "err": err.Error()})
			if errors.Is(err, icrypto.ErrArgon2Busy) {
				w.Header().Set("Retry-After", "5")
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			renderErr(err.Error())
			return
		}
		s.audit(r, res.User, "auth.register", "success", "user", res.User.ID, map[string]any{"invited": inviteTok != ""})
		s.setSessionCookie(w, r, res.RawSessionToken)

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
		q := r.URL.Query()
		if q.Get("step") == "confirm" {
			d.RecoveryStep = "confirm"
			d.Email = strings.TrimSpace(q.Get("email"))
		} else {
			d.RecoveryStep = "request"
		}
		s.renderAuthPage(w, r, "recovery.html", d)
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
				s.audit(r, nil, "auth.recovery.confirm", "failure", "user", "", map[string]any{"email": strings.TrimSpace(email), "err": err.Error()})
				d := s.newPageData(w, r, "找回密码", "recovery")
				d.RecoveryStep = "confirm"
				d.Email = email
				d.ErrMsg = err.Error()
				s.renderAuthPage(w, r, "recovery.html", d)
				return
			}
			s.audit(r, nil, "auth.recovery.confirm", "success", "user", "", map[string]any{"email": strings.TrimSpace(email)})
			http.Redirect(w, r, s.Cfg.UIURL("/login?msg="+url.QueryEscape("密码已重置，请使用新密码登录。")), http.StatusSeeOther)
			return
		}

		// Step 1: Request recovery code (protected by GateCHA)
		renderReqErr := func(msg string) {
			d := s.newPageData(w, r, "找回密码", "recovery")
			d.RecoveryStep = "request"
			d.Email = email
			d.ErrMsg = msg
			s.renderAuthPage(w, r, "recovery.html", d)
		}
		if s.Captcha.Enabled() {
			if err := s.Captcha.Verify(r.PostFormValue("altcha")); err != nil {
				renderReqErr(err.Error())
				return
			}
		}
		if err := s.Auth.RequestRecovery(r.Context(), email, s.clientIP(r)); err != nil {
			s.audit(r, nil, "auth.recovery.request", "failure", "user", "", map[string]any{"email": strings.TrimSpace(email), "err": err.Error()})
			renderReqErr(err.Error())
			return
		}
		s.audit(r, nil, "auth.recovery.request", "success", "user", "", map[string]any{"email": strings.TrimSpace(email)})
		d := s.newPageData(w, r, "找回密码", "recovery")
		d.RecoveryStep = "confirm"
		d.Email = strings.TrimSpace(email)
		s.renderAuthPage(w, r, "recovery.html", d)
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
		s.renderAuthPage(w, r, "verification.html", d)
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
			s.audit(r, user, "auth.verification.resend", "success", "user", user.ID, nil)
		}
		d.EmailVerified = user.EmailVerifiedAt != nil
		s.renderAuthPage(w, r, "verification.html", d)
		return
	}

	if err := s.Auth.ConfirmVerification(r.Context(), user, r.PostFormValue("code")); err != nil {
		s.audit(r, user, "auth.verification.confirm", "failure", "user", user.ID, map[string]any{"err": err.Error()})
		d.ErrMsg = err.Error()
		s.renderAuthPage(w, r, "verification.html", d)
		return
	}
	s.audit(r, user, "auth.verification.confirm", "success", "user", user.ID, nil)
	if authReqID != "" {
		http.Redirect(w, r, s.Cfg.UIURL("/consent?auth_req="+url.QueryEscape(authReqID)), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/welcome?msg="+url.QueryEscape("邮箱验证成功。")), http.StatusSeeOther)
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
		s.renderAuthPage(w, r, "logout.html", d)

	case http.MethodPost:
		if !s.verifyWriteGuard(w, r) {
			return
		}
		_, actor := s.currentSession(r)
		if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
			_ = s.Auth.LogoutSession(r.Context(), c.Value)
		}
		if actor != nil {
			s.audit(r, actor, "auth.logout", "success", "user", actor.ID, nil)
		}
		s.clearSessionCookie(w)
		s.clearMFACookie(w)

		if tok := strings.TrimSpace(r.PostFormValue("oidc_logout")); tok != "" {
			if payload, ok := s.OIDCStorage.DecodeLogoutToken(tok); ok {
				if payload.UserID != "" {
					_ = s.Store.RevokeTokensByClientAndUser(r.Context(), payload.ClientID, payload.UserID)
				}
				if payload.RedirectURI != "" {
					s.redirectOIDCClient(w, r, payload.ClientID, payload.RedirectURI)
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
	s.renderAuthPage(w, r, "error.html", d)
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
