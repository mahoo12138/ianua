package web

import (
	"fmt"
	"net/http"
)

// Handler builds the unified HTTP handler mounting OIDC protocol endpoints at root
// and Portal + SPA + API + Assets routes under cfg.BasePath.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// OIDC protocol endpoints always live at root so discovery & issuers match RFC 8414.
	if s.OIDCProvider != nil {
		mux.Handle("/.well-known/openid-configuration", s.OIDCProvider)
		mux.Handle("/.well-known/jwks.json", s.OIDCProvider)
		mux.Handle("/oauth2/", s.OIDCProvider)
		mux.Handle("/userinfo", s.OIDCProvider)
	}

	uiMux := http.NewServeMux()

	// SPA routes (Account Center & Admin Panel)
	uiMux.HandleFunc("/", s.handleSPARoot)
	uiMux.HandleFunc("/welcome", s.handleSPARoot)
	uiMux.HandleFunc("/settings", s.handleSPAAuthenticated)
	uiMux.HandleFunc("/settings/{rest...}", s.handleSPAAuthenticated)
	uiMux.HandleFunc("/admin", s.handleSPAAuthenticated)
	uiMux.HandleFunc("/admin/{rest...}", s.handleSPAAuthenticated)

	// Auth flow routes (SSR themeable)
	uiMux.HandleFunc("/login", s.handleLogin)
	uiMux.HandleFunc("GET /oauth/start/{slug}", s.handleOAuthStart)
	uiMux.HandleFunc("GET /oauth/callback/{slug}", s.handleOAuthCallback)
	uiMux.HandleFunc("POST /webauthn/login/begin", s.handleWebAuthnLoginBegin)
	uiMux.HandleFunc("POST /webauthn/login/finish", s.handleWebAuthnLoginFinish)
	uiMux.HandleFunc("/mfa", s.handleMFA)
	uiMux.HandleFunc("POST /mfa/webauthn/begin", s.handleMFAWebAuthnBegin)
	uiMux.HandleFunc("POST /mfa/webauthn/finish", s.handleMFAWebAuthnFinish)
	uiMux.HandleFunc("/registration", s.handleRegistration)
	uiMux.HandleFunc("/recovery", s.handleRecovery)
	uiMux.HandleFunc("/verification", s.handleVerification)
	uiMux.HandleFunc("/consent", s.handleConsent)
	uiMux.HandleFunc("/logout", s.handleLogout)
	uiMux.HandleFunc("/error", s.handleErrorPage)
	uiMux.HandleFunc("GET /avatars/{userID}/{file}", s.handleServeAvatar)
	uiMux.HandleFunc("GET /branding.css", s.handleBrandingCSS)

	// JSON API v1
	uiMux.HandleFunc("GET /api/v1/bootstrap", s.handleAPIBootstrap)

	// Auth-flow JSON API v1 (Headless themes / SDK / SPA clients)
	uiMux.HandleFunc("GET /api/v1/auth/flow", s.handleAPIAuthFlow)
	uiMux.HandleFunc("GET /api/v1/auth/captcha/challenge", s.handleAPIAuthCaptchaChallenge)
	uiMux.HandleFunc("POST /api/v1/auth/login", s.apiPublicMutation(s.handleAPIAuthLogin))
	uiMux.HandleFunc("POST /api/v1/auth/email-login/request", s.apiPublicMutation(s.handleAPIAuthEmailLoginRequest))
	uiMux.HandleFunc("POST /api/v1/auth/email-login/confirm", s.apiPublicMutation(s.handleAPIAuthEmailLoginConfirm))
	uiMux.HandleFunc("POST /api/v1/auth/passkey/begin", s.apiPublicMutation(s.handleAPIAuthPasskeyBegin))
	uiMux.HandleFunc("POST /api/v1/auth/passkey/finish", s.apiPublicMutation(s.handleAPIAuthPasskeyFinish))
	uiMux.HandleFunc("POST /api/v1/auth/mfa/totp", s.apiPublicMutation(s.handleAPIAuthMFATOTP))
	uiMux.HandleFunc("POST /api/v1/auth/mfa/recovery", s.apiPublicMutation(s.handleAPIAuthMFARecovery))
	uiMux.HandleFunc("POST /api/v1/auth/mfa/webauthn/begin", s.apiPublicMutation(s.handleAPIAuthMFAWebAuthnBegin))
	uiMux.HandleFunc("POST /api/v1/auth/mfa/webauthn/finish", s.apiPublicMutation(s.handleAPIAuthMFAWebAuthnFinish))
	uiMux.HandleFunc("POST /api/v1/auth/registration", s.apiPublicMutation(s.handleAPIAuthRegistration))
	uiMux.HandleFunc("POST /api/v1/auth/recovery/request", s.apiPublicMutation(s.handleAPIAuthRecoveryRequest))
	uiMux.HandleFunc("POST /api/v1/auth/recovery/confirm", s.apiPublicMutation(s.handleAPIAuthRecoveryConfirm))
	uiMux.HandleFunc("POST /api/v1/auth/verification/resend", s.apiAuthMutation(s.handleAPIAuthVerificationResend))
	uiMux.HandleFunc("POST /api/v1/auth/verification/confirm", s.apiAuthMutation(s.handleAPIAuthVerificationConfirm))
	uiMux.HandleFunc("POST /api/v1/auth/consent", s.apiAuthMutation(s.handleAPIAuthConsent))
	uiMux.HandleFunc("POST /api/v1/auth/logout", s.apiPublicMutation(s.handleAPIAuthLogout))

	uiMux.HandleFunc("GET /api/v1/me", s.apiAuth(s.handleAPIMeGet))
	uiMux.HandleFunc("GET /api/v1/me/activity", s.apiAuth(s.handleAPIMeActivity))
	uiMux.HandleFunc("GET /api/v1/me/apps", s.apiAuth(s.handleAPIMeApps))
	uiMux.HandleFunc("GET /api/v1/me/sessions", s.apiAuth(s.handleAPIMeSessionsList))
	uiMux.HandleFunc("DELETE /api/v1/me/sessions", s.apiAuthMutation(s.handleAPIMeSessionsRevokeOthers))
	uiMux.HandleFunc("DELETE /api/v1/me/sessions/{id}", s.apiAuthMutation(s.handleAPIMeSessionRevoke))
	uiMux.HandleFunc("GET /api/v1/me/consents", s.apiAuth(s.handleAPIMeConsentsList))
	uiMux.HandleFunc("DELETE /api/v1/me/consents/{clientID}", s.apiAuthMutation(s.handleAPIMeConsentRevoke))
	uiMux.HandleFunc("POST /api/v1/me/reauth", s.apiAuthMutation(s.handleAPIMeReauth))
	uiMux.HandleFunc("POST /api/v1/me/reauth/webauthn/begin", s.apiAuthMutation(s.handleAPIMeReauthWebAuthnBegin))
	uiMux.HandleFunc("POST /api/v1/me/reauth/webauthn/finish", s.apiAuthMutation(s.handleAPIMeReauthWebAuthnFinish))
	uiMux.HandleFunc("PATCH /api/v1/me/profile", s.apiAuthMutation(s.handleAPIMeProfilePatch))
	uiMux.HandleFunc("POST /api/v1/me/email-change/request", s.apiAuthMutation(s.handleAPIMeEmailChangeRequest))
	uiMux.HandleFunc("POST /api/v1/me/email-change/confirm", s.apiAuthMutation(s.handleAPIMeEmailChangeConfirm))
	uiMux.HandleFunc("DELETE /api/v1/me/email-change", s.apiAuthMutation(s.handleAPIMeEmailChangeCancel))
	uiMux.HandleFunc("POST /api/v1/me/avatar", s.apiAuth(s.handleAPIMeAvatarUpload))
	uiMux.HandleFunc("DELETE /api/v1/me/avatar", s.apiAuthMutation(s.handleAPIMeAvatarDelete))
	uiMux.HandleFunc("POST /api/v1/me/password", s.apiAuthMutation(s.handleAPIMePassword))
	uiMux.HandleFunc("POST /api/v1/me/totp/begin", s.apiAuthMutation(s.handleAPIMeTOTPBegin))
	uiMux.HandleFunc("POST /api/v1/me/totp/confirm", s.apiAuthMutation(s.handleAPIMeTOTPConfirm))
	uiMux.HandleFunc("POST /api/v1/me/totp/recovery-codes", s.apiAuthMutation(s.handleAPIMeTOTPRecoveryCodes))
	uiMux.HandleFunc("DELETE /api/v1/me/totp", s.apiAuthMutation(s.handleAPIMeTOTPDelete))
	uiMux.HandleFunc("POST /api/v1/me/webauthn/begin", s.apiAuthMutation(s.handleAPIMeWebAuthnBegin))
	uiMux.HandleFunc("POST /api/v1/me/webauthn/finish", s.apiAuthMutation(s.handleAPIMeWebAuthnFinish))
	uiMux.HandleFunc("DELETE /api/v1/me/webauthn/{id}", s.apiAuthMutation(s.handleAPIMeWebAuthnDelete))
	uiMux.HandleFunc("GET /api/v1/me/connections", s.apiAuth(s.handleAPIMeConnectionsList))
	uiMux.HandleFunc("DELETE /api/v1/me/connections/{id}", s.apiAuthMutation(s.handleAPIMeConnectionDelete))

	uiMux.HandleFunc("GET /api/v1/admin/dashboard", s.apiAdmin(s.handleAPIAdminDashboard))
	uiMux.HandleFunc("GET /api/v1/admin/users", s.apiAdmin(s.handleAPIAdminUsersList))
	uiMux.HandleFunc("POST /api/v1/admin/users", s.apiAdminMutation(s.handleAPIAdminUsersCreate))
	uiMux.HandleFunc("GET /api/v1/admin/users/{id}", s.apiAdmin(s.handleAPIAdminUserDetail))
	uiMux.HandleFunc("PATCH /api/v1/admin/users/{id}", s.apiAdminMutation(s.handleAPIAdminUserPatch))
	uiMux.HandleFunc("PATCH /api/v1/admin/users/{id}/role", s.apiAdminMutation(s.handleAPIAdminUserRole))
	uiMux.HandleFunc("PUT /api/v1/admin/users/{id}/groups", s.apiAdminMutation(s.handleAPIAdminUserGroupsSet))
	uiMux.HandleFunc("POST /api/v1/admin/users/{id}/avatar", s.apiAdmin(s.handleAPIAdminUserAvatarUpload))
	uiMux.HandleFunc("POST /api/v1/admin/users/{id}/password", s.apiAdminMutation(s.handleAPIAdminUserPassword))
	uiMux.HandleFunc("POST /api/v1/admin/users/{id}/mfa/reset", s.apiAdminMutation(s.handleAPIAdminUserMFAReset))
	uiMux.HandleFunc("DELETE /api/v1/admin/users/{id}/webauthn/{credID}", s.apiAdminMutation(s.handleAPIAdminUserWebAuthnDelete))
	uiMux.HandleFunc("DELETE /api/v1/admin/users/{id}/connections/{connID}", s.apiAdminMutation(s.handleAPIAdminUserConnectionDelete))
	uiMux.HandleFunc("PATCH /api/v1/admin/users/{id}/state", s.apiAdminMutation(s.handleAPIAdminUserState))
	uiMux.HandleFunc("DELETE /api/v1/admin/users/{id}", s.apiAdminMutation(s.handleAPIAdminUserDelete))
	uiMux.HandleFunc("DELETE /api/v1/admin/users/{id}/sessions", s.apiAdminMutation(s.handleAPIAdminUserSessionsRevokeAll))
	uiMux.HandleFunc("DELETE /api/v1/admin/sessions/{id}", s.apiAdminMutation(s.handleAPIAdminSessionRevoke))
	uiMux.HandleFunc("POST /api/v1/admin/owner", s.apiAdminMutation(s.handleAPIAdminOwnerTransfer))

	uiMux.HandleFunc("GET /api/v1/admin/groups", s.apiAdmin(s.handleAPIAdminGroupsList))
	uiMux.HandleFunc("POST /api/v1/admin/groups", s.apiAdminMutation(s.handleAPIAdminGroupsCreate))
	uiMux.HandleFunc("PATCH /api/v1/admin/groups/{id}", s.apiAdminMutation(s.handleAPIAdminGroupPatch))
	uiMux.HandleFunc("DELETE /api/v1/admin/groups/{id}", s.apiAdminMutation(s.handleAPIAdminGroupDelete))

	uiMux.HandleFunc("GET /api/v1/admin/invitations", s.apiAdmin(s.handleAPIAdminInvitationsList))
	uiMux.HandleFunc("POST /api/v1/admin/invitations", s.apiAdminMutation(s.handleAPIAdminInvitationsCreate))
	uiMux.HandleFunc("DELETE /api/v1/admin/invitations/{id}", s.apiAdminMutation(s.handleAPIAdminInvitationDelete))

	uiMux.HandleFunc("GET /api/v1/admin/clients", s.apiAdmin(s.handleAPIAdminClientsList))
	uiMux.HandleFunc("POST /api/v1/admin/clients", s.apiAdminMutation(s.handleAPIAdminClientsCreate))
	uiMux.HandleFunc("GET /api/v1/admin/clients/{id}", s.apiAdmin(s.handleAPIAdminClientDetail))
	uiMux.HandleFunc("PATCH /api/v1/admin/clients/{id}", s.apiAdminMutation(s.handleAPIAdminClientPatch))
	uiMux.HandleFunc("POST /api/v1/admin/clients/{id}/logo", s.apiAdmin(s.handleAPIAdminClientLogoUpload))
	uiMux.HandleFunc("DELETE /api/v1/admin/clients/{id}/logo", s.apiAdminMutation(s.handleAPIAdminClientLogoDelete))
	uiMux.HandleFunc("POST /api/v1/admin/clients/{id}/secret/reset", s.apiAdminMutation(s.handleAPIAdminClientSecretReset))
	uiMux.HandleFunc("PATCH /api/v1/admin/clients/{id}/theme", s.apiAdminMutation(s.handleAPIAdminClientThemePatch))
	uiMux.HandleFunc("DELETE /api/v1/admin/clients/{id}", s.apiAdminMutation(s.handleAPIAdminClientDelete))

	uiMux.HandleFunc("GET /api/v1/admin/appearance", s.apiAdmin(s.handleAPIAdminAppearance))
	uiMux.HandleFunc("PATCH /api/v1/admin/appearance/default-theme", s.apiAdminMutation(s.handleAPIAdminDefaultThemePatch))
	uiMux.HandleFunc("PATCH /api/v1/admin/appearance/branding", s.apiAdminMutation(s.handleAPIAdminBrandingPatch))
	uiMux.HandleFunc("POST /api/v1/admin/appearance/branding/logo", s.apiAdmin(s.handleAPIAdminBrandingLogoUpload))
	uiMux.HandleFunc("DELETE /api/v1/admin/appearance/branding/logo", s.apiAdminMutation(s.handleAPIAdminBrandingLogoDelete))
	uiMux.HandleFunc("GET /api/v1/admin/themes/{name}/export", s.apiAdmin(s.handleAPIAdminThemeExport))
	uiMux.HandleFunc("POST /api/v1/admin/themes/import", s.apiAdmin(s.handleAPIAdminThemeImport))
	uiMux.HandleFunc("DELETE /api/v1/admin/themes/{name}", s.apiAdminMutation(s.handleAPIAdminThemeDelete))
	uiMux.HandleFunc("POST /api/v1/admin/templates/reload", s.apiAdminMutation(s.handleAPIAdminTemplatesReload))
	uiMux.HandleFunc("GET /api/v1/admin/mail", s.apiAdmin(s.handleAPIAdminMailList))
	uiMux.HandleFunc("GET /api/v1/admin/audit", s.apiAdmin(s.handleAPIAdminAuditList))
	uiMux.HandleFunc("GET /api/v1/admin/config", s.apiAdmin(s.handleAPIAdminConfigGet))
	uiMux.HandleFunc("PATCH /api/v1/admin/config/smtp", s.apiAdminMutation(s.handleAPIAdminConfigSMTPPatch))
	uiMux.HandleFunc("POST /api/v1/admin/config/smtp/test", s.apiAdminMutation(s.handleAPIAdminConfigSMTPTest))
	uiMux.HandleFunc("PATCH /api/v1/admin/config/s3", s.apiAdminMutation(s.handleAPIAdminConfigS3Patch))
	uiMux.HandleFunc("POST /api/v1/admin/config/s3/test", s.apiAdminMutation(s.handleAPIAdminConfigS3Test))
	uiMux.HandleFunc("PATCH /api/v1/admin/config/gatecha", s.apiAdminMutation(s.handleAPIAdminConfigGatechaPatch))
	uiMux.HandleFunc("POST /api/v1/admin/config/gatecha/test", s.apiAdminMutation(s.handleAPIAdminConfigGatechaTest))
	uiMux.HandleFunc("GET /api/v1/admin/oauth-providers", s.apiAdmin(s.handleAPIAdminOAuthProvidersList))
	uiMux.HandleFunc("POST /api/v1/admin/oauth-providers", s.apiAdminMutation(s.handleAPIAdminOAuthProvidersCreate))
	uiMux.HandleFunc("PATCH /api/v1/admin/oauth-providers/{id}", s.apiAdminMutation(s.handleAPIAdminOAuthProviderPatch))
	uiMux.HandleFunc("DELETE /api/v1/admin/oauth-providers/{id}", s.apiAdminMutation(s.handleAPIAdminOAuthProviderDelete))
	uiMux.HandleFunc("POST /api/v1/admin/oauth-providers/{id}/test", s.apiAdminMutation(s.handleAPIAdminOAuthProviderTest))
	uiMux.HandleFunc("GET /api/v1/admin/ops/keys", s.apiAdmin(s.handleAPIAdminOpsKeysList))
	uiMux.HandleFunc("POST /api/v1/admin/ops/keys/rotate", s.apiAdminMutation(s.handleAPIAdminOpsKeysRotate))
	uiMux.HandleFunc("DELETE /api/v1/admin/ops/keys/{id}", s.apiAdminMutation(s.handleAPIAdminOpsKeysDelete))
	uiMux.HandleFunc("POST /api/v1/admin/ops/backup", s.apiAdminMutation(s.handleAPIAdminOpsBackup))
	uiMux.HandleFunc("GET /api/v1/admin/settings", s.apiAdmin(s.handleAPIAdminSettingsGet))
	uiMux.HandleFunc("PATCH /api/v1/admin/settings", s.apiAdminMutation(s.handleAPIAdminSettingsPatch))

	uiMux.HandleFunc("/api/v1/", func(w http.ResponseWriter, _ *http.Request) {
		s.writeAPIError(w, http.StatusNotFound, "not_found", "接口不存在。")
	})

	// Static, theme & SPA assets
	uiMux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, r *http.Request) {
		s.UI.ServeStaticFile(w, r, "static/portal/favicon.svg")
	})
	uiMux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		s.UI.ServeStaticFile(w, r, "static/portal/favicon.ico")
	})
	uiMux.HandleFunc("GET /themes-assets/{theme}/{file...}", s.UI.ServeThemeAsset)
	uiMux.HandleFunc("GET /portal-assets/", func(w http.ResponseWriter, r *http.Request) {
		s.UI.ServeStaticAsset(w, r, "/portal-assets/", "static/portal/")
	})
	uiMux.HandleFunc("GET /app-assets/", s.handleSPAAsset)

	if s.Cfg.BasePath == "" {
		uiMux.HandleFunc("/healthz", s.handleHealthz)
		return s.securityHeaders(combineMux(mux, uiMux))
	}

	mux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, r *http.Request) {
		s.UI.ServeStaticFile(w, r, "static/portal/favicon.svg")
	})
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		s.UI.ServeStaticFile(w, r, "static/portal/favicon.ico")
	})
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.Handle(s.Cfg.BasePath+"/", http.StripPrefix(s.Cfg.BasePath, uiMux))
	mux.HandleFunc(s.Cfg.BasePath, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, s.Cfg.BasePath+"/", http.StatusMovedPermanently)
	})
	return s.securityHeaders(mux)
}

func combineMux(oidcMux, uiMux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pat := oidcMux.Handler(r); pat != "" {
			oidcMux.ServeHTTP(w, r)
			return
		}
		uiMux.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.Ping(r.Context()); err != nil {
		http.Error(w, "db error", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintln(w, "ok")
}
