package web

import (
	"fmt"
	"net/http"
)

// Handler builds the unified HTTP handler mounting OIDC protocol endpoints at root
// and Portal + Admin + Assets routes under cfg.BasePath.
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
	uiMux.HandleFunc("/", s.handleIndex)
	uiMux.HandleFunc("/welcome", s.handleIndex)
	uiMux.HandleFunc("/login", s.handleLogin)
	uiMux.HandleFunc("POST /webauthn/login/begin", s.handleWebAuthnLoginBegin)
	uiMux.HandleFunc("POST /webauthn/login/finish", s.handleWebAuthnLoginFinish)
	uiMux.HandleFunc("/mfa", s.handleMFA)
	uiMux.HandleFunc("POST /mfa/webauthn/begin", s.handleMFAWebAuthnBegin)
	uiMux.HandleFunc("POST /mfa/webauthn/finish", s.handleMFAWebAuthnFinish)
	uiMux.HandleFunc("/registration", s.handleRegistration)
	uiMux.HandleFunc("/recovery", s.handleRecovery)
	uiMux.HandleFunc("/verification", s.handleVerification)
	uiMux.HandleFunc("/settings", s.handleSettings)
	uiMux.HandleFunc("POST /settings/reauth", s.handleSettingsReauth)
	uiMux.HandleFunc("POST /settings/profile", s.handleSettingsProfile)
	uiMux.HandleFunc("POST /settings/password", s.handleSettingsPassword)
	uiMux.HandleFunc("POST /settings/totp/begin", s.handleSettingsTOTPBegin)
	uiMux.HandleFunc("POST /settings/totp/confirm", s.handleSettingsTOTPConfirm)
	uiMux.HandleFunc("POST /settings/totp/recovery-codes", s.handleSettingsTOTPRecoveryCodes)
	uiMux.HandleFunc("POST /settings/totp/disable", s.handleSettingsTOTPDisable)
	uiMux.HandleFunc("POST /settings/webauthn/begin", s.handleSettingsWebAuthnBegin)
	uiMux.HandleFunc("POST /settings/webauthn/finish", s.handleSettingsWebAuthnFinish)
	uiMux.HandleFunc("POST /settings/webauthn/{id}/delete", s.handleSettingsWebAuthnDelete)
	uiMux.HandleFunc("/consent", s.handleConsent)
	uiMux.HandleFunc("/logout", s.handleLogout)
	uiMux.HandleFunc("/error", s.handleErrorPage)
	uiMux.HandleFunc("POST /avatar", s.handleAvatarUpload)
	uiMux.HandleFunc("POST /avatar/remove", s.handleAvatarRemove)
	uiMux.HandleFunc("GET /avatars/{userID}/{file}", s.handleServeAvatar)

	// Admin panel
	uiMux.HandleFunc("GET /admin", s.requireAdmin(s.adminDashboard))
	uiMux.HandleFunc("GET /admin/identities", s.requireAdmin(s.adminIdentities))
	uiMux.HandleFunc("GET /admin/identities/new", s.requireAdmin(s.adminIdentityNew))
	uiMux.HandleFunc("POST /admin/identities", s.adminAction(s.adminIdentityCreate))
	uiMux.HandleFunc("GET /admin/identities/{id}", s.requireAdmin(s.adminIdentityDetail))
	uiMux.HandleFunc("POST /admin/identities/{id}/traits", s.adminAction(s.adminIdentityTraits))
	uiMux.HandleFunc("POST /admin/identities/{id}/avatar", s.requireAdmin(s.adminAvatarUpload))
	uiMux.HandleFunc("POST /admin/identities/{id}/password", s.adminAction(s.adminIdentityPassword))
	uiMux.HandleFunc("POST /admin/identities/{id}/mfa/reset", s.adminAction(s.adminIdentityMFAReset))
	uiMux.HandleFunc("POST /admin/identities/{id}/webauthn/{credID}/delete", s.adminAction(s.adminIdentityWebAuthnDelete))
	uiMux.HandleFunc("POST /admin/identities/{id}/state", s.adminAction(s.adminIdentityState))
	uiMux.HandleFunc("POST /admin/identities/{id}/delete", s.adminAction(s.adminIdentityDelete))
	uiMux.HandleFunc("POST /admin/identities/{id}/sessions/revoke-all", s.adminAction(s.adminSessionsRevokeAll))
	uiMux.HandleFunc("POST /admin/sessions/{id}/revoke", s.adminAction(s.adminSessionRevoke))
	uiMux.HandleFunc("GET /admin/appearance", s.requireAdmin(s.adminAppearance))
	uiMux.HandleFunc("POST /admin/appearance", s.adminAction(s.adminAppearanceSetDefault))
	uiMux.HandleFunc("POST /admin/appearance/reload", s.adminAction(s.adminReloadTemplates))
	uiMux.HandleFunc("POST /admin/owner", s.adminAction(s.adminSetOwner))
	uiMux.HandleFunc("GET /admin/clients", s.requireAdmin(s.adminClients))
	uiMux.HandleFunc("GET /admin/clients/new", s.requireAdmin(s.adminClientNew))
	uiMux.HandleFunc("POST /admin/clients", s.adminAction(s.adminClientCreate))
	uiMux.HandleFunc("GET /admin/clients/{id}", s.requireAdmin(s.adminClientEdit))
	uiMux.HandleFunc("POST /admin/clients/{id}", s.adminAction(s.adminClientUpdate))
	uiMux.HandleFunc("POST /admin/clients/{id}/theme", s.adminAction(s.adminClientTheme))
	uiMux.HandleFunc("POST /admin/clients/{id}/delete", s.adminAction(s.adminClientDelete))
	uiMux.HandleFunc("GET /admin/mail", s.requireAdmin(s.adminMail))
	uiMux.HandleFunc("GET /admin/settings", s.requireAdmin(s.adminSettings))
	uiMux.HandleFunc("POST /admin/settings", s.adminAction(s.adminSettingsSave))

	// Static & theme assets
	uiMux.HandleFunc("GET /themes-assets/{theme}/{file}", s.UI.ServeThemeAsset)
	uiMux.HandleFunc("GET /admin-assets/", func(w http.ResponseWriter, r *http.Request) {
		s.UI.ServeStaticAsset(w, r, "/admin-assets/", "static/admin/")
	})
	uiMux.HandleFunc("GET /portal-assets/", func(w http.ResponseWriter, r *http.Request) {
		s.UI.ServeStaticAsset(w, r, "/portal-assets/", "static/portal/")
	})

	if s.Cfg.BasePath == "" {
		uiMux.HandleFunc("/healthz", s.handleHealthz)
		return s.securityHeaders(combineMux(mux, uiMux))
	}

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
