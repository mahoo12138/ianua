package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"

	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
	"ianua/internal/ui"
)

const (
	SessionCookie = "ianua_session"
	CSRFCookie    = "ianua_csrf"
	MFACookie     = "ianua_mfa"
)

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store, must-revalidate")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) currentSession(r *http.Request) (*store.Session, *store.User) {
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	sess, user, err := s.Auth.AuthenticateSession(r.Context(), c.Value)
	if err != nil {
		return nil, nil
	}
	return sess, user
}

func (s *Server) setSessionCookie(w http.ResponseWriter, rawToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.AuthSessionMaxAge().Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *Server) setMFACookie(w http.ResponseWriter, rawToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     MFACookie,
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   300,
	})
}

func (s *Server) clearMFACookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     MFACookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *Server) AuthSessionMaxAge() interface{ Seconds() float64 } {
	return sessionTTLHelper{}
}

type sessionTTLHelper struct{}

func (sessionTTLHelper) Seconds() float64 { return 24 * 3600 }

func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(CSRFCookie); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	v, err := icrypto.RandomHex(24)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookie,
		Value:    v,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   8 * 3600,
	})
	return v
}

func (s *Server) originMatches(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs == "cross-site" {
			return false
		}
	}
	if o := strings.TrimSpace(r.Header.Get("Origin")); o != "" {
		want := originOf(s.Cfg.PublicBaseURL)
		if want != "" && !strings.EqualFold(o, want) {
			return false
		}
	}
	return true
}

func (s *Server) csrfOK(r *http.Request) bool {
	c, err := r.Cookie(CSRFCookie)
	if err != nil || c.Value == "" {
		return false
	}
	f := r.Header.Get("X-CSRF-Token")
	if f == "" {
		f = r.PostFormValue("csrf")
	}
	if len(f) != len(c.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(f), []byte(c.Value)) == 1
}

func (s *Server) verifyJSONWriteGuard(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		s.writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return false
	}
	if !s.originMatches(r) {
		s.writeJSON(w, http.StatusForbidden, map[string]any{"error": "origin mismatch"})
		return false
	}
	if !s.csrfOK(r) {
		s.writeJSON(w, http.StatusForbidden, map[string]any{"error": "安全校验失败，请刷新页面后重试。"})
		return false
	}
	return true
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) verifyWriteGuard(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !s.originMatches(r) {
		http.Error(w, "origin mismatch", http.StatusForbidden)
		return false
	}
	if !s.csrfOK(r) {
		http.Error(w, "安全校验失败，请刷新页面后重试。", http.StatusForbidden)
		return false
	}
	return true
}

func originOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// safeReturnTo accepts only local relative paths ("/...") or URLs matching PublicBaseURL's origin.
func (s *Server) safeReturnTo(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
			return ""
		}
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	if strings.EqualFold(u.Scheme+"://"+u.Host, originOf(s.Cfg.PublicBaseURL)) {
		return raw
	}
	return ""
}

func (s *Server) redirectSafe(w http.ResponseWriter, r *http.Request, to string) {
	if u, err := url.Parse(to); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	if s.safeReturnTo(to) != "" {
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/"), http.StatusSeeOther)
}

func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) defaultTheme(ctx context.Context) string {
	if t, ok, err := s.Store.GetSetting(ctx, store.SettingDefaultTheme); err == nil && ok && s.UI.ValidTheme(t) {
		return t
	}
	return "default"
}

func (s *Server) pickTheme(w http.ResponseWriter, r *http.Request, clientID string) string {
	if t := r.URL.Query().Get("theme"); s.UI.ValidTheme(t) {
		return t
	}
	if clientID != "" {
		if c, err := s.Store.GetClient(r.Context(), clientID); err == nil && s.UI.ValidTheme(c.Theme) {
			http.SetCookie(w, &http.Cookie{
				Name:     ui.ThemeCookie,
				Value:    c.Theme,
				Path:     "/",
				HttpOnly: true,
				Secure:   s.Cfg.SecureCookies(),
				SameSite: http.SameSiteLaxMode,
				MaxAge:   1800,
			})
			return c.Theme
		}
	}
	if c, err := r.Cookie(ui.ThemeCookie); err == nil && s.UI.ValidTheme(c.Value) {
		return c.Value
	}
	return s.defaultTheme(r.Context())
}

func (s *Server) userView(u *store.User) *ui.UserView {
	if u == nil {
		return nil
	}
	return &ui.UserView{
		ID:              u.ID,
		Email:           u.Email,
		Name:            u.Name,
		Picture:         u.Picture,
		EmailVerifiedAt: u.EmailVerifiedAt,
		Traits: map[string]any{
			"email":   u.Email,
			"name":    u.Name,
			"picture": u.Picture,
		},
	}
}

func (s *Server) newPageData(w http.ResponseWriter, r *http.Request, title, kind string) *ui.PageData {
	return &ui.PageData{
		Title:                    title,
		Kind:                     kind,
		SiteName:                 s.Cfg.SiteName,
		CSRF:                     s.csrfToken(w, r),
		SiteUninitialized:        s.Auth.SiteUninitialized(r.Context()),
		RegistrationEnabled:      s.Auth.RegistrationEnabled(r.Context()),
		EmailVerificationEnabled: s.Auth.EmailVerificationEnabled(r.Context()),
		CaptchaEnabled:           s.Captcha.Enabled(),
		CaptchaChallenge:         s.Captcha.ChallengeURL(),
		S3Enabled:                true,
		Theme:                    s.pickTheme(w, r, ""),
	}
}

func (s *Server) currentPathWithQuery(r *http.Request) string {
	p := s.Cfg.BasePath + r.URL.Path
	if r.URL.RawQuery != "" {
		p += "?" + r.URL.RawQuery
	}
	return p
}
