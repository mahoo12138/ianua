package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
	"ianua/internal/ui"
)

const (
	SessionCookie = "ianua_session"
	CSRFCookie    = "ianua_csrf"
	MFACookie     = "ianua_mfa"
	LocaleCookie  = "ianua_locale"
)

type cspNonceKey struct{}

var hexColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func generateCSPNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

func (s *Server) cspNonce(r *http.Request) string {
	if r == nil {
		return ""
	}
	v, _ := r.Context().Value(cspNonceKey{}).(string)
	return v
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := generateCSPNonce()
		r = r.WithContext(context.WithValue(r.Context(), cspNonceKey{}, nonce))

		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store, must-revalidate")
		h.Set("Content-Security-Policy", s.buildCSPHeader(nonce))
		if s.Cfg.SecureCookies() {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) buildCSPHeader(nonce string) string {
	scriptDirective := "'self'"
	styleDirective := "'self'"
	if nonce != "" {
		scriptDirective = "'nonce-" + nonce + "' 'strict-dynamic'"
		styleDirective = "'self' 'nonce-" + nonce + "'"
	}
	imgSrc := "img-src 'self' data: blob: https:"
	if !s.Cfg.SecureCookies() {
		imgSrc += " http:"
	}
	connectSrc := "connect-src 'self'"
	workerSrc := "worker-src 'self' blob:"
	if s.Captcha != nil && s.Captcha.Enabled() {
		if capOrigin := originOf(s.Captcha.GetPublicURL()); capOrigin != "" && !strings.EqualFold(capOrigin, originOf(s.Cfg.PublicBaseURL)) {
			connectSrc += " " + capOrigin
		}
		workerSrc += " data:"
	}
	return strings.Join([]string{
		"default-src 'self'",
		"script-src " + scriptDirective,
		"style-src " + styleDirective,
		"style-src-elem " + styleDirective,
		"style-src-attr 'unsafe-inline'",
		imgSrc,
		"font-src 'self' data:",
		connectSrc,
		workerSrc,
		"object-src 'none'",
		"base-uri 'self'",
		"frame-ancestors 'none'",
	}, "; ")
}

func (s *Server) sessionCookieName() string {
	if s.Cfg.SecureCookies() {
		return "__Host-" + SessionCookie
	}
	return SessionCookie
}

func (s *Server) csrfCookieName() string {
	if s.Cfg.SecureCookies() {
		return "__Host-" + CSRFCookie
	}
	return CSRFCookie
}

func (s *Server) mfaCookieName() string {
	if s.Cfg.SecureCookies() {
		return "__Host-" + MFACookie
	}
	return MFACookie
}

func (s *Server) readSessionCookie(r *http.Request) string {
	if c, err := r.Cookie(s.sessionCookieName()); err == nil {
		return c.Value
	}
	return ""
}

func (s *Server) readMFACookie(r *http.Request) string {
	if c, err := r.Cookie(s.mfaCookieName()); err == nil {
		return c.Value
	}
	return ""
}

func (s *Server) currentSession(r *http.Request) (*store.Session, *store.User) {
	rawTok := s.readSessionCookie(r)
	if rawTok == "" {
		return nil, nil
	}
	sess, user, err := s.Auth.AuthenticateSession(r.Context(), rawTok)
	if err != nil {
		return nil, nil
	}
	return sess, user
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, rawToken string) string {
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	_, maxHours := s.Auth.SessionPolicy(ctx)
	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(),
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxHours * 3600,
	})
	return s.issueCSRFCookie(w, rawToken)
}

func (s *Server) expireCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) string {
	s.expireCookie(w, s.sessionCookieName())
	if s.Cfg.SecureCookies() {
		s.expireCookie(w, SessionCookie)
	}
	return s.issueCSRFCookie(w, "")
}

func (s *Server) setMFACookie(w http.ResponseWriter, rawToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.mfaCookieName(),
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   300,
	})
}

func (s *Server) clearMFACookie(w http.ResponseWriter) {
	s.expireCookie(w, s.mfaCookieName())
	if s.Cfg.SecureCookies() {
		s.expireCookie(w, MFACookie)
	}
}

func (s *Server) AuthSessionMaxAge() interface{ Seconds() float64 } {
	return sessionTTLHelper{}
}

type sessionTTLHelper struct{}

func (sessionTTLHelper) Seconds() float64 { return 24 * 3600 }

func (s *Server) csrfSubjectForToken(rawSessionToken string) string {
	if rawSessionToken == "" {
		return "anon"
	}
	return "sess:" + icrypto.SHA256Hex(rawSessionToken)
}

func (s *Server) csrfSubject(r *http.Request) string {
	return s.csrfSubjectForToken(s.readSessionCookie(r))
}

func (s *Server) signCSRFToken(subject, nonce string) string {
	key := s.Cfg.CSRFSecret()
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(subject))
	mac.Write([]byte{':'})
	mac.Write([]byte(nonce))
	return nonce + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyCSRFToken(subject, token string) bool {
	nonce, sigHex, ok := strings.Cut(token, ".")
	if !ok || len(nonce) < 32 || len(sigHex) != 64 {
		return false
	}
	expected := s.signCSRFToken(subject, nonce)
	return subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1
}

func (s *Server) issueCSRFCookie(w http.ResponseWriter, rawSessionToken string) string {
	nonce, err := icrypto.RandomHex(24)
	if err != nil {
		return ""
	}
	v := s.signCSRFToken(s.csrfSubjectForToken(rawSessionToken), nonce)
	http.SetCookie(w, &http.Cookie{
		Name:     s.csrfCookieName(),
		Value:    v,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   8 * 3600,
	})
	return v
}

func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	rawSess := s.readSessionCookie(r)
	subj := s.csrfSubjectForToken(rawSess)
	if c, err := r.Cookie(s.csrfCookieName()); err == nil && s.verifyCSRFToken(subj, c.Value) {
		return c.Value
	}
	return s.issueCSRFCookie(w, rawSess)
}

func (s *Server) originMatches(r *http.Request) bool {
	want := originOf(s.Cfg.PublicBaseURL)
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "" && sfs != "same-origin" {
		return false
	}
	if o := strings.TrimSpace(r.Header.Get("Origin")); o != "" {
		return want == "" || strings.EqualFold(o, want)
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		refOrigin := originOf(ref)
		return refOrigin != "" && (want == "" || strings.EqualFold(refOrigin, want))
	}
	return sfs == "same-origin"
}

func (s *Server) csrfOK(r *http.Request) bool {
	c, err := r.Cookie(s.csrfCookieName())
	if err != nil || c.Value == "" {
		return false
	}
	if !s.verifyCSRFToken(s.csrfSubject(r), c.Value) {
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
	if raw == "" || strings.ContainsAny(raw, "\r\n") {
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

// redirectSafe ONLY redirects to local relative paths or URLs matching PublicBaseURL's origin.
// Any external or malformed destination safely falls back to the site home URL.
func (s *Server) redirectSafe(w http.ResponseWriter, r *http.Request, to string) {
	if safe := s.safeReturnTo(to); safe != "" {
		http.Redirect(w, r, safe, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/"), http.StatusSeeOther)
}

func matchPostLogoutURI(allowedRaw, target string) bool {
	if allowedRaw == target {
		return true
	}
	au, err1 := url.Parse(allowedRaw)
	tu, err2 := url.Parse(target)
	if err1 != nil || err2 != nil || au.Fragment != "" || tu.Fragment != "" {
		return false
	}
	if !strings.EqualFold(au.Scheme, tu.Scheme) || !strings.EqualFold(au.Host, tu.Host) || au.Path != tu.Path {
		return false
	}
	aq := au.Query()
	tq := tu.Query()
	// RP-Initiated Logout (zitadel/oidc) appends the caller's "state" query parameter to post_logout_redirect_uri.
	if !aq.Has("state") {
		tq.Del("state")
	}
	return aq.Encode() == tq.Encode()
}

// validateOIDCLogoutRedirect verifies that a signed post-logout redirect URI is either same-origin
// or registered on the originating OIDC client.
func (s *Server) validateOIDCLogoutRedirect(ctx context.Context, clientID, target string) string {
	target = strings.TrimSpace(target)
	if target == "" || strings.ContainsAny(target, "\r\n") {
		return ""
	}
	if safe := s.safeReturnTo(target); safe != "" {
		return safe
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return ""
	}
	if oidcForbiddenSchemes[strings.ToLower(u.Scheme)] {
		return ""
	}
	if clientID != "" {
		c, err := s.Store.GetClient(ctx, clientID)
		if err != nil {
			return ""
		}
		for _, allowed := range c.PostLogoutRedirectURIs {
			if matchPostLogoutURI(allowed, target) {
				return target
			}
		}
		return ""
	}
	return ""
}

// redirectOIDCClient redirects exclusively to a validated OIDC client redirect URI
// (such as a registered post_logout_redirect_uri), falling back to the site home URL.
func (s *Server) redirectOIDCClient(w http.ResponseWriter, r *http.Request, clientID, target string) {
	if valid := s.validateOIDCLogoutRedirect(r.Context(), clientID, target); valid != "" {
		http.Redirect(w, r, valid, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/"), http.StatusSeeOther)
}

func (s *Server) isTrustedProxyAddr(addr netip.Addr) bool {
	if !addr.IsValid() || s == nil || s.Cfg == nil {
		return false
	}
	addr = addr.Unmap()
	if len(s.Cfg.TrustedProxyCIDRs) > 0 {
		for _, pfx := range s.Cfg.TrustedProxyCIDRs {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	return s.Cfg.TrustProxy
}

func (s *Server) clientIP(r *http.Request) string {
	remoteRaw := strings.TrimSpace(r.RemoteAddr)
	remoteHost := remoteRaw
	if host, _, err := net.SplitHostPort(remoteRaw); err == nil && host != "" {
		remoteHost = host
	}
	peerAddr, peerErr := netip.ParseAddr(remoteHost)
	if peerErr == nil {
		peerAddr = peerAddr.Unmap()
		remoteHost = peerAddr.String()
	}

	hasCIDRs := len(s.Cfg.TrustedProxyCIDRs) > 0
	if !s.Cfg.TrustProxy && !hasCIDRs {
		return remoteHost
	}
	if hasCIDRs && (peerErr != nil || !s.isTrustedProxyAddr(peerAddr)) {
		return remoteHost
	}

	// Collect all X-Forwarded-For hops across potentially multiple header lines.
	var hops []string
	for _, hdr := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(hdr, ",") {
			if p := strings.TrimSpace(part); p != "" {
				hops = append(hops, p)
			}
		}
	}
	if len(hops) > 0 {
		if hasCIDRs {
			// Walk right-to-left stripping trusted proxy hops; the first untrusted hop is the real client IP.
			var leftmostValid netip.Addr
			for i := len(hops) - 1; i >= 0; i-- {
				addr, err := netip.ParseAddr(hops[i])
				if err != nil {
					return remoteHost
				}
				addr = addr.Unmap()
				leftmostValid = addr
				if !s.isTrustedProxyAddr(addr) {
					return addr.String()
				}
			}
			if leftmostValid.IsValid() {
				return leftmostValid.String()
			}
			return remoteHost
		}
		// Legacy TRUST_PROXY=true without TRUSTED_PROXY_CIDRS (single-hop proxy):
		// use the rightmost IP appended by the immediate reverse proxy, preventing client-side XFF spoofing.
		if addr, err := netip.ParseAddr(hops[len(hops)-1]); err == nil {
			return addr.Unmap().String()
		}
		return remoteHost
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, err := netip.ParseAddr(xri); err == nil {
			return addr.Unmap().String()
		}
	}
	return remoteHost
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

func (s *Server) detectLocale(r *http.Request) string {
	if r != nil {
		if c, err := r.Cookie(LocaleCookie); err == nil {
			switch strings.TrimSpace(c.Value) {
			case "en-US", "en":
				return "en-US"
			case "zh-CN", "zh":
				return "zh-CN"
			}
		}
		al := strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language")))
		if al != "" {
			enIdx := strings.Index(al, "en")
			zhIdx := strings.Index(al, "zh")
			if enIdx >= 0 && (zhIdx < 0 || enIdx < zhIdx) {
				return "en-US"
			}
		}
	}
	return "zh-CN"
}

func (s *Server) branding(ctx context.Context) ui.Branding {
	b := ui.Branding{
		SiteName: s.Cfg.SiteName,
	}
	if m, err := s.Store.GetAllSettings(ctx); err == nil {
		if v := strings.TrimSpace(m[store.SettingBrandSiteName]); v != "" {
			b.SiteName = v
		}
		if v := strings.TrimSpace(m[store.SettingBrandLogoURL]); v != "" {
			b.LogoURL = v
		}
		if v := strings.TrimSpace(m[store.SettingBrandPrimaryColor]); hexColorRe.MatchString(v) {
			b.PrimaryColor = strings.ToLower(v)
		}
		if v := strings.TrimSpace(m[store.SettingBrandFooterText]); v != "" {
			b.FooterText = v
		}
	}
	if b.SiteName == "" {
		b.SiteName = "Mahoo ID"
	}
	if b.FooterText == "" {
		b.FooterText = ui.DefaultFooterText(b.SiteName)
	}
	sum := sha256.Sum256([]byte(b.SiteName + "\x00" + b.LogoURL + "\x00" + b.PrimaryColor + "\x00" + b.FooterText))
	b.Version = hex.EncodeToString(sum[:4])
	return b
}

func (s *Server) handleBrandingCSS(w http.ResponseWriter, r *http.Request) {
	b := s.branding(r.Context())
	etag := `"` + b.Version + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if hexColorRe.MatchString(b.PrimaryColor) {
		_, _ = w.Write([]byte(":root{--ianua-brand-primary:" + b.PrimaryColor + ";--ianua-brand-primary-fg:#ffffff;}\n"))
		return
	}
	_, _ = w.Write([]byte("/* default branding */\n"))
}

func (s *Server) newPageData(w http.ResponseWriter, r *http.Request, title, kind string) *ui.PageData {
	ctx := r.Context()
	b := s.branding(ctx)
	return &ui.PageData{
		Title:                    title,
		Kind:                     kind,
		SiteName:                 b.SiteName,
		Branding:                 b,
		CSPNonce:                 s.cspNonce(r),
		Locale:                   s.detectLocale(r),
		CSRF:                     s.csrfToken(w, r),
		SiteUninitialized:        s.Auth.SiteUninitialized(ctx),
		RegistrationEnabled:      s.Auth.RegistrationEnabled(ctx),
		EmailVerificationEnabled: s.Auth.EmailVerificationEnabled(ctx),
		EmailLoginEnabled:        s.Auth.EmailLoginEnabled(ctx),
		CaptchaEnabled:           s.Captcha.Enabled(),
		CaptchaChallenge:         s.Captcha.ChallengeURL(),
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
