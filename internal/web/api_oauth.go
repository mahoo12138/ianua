package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"ianua/internal/auth"
	icrypto "ianua/internal/crypto"
	"ianua/internal/safenet"
	"ianua/internal/store"
	"ianua/internal/ui"
)

func (s *Server) buildAuthOAuthProviders(r *http.Request, flow string, d *ui.PageData) []ui.AuthOAuthProviderDTO {
	if (flow != "login" || d.Reauth) && flow != "registration" {
		return []ui.AuthOAuthProviderDTO{}
	}
	list, err := s.Store.ListOAuthProviders(r.Context(), true)
	if err != nil || len(list) == 0 {
		return []ui.AuthOAuthProviderDTO{}
	}
	q := url.Values{}
	if d.AuthReqID != "" {
		q.Set("auth_req", d.AuthReqID)
	}
	if d.ReturnTo != "" {
		q.Set("return_to", d.ReturnTo)
	}
	if d.InviteToken != "" {
		q.Set("invite", d.InviteToken)
	}
	qs := q.Encode()

	out := make([]ui.AuthOAuthProviderDTO, 0, len(list))
	for _, p := range list {
		if flow == "registration" && !p.AllowSignup && !d.InviteValid {
			continue
		}
		u := s.Cfg.BasePath + "/oauth/start/" + url.PathEscape(p.Slug)
		if qs != "" {
			u += "?" + qs
		}
		out = append(out, ui.AuthOAuthProviderDTO{
			ID:   p.ID,
			Name: p.Name,
			Kind: p.Kind,
			Icon: p.Icon,
			URL:  u,
		})
	}
	return out
}

const (
	oauthStateCookie = "ianua_oauth_state"
	oauthStateTTL    = 10 * time.Minute
)

var oauthSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)

type oauthPreset struct {
	Kind        string
	Name        string
	Icon        string
	IssuerURL   string
	AuthURL     string
	TokenURL    string
	UserInfoURL string
	Scopes      string
}

var builtinOAuthPresets = map[string]oauthPreset{
	"github": {
		Kind:        "github",
		Name:        "GitHub",
		Icon:        "github",
		AuthURL:     "https://github.com/login/oauth/authorize",
		TokenURL:    "https://github.com/login/oauth/access_token",
		UserInfoURL: "https://api.github.com/user",
		Scopes:      "read:user user:email",
	},
	"google": {
		Kind:        "google",
		Name:        "Google",
		Icon:        "google",
		IssuerURL:   "https://accounts.google.com",
		AuthURL:     "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:    "https://oauth2.googleapis.com/token",
		UserInfoURL: "https://openidconnect.googleapis.com/v1/userinfo",
		Scopes:      "openid email profile",
	},
	"oidc": {
		Kind:   "oidc",
		Name:   "OIDC",
		Icon:   "oidc",
		Scopes: "openid email profile",
	},
}

func (s *Server) oauthStateCookieName() string {
	if s.Cfg.SecureCookies() {
		return "__Host-" + oauthStateCookie
	}
	return oauthStateCookie
}

func (s *Server) setOAuthStateCookie(w http.ResponseWriter, stateHash string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.oauthStateCookieName(),
		Value:    stateHash,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oauthStateTTL.Seconds()),
	})
}

func (s *Server) readOAuthStateCookie(r *http.Request) string {
	if c, err := r.Cookie(s.oauthStateCookieName()); err == nil {
		return c.Value
	}
	return ""
}

func (s *Server) clearOAuthStateCookie(w http.ResponseWriter) {
	s.expireCookie(w, s.oauthStateCookieName())
	if s.Cfg.SecureCookies() {
		s.expireCookie(w, oauthStateCookie)
	}
}

func (s *Server) oauthCallbackURL(slug string) string {
	return s.Cfg.UIURL("/oauth/callback/" + url.PathEscape(slug))
}

func (s *Server) decryptOAuthSecret(enc []byte) (string, error) {
	if len(enc) == 0 {
		return "", nil
	}
	plain, err := icrypto.Decrypt(s.Cfg.AEADKey(), enc)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *Server) encryptOAuthSecret(plain string) ([]byte, error) {
	if plain == "" {
		return nil, nil
	}
	return icrypto.Encrypt(s.Cfg.AEADKey(), []byte(plain))
}

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
}

func (s *Server) discoverOIDC(ctx context.Context, issuerURL string) (*oidcDiscoveryDoc, error) {
	issuer := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if _, ok := validateHTTPURL(issuer); !ok {
		return nil, errors.New("Issuer URL 必须为有效的 http:// 或 https:// 地址")
	}
	u, err := url.Parse(issuer)
	if err != nil || s.outboundPolicy().ValidateHost(u.Hostname()) != nil {
		return nil, safenet.ErrBlockedAddress
	}

	discURL := issuer + "/.well-known/openid-configuration"
	client := s.outboundPolicy().NewHTTPClient(10 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &safenet.UpstreamStatusError{Service: "OIDC Discovery", StatusCode: resp.StatusCode}
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("解析 OIDC Discovery 文档失败: %w", err)
	}
	for _, ep := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.UserInfoEndpoint} {
		if ep == "" {
			continue
		}
		eu, err := url.Parse(ep)
		if err != nil || (eu.Scheme != "http" && eu.Scheme != "https") || s.outboundPolicy().ValidateHost(eu.Hostname()) != nil {
			return nil, safenet.ErrBlockedAddress
		}
	}
	return &doc, nil
}

func (s *Server) resolveProviderEndpoints(ctx context.Context, p *store.OAuthProvider) (authURL, tokenURL, userInfoURL string, err error) {
	authURL = strings.TrimSpace(p.AuthURL)
	tokenURL = strings.TrimSpace(p.TokenURL)
	userInfoURL = strings.TrimSpace(p.UserInfoURL)
	if preset, ok := builtinOAuthPresets[p.Kind]; ok {
		if authURL == "" {
			authURL = preset.AuthURL
		}
		if tokenURL == "" {
			tokenURL = preset.TokenURL
		}
		if userInfoURL == "" {
			userInfoURL = preset.UserInfoURL
		}
	}
	if (authURL == "" || tokenURL == "" || userInfoURL == "") && strings.TrimSpace(p.IssuerURL) != "" {
		doc, err := s.discoverOIDC(ctx, p.IssuerURL)
		if err != nil {
			return "", "", "", err
		}
		if authURL == "" {
			authURL = doc.AuthorizationEndpoint
		}
		if tokenURL == "" {
			tokenURL = doc.TokenEndpoint
		}
		if userInfoURL == "" {
			userInfoURL = doc.UserInfoEndpoint
		}
	}
	if authURL == "" || tokenURL == "" {
		return "", "", "", errors.New("外部身份提供商缺少授权或令牌端点配置")
	}
	return authURL, tokenURL, userInfoURL, nil
}

// ---------- Public OAuth2/OIDC Flow Routes ----------

func (s *Server) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	q := r.URL.Query()
	mode := strings.TrimSpace(q.Get("mode"))
	if mode == "" {
		mode = "login"
	}
	if mode != "login" && mode != "bind" {
		s.redirectOAuthError(w, r, "login", "不支持的外部登录模式。")
		return
	}

	p, err := s.Store.GetOAuthProviderBySlug(ctx, slug)
	if err != nil || !p.Enabled {
		s.redirectOAuthError(w, r, mode, auth.ErrOAuthProviderDisabled.Error())
		return
	}

	var bindUserID string
	if mode == "bind" {
		sess, user := s.currentSession(r)
		if sess == nil || user == nil {
			http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings?tab=connections")), http.StatusSeeOther)
			return
		}
		bindUserID = user.ID
	}

	authURL, _, _, err := s.resolveProviderEndpoints(ctx, p)
	if err != nil {
		log.Printf("oauth start resolve endpoints (%s): %v", p.Slug, err)
		s.redirectOAuthError(w, r, mode, "外部登录提供商端点不可用，请联系管理员检查配置。")
		return
	}

	rawState, err := icrypto.RandomBase64URL(32)
	if err != nil {
		s.redirectOAuthError(w, r, mode, "无法生成安全状态参数，请稍后重试。")
		return
	}
	codeVerifier, err := icrypto.RandomBase64URL(32)
	if err != nil {
		s.redirectOAuthError(w, r, mode, "无法生成 PKCE 参数，请稍后重试。")
		return
	}
	nonce, _ := icrypto.RandomBase64URL(16)
	stateHash := icrypto.SHA256Hex(rawState)

	st := &store.OAuthState{
		StateHash:    stateHash,
		ProviderID:   p.ID,
		Mode:         mode,
		UserID:       bindUserID,
		CodeVerifier: codeVerifier,
		Nonce:        nonce,
		AuthReqID:    strings.TrimSpace(q.Get("auth_req")),
		ReturnTo:     s.safeReturnTo(q.Get("return_to")),
		InviteToken:  strings.TrimSpace(q.Get("invite")),
		ExpiresAt:    time.Now().UTC().Add(oauthStateTTL),
	}
	if err := s.Store.CreateOAuthState(ctx, st); err != nil {
		s.redirectOAuthError(w, r, mode, "无法保存登录状态，请稍后重试。")
		return
	}

	s.setOAuthStateCookie(w, stateHash)

	au, err := url.Parse(authURL)
	if err != nil {
		s.redirectOAuthError(w, r, mode, "外部登录授权地址无效。")
		return
	}
	params := au.Query()
	params.Set("response_type", "code")
	params.Set("client_id", p.ClientID)
	params.Set("redirect_uri", s.oauthCallbackURL(p.Slug))
	params.Set("state", rawState)
	scopes := strings.TrimSpace(p.Scopes)
	if scopes == "" {
		if preset, ok := builtinOAuthPresets[p.Kind]; ok {
			scopes = preset.Scopes
		} else {
			scopes = "openid email profile"
		}
	}
	params.Set("scope", scopes)

	// PKCE S256
	sum := sha256.Sum256([]byte(codeVerifier))
	params.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	params.Set("code_challenge_method", "S256")
	if p.Kind != "github" && nonce != "" {
		params.Set("nonce", nonce)
	}
	au.RawQuery = params.Encode()

	http.Redirect(w, r, au.String(), http.StatusFound)
}

func (s *Server) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	q := r.URL.Query()

	cookieHash := s.readOAuthStateCookie(r)
	s.clearOAuthStateCookie(w)

	if errParam := strings.TrimSpace(q.Get("error")); errParam != "" {
		desc := strings.TrimSpace(q.Get("error_description"))
		msg := "外部登录已取消或被拒绝。"
		if desc != "" && len(desc) < 120 {
			msg = "外部登录失败：" + desc
		}
		s.redirectOAuthError(w, r, "login", msg)
		return
	}

	rawState := strings.TrimSpace(q.Get("state"))
	code := strings.TrimSpace(q.Get("code"))
	if rawState == "" || code == "" || cookieHash == "" {
		s.redirectOAuthError(w, r, "login", auth.ErrOAuthStateInvalid.Error())
		return
	}
	stateHash := icrypto.SHA256Hex(rawState)
	if subtle.ConstantTimeCompare([]byte(stateHash), []byte(cookieHash)) != 1 {
		s.redirectOAuthError(w, r, "login", auth.ErrOAuthStateInvalid.Error())
		return
	}

	st, err := s.Store.ConsumeOAuthState(ctx, stateHash)
	if err != nil {
		s.redirectOAuthError(w, r, "login", auth.ErrOAuthStateInvalid.Error())
		return
	}

	p, err := s.Store.GetOAuthProviderBySlug(ctx, slug)
	if err != nil || !p.Enabled || p.ID != st.ProviderID {
		s.redirectOAuthError(w, r, st.Mode, auth.ErrOAuthProviderDisabled.Error())
		return
	}

	_, tokenURL, userInfoURL, err := s.resolveProviderEndpoints(ctx, p)
	if err != nil {
		log.Printf("oauth callback resolve endpoints (%s): %v", p.Slug, err)
		s.redirectOAuthError(w, r, st.Mode, "外部登录提供商端点不可用。")
		return
	}

	clientSecret, err := s.decryptOAuthSecret(p.ClientSecretEnc)
	if err != nil {
		log.Printf("oauth callback decrypt secret (%s): %v", p.Slug, err)
		s.redirectOAuthError(w, r, st.Mode, "外部登录凭据解密失败，请联系管理员。")
		return
	}

	tokRes, err := s.exchangeOAuthCode(ctx, tokenURL, p.ClientID, clientSecret, code, s.oauthCallbackURL(p.Slug), st.CodeVerifier)
	if err != nil {
		log.Printf("oauth token exchange (%s): %v", p.Slug, err)
		s.redirectOAuthError(w, r, st.Mode, "无法从外部身份提供商换取访问令牌，请检查 Client ID / Secret 配置。")
		return
	}

	var profile auth.OAuthProfile
	if userInfoURL != "" {
		profile, err = s.fetchOAuthProfile(ctx, p.Kind, userInfoURL, tokRes.AccessToken)
	}
	if (userInfoURL == "" || err != nil) && tokRes.IDToken != "" && p.Kind != "github" {
		if idProfile, idErr := parseOIDCIDTokenProfile(tokRes.IDToken, st.Nonce); idErr == nil {
			profile = idProfile
			err = nil
		} else if err == nil {
			err = idErr
		}
	}
	if err != nil {
		log.Printf("oauth userinfo (%s): %v", p.Slug, err)
		s.redirectOAuthError(w, r, st.Mode, "无法获取外部账号资料，请稍后重试。")
		return
	}

	// Mode 1: Explicit account binding from Account Center
	if st.Mode == "bind" {
		sess, user := s.currentSession(r)
		if sess == nil || user == nil || user.ID != st.UserID {
			s.redirectOAuthError(w, r, "login", "登录会话已变更，请重新登录后再绑定外部账号。")
			return
		}
		if _, err := s.Auth.BindExternalIdentity(ctx, user.ID, p.ID, profile); err != nil {
			s.audit(r, user, "account.oauth.bind", "failure", "oauth_provider", p.Slug, map[string]any{"err": err.Error()})
			s.redirectOAuthError(w, r, "bind", err.Error())
			return
		}
		s.audit(r, user, "account.oauth.bind", "success", "oauth_provider", p.Slug, map[string]any{"subject": profile.Subject})
		http.Redirect(w, r, s.Cfg.BasePath+"/settings?tab=connections&msg="+url.QueryEscape("已成功绑定 "+p.Name+" 账号。"), http.StatusSeeOther)
		return
	}

	// Mode 2: Login / Signup
	res, created, err := s.Auth.OAuthLoginOrRegister(ctx, p, profile, st.InviteToken, s.clientIP(r), r.UserAgent(), st.ReturnTo, st.AuthReqID)
	if err != nil {
		s.audit(r, nil, "auth.login.oauth", "failure", "oauth_provider", p.Slug, map[string]any{"err": err.Error()})
		s.redirectOAuthError(w, r, "login", err.Error())
		return
	}
	action := "auth.login.oauth"
	if created {
		action = "auth.register.oauth"
	}
	s.audit(r, res.User, action, "success", "oauth_provider", p.Slug, map[string]any{"mfa_required": res.MFARequired, "created": created})

	if res.MFARequired {
		s.clearSessionCookie(w)
		s.setMFACookie(w, res.RawMFAToken)
		http.Redirect(w, r, s.Cfg.BasePath+"/mfa", http.StatusSeeOther)
		return
	}
	s.clearMFACookie(w)
	s.setSessionCookie(w, r, res.RawSessionToken)
	http.Redirect(w, r, s.postLoginTargetPath(res.NeedsVerification, st.AuthReqID, st.ReturnTo), http.StatusSeeOther)
}

func (s *Server) redirectOAuthError(w http.ResponseWriter, r *http.Request, mode, msg string) {
	if mode == "bind" {
		http.Redirect(w, r, s.Cfg.BasePath+"/settings?tab=connections&err="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.Cfg.BasePath+"/login?err="+url.QueryEscape(msg), http.StatusSeeOther)
}

type oauthTokenResult struct {
	AccessToken string
	IDToken     string
}

func (s *Server) exchangeOAuthCode(ctx context.Context, tokenURL, clientID, clientSecret, code, redirectURI, codeVerifier string) (oauthTokenResult, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	client := s.outboundPolicy().NewHTTPClient(15 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthTokenResult{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return oauthTokenResult{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return oauthTokenResult{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return oauthTokenResult{}, &safenet.UpstreamStatusError{Service: "OAuth Token", StatusCode: resp.StatusCode}
	}

	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		// Fallback for form-encoded token responses (legacy GitHub behavior)
		vals, perr := url.ParseQuery(string(body))
		if perr != nil || vals.Get("access_token") == "" {
			return oauthTokenResult{}, fmt.Errorf("invalid token response: %w", err)
		}
		return oauthTokenResult{AccessToken: vals.Get("access_token"), IDToken: vals.Get("id_token")}, nil
	}
	if tok.Error != "" || (tok.AccessToken == "" && tok.IDToken == "") {
		return oauthTokenResult{}, errors.New("upstream returned empty token")
	}
	return oauthTokenResult{AccessToken: tok.AccessToken, IDToken: tok.IDToken}, nil
}

// parseOIDCIDTokenProfile extracts normalized profile claims from an id_token returned
// directly over TLS from the upstream token endpoint (OIDC Core §3.1.3.7).
func parseOIDCIDTokenProfile(idToken, expectedNonce string) (auth.OAuthProfile, error) {
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) != 3 {
		return auth.OAuthProfile{}, errors.New("invalid id_token format")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return auth.OAuthProfile{}, fmt.Errorf("decode id_token payload: %w", err)
	}
	var claims struct {
		Sub               string `json:"sub"`
		Nonce             string `json:"nonce"`
		Email             string `json:"email"`
		EmailVerified     any    `json:"email_verified"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		Picture           string `json:"picture"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return auth.OAuthProfile{}, fmt.Errorf("parse id_token claims: %w", err)
	}
	if expectedNonce != "" && claims.Nonce != "" && subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return auth.OAuthProfile{}, errors.New("id_token nonce mismatch")
	}
	if strings.TrimSpace(claims.Sub) == "" {
		return auth.OAuthProfile{}, errors.New("id_token sub missing")
	}
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = strings.TrimSpace(claims.PreferredUsername)
	}
	verified := false
	switch v := claims.EmailVerified.(type) {
	case bool:
		verified = v
	case string:
		verified = strings.EqualFold(v, "true")
	}
	return auth.OAuthProfile{
		Subject:       strings.TrimSpace(claims.Sub),
		Email:         strings.TrimSpace(claims.Email),
		EmailVerified: verified,
		Name:          name,
		Avatar:        strings.TrimSpace(claims.Picture),
	}, nil
}

func (s *Server) fetchOAuthProfile(ctx context.Context, kind, userInfoURL, accessToken string) (auth.OAuthProfile, error) {
	if userInfoURL == "" {
		return auth.OAuthProfile{}, errors.New("userinfo endpoint is empty")
	}
	client := s.outboundPolicy().NewHTTPClient(15 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return auth.OAuthProfile{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ianua-oidc-client")

	resp, err := client.Do(req)
	if err != nil {
		return auth.OAuthProfile{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return auth.OAuthProfile{}, &safenet.UpstreamStatusError{Service: "OAuth UserInfo", StatusCode: resp.StatusCode}
	}

	if kind == "github" {
		var gh struct {
			ID        int64  `json:"id"`
			Login     string `json:"login"`
			Name      string `json:"name"`
			Email     string `json:"email"`
			AvatarURL string `json:"avatar_url"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&gh); err != nil {
			return auth.OAuthProfile{}, err
		}
		if gh.ID == 0 {
			return auth.OAuthProfile{}, errors.New("github user id missing")
		}
		name := strings.TrimSpace(gh.Name)
		if name == "" {
			name = strings.TrimSpace(gh.Login)
		}
		email, verified := s.fetchGitHubPrimaryEmail(ctx, client, userInfoURL, accessToken)
		if email == "" {
			email = strings.TrimSpace(gh.Email)
		}
		return auth.OAuthProfile{
			Subject:       strconv.FormatInt(gh.ID, 10),
			Email:         email,
			EmailVerified: verified,
			Name:          name,
			Avatar:        gh.AvatarURL,
		}, nil
	}

	var claims struct {
		Sub               string `json:"sub"`
		Email             string `json:"email"`
		EmailVerified     any    `json:"email_verified"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		Picture           string `json:"picture"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&claims); err != nil {
		return auth.OAuthProfile{}, err
	}
	if strings.TrimSpace(claims.Sub) == "" {
		return auth.OAuthProfile{}, errors.New("oidc userinfo sub missing")
	}
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = strings.TrimSpace(claims.PreferredUsername)
	}
	verified := false
	switch v := claims.EmailVerified.(type) {
	case bool:
		verified = v
	case string:
		verified = strings.EqualFold(v, "true")
	}
	return auth.OAuthProfile{
		Subject:       strings.TrimSpace(claims.Sub),
		Email:         strings.TrimSpace(claims.Email),
		EmailVerified: verified,
		Name:          name,
		Avatar:        strings.TrimSpace(claims.Picture),
	}, nil
}

func (s *Server) fetchGitHubPrimaryEmail(ctx context.Context, client *http.Client, userInfoURL, accessToken string) (string, bool) {
	emailsURL := strings.TrimRight(userInfoURL, "/") + "/emails"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, emailsURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ianua-oidc-client")

	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var list []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&list); err != nil {
		return "", false
	}
	for _, item := range list {
		if item.Primary && item.Verified && item.Email != "" {
			return item.Email, true
		}
	}
	for _, item := range list {
		if item.Verified && item.Email != "" {
			return item.Email, true
		}
	}
	return "", false
}

// ---------- Account Center Connections API (/api/v1/me/connections) ----------

type apiExternalIdentityDTO struct {
	ID              string `json:"id"`
	ProviderID      string `json:"provider_id"`
	ProviderSlug    string `json:"provider_slug"`
	ProviderName    string `json:"provider_name"`
	ProviderKind    string `json:"provider_kind"`
	ProviderIcon    string `json:"provider_icon"`
	ProviderSubject string `json:"provider_subject"`
	ProviderEmail   string `json:"provider_email"`
	AccountName     string `json:"account_name"`
	AccountAvatar   string `json:"account_avatar"`
	CreatedAt       string `json:"created_at"`
	LastUsedAt      string `json:"last_used_at"`
}

type apiAvailableProviderDTO struct {
	ID       string `json:"id"`
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Icon     string `json:"icon"`
	BindURL  string `json:"bind_url"`
	Linked   bool   `json:"linked"`
}

func (s *Server) handleAPIMeConnectionsList(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	ctx := r.Context()
	linked, err := s.Store.ListExternalIdentitiesByUser(ctx, user.ID)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	providers, err := s.Store.ListOAuthProviders(ctx, true)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}

	linkedByProvider := make(map[string]bool, len(linked))
	items := make([]apiExternalIdentityDTO, 0, len(linked))
	for _, e := range linked {
		linkedByProvider[e.ProviderID] = true
		items = append(items, apiExternalIdentityDTO{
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

	available := make([]apiAvailableProviderDTO, 0, len(providers))
	for _, p := range providers {
		available = append(available, apiAvailableProviderDTO{
			ID:      p.ID,
			Slug:    p.Slug,
			Name:    p.Name,
			Kind:    p.Kind,
			Icon:    p.Icon,
			BindURL: s.Cfg.BasePath + "/oauth/start/" + url.PathEscape(p.Slug) + "?mode=bind",
			Linked:  linkedByProvider[p.ID],
		})
	}

	s.writeJSON(w, http.StatusOK, map[string]any{
		"connections": items,
		"providers":   available,
	})
}

func (s *Server) handleAPIMeConnectionDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "缺少绑定记录 ID。")
		return
	}
	if err := s.Auth.UnbindExternalIdentity(r.Context(), sess, user, id); err != nil {
		s.audit(r, user, "account.oauth.unbind", "failure", "external_identity", id, map[string]any{"err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "account.oauth.unbind", "success", "external_identity", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- Admin OAuth Providers API (/api/v1/admin/oauth-providers) ----------

type apiAdminOAuthProviderDTO struct {
	ID              string `json:"id"`
	Slug            string `json:"slug"`
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	ClientID        string `json:"client_id"`
	HasClientSecret bool   `json:"has_client_secret"`
	IssuerURL       string `json:"issuer_url"`
	AuthURL         string `json:"auth_url"`
	TokenURL        string `json:"token_url"`
	UserInfoURL     string `json:"userinfo_url"`
	Scopes          string `json:"scopes"`
	Icon            string `json:"icon"`
	Enabled         bool   `json:"enabled"`
	AllowSignup     bool   `json:"allow_signup"`
	DisplayOrder    int    `json:"display_order"`
	CallbackURL     string `json:"callback_url"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

func (s *Server) toAdminOAuthProviderDTO(p *store.OAuthProvider) apiAdminOAuthProviderDTO {
	return apiAdminOAuthProviderDTO{
		ID:              p.ID,
		Slug:            p.Slug,
		Name:            p.Name,
		Kind:            p.Kind,
		ClientID:        p.ClientID,
		HasClientSecret: len(p.ClientSecretEnc) > 0,
		IssuerURL:       p.IssuerURL,
		AuthURL:         p.AuthURL,
		TokenURL:        p.TokenURL,
		UserInfoURL:     p.UserInfoURL,
		Scopes:          p.Scopes,
		Icon:            p.Icon,
		Enabled:         p.Enabled,
		AllowSignup:     p.AllowSignup,
		DisplayOrder:    p.DisplayOrder,
		CallbackURL:     s.oauthCallbackURL(p.Slug),
		CreatedAt:       p.CreatedAt.Format(time.RFC3339),
		UpdatedAt:       p.UpdatedAt.Format(time.RFC3339),
	}
}

func (s *Server) validateOAuthProviderURLs(issuerURL, authURL, tokenURL, userInfoURL string) (string, bool) {
	for _, item := range []struct {
		label string
		val   string
	}{
		{"Issuer URL", issuerURL},
		{"授权端点 URL", authURL},
		{"令牌端点 URL", tokenURL},
		{"用户信息端点 URL", userInfoURL},
	} {
		v := strings.TrimSpace(item.val)
		if v == "" {
			continue
		}
		if _, ok := validateHTTPURL(v); !ok {
			return item.label + " 必须为 http:// 或 https:// URL。", false
		}
		u, err := url.Parse(v)
		if err != nil || s.outboundPolicy().ValidateHost(u.Hostname()) != nil {
			return item.label + " 主机不被出站安全策略允许（默认禁止环回、云元数据及未放行的内网地址）。", false
		}
	}
	return "", true
}

func (s *Server) handleAPIAdminOAuthProvidersList(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	list, err := s.Store.ListOAuthProviders(r.Context(), false)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]apiAdminOAuthProviderDTO, 0, len(list))
	for _, p := range list {
		items = append(items, s.toAdminOAuthProviderDTO(p))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAPIAdminOAuthProvidersCreate(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requirePrivileged(w, sess) {
		return
	}
	var body struct {
		Slug         string `json:"slug"`
		Name         string `json:"name"`
		Kind         string `json:"kind"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		IssuerURL    string `json:"issuer_url"`
		AuthURL      string `json:"auth_url"`
		TokenURL     string `json:"token_url"`
		UserInfoURL  string `json:"userinfo_url"`
		Scopes       string `json:"scopes"`
		Icon         string `json:"icon"`
		Enabled      bool   `json:"enabled"`
		AllowSignup  *bool  `json:"allow_signup"`
		DisplayOrder int    `json:"display_order"`
	}
	if !s.decodeJSONBody(w, r, 32<<10, &body) {
		return
	}

	kind := strings.ToLower(strings.TrimSpace(body.Kind))
	if kind == "" {
		kind = "oidc"
	}
	if kind != "github" && kind != "google" && kind != "oidc" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "提供商类型仅支持 github、google 或 oidc。")
		return
	}
	preset := builtinOAuthPresets[kind]

	slug := strings.ToLower(strings.TrimSpace(body.Slug))
	if slug == "" {
		slug = kind
	}
	if !oauthSlugRe.MatchString(slug) {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "Slug 仅支持 2–32 位小写字母、数字、连字符或下划线，且需以字母或数字开头。")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = preset.Name
	}
	clientID := strings.TrimSpace(body.ClientID)
	if clientID == "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "Client ID 不能为空。")
		return
	}

	issuerURL := strings.TrimRight(strings.TrimSpace(body.IssuerURL), "/")
	authURL := strings.TrimSpace(body.AuthURL)
	tokenURL := strings.TrimSpace(body.TokenURL)
	userInfoURL := strings.TrimSpace(body.UserInfoURL)
	scopes := strings.TrimSpace(body.Scopes)
	icon := strings.TrimSpace(body.Icon)

	if issuerURL == "" && preset.IssuerURL != "" {
		issuerURL = preset.IssuerURL
	}
	if authURL == "" && preset.AuthURL != "" {
		authURL = preset.AuthURL
	}
	if tokenURL == "" && preset.TokenURL != "" {
		tokenURL = preset.TokenURL
	}
	if userInfoURL == "" && preset.UserInfoURL != "" {
		userInfoURL = preset.UserInfoURL
	}
	if scopes == "" {
		scopes = preset.Scopes
	}
	if icon == "" {
		icon = preset.Icon
	}

	if kind == "oidc" && issuerURL == "" && (authURL == "" || tokenURL == "") {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "通用 OIDC 提供商需填写 Issuer URL（支持自动发现）或手动填写授权与令牌端点。")
		return
	}
	if msg, ok := s.validateOAuthProviderURLs(issuerURL, authURL, tokenURL, userInfoURL); !ok {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", msg)
		return
	}

	secretEnc, err := s.encryptOAuthSecret(strings.TrimSpace(body.ClientSecret))
	if err != nil {
		s.writeDomainError(w, err)
		return
	}

	allowSignup := true
	if body.AllowSignup != nil {
		allowSignup = *body.AllowSignup
	}

	p := &store.OAuthProvider{
		ID:              uuid.NewString(),
		Slug:            slug,
		Name:            name,
		Kind:            kind,
		ClientID:        clientID,
		ClientSecretEnc: secretEnc,
		IssuerURL:       issuerURL,
		AuthURL:         authURL,
		TokenURL:        tokenURL,
		UserInfoURL:     userInfoURL,
		Scopes:          scopes,
		Icon:            icon,
		Enabled:         body.Enabled,
		AllowSignup:     allowSignup,
		DisplayOrder:    body.DisplayOrder,
	}
	if err := s.Store.CreateOAuthProvider(r.Context(), p); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.oauth_provider.create", "success", "oauth_provider", p.Slug, map[string]any{"kind": p.Kind, "enabled": p.Enabled})
	s.writeJSON(w, http.StatusCreated, map[string]any{"provider": s.toAdminOAuthProviderDTO(p)})
}

func (s *Server) handleAPIAdminOAuthProviderPatch(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requirePrivileged(w, sess) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.Store.GetOAuthProviderByID(r.Context(), id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}

	var body struct {
		Slug         *string `json:"slug"`
		Name         *string `json:"name"`
		Kind         *string `json:"kind"`
		ClientID     *string `json:"client_id"`
		ClientSecret *string `json:"client_secret"`
		IssuerURL    *string `json:"issuer_url"`
		AuthURL      *string `json:"auth_url"`
		TokenURL     *string `json:"token_url"`
		UserInfoURL  *string `json:"userinfo_url"`
		Scopes       *string `json:"scopes"`
		Icon         *string `json:"icon"`
		Enabled      *bool   `json:"enabled"`
		AllowSignup  *bool   `json:"allow_signup"`
		DisplayOrder *int    `json:"display_order"`
	}
	if !s.decodeJSONBody(w, r, 32<<10, &body) {
		return
	}

	if body.Slug != nil {
		slug := strings.ToLower(strings.TrimSpace(*body.Slug))
		if !oauthSlugRe.MatchString(slug) {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "Slug 格式无效。")
			return
		}
		existing.Slug = slug
	}
	if body.Name != nil {
		name := strings.TrimSpace(*body.Name)
		if name == "" {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "显示名称不能为空。")
			return
		}
		existing.Name = name
	}
	if body.Kind != nil {
		kind := strings.ToLower(strings.TrimSpace(*body.Kind))
		if kind != "github" && kind != "google" && kind != "oidc" {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "提供商类型仅支持 github、google 或 oidc。")
			return
		}
		existing.Kind = kind
	}
	if body.ClientID != nil {
		cid := strings.TrimSpace(*body.ClientID)
		if cid == "" {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "Client ID 不能为空。")
			return
		}
		existing.ClientID = cid
	}
	if body.ClientSecret != nil && strings.TrimSpace(*body.ClientSecret) != "" {
		enc, err := s.encryptOAuthSecret(strings.TrimSpace(*body.ClientSecret))
		if err != nil {
			s.writeDomainError(w, err)
			return
		}
		existing.ClientSecretEnc = enc
	}
	if body.IssuerURL != nil {
		existing.IssuerURL = strings.TrimRight(strings.TrimSpace(*body.IssuerURL), "/")
	}
	if body.AuthURL != nil {
		existing.AuthURL = strings.TrimSpace(*body.AuthURL)
	}
	if body.TokenURL != nil {
		existing.TokenURL = strings.TrimSpace(*body.TokenURL)
	}
	if body.UserInfoURL != nil {
		existing.UserInfoURL = strings.TrimSpace(*body.UserInfoURL)
	}
	if body.Scopes != nil {
		existing.Scopes = strings.TrimSpace(*body.Scopes)
	}
	if body.Icon != nil {
		existing.Icon = strings.TrimSpace(*body.Icon)
	}
	if body.Enabled != nil {
		existing.Enabled = *body.Enabled
	}
	if body.AllowSignup != nil {
		existing.AllowSignup = *body.AllowSignup
	}
	if body.DisplayOrder != nil {
		existing.DisplayOrder = *body.DisplayOrder
	}

	if msg, ok := s.validateOAuthProviderURLs(existing.IssuerURL, existing.AuthURL, existing.TokenURL, existing.UserInfoURL); !ok {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", msg)
		return
	}

	if err := s.Store.UpdateOAuthProvider(r.Context(), existing); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.oauth_provider.update", "success", "oauth_provider", existing.Slug, map[string]any{"enabled": existing.Enabled})
	s.writeJSON(w, http.StatusOK, map[string]any{"provider": s.toAdminOAuthProviderDTO(existing)})
}

func (s *Server) handleAPIAdminOAuthProviderDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requirePrivileged(w, sess) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.Store.GetOAuthProviderByID(r.Context(), id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	if err := s.Store.DeleteOAuthProvider(r.Context(), id); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.oauth_provider.delete", "success", "oauth_provider", existing.Slug, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminOAuthProviderTest(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	id := strings.TrimSpace(r.PathValue("id"))
	p, err := s.Store.GetOAuthProviderByID(r.Context(), id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	ctx := r.Context()
	authURL, tokenURL, userInfoURL, err := s.resolveProviderEndpoints(ctx, p)
	if err != nil {
		msg := safenet.SanitizeError(err)
		s.audit(r, actor, "admin.oauth_provider.test", "failure", "oauth_provider", p.Slug, map[string]any{"error": msg})
		s.writeAPIError(w, http.StatusBadRequest, "integration_test_failed", "外部提供商端点检测失败："+msg)
		return
	}
	s.audit(r, actor, "admin.oauth_provider.test", "success", "oauth_provider", p.Slug, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"auth_url":     authURL,
		"token_url":    tokenURL,
		"userinfo_url": userInfoURL,
	})
}
