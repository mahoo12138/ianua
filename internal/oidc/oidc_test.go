package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"ianua/internal/config"
	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
)

func setupTestProvider(t *testing.T) (*op.Provider, *Storage, *store.Store, *config.Config) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 1)
	}
	t.Setenv("MASTER_SECRET", strings.Repeat("aa", 32))
	t.Setenv("PUBLIC_BASE_URL", "https://id.example.com")
	t.Setenv("OIDC_ISSUER", "https://id.example.com")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}

	prov, storage, err := NewProvider(ctx, cfg, st, func(context.Context) bool { return false })
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	return prov, storage, st, cfg
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestOIDCEndToEndCodePKCEAndRefreshReplay(t *testing.T) {
	ctx := context.Background()
	prov, storage, st, _ := setupTestProvider(t)

	// 1. Seed user & client (client_secret_post + PKCE + refresh_token)
	user := &store.User{
		ID:      uuid.NewString(),
		Email:   "alice@example.com",
		Name:    "Alice",
		Picture: "https://cdn.example.com/a.png",
		State:   "active",
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}

	secret := "super-client-secret"
	secretHash, err := icrypto.HashPassword(secret)
	if err != nil {
		t.Fatal(err)
	}
	client := &store.OIDCClient{
		ClientID:                "client-1",
		ClientName:              "Memos",
		ClientSecretHash:        secretHash,
		RedirectURIs:            []string{"https://memos.example.com/auth/callback"},
		PostLogoutRedirectURIs:  []string{"https://memos.example.com/"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		Scope:                   "openid profile email offline_access",
		TokenEndpointAuthMethod: "client_secret_post",
	}
	if err := st.CreateClient(ctx, client); err != nil {
		t.Fatal(err)
	}

	// 2. Discovery endpoint
	rr := httptest.NewRecorder()
	prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if rr.Code != 200 {
		t.Fatalf("discovery status = %d: %s", rr.Code, rr.Body.String())
	}
	var disc zoidc.DiscoveryConfiguration
	if err := json.Unmarshal(rr.Body.Bytes(), &disc); err != nil {
		t.Fatal(err)
	}
	if disc.Issuer != "https://id.example.com" ||
		disc.AuthorizationEndpoint != "https://id.example.com/oauth2/auth" ||
		disc.TokenEndpoint != "https://id.example.com/oauth2/token" ||
		disc.UserinfoEndpoint != "https://id.example.com/userinfo" ||
		disc.JwksURI != "https://id.example.com/.well-known/jwks.json" {
		t.Fatalf("unexpected discovery: %+v", disc)
	}

	// 3. JWKS must contain only public key
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if rr.Code != 200 {
		t.Fatalf("jwks status = %d", rr.Code)
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(rr.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("jwks error: %v, len=%d", err, len(jwks.Keys))
	}
	if !jwks.Keys[0].IsPublic() {
		t.Fatal("JWKS must only expose public keys")
	}

	// 4. Start Authorization Code + PKCE flow
	verifier := "verifier-with-enough-entropy-0123456789abcdef"
	authURL := "/oauth2/auth?" + url.Values{
		"client_id":             {"client-1"},
		"redirect_uri":          {"https://memos.example.com/auth/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email offline_access"},
		"state":                 {"st-123"},
		"nonce":                 {"nn-456"},
		"code_challenge":        {pkceS256(verifier)},
		"code_challenge_method": {"S256"},
	}.Encode()
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, authURL, nil))
	if rr.Code != http.StatusFound {
		t.Fatalf("authorize status = %d: %s", rr.Code, rr.Body.String())
	}
	loc, _ := url.Parse(rr.Header().Get("Location"))
	authReqID := loc.Query().Get("auth_req")
	if authReqID == "" {
		t.Fatalf("expected auth_req in redirect %q", rr.Header().Get("Location"))
	}

	// 5. Simulate user authentication & consent completion
	if err := st.CompleteAuthRequest(ctx, authReqID, user.ID, "sess-1", time.Now().UTC(), []string{"pwd"}, "aal1", []string{"openid", "profile", "email", "offline_access"}); err != nil {
		t.Fatal(err)
	}

	// 6. Authorize callback -> issues code back to client redirect_uri
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/oauth2/auth/callback?id="+url.QueryEscape(authReqID), nil))
	if rr.Code != http.StatusFound {
		t.Fatalf("callback status = %d: %s", rr.Code, rr.Body.String())
	}
	cbLoc, _ := url.Parse(rr.Header().Get("Location"))
	code := cbLoc.Query().Get("code")
	if code == "" || cbLoc.Query().Get("state") != "st-123" {
		t.Fatalf("unexpected callback redirect %q", rr.Header().Get("Location"))
	}

	// 7. Exchange code for tokens (client_secret_post)
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://memos.example.com/auth/callback"},
		"client_id":     {"client-1"},
		"client_secret": {secret},
		"code_verifier": {verifier},
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, tokenReq)
	if rr.Code != 200 {
		t.Fatalf("token status = %d: %s", rr.Code, rr.Body.String())
	}
	var tokResp zoidc.AccessTokenResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &tokResp); err != nil {
		t.Fatal(err)
	}
	if tokResp.AccessToken == "" || tokResp.IDToken == "" || tokResp.RefreshToken == "" {
		t.Fatalf("missing tokens: %+v", tokResp)
	}

	// Code replay must fail!
	replayReq := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, replayReq)
	if rr.Code == 200 {
		t.Fatal("authorization code replay must fail")
	}

	// 8. Verify ID token signature & claims against JWKS
	sig, err := jose.ParseSigned(tokResp.IDToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	rawClaims, err := sig.Verify(&jwks.Keys[0])
	if err != nil {
		t.Fatalf("ID token signature invalid: %v", err)
	}
	var idClaims map[string]any
	_ = json.Unmarshal(rawClaims, &idClaims)
	if idClaims["sub"] != user.ID || idClaims["email"] != "alice@example.com" || idClaims["name"] != "Alice" || idClaims["nonce"] != "nn-456" {
		t.Fatalf("unexpected id_token claims: %+v", idClaims)
	}

	// 9. UserInfo endpoint
	uiReq := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, uiReq)
	if rr.Code != 200 {
		t.Fatalf("userinfo status = %d: %s", rr.Code, rr.Body.String())
	}
	var ui zoidc.UserInfo
	_ = json.Unmarshal(rr.Body.Bytes(), &ui)
	if ui.Subject != user.ID || ui.Email != "alice@example.com" || ui.Name != "Alice" || ui.Picture != "https://cdn.example.com/a.png" {
		t.Fatalf("unexpected userinfo: %+v", ui)
	}

	// 10. Refresh token rotation + replay detection!
	rfForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {"client-1"},
		"client_secret": {secret},
	}
	rfReq := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(rfForm.Encode()))
	rfReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, rfReq)
	if rr.Code != 200 {
		t.Fatalf("refresh status = %d: %s", rr.Code, rr.Body.String())
	}
	var rfResp zoidc.AccessTokenResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &rfResp)
	if rfResp.RefreshToken == "" || rfResp.RefreshToken == tokResp.RefreshToken {
		t.Fatal("refresh token must rotate")
	}

	// Replay the OLD refresh token -> must fail AND revoke the entire family (including the new refresh token)!
	rfReplay := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(rfForm.Encode()))
	rfReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, rfReplay)
	if rr.Code == 200 {
		t.Fatal("old refresh token replay must fail")
	}

	// Now even the NEW refresh token rfResp.RefreshToken must be revoked!
	rfForm2 := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rfResp.RefreshToken},
		"client_id":     {"client-1"},
		"client_secret": {secret},
	}
	rfAfterReplay := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(rfForm2.Encode()))
	rfAfterReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, rfAfterReplay)
	if rr.Code == 200 {
		t.Fatal("family revocation after refresh token replay must invalidate rotated refresh token too")
	}

	// 11. EndSession redirects to /logout?oidc_logout=... and payload decodes cleanly
	endURL := "/oauth2/sessions/logout?" + url.Values{
		"id_token_hint":            {tokResp.IDToken},
		"post_logout_redirect_uri": {"https://memos.example.com/"},
		"state":                    {"bye"},
	}.Encode()
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, endURL, nil))
	if rr.Code != http.StatusFound {
		t.Fatalf("end session status = %d: %s", rr.Code, rr.Body.String())
	}
	logoutLoc, _ := url.Parse(rr.Header().Get("Location"))
	tok := logoutLoc.Query().Get("oidc_logout")
	p, ok := storage.DecodeLogoutToken(tok)
	if !ok || p.UserID != user.ID || p.RedirectURI != "https://memos.example.com/?state=bye" {
		t.Fatalf("DecodeLogoutToken = (%+v, %v)", p, ok)
	}
}

func TestOIDCPublicClientBasicAndClientCredentials(t *testing.T) {
	ctx := context.Background()
	prov, _, st, _ := setupTestProvider(t)

	secret := "cc-secret"
	hash, _ := icrypto.HashPassword(secret)
	if err := st.CreateClient(ctx, &store.OIDCClient{
		ClientID:                "svc-client",
		ClientName:              "Service",
		ClientSecretHash:        hash,
		RedirectURIs:            []string{"https://svc.example.com/cb"},
		GrantTypes:              []string{"authorization_code", "client_credentials"},
		ResponseTypes:           []string{"code"},
		Scope:                   "openid read",
		TokenEndpointAuthMethod: "client_secret_basic",
	}); err != nil {
		t.Fatal(err)
	}

	form := url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"read"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("svc-client", secret)
	rr := httptest.NewRecorder()
	prov.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("client_credentials status = %d: %s", rr.Code, rr.Body.String())
	}
	var resp zoidc.AccessTokenResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp.AccessToken == "" {
		t.Fatalf("expected JWT access token for client_credentials")
	}

	// Introspect that token
	inForm := url.Values{"token": {resp.AccessToken}}
	inReq := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(inForm.Encode()))
	inReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	inReq.SetBasicAuth("svc-client", secret)
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, inReq)
	if rr.Code != 200 {
		t.Fatalf("introspect status = %d: %s", rr.Code, rr.Body.String())
	}
	var ir zoidc.IntrospectionResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &ir)
	if !ir.Active || ir.ClientID != "svc-client" {
		t.Fatalf("unexpected introspection response: %+v", ir)
	}
}

func TestOIDCGroupsClaimAndRefreshACL(t *testing.T) {
	ctx := context.Background()
	prov, _, st, _ := setupTestProvider(t)

	// Verify discovery exposes groups scope & claim
	rr := httptest.NewRecorder()
	prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var disc zoidc.DiscoveryConfiguration
	if err := json.Unmarshal(rr.Body.Bytes(), &disc); err != nil {
		t.Fatal(err)
	}
	hasGroupsScope := false
	for _, sc := range disc.ScopesSupported {
		if sc == "groups" {
			hasGroupsScope = true
		}
	}
	hasGroupsClaim := false
	for _, cl := range disc.ClaimsSupported {
		if cl == "groups" {
			hasGroupsClaim = true
		}
	}
	if !hasGroupsScope || !hasGroupsClaim {
		t.Fatalf("discovery missing groups support: scopes=%v claims=%v", disc.ScopesSupported, disc.ClaimsSupported)
	}

	// Seed user, groups, and group-restricted client
	user := &store.User{ID: "u-grp-1", Email: "grp@example.com", Name: "GroupUser", State: "active"}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	_ = st.CreateGroup(ctx, &store.Group{ID: "g-eng", Name: "engineering"})
	_ = st.CreateGroup(ctx, &store.Group{ID: "g-ops", Name: "ops"})
	_ = st.SetUserGroups(ctx, user.ID, []string{"g-eng", "g-ops"})

	secret := "grp-secret"
	hash, _ := icrypto.HashPassword(secret)
	if err := st.CreateClient(ctx, &store.OIDCClient{
		ClientID:                "acl-client",
		ClientName:              "ACL App",
		ClientSecretHash:        hash,
		RedirectURIs:            []string{"https://acl.example.com/cb"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		Scope:                   "openid profile email groups offline_access",
		TokenEndpointAuthMethod: "client_secret_post",
		AccessPolicy:            "groups",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetClientAllowedGroups(ctx, "acl-client", []string{"g-eng"}); err != nil {
		t.Fatal(err)
	}

	// Authorize + exchange code with groups scope
	verifier := "groups-pkce-verifier-0123456789abcdefghijk"
	authURL := "/oauth2/auth?" + url.Values{
		"client_id":             {"acl-client"},
		"redirect_uri":          {"https://acl.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email groups offline_access"},
		"state":                 {"st-grp"},
		"code_challenge":        {pkceS256(verifier)},
		"code_challenge_method": {"S256"},
	}.Encode()
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, authURL, nil))
	loc, _ := url.Parse(rr.Header().Get("Location"))
	authReqID := loc.Query().Get("auth_req")

	if err := st.CompleteAuthRequest(ctx, authReqID, user.ID, "sess-grp", time.Now().UTC(), []string{"pwd"}, "aal1", []string{"openid", "profile", "email", "groups", "offline_access"}); err != nil {
		t.Fatal(err)
	}
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/oauth2/auth/callback?id="+url.QueryEscape(authReqID), nil))
	cbLoc, _ := url.Parse(rr.Header().Get("Location"))
	code := cbLoc.Query().Get("code")

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://acl.example.com/cb"},
		"client_id":     {"acl-client"},
		"client_secret": {secret},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, tokReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("token status = %d: %s", rr.Code, rr.Body.String())
	}
	var tokResp zoidc.AccessTokenResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &tokResp)

	// Verify groups array claim in ID Token
	jwksRR := httptest.NewRecorder()
	prov.ServeHTTP(jwksRR, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	var jwks jose.JSONWebKeySet
	_ = json.Unmarshal(jwksRR.Body.Bytes(), &jwks)
	sig, err := jose.ParseSigned(tokResp.IDToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	rawClaims, err := sig.Verify(&jwks.Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	var idClaims map[string]any
	_ = json.Unmarshal(rawClaims, &idClaims)
	idGroups, _ := idClaims["groups"].([]any)
	if len(idGroups) != 2 {
		t.Fatalf("expected 2 groups in id_token, got %#v (all claims=%v)", idClaims["groups"], idClaims)
	}

	// Verify groups array claim in /userinfo
	uiReq := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, uiReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("userinfo status = %d: %s", rr.Code, rr.Body.String())
	}
	var uiRaw map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &uiRaw)
	uiGroups, _ := uiRaw["groups"].([]any)
	if len(uiGroups) != 2 {
		t.Fatalf("expected 2 groups in /userinfo, got %#v (all=%v)", uiRaw["groups"], uiRaw)
	}

	// Remove user from g-eng -> Refresh Token exchange AND /userinfo must now be denied
	if err := st.SetUserGroups(ctx, user.ID, []string{"g-ops"}); err != nil {
		t.Fatal(err)
	}
	rfForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {"acl-client"},
		"client_secret": {secret},
	}
	rfReq := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(rfForm.Encode()))
	rfReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, rfReq)
	if rr.Code == http.StatusOK {
		t.Fatalf("refresh_token must fail once user is removed from allowed group")
	}

	uiReq2 := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	uiReq2.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	rr = httptest.NewRecorder()
	prov.ServeHTTP(rr, uiReq2)
	if rr.Code == http.StatusOK {
		t.Fatalf("/userinfo must reject token once user is removed from allowed group")
	}
}

func TestMilestone4KeyRotationZeroDowntime(t *testing.T) {
	prov, _, st, cfg := setupTestProvider(t)
	ctx := context.Background()

	// Seed user + public PKCE client
	pwHash, _ := icrypto.HashPassword("StrongPass123")
	user := &store.User{ID: uuid.NewString(), Email: "rot@example.com", Name: "RotUser", PasswordHash: pwHash, State: "active"}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateClient(ctx, &store.OIDCClient{
		ClientID:                "rot-client",
		ClientName:              "RotApp",
		RedirectURIs:            []string{"https://rot.example.com/cb"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
		AccessPolicy:            "all",
	}); err != nil {
		t.Fatal(err)
	}

	issueIDToken := func(tag string) string {
		verifier := "verifier-rot-" + tag + "-0123456789012345678901234567890"
		authURL := "/oauth2/auth?" + url.Values{
			"client_id":             {"rot-client"},
			"redirect_uri":          {"https://rot.example.com/cb"},
			"response_type":         {"code"},
			"scope":                 {"openid profile email"},
			"state":                 {"st-" + tag},
			"code_challenge":        {pkceS256(verifier)},
			"code_challenge_method": {"S256"},
		}.Encode()
		rr := httptest.NewRecorder()
		prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, authURL, nil))
		loc, _ := url.Parse(rr.Header().Get("Location"))
		arID := loc.Query().Get("auth_req")
		if err := st.CompleteAuthRequest(ctx, arID, user.ID, "sess-rot", time.Now().UTC(), []string{"pwd"}, "aal1", []string{"openid", "profile", "email"}); err != nil {
			t.Fatal(err)
		}
		rr = httptest.NewRecorder()
		prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/oauth2/auth/callback?id="+url.QueryEscape(arID), nil))
		cbLoc, _ := url.Parse(rr.Header().Get("Location"))
		code := cbLoc.Query().Get("code")
		tokForm := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://rot.example.com/cb"},
			"client_id":     {"rot-client"},
			"code_verifier": {verifier},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(tokForm.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr = httptest.NewRecorder()
		prov.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("token %s = %d: %s", tag, rr.Code, rr.Body.String())
		}
		var resp zoidc.AccessTokenResponse
		_ = json.Unmarshal(rr.Body.Bytes(), &resp)
		return resp.IDToken
	}

	keysBefore, _ := st.ListOIDCKeys(ctx)
	if len(keysBefore) != 1 || keysBefore[0].Status != "active" {
		t.Fatalf("unexpected initial keys: %+v", keysBefore)
	}
	oldKID := keysBefore[0].ID
	oldToken := issueIDToken("before")

	// Rotate to k2
	k2, err := GenerateSigningKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RotateOIDCKey(ctx, k2); err != nil {
		t.Fatal(err)
	}

	newToken := issueIDToken("after")
	newSig, err := jose.ParseSigned(newToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(newSig.Signatures) == 0 || newSig.Signatures[0].Header.KeyID != k2.ID {
		t.Fatalf("expected new token signed by rotated key %s, got %+v (err=%v)", k2.ID, newSig, err)
	}

	// JWKS must expose BOTH k1 (verify_only) and k2 (active) so oldToken verifies without downtime
	jwksRR := httptest.NewRecorder()
	prov.ServeHTTP(jwksRR, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	var jwks jose.JSONWebKeySet
	_ = json.Unmarshal(jwksRR.Body.Bytes(), &jwks)
	if len(jwks.Keys) != 2 {
		t.Fatalf("expected 2 keys in JWKS after rotation, got %d", len(jwks.Keys))
	}
	keyMap := map[string]*jose.JSONWebKey{}
	for i := range jwks.Keys {
		keyMap[jwks.Keys[i].KeyID] = &jwks.Keys[i]
	}
	oldSig, err := jose.ParseSigned(oldToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldSig.Verify(keyMap[oldKID]); err != nil {
		t.Fatalf("old token failed verification against rotated JWKS: %v", err)
	}

	// Deleting old verify_only key shrinks JWKS back to k2
	if err := st.DeleteVerifyOnlyOIDCKey(ctx, oldKID); err != nil {
		t.Fatal(err)
	}
	jwksRR2 := httptest.NewRecorder()
	prov.ServeHTTP(jwksRR2, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	var jwks2 jose.JSONWebKeySet
	_ = json.Unmarshal(jwksRR2.Body.Bytes(), &jwks2)
	if len(jwks2.Keys) != 1 || jwks2.Keys[0].KeyID != k2.ID {
		t.Fatalf("expected only k2 (%s) after cleanup, got %+v", k2.ID, jwks2.Keys)
	}
}

// TestSecurityItem9OIDCStateAndGroupRevalidation verifies audit item #9:
// 1. Deactivating a user or revoking group membership between authorization code issuance and
//    /oauth2/token exchange rejects the exchange.
// 2. /oauth2/introspect returns {"active":false} once the user is deactivated or removed from
//    the client's allowed group.
func TestSecurityItem9OIDCStateAndGroupRevalidation(t *testing.T) {
	ctx := context.Background()
	prov, _, st, _ := setupTestProvider(t)

	user := &store.User{ID: "u-sec9", Email: "sec9@example.com", Name: "Sec9", State: "active"}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	_ = st.CreateGroup(ctx, &store.Group{ID: "g-sec9", Name: "allowed"})
	_ = st.SetUserGroups(ctx, user.ID, []string{"g-sec9"})

	secret := "sec9-client-secret"
	hash, _ := icrypto.HashPassword(secret)
	if err := st.CreateClient(ctx, &store.OIDCClient{
		ClientID:                "sec9-client",
		ClientName:              "Sec9 App",
		ClientSecretHash:        hash,
		RedirectURIs:            []string{"https://sec9.example.com/cb"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		Scope:                   "openid profile email groups offline_access",
		TokenEndpointAuthMethod: "client_secret_post",
		AccessPolicy:            "groups",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetClientAllowedGroups(ctx, "sec9-client", []string{"g-sec9"}); err != nil {
		t.Fatal(err)
	}

	issueAuthCode := func(tag string) (code, verifier string) {
		verifier = "sec9-verifier-" + tag + "-0123456789abcdefghijklmnopqrstuvwxyz"
		authURL := "/oauth2/auth?" + url.Values{
			"client_id":             {"sec9-client"},
			"redirect_uri":          {"https://sec9.example.com/cb"},
			"response_type":         {"code"},
			"scope":                 {"openid profile email groups"},
			"state":                 {"st-" + tag},
			"code_challenge":        {pkceS256(verifier)},
			"code_challenge_method": {"S256"},
		}.Encode()
		rr := httptest.NewRecorder()
		prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, authURL, nil))
		loc, _ := url.Parse(rr.Header().Get("Location"))
		arID := loc.Query().Get("auth_req")
		if err := st.CompleteAuthRequest(ctx, arID, user.ID, "sess-sec9-"+tag, time.Now().UTC(), []string{"pwd"}, "aal1", []string{"openid", "profile", "email", "groups"}); err != nil {
			t.Fatal(err)
		}
		rr = httptest.NewRecorder()
		prov.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/oauth2/auth/callback?id="+url.QueryEscape(arID), nil))
		cbLoc, _ := url.Parse(rr.Header().Get("Location"))
		return cbLoc.Query().Get("code"), verifier
	}

	exchangeCode := func(code, verifier string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://sec9.example.com/cb"},
			"client_id":     {"sec9-client"},
			"client_secret": {secret},
			"code_verifier": {verifier},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		prov.ServeHTTP(rr, req)
		return rr
	}

	introspect := func(token string) zoidc.IntrospectionResponse {
		form := url.Values{"token": {token}}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("sec9-client", secret)
		rr := httptest.NewRecorder()
		prov.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("introspect status = %d: %s", rr.Code, rr.Body.String())
		}
		var ir zoidc.IntrospectionResponse
		_ = json.Unmarshal(rr.Body.Bytes(), &ir)
		return ir
	}

	// 1. Issue a valid access token while active & allowed.
	c1, v1 := issueAuthCode("ok")
	rr1 := exchangeCode(c1, v1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("initial code exchange failed: %d %s", rr1.Code, rr1.Body.String())
	}
	var tok1 zoidc.AccessTokenResponse
	_ = json.Unmarshal(rr1.Body.Bytes(), &tok1)
	if ir := introspect(tok1.AccessToken); !ir.Active {
		t.Fatalf("expected active introspection while user active & in group, got %+v", ir)
	}

	// 2. Issue a second auth code, then remove user from group BEFORE code exchange -> must fail.
	c2, v2 := issueAuthCode("grp-revoked")
	if err := st.SetUserGroups(ctx, user.ID, nil); err != nil {
		t.Fatal(err)
	}
	if rr2 := exchangeCode(c2, v2); rr2.Code == http.StatusOK {
		t.Fatalf("code exchange must fail after user removed from allowed group")
	}
	// Existing access token introspection must now report active:false.
	if ir := introspect(tok1.AccessToken); ir.Active {
		t.Fatalf("introspection must return active=false after user removed from allowed group, got %+v", ir)
	}

	// 3. Restore group, issue code, then deactivate user BEFORE code exchange -> must fail.
	_ = st.SetUserGroups(ctx, user.ID, []string{"g-sec9"})
	c3, v3 := issueAuthCode("deactivated")
	if err := st.UpdateUserState(ctx, user.ID, "disabled"); err != nil {
		t.Fatal(err)
	}
	if rr3 := exchangeCode(c3, v3); rr3.Code == http.StatusOK {
		t.Fatalf("code exchange must fail after user deactivated")
	}
	if ir := introspect(tok1.AccessToken); ir.Active {
		t.Fatalf("introspection must return active=false after user deactivated, got %+v", ir)
	}
}
