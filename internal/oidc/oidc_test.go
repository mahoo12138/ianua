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
