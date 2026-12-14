package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestMilestone5UpstreamOAuth2OIDCAndSecurityInvariants(t *testing.T) {
	h := newWebHarness(t, false)

	// 1. Register bootstrap owner (alice@example.com)
	csrf := h.bootstrapCSRF(t)
	reg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "alice@example.com",
		"name":     "Alice",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": csrf})
	if reg.Code != http.StatusCreated {
		t.Fatalf("register owner = %d %s", reg.Code, reg.Body.String())
	}
	admCSRF := h.bootstrapCSRF(t)

	// 2. Start a mock upstream OIDC provider server (discovery + token + userinfo)
	var currentSub, currentEmail, currentName string
	var mockUpstream *httptest.Server
	mockUpstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 mockUpstream.URL,
				"authorization_endpoint": mockUpstream.URL + "/authorize",
				"token_endpoint":         mockUpstream.URL + "/token",
				"userinfo_endpoint":      mockUpstream.URL + "/userinfo",
			})
		case "/token":
			_ = r.ParseForm()
			if r.FormValue("code") != "mock-code-123" || r.FormValue("code_verifier") == "" {
				http.Error(w, "invalid grant", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-access-token",
				"token_type":   "Bearer",
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer mock-access-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            currentSub,
				"email":          currentEmail,
				"email_verified": true,
				"name":           currentName,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockUpstream.Close()

	// 3. SSRF protection: creating a provider pointing to 127.0.0.1 is blocked by default
	blockedCreate := h.doJSON(http.MethodPost, "/api/v1/admin/oauth-providers", map[string]any{
		"slug":          "corp",
		"name":          "Corp OIDC",
		"kind":          "oidc",
		"client_id":     "cid-1",
		"client_secret": "csec-1",
		"issuer_url":    mockUpstream.URL,
		"enabled":       true,
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if blockedCreate.Code != http.StatusBadRequest {
		t.Fatalf("expected SSRF block (400) for loopback issuer_url, got %d %s", blockedCreate.Code, blockedCreate.Body.String())
	}

	// Allow 127.0.0.1/32 explicitly for the mock upstream server test
	h.cfg.OutboundAllowCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

	createResp := h.doJSON(http.MethodPost, "/api/v1/admin/oauth-providers", map[string]any{
		"slug":          "corp",
		"name":          "Corp OIDC",
		"kind":          "oidc",
		"client_id":     "cid-1",
		"client_secret": "csec-super-secret",
		"issuer_url":    mockUpstream.URL,
		"enabled":       true,
		"allow_signup":  true,
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if createResp.Code != http.StatusCreated {
		t.Fatalf("create oauth provider = %d %s", createResp.Code, createResp.Body.String())
	}
	if strings.Contains(createResp.Body.String(), "csec-super-secret") {
		t.Fatal("admin oauth provider response must never echo client_secret")
	}
	var created struct {
		Provider struct {
			ID              string `json:"id"`
			CallbackURL     string `json:"callback_url"`
			HasClientSecret bool   `json:"has_client_secret"`
		} `json:"provider"`
	}
	mustDecodeJSON(t, createResp, &created)
	if !created.Provider.HasClientSecret || !strings.HasSuffix(created.Provider.CallbackURL, "/oauth/callback/corp") {
		t.Fatalf("unexpected created provider payload: %+v", created.Provider)
	}

	// Test discovery endpoint via admin API
	testResp := h.doJSON(http.MethodPost, "/api/v1/admin/oauth-providers/"+created.Provider.ID+"/test", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if testResp.Code != http.StatusOK || !strings.Contains(testResp.Body.String(), "/authorize") {
		t.Fatalf("test oauth provider = %d %s", testResp.Code, testResp.Body.String())
	}

	// 4. Logout Alice -> AuthContext exposes "Corp OIDC" in oauth_providers
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	flowResp := h.do(http.MethodGet, "/api/v1/auth/flow?kind=login", nil, nil)
	if flowResp.Code != http.StatusOK || !strings.Contains(flowResp.Body.String(), `"name":"Corp OIDC"`) || !strings.Contains(flowResp.Body.String(), "/oauth/start/corp") {
		t.Fatalf("auth flow missing oauth_providers: %d %s", flowResp.Code, flowResp.Body.String())
	}

	// Helper to run /oauth/start -> /oauth/callback
	runOAuth := func(startPath string) *httptest.ResponseRecorder {
		startRR := h.do(http.MethodGet, startPath, nil, nil)
		if startRR.Code != http.StatusFound {
			t.Fatalf("GET %s = %d %q", startPath, startRR.Code, startRR.Header().Get("Location"))
		}
		loc, err := url.Parse(startRR.Header().Get("Location"))
		if err != nil {
			t.Fatalf("invalid redirect location %q: %v", startRR.Header().Get("Location"), err)
		}
		state := loc.Query().Get("state")
		if state == "" || loc.Query().Get("code_challenge_method") != "S256" {
			t.Fatalf("missing state or PKCE S256 in authorize URL: %s", loc.String())
		}
		return h.do(http.MethodGet, "/oauth/callback/corp?code=mock-code-123&state="+url.QueryEscape(state), nil, nil)
	}

	// 5. SECURITY INVARIANT: Unlinked upstream identity with Alice's email MUST NOT silently auto-merge!
	currentSub = "ext-alice-sub"
	currentEmail = "alice@example.com"
	currentName = "Alice Upstream"
	conflictRR := runOAuth("/oauth/start/corp")
	if conflictRR.Code != http.StatusSeeOther || !strings.Contains(conflictRR.Header().Get("Location"), "/login?err=") || h.sessionCookie() != nil {
		t.Fatalf("expected conflict redirect without session on existing email, got %d loc=%q sess=%v", conflictRR.Code, conflictRR.Header().Get("Location"), h.sessionCookie())
	}

	// 6. Explicit bind: Alice logs in with password, then binds Corp OIDC via /oauth/start/corp?mode=bind
	guestCSRF := h.bootstrapCSRF(t)
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email":    "alice@example.com",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": guestCSRF})
	bindRR := runOAuth("/oauth/start/corp?mode=bind")
	if bindRR.Code != http.StatusSeeOther || !strings.Contains(bindRR.Header().Get("Location"), "/settings?tab=connections&msg=") {
		t.Fatalf("expected successful bind redirect, got %d %q", bindRR.Code, bindRR.Header().Get("Location"))
	}
	connList := h.do(http.MethodGet, "/api/v1/me/connections", nil, nil)
	if connList.Code != http.StatusOK || !strings.Contains(connList.Body.String(), "ext-alice-sub") {
		t.Fatalf("GET /api/v1/me/connections = %d %s", connList.Code, connList.Body.String())
	}

	// 7. Logout Alice -> Login via Corp OIDC now signs in Alice directly!
	aliceCSRF := h.bootstrapCSRF(t)
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": aliceCSRF})
	loginRR := runOAuth("/oauth/start/corp")
	if loginRR.Code != http.StatusSeeOther || !strings.HasSuffix(loginRR.Header().Get("Location"), "/welcome") || h.sessionCookie() == nil {
		t.Fatalf("expected bound OAuth login to succeed, got %d %q", loginRR.Code, loginRR.Header().Get("Location"))
	}
	meResp := h.do(http.MethodGet, "/api/v1/me", nil, nil)
	if !strings.Contains(meResp.Body.String(), `"email":"alice@example.com"`) {
		t.Fatalf("expected Alice session, got %s", meResp.Body.String())
	}

	// 8. Brand-new user Bob signs up via Corp OIDC (passwordless) -> cannot unbind last login method!
	aliceCSRF2 := h.bootstrapCSRF(t)
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": aliceCSRF2})
	currentSub = "ext-bob-sub"
	currentEmail = "bob@example.com"
	currentName = "Bob Upstream"
	bobSignup := runOAuth("/oauth/start/corp")
	if bobSignup.Code != http.StatusSeeOther || !strings.HasSuffix(bobSignup.Header().Get("Location"), "/welcome") || h.sessionCookie() == nil {
		t.Fatalf("expected OAuth signup for Bob to succeed, got %d %q", bobSignup.Code, bobSignup.Header().Get("Location"))
	}
	bobConns := h.do(http.MethodGet, "/api/v1/me/connections", nil, nil)
	var bobConnBody struct {
		Connections []struct {
			ID string `json:"id"`
		} `json:"connections"`
	}
	mustDecodeJSON(t, bobConns, &bobConnBody)
	if len(bobConnBody.Connections) != 1 {
		t.Fatalf("expected 1 connection for Bob, got %+v", bobConnBody.Connections)
	}
	bobCSRF := h.bootstrapCSRF(t)
	// Attempting to unbind last login method must be rejected (400 last_login_method)
	unbindBlocked := h.doJSON(http.MethodDelete, "/api/v1/me/connections/"+bobConnBody.Connections[0].ID, map[string]any{}, map[string]string{"X-CSRF-Token": bobCSRF})
	if unbindBlocked.Code != http.StatusBadRequest || decodeAPIError(t, unbindBlocked) != "last_login_method" {
		t.Fatalf("expected 400 last_login_method when unbinding only login method, got %d %s", unbindBlocked.Code, unbindBlocked.Body.String())
	}

	// After Bob sets a password, unbinding succeeds!
	setPw := h.doJSON(http.MethodPost, "/api/v1/me/password", map[string]any{
		"new_password": "BobPassword123",
	}, map[string]string{"X-CSRF-Token": bobCSRF})
	if setPw.Code != http.StatusOK {
		t.Fatalf("set password for OAuth user = %d %s", setPw.Code, setPw.Body.String())
	}
	bobCSRF2 := h.bootstrapCSRF(t)
	unbindOK := h.doJSON(http.MethodDelete, "/api/v1/me/connections/"+bobConnBody.Connections[0].ID, map[string]any{}, map[string]string{"X-CSRF-Token": bobCSRF2})
	if unbindOK.Code != http.StatusOK {
		t.Fatalf("unbind after setting password = %d %s", unbindOK.Code, unbindOK.Body.String())
	}
}

func TestOIDCIDTokenFallbackAndAdminUserConnections(t *testing.T) {
	h := newWebHarness(t, false)
	h.cfg.OutboundAllowCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

	csrf := h.bootstrapCSRF(t)
	reg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "owner@example.com",
		"name":     "Owner",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": csrf})
	if reg.Code != http.StatusCreated {
		t.Fatalf("register owner = %d %s", reg.Code, reg.Body.String())
	}
	admCSRF := h.bootstrapCSRF(t)

	// Mock OIDC provider that omits userinfo_endpoint and returns claims in id_token.
	var lastNonce string
	var mockIDP *httptest.Server
	mockIDP = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 mockIDP.URL,
				"authorization_endpoint": mockIDP.URL + "/authorize",
				"token_endpoint":         mockIDP.URL + "/token",
			})
		case "/token":
			claimsJSON, _ := json.Marshal(map[string]any{
				"sub":            "idp-only-sub",
				"nonce":          lastNonce,
				"email":          "idtoken@example.com",
				"email_verified": true,
				"name":           "ID Token User",
			})
			fakeJWT := "eyJhbGciOiJSUzI1NiJ9." +
				base64.RawURLEncoding.EncodeToString(claimsJSON) +
				".fakesig"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-123",
				"id_token":     fakeJWT,
				"token_type":   "Bearer",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockIDP.Close()

	createResp := h.doJSON(http.MethodPost, "/api/v1/admin/oauth-providers", map[string]any{
		"slug":          "idonly",
		"name":          "IDToken OIDC",
		"kind":          "oidc",
		"client_id":     "cid-idonly",
		"client_secret": "csec-idonly",
		"issuer_url":    mockIDP.URL,
		"enabled":       true,
		"allow_signup":  true,
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if createResp.Code != http.StatusCreated {
		t.Fatalf("create oauth provider = %d %s", createResp.Code, createResp.Body.String())
	}

	// Logout owner and sign up via id_token-only OIDC provider
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	startRR := h.do(http.MethodGet, "/oauth/start/idonly", nil, nil)
	if startRR.Code != http.StatusFound {
		t.Fatalf("GET /oauth/start/idonly = %d", startRR.Code)
	}
	loc, _ := url.Parse(startRR.Header().Get("Location"))
	state := loc.Query().Get("state")
	lastNonce = loc.Query().Get("nonce")

	cbRR := h.do(http.MethodGet, "/oauth/callback/idonly?code=c1&state="+url.QueryEscape(state), nil, nil)
	if cbRR.Code != http.StatusSeeOther || !strings.HasSuffix(cbRR.Header().Get("Location"), "/welcome") || h.sessionCookie() == nil {
		t.Fatalf("expected id_token fallback signup to succeed, got %d %q", cbRR.Code, cbRR.Header().Get("Location"))
	}

	meResp := h.do(http.MethodGet, "/api/v1/me", nil, nil)
	var meBody struct {
		User struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"user"`
	}
	mustDecodeJSON(t, meResp, &meBody)
	if meBody.User.Email != "idtoken@example.com" {
		t.Fatalf("expected idtoken@example.com, got %s", meBody.User.Email)
	}

	// Admin inspects user detail -> sees external_identities and "oauth" credential badge, then unbinds
	userCSRF := h.bootstrapCSRF(t)
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": userCSRF})
	guestCSRF := h.bootstrapCSRF(t)
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email":    "owner@example.com",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": guestCSRF})

	detailResp := h.do(http.MethodGet, "/api/v1/admin/users/"+meBody.User.ID, nil, nil)
	if detailResp.Code != http.StatusOK {
		t.Fatalf("admin user detail = %d %s", detailResp.Code, detailResp.Body.String())
	}
	var detailBody struct {
		User struct {
			Credentials []string `json:"credentials"`
		} `json:"user"`
		ExternalIdentities []struct {
			ID           string `json:"id"`
			ProviderSlug string `json:"provider_slug"`
		} `json:"external_identities"`
	}
	mustDecodeJSON(t, detailResp, &detailBody)
	if len(detailBody.ExternalIdentities) != 1 || detailBody.ExternalIdentities[0].ProviderSlug != "idonly" {
		t.Fatalf("expected 1 external identity in admin detail, got %+v", detailBody.ExternalIdentities)
	}
	if !strings.Contains(strings.Join(detailBody.User.Credentials, ","), "oauth") {
		t.Fatalf("expected oauth in user credentials, got %+v", detailBody.User.Credentials)
	}

	ownerCSRF := h.bootstrapCSRF(t)
	unbindResp := h.doJSON(http.MethodDelete,
		"/api/v1/admin/users/"+meBody.User.ID+"/connections/"+detailBody.ExternalIdentities[0].ID,
		map[string]any{},
		map[string]string{"X-CSRF-Token": ownerCSRF},
	)
	if unbindResp.Code != http.StatusOK {
		t.Fatalf("admin unbind external identity = %d %s", unbindResp.Code, unbindResp.Body.String())
	}
}
