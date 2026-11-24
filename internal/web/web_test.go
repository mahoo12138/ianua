package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/pquerna/otp/totp"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"ianua/internal/auth"
	"ianua/internal/captcha"
	"ianua/internal/config"
	"ianua/internal/mail"
	iooidc "ianua/internal/oidc"
	is3 "ianua/internal/s3"
	"ianua/internal/store"
	"ianua/internal/ui"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type webHarness struct {
	srv     *Server
	handler http.Handler
	st      *store.Store
	cfg     *config.Config
	cookies map[string]*http.Cookie
	lastMailCode string
}

type captureRenderer struct {
	*ui.Renderer
	lastCode *string
}

func (c captureRenderer) RenderEmail(name string, data any) (string, string, error) {
	if m, ok := data.(map[string]any); ok {
		if code, ok := m["Code"].(string); ok {
			*c.lastCode = code
		}
	}
	return c.Renderer.RenderEmail(name, data)
}

func newWebHarness(t *testing.T, enableCaptcha bool) *webHarness {
	t.Helper()
	ctx := context.Background()

	t.Setenv("MASTER_SECRET", strings.Repeat("11", 32))
	t.Setenv("PUBLIC_BASE_URL", "https://id.example.com")
	t.Setenv("OIDC_ISSUER", "https://id.example.com")
	t.Setenv("SITE_NAME", "TestID")
	t.Setenv("DB_PATH", filepath.Join(t.TempDir(), "web.db"))
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fsys := os.DirFS("../..")
	renderer, err := ui.NewRenderer(ui.Options{
		EmbedTemplates: fsys,
		EmbedStatic:    fsys,
		BasePath:       cfg.BasePath,
		SiteName:       cfg.SiteName,
	})
	if err != nil {
		t.Fatal(err)
	}

	var lastCode string
	cr := captureRenderer{Renderer: renderer, lastCode: &lastCode}
	mailer := mail.New("", "noreply@example.com", cfg.SiteName, st, cr)
	authSvc := auth.NewService(cfg, st, mailer)

	prov, oidcStore, err := iooidc.NewProvider(ctx, cfg, st, authSvc.EmailVerificationEnabled)
	if err != nil {
		t.Fatal(err)
	}

	var capVerifier *captcha.Verifier
	if enableCaptcha {
		capVerifier = captcha.New("gk_test", "https://cap.example.com", "http://gatecha.internal")
		capVerifier.HTTPClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var body struct {
					Payload string `json:"payload"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				ok := body.Payload == "valid-pow"
				b, _ := json.Marshal(map[string]any{"ok": ok})
				return &http.Response{
					StatusCode: 200,
					Body:       io.NopCloser(bytes.NewReader(b)),
					Header:     make(http.Header),
				}, nil
			}),
		}
	} else {
		capVerifier = captcha.New("", "", "")
	}

	s3Client := is3.New("http://s3.local", "bkt", "us-east-1", "ak", "sk", "")
	s3Client.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	srv := &Server{
		Cfg:          cfg,
		Store:        st,
		Auth:         authSvc,
		Captcha:      capVerifier,
		S3:           s3Client,
		UI:           renderer,
		OIDCProvider: prov,
		OIDCStorage:  oidcStore,
	}
	return &webHarness{
		srv:     srv,
		handler: srv.Handler(),
		st:      st,
		cfg:     cfg,
		cookies: map[string]*http.Cookie{},
	}
}

func (h *webHarness) do(method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://id.example.com")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range h.cookies {
		if c.MaxAge >= 0 {
			req.AddCookie(c)
		}
	}
	rr := httptest.NewRecorder()
	h.handler.ServeHTTP(rr, req)
	for _, c := range rr.Result().Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(h.cookies, c.Name)
		} else {
			h.cookies[c.Name] = c
		}
	}
	return rr
}

var csrfInputRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func extractCSRF(t *testing.T, html string) string {
	t.Helper()
	m := csrfInputRe.FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatalf("failed to find csrf input in HTML:\n%s", html)
	}
	return m[1]
}

func TestPortalBootstrapAdminAndSecurityGuards(t *testing.T) {
	h := newWebHarness(t, false)

	// 1. GET /registration -> get CSRF -> register first user (becomes owner)
	rr := h.do(http.MethodGet, "/registration", nil, nil)
	if rr.Code != 200 {
		t.Fatalf("GET /registration = %d", rr.Code)
	}
	csrf := extractCSRF(t, rr.Body.String())

	// CSRF mismatch rejected
	bad := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {"wrong-csrf"},
		"email":    {"owner@example.com"},
		"password": {"StrongPass123"},
	}, nil)
	if bad.Code != http.StatusForbidden {
		t.Fatalf("CSRF mismatch must return 403, got %d", bad.Code)
	}

	// Origin mismatch rejected
	badOrigin := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {csrf},
		"email":    {"owner@example.com"},
		"password": {"StrongPass123"},
	}, map[string]string{"Origin": "https://evil.example.com"})
	if badOrigin.Code != http.StatusForbidden {
		t.Fatalf("Origin mismatch must return 403, got %d", badOrigin.Code)
	}

	// Valid registration
	regResp := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {csrf},
		"email":    {"owner@example.com"},
		"name":     {"Owner"},
		"password": {"StrongPass123"},
	}, nil)
	if regResp.Code != http.StatusSeeOther || !strings.HasSuffix(regResp.Header().Get("Location"), "/welcome") {
		t.Fatalf("registration redirect = %d %q", regResp.Code, regResp.Header().Get("Location"))
	}

	// 2. Owner can access /admin and /admin/settings
	adm := h.do(http.MethodGet, "/admin", nil, nil)
	if adm.Code != 200 || !strings.Contains(adm.Body.String(), "owner@example.com") {
		t.Fatalf("GET /admin failed: %d", adm.Code)
	}

	admSettings := h.do(http.MethodGet, "/admin/settings", nil, nil)
	if admSettings.Code != 200 {
		t.Fatalf("GET /admin/settings = %d", admSettings.Code)
	}
	admCSRF := extractCSRF(t, admSettings.Body.String())

	// Disable self-registration
	savePolicy := h.do(http.MethodPost, "/admin/settings", url.Values{
		"csrf": {admCSRF},
	}, nil)
	if savePolicy.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/settings = %d", savePolicy.Code)
	}

	// 3. GET /logout MUST NOT destroy session (CSRF safety)
	sessBefore := h.cookies[SessionCookie].Value
	getLogout := h.do(http.MethodGet, "/logout", nil, nil)
	if getLogout.Code != 200 {
		t.Fatalf("GET /logout = %d", getLogout.Code)
	}
	if h.cookies[SessionCookie] == nil || h.cookies[SessionCookie].Value != sessBefore {
		t.Fatal("GET /logout must not destroy session")
	}
	// Verify still logged in on /
	if idx := h.do(http.MethodGet, "/", nil, nil); idx.Code != 200 || !strings.Contains(idx.Body.String(), "owner@example.com") {
		t.Fatal("session should still be active after GET /logout")
	}

	// 4. POST /logout destroys session
	logoutCSRF := extractCSRF(t, getLogout.Body.String())
	postLogout := h.do(http.MethodPost, "/logout", url.Values{"csrf": {logoutCSRF}}, nil)
	if postLogout.Code != http.StatusSeeOther {
		t.Fatalf("POST /logout = %d", postLogout.Code)
	}
	if h.cookies[SessionCookie] != nil {
		t.Fatal("POST /logout must clear session cookie")
	}

	// Registration is now closed!
	rr2 := h.do(http.MethodGet, "/registration", nil, nil)
	if !strings.Contains(rr2.Body.String(), "已关闭自助注册") {
		t.Fatalf("GET /registration should show disabled notice")
	}
	regClosed := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {h.cookies[CSRFCookie].Value},
		"email":    {"stranger@example.com"},
		"password": {"StrongPass123"},
	}, nil)
	if regClosed.Code != 200 || !strings.Contains(regClosed.Body.String(), "已关闭自助注册") {
		t.Fatalf("expected registration disabled message, got %d", regClosed.Code)
	}

	// 5. Login succeeds and mints new session; password change rotates session
	loginPage := h.do(http.MethodGet, "/login", nil, nil)
	loginCSRF := extractCSRF(t, loginPage.Body.String())
	loginResp := h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {loginCSRF},
		"email":    {"owner@example.com"},
		"password": {"StrongPass123"},
	}, nil)
	if loginResp.Code != http.StatusSeeOther {
		t.Fatalf("POST /login = %d", loginResp.Code)
	}
	tokAfterLogin := h.cookies[SessionCookie].Value
	if tokAfterLogin == "" || tokAfterLogin == sessBefore {
		t.Fatal("login must issue a fresh session token")
	}

	settingsPage := h.do(http.MethodGet, "/settings", nil, nil)
	pwCSRF := extractCSRF(t, settingsPage.Body.String())
	pwResp := h.do(http.MethodPost, "/settings/password", url.Values{
		"csrf":             {pwCSRF},
		"current_password": {"StrongPass123"},
		"new_password":     {"UpdatedPass123"},
	}, nil)
	if pwResp.Code != http.StatusSeeOther || !strings.Contains(pwResp.Header().Get("Location"), "msg=") {
		t.Fatalf("POST /settings/password = %d %q", pwResp.Code, pwResp.Header().Get("Location"))
	}
	tokAfterPW := h.cookies[SessionCookie].Value
	if tokAfterPW == "" || tokAfterPW == tokAfterLogin {
		t.Fatal("password change must rotate session token")
	}

	// 6. Avatar upload via multipart form
	var mbuf bytes.Buffer
	mw := multipart.NewWriter(&mbuf)
	_ = mw.WriteField("csrf", pwCSRF)
	fw, _ := mw.CreateFormFile("file", "a.png")
	_, _ = fw.Write(append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{1}, 32)...))
	_ = mw.Close()
	avReq := httptest.NewRequest(http.MethodPost, "/avatar", &mbuf)
	avReq.Header.Set("Content-Type", mw.FormDataContentType())
	avReq.Header.Set("Origin", "https://id.example.com")
	for _, c := range h.cookies {
		avReq.AddCookie(c)
	}
	avRR := httptest.NewRecorder()
	h.handler.ServeHTTP(avRR, avReq)
	if avRR.Code != http.StatusSeeOther || !strings.Contains(avRR.Header().Get("Location"), "msg=") {
		t.Fatalf("POST /avatar = %d %q", avRR.Code, avRR.Header().Get("Location"))
	}
}

func TestGatechaProtectsAllThreeAnonymousEndpoints(t *testing.T) {
	h := newWebHarness(t, true)

	// 1. Registration blocked without valid PoW
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	csrf := extractCSRF(t, regGet.Body.String())
	badReg := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {csrf},
		"email":    {"u@example.com"},
		"password": {"StrongPass123"},
		"altcha":   {"bad"},
	}, nil)
	if badReg.Code != 200 || !strings.Contains(badReg.Body.String(), "人机验证未通过") {
		t.Fatalf("registration must enforce GateCHA, got %d", badReg.Code)
	}
	if _, err := h.st.GetUserByEmail(context.Background(), "u@example.com"); err != store.ErrNotFound {
		t.Fatal("user should not exist when captcha failed")
	}

	// Valid PoW registers user
	okReg := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {csrf},
		"email":    {"u@example.com"},
		"password": {"StrongPass123"},
		"altcha":   {"valid-pow"},
	}, nil)
	if okReg.Code != http.StatusSeeOther {
		t.Fatalf("valid PoW registration = %d", okReg.Code)
	}
	delete(h.cookies, SessionCookie)

	// 2. Login blocked without valid PoW
	loginGet := h.do(http.MethodGet, "/login", nil, nil)
	lcsrf := extractCSRF(t, loginGet.Body.String())
	badLogin := h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {lcsrf},
		"email":    {"u@example.com"},
		"password": {"StrongPass123"},
	}, nil)
	if badLogin.Code != 200 || !strings.Contains(badLogin.Body.String(), "人机验证未完成") || h.cookies[SessionCookie] != nil {
		t.Fatalf("login must enforce GateCHA before auth")
	}

	// 3. Recovery blocked without valid PoW
	recGet := h.do(http.MethodGet, "/recovery", nil, nil)
	rcSRF := extractCSRF(t, recGet.Body.String())
	badRec := h.do(http.MethodPost, "/recovery", url.Values{
		"csrf":  {rcSRF},
		"step":  {"request"},
		"email": {"u@example.com"},
	}, nil)
	if badRec.Code != 200 || !strings.Contains(badRec.Body.String(), "人机验证未完成") {
		t.Fatalf("recovery must enforce GateCHA before sending code")
	}
}

func TestFullBrowserOIDCFlowPublicPKCEAndLogout(t *testing.T) {
	h := newWebHarness(t, false)
	ctx := context.Background()

	// Register owner via web
	rr := h.do(http.MethodGet, "/registration", nil, nil)
	csrf := extractCSRF(t, rr.Body.String())
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {csrf},
		"email":    {"user@example.com"},
		"name":     {"DevUser"},
		"password": {"StrongPass123"},
	}, nil)

	// Create a public PKCE client via Admin UI
	clientsPage := h.do(http.MethodGet, "/admin/clients", nil, nil)
	cCSRF := extractCSRF(t, clientsPage.Body.String())
	createClient := h.do(http.MethodPost, "/admin/clients", url.Values{
		"csrf":                      {cCSRF},
		"client_name":               {"SPA App"},
		"redirect_uris":             {"https://spa.example.com/callback"},
		"post_logout_redirect_uris": {"https://spa.example.com/bye"},
		"scope":                     {"openid profile email"},
		"auth_method":               {"none"},
		"theme":                     {"aurora"},
	}, nil)
	if createClient.Code != 200 {
		t.Fatalf("create client = %d", createClient.Code)
	}
	clients, err := h.st.ListClients(ctx, "")
	if err != nil || len(clients) != 1 {
		t.Fatalf("expected 1 client, got %v %v", len(clients), err)
	}
	clientID := clients[0].ClientID

	// Log out so we walk through full /oauth2/auth -> /login -> /consent -> callback -> token -> userinfo -> end_session
	gl := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, gl.Body.String())}}, nil)

	verifier := "public-pkce-verifier-0123456789abcdefghijk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authResp := h.do(http.MethodGet, "/oauth2/auth?"+url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://spa.example.com/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"s-1"},
		"nonce":                 {"n-1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil, nil)
	if authResp.Code != http.StatusFound {
		t.Fatalf("GET /oauth2/auth = %d", authResp.Code)
	}
	loginLoc, _ := url.Parse(authResp.Header().Get("Location"))
	authReqID := loginLoc.Query().Get("auth_req")

	// GET /login?auth_req=... renders aurora theme & client subtitle
	loginPage := h.do(http.MethodGet, loginLoc.RequestURI(), nil, nil)
	if loginPage.Code != 200 || !strings.Contains(loginPage.Body.String(), "SPA App") || !strings.Contains(loginPage.Body.String(), "#070b18") {
		t.Fatalf("GET /login?auth_req failed or missing aurora theme/subtitle: %d", loginPage.Code)
	}
	loginPost := h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, loginPage.Body.String())},
		"auth_req": {authReqID},
		"email":    {"user@example.com"},
		"password": {"StrongPass123"},
	}, nil)
	if loginPost.Code != http.StatusSeeOther || !strings.Contains(loginPost.Header().Get("Location"), "/consent?auth_req=") {
		t.Fatalf("POST /login redirect = %d %q", loginPost.Code, loginPost.Header().Get("Location"))
	}

	// GET /consent -> POST accept -> /oauth2/auth/callback -> redirect to spa.example.com/callback?code=...
	consentGet := h.do(http.MethodGet, "/consent?auth_req="+url.QueryEscape(authReqID), nil, nil)
	if consentGet.Code != 200 || !strings.Contains(consentGet.Body.String(), "SPA App") {
		t.Fatalf("GET /consent = %d", consentGet.Code)
	}
	consentPost := h.do(http.MethodPost, "/consent", url.Values{
		"csrf":     {extractCSRF(t, consentGet.Body.String())},
		"auth_req": {authReqID},
		"decision": {"accept"},
	}, nil)
	if consentPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /consent = %d", consentPost.Code)
	}
	cbResp := h.do(http.MethodGet, consentPost.Header().Get("Location"), nil, nil)
	if cbResp.Code != http.StatusFound {
		t.Fatalf("callback = %d: %s", cbResp.Code, cbResp.Body.String())
	}
	cbURL, _ := url.Parse(cbResp.Header().Get("Location"))
	code := cbURL.Query().Get("code")
	if code == "" || cbURL.Query().Get("state") != "s-1" {
		t.Fatalf("unexpected callback redirect: %q", cbResp.Header().Get("Location"))
	}

	// Token exchange with public client + PKCE verifier
	tokResp := h.do(http.MethodPost, "/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"https://spa.example.com/callback"},
		"code_verifier": {verifier},
	}, nil)
	if tokResp.Code != 200 {
		t.Fatalf("POST /oauth2/token = %d: %s", tokResp.Code, tokResp.Body.String())
	}
	var tr zoidc.AccessTokenResponse
	_ = json.Unmarshal(tokResp.Body.Bytes(), &tr)
	if tr.AccessToken == "" || tr.IDToken == "" {
		t.Fatalf("missing tokens: %+v", tr)
	}

	// UserInfo
	uiResp := h.do(http.MethodGet, "/userinfo", nil, map[string]string{"Authorization": "Bearer " + tr.AccessToken})
	if uiResp.Code != 200 || !strings.Contains(uiResp.Body.String(), `"email":"user@example.com"`) {
		t.Fatalf("GET /userinfo = %d: %s", uiResp.Code, uiResp.Body.String())
	}

	// OIDC End Session -> /logout?oidc_logout=... -> POST /logout -> redirects to post_logout_redirect_uri
	endResp := h.do(http.MethodGet, "/oauth2/sessions/logout?"+url.Values{
		"id_token_hint":            {tr.IDToken},
		"post_logout_redirect_uri": {"https://spa.example.com/bye"},
		"state":                    {"ok"},
	}.Encode(), nil, nil)
	if endResp.Code != http.StatusFound {
		t.Fatalf("GET /oauth2/sessions/logout = %d: %s", endResp.Code, endResp.Body.String())
	}
	logoutGet := h.do(http.MethodGet, endResp.Header().Get("Location"), nil, nil)
	if logoutGet.Code != 200 || !strings.Contains(logoutGet.Body.String(), "SPA App") {
		t.Fatalf("GET /logout?oidc_logout = %d", logoutGet.Code)
	}
	logoutLoc, _ := url.Parse(endResp.Header().Get("Location"))
	logoutPost := h.do(http.MethodPost, "/logout", url.Values{
		"csrf":        {extractCSRF(t, logoutGet.Body.String())},
		"oidc_logout": {logoutLoc.Query().Get("oidc_logout")},
	}, nil)
	if logoutPost.Code != http.StatusSeeOther || logoutPost.Header().Get("Location") != "https://spa.example.com/bye?state=ok" {
		t.Fatalf("POST /logout redirect = %d %q", logoutPost.Code, logoutPost.Header().Get("Location"))
	}
	if h.cookies[SessionCookie] != nil {
		t.Fatal("session cookie must be cleared after OIDC logout")
	}
}

func TestAdminOwnerTransferClientResetAndSubpath(t *testing.T) {
	ctx := context.Background()
	h := newWebHarness(t, false)

	// Register owner
	rr := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, rr.Body.String())},
		"email":    {"owner1@example.com"},
		"password": {"StrongPass123"},
	}, nil)

	// Create second user via admin
	admUsers := h.do(http.MethodGet, "/admin/identities", nil, nil)
	admCSRF := extractCSRF(t, admUsers.Body.String())
	createU2 := h.do(http.MethodPost, "/admin/identities", url.Values{
		"csrf":     {admCSRF},
		"email":    {"owner2@example.com"},
		"name":     {"Second"},
		"password": {"StrongPass123"},
	}, nil)
	if createU2.Code != http.StatusSeeOther {
		t.Fatalf("create user2 = %d", createU2.Code)
	}
	u2, err := h.st.GetUserByEmail(ctx, "owner2@example.com")
	if err != nil {
		t.Fatal(err)
	}

	// Create confidential client and reset secret
	admClients := h.do(http.MethodGet, "/admin/clients", nil, nil)
	cCSRF := extractCSRF(t, admClients.Body.String())
	createC := h.do(http.MethodPost, "/admin/clients", url.Values{
		"csrf":          {cCSRF},
		"client_name":   {"Grafana"},
		"redirect_uris": {"https://grafana.example.com/login/generic_oauth"},
		"auth_method":   {"client_secret_basic"},
	}, nil)
	if createC.Code != 200 || !strings.Contains(createC.Body.String(), "仅显示一次") {
		t.Fatalf("create confidential client = %d", createC.Code)
	}
	cs, _ := h.st.ListClients(ctx, "Grafana")
	if len(cs) != 1 {
		t.Fatalf("expected 1 client, got %d", len(cs))
	}
	cid := cs[0].ClientID
	oldHash := cs[0].ClientSecretHash

	resetResp := h.do(http.MethodPost, "/admin/clients/"+cid, url.Values{
		"csrf":          {cCSRF},
		"client_name":   {"Grafana"},
		"redirect_uris": {"https://grafana.example.com/login/generic_oauth"},
		"auth_method":   {"client_secret_basic"},
		"action":        {"reset_secret"},
	}, nil)
	if resetResp.Code != 200 || !strings.Contains(resetResp.Body.String(), "密钥已重置") {
		t.Fatalf("reset secret = %d", resetResp.Code)
	}
	csAfter, _ := h.st.GetClient(ctx, cid)
	if csAfter.ClientSecretHash == "" || csAfter.ClientSecretHash == oldHash {
		t.Fatal("client secret hash must rotate on reset")
	}

	// Transfer ownership to owner2 -> owner1 immediately loses /admin (403)
	txResp := h.do(http.MethodPost, "/admin/owner", url.Values{
		"csrf":        {cCSRF},
		"identity_id": {u2.ID},
	}, nil)
	if txResp.Code != http.StatusSeeOther {
		t.Fatalf("owner transfer = %d", txResp.Code)
	}
	admForbidden := h.do(http.MethodGet, "/admin", nil, nil)
	if admForbidden.Code != http.StatusForbidden {
		t.Fatalf("former owner should get 403 after transfer, got %d", admForbidden.Code)
	}

	// Subpath routing check: UI_BASE_PATH=/ui keeps OIDC at root and portal at /ui/*
	h.cfg.BasePath = "/ui"
	h.UIOptionsCheck(t)
}

func (h *webHarness) UIOptionsCheck(t *testing.T) {
	t.Helper()
	subUI, err := ui.NewRenderer(ui.Options{
		EmbedTemplates: os.DirFS("../.."),
		EmbedStatic:    os.DirFS("../.."),
		BasePath:       "/ui",
		SiteName:       "SubID",
	})
	if err != nil {
		t.Fatal(err)
	}
	subSrv := &Server{
		Cfg:          h.cfg,
		Store:        h.st,
		Auth:         h.srv.Auth,
		Captcha:      h.srv.Captcha,
		S3:           h.srv.S3,
		UI:           subUI,
		OIDCProvider: h.srv.OIDCProvider,
		OIDCStorage:  h.srv.OIDCStorage,
	}
	handler := subSrv.Handler()

	disc := httptest.NewRecorder()
	handler.ServeHTTP(disc, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if disc.Code != 200 {
		t.Fatalf("root OIDC discovery failed under UI_BASE_PATH=/ui: %d", disc.Code)
	}

	login := httptest.NewRecorder()
	handler.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/ui/login", nil))
	if login.Code != 200 || !strings.Contains(login.Body.String(), `action="/ui/login"`) {
		t.Fatalf("subpath /ui/login failed: %d", login.Code)
	}
}

var (
	totpSecretRe   = regexp.MustCompile(`data-secret="([A-Z2-7]+)"`)
	recoveryCodeRe = regexp.MustCompile(`<code>([A-Z0-9]{4}-[A-Z0-9]{4})</code>`)
	dataCSRFRe     = regexp.MustCompile(`data-csrf="([^"]+)"`)
)

func extractDataCSRF(t *testing.T, html string) string {
	t.Helper()
	m := dataCSRFRe.FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatalf("failed to find data-csrf in HTML:\n%s", html)
	}
	return m[1]
}

func decodeJWTPayload(t *testing.T, jwtTok string) map[string]any {
	t.Helper()
	parts := strings.Split(jwtTok, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid JWT format: %q", jwtTok)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("unmarshal JWT claims: %v", err)
	}
	return claims
}

func TestEndToEndTOTPAndOIDCMFA(t *testing.T) {
	ctx := context.Background()
	h := newWebHarness(t, false)
	now := time.Now().UTC()
	h.srv.Auth.NowFn = func() time.Time { return now }

	// 1. Register bootstrap owner/admin.
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	regOwner := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regGet.Body.String())},
		"email":    {"admin@example.com"},
		"name":     {"Admin"},
		"password": {"AdminPass123"},
	}, nil)
	if regOwner.Code != http.StatusSeeOther {
		t.Fatalf("register owner = %d", regOwner.Code)
	}

	// Create OIDC client with PKCE as admin.
	clList := h.do(http.MethodGet, "/admin/clients", nil, nil)
	if clList.Code != 200 {
		t.Fatalf("GET /admin/clients = %d", clList.Code)
	}
	clPost := h.do(http.MethodPost, "/admin/clients", url.Values{
		"csrf":          {extractCSRF(t, clList.Body.String())},
		"client_name":   {"MFA App"},
		"redirect_uris": {"https://app.example.com/cb"},
		"auth_method":   {"none"},
		"scope":         {"openid profile email"},
	}, nil)
	if clPost.Code != 200 {
		t.Fatalf("create client = %d", clPost.Code)
	}
	clients, err := h.st.ListClients(ctx, "MFA App")
	if err != nil || len(clients) != 1 {
		t.Fatalf("ListClients = %v, %v", len(clients), err)
	}
	clientID := clients[0].ClientID

	// Log out admin.
	lg := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lg.Body.String())}}, nil)

	// 2. Register regular user and enroll TOTP in /settings?tab=mfa.
	regUserGet := h.do(http.MethodGet, "/registration", nil, nil)
	regUser := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regUserGet.Body.String())},
		"email":    {"alice@example.com"},
		"name":     {"Alice"},
		"password": {"AlicePass123"},
	}, nil)
	if regUser.Code != http.StatusSeeOther {
		t.Fatalf("register user = %d", regUser.Code)
	}
	alice, err := h.st.GetUserByEmail(ctx, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}

	settingsGet := h.do(http.MethodGet, "/settings?tab=mfa", nil, nil)
	if settingsGet.Code != 200 {
		t.Fatalf("GET /settings = %d", settingsGet.Code)
	}
	beginResp := h.do(http.MethodPost, "/settings/totp/begin", url.Values{
		"csrf": {extractCSRF(t, settingsGet.Body.String())},
	}, nil)
	if beginResp.Code != http.StatusSeeOther || !strings.Contains(beginResp.Header().Get("Location"), "tab=mfa") {
		t.Fatalf("POST /settings/totp/begin = %d %q", beginResp.Code, beginResp.Header().Get("Location"))
	}

	pendingPage := h.do(http.MethodGet, "/settings?tab=mfa", nil, nil)
	pendingHTML := pendingPage.Body.String()
	if !strings.Contains(pendingHTML, "data:image/png;base64,") {
		t.Fatalf("expected QR PNG data URI in settings HTML")
	}
	sm := totpSecretRe.FindStringSubmatch(pendingHTML)
	if len(sm) != 2 {
		t.Fatalf("failed to find TOTP secret in HTML")
	}
	secret := sm[1]

	confirmCode, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	confirmResp := h.do(http.MethodPost, "/settings/totp/confirm", url.Values{
		"csrf": {extractCSRF(t, pendingHTML)},
		"code": {confirmCode},
	}, nil)
	if confirmResp.Code != 200 {
		t.Fatalf("POST /settings/totp/confirm = %d: %s", confirmResp.Code, confirmResp.Body.String())
	}
	matches := recoveryCodeRe.FindAllStringSubmatch(confirmResp.Body.String(), -1)
	if len(matches) != auth.RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes rendered directly on confirm, got %d", auth.RecoveryCodeCount, len(matches))
	}
	recoveryCodes := make([]string, 0, len(matches))
	for _, m := range matches {
		recoveryCodes = append(recoveryCodes, m[1])
	}

	// Privileged window enforcement on sensitive TOTP action.
	aliceSess, _, err := h.srv.Auth.AuthenticateSession(ctx, h.cookies[SessionCookie].Value)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.UpdateSessionReauth(ctx, aliceSess.ID, now.Add(-auth.PrivilegedWindow-time.Second)); err != nil {
		t.Fatal(err)
	}
	staleRegen := h.do(http.MethodPost, "/settings/totp/recovery-codes", url.Values{
		"csrf": {extractCSRF(t, confirmResp.Body.String())},
	}, nil)
	if staleRegen.Code != http.StatusSeeOther || !strings.Contains(staleRegen.Header().Get("Location"), "/login?reauth=1") {
		t.Fatalf("expected reauth redirect when privileged window expired, got %d %q", staleRegen.Code, staleRegen.Header().Get("Location"))
	}

	// Log out Alice before OIDC flow.
	lg2 := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lg2.Body.String())}}, nil)

	// 3. Start OIDC PKCE authorization request.
	verifier := "mfa-pkce-verifier-0123456789abcdefghijk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	authResp := h.do(http.MethodGet, "/oauth2/auth?"+url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://app.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"mfa-st"},
		"nonce":                 {"mfa-nc"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil, nil)
	if authResp.Code != http.StatusFound {
		t.Fatalf("GET /oauth2/auth = %d", authResp.Code)
	}
	loginLoc, _ := url.Parse(authResp.Header().Get("Location"))
	authReqID := loginLoc.Query().Get("auth_req")

	loginPage := h.do(http.MethodGet, loginLoc.RequestURI(), nil, nil)
	loginPost := h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, loginPage.Body.String())},
		"auth_req": {authReqID},
		"email":    {"alice@example.com"},
		"password": {"AlicePass123"},
	}, nil)
	if loginPost.Code != http.StatusSeeOther || !strings.HasSuffix(loginPost.Header().Get("Location"), "/mfa") {
		t.Fatalf("expected redirect to /mfa, got %d %q", loginPost.Code, loginPost.Header().Get("Location"))
	}
	if h.cookies[MFACookie] == nil || h.cookies[SessionCookie] != nil {
		t.Fatalf("MFA login must set %s cookie without minting %s", MFACookie, SessionCookie)
	}

	// Cannot bypass /mfa directly to /consent!
	bypassResp := h.do(http.MethodGet, "/consent?auth_req="+url.QueryEscape(authReqID), nil, nil)
	if bypassResp.Code != http.StatusSeeOther || !strings.Contains(bypassResp.Header().Get("Location"), "/login") {
		t.Fatalf("must not bypass /mfa to /consent, got %d %q", bypassResp.Code, bypassResp.Header().Get("Location"))
	}

	// Replaying enrollment confirmation code at /mfa must be rejected.
	mfaGet := h.do(http.MethodGet, "/mfa", nil, nil)
	if mfaGet.Code != 200 || !strings.Contains(mfaGet.Body.String(), "alice@example.com") {
		t.Fatalf("GET /mfa = %d", mfaGet.Code)
	}
	mfaCSRF := extractCSRF(t, mfaGet.Body.String())
	mfaReplay := h.do(http.MethodPost, "/mfa", url.Values{
		"csrf": {mfaCSRF},
		"mode": {"totp"},
		"code": {confirmCode},
	}, nil)
	if mfaReplay.Code != 200 || h.cookies[SessionCookie] != nil {
		t.Fatalf("replaying confirmation TOTP code must fail without session: %d", mfaReplay.Code)
	}

	// Advance 30s and submit fresh TOTP -> succeeds and redirects to /consent?auth_req=...
	now = now.Add(30 * time.Second)
	loginCode, _ := totp.GenerateCode(secret, now)
	mfaOK := h.do(http.MethodPost, "/mfa", url.Values{
		"csrf": {extractCSRF(t, mfaReplay.Body.String())},
		"mode": {"totp"},
		"code": {loginCode},
	}, nil)
	if mfaOK.Code != http.StatusSeeOther || !strings.Contains(mfaOK.Header().Get("Location"), "/consent?auth_req=") {
		t.Fatalf("POST /mfa valid TOTP = %d %q", mfaOK.Code, mfaOK.Header().Get("Location"))
	}
	if h.cookies[SessionCookie] == nil || h.cookies[MFACookie] != nil {
		t.Fatalf("valid MFA must clear %s and issue %s", MFACookie, SessionCookie)
	}

	// Complete consent + token exchange -> inspect OIDC ID token acr & amr!
	consentGet := h.do(http.MethodGet, "/consent?auth_req="+url.QueryEscape(authReqID), nil, nil)
	if consentGet.Code != 200 {
		t.Fatalf("GET /consent = %d", consentGet.Code)
	}
	consentPost := h.do(http.MethodPost, "/consent", url.Values{
		"csrf":     {extractCSRF(t, consentGet.Body.String())},
		"auth_req": {authReqID},
		"decision": {"accept"},
	}, nil)
	cbResp := h.do(http.MethodGet, consentPost.Header().Get("Location"), nil, nil)
	cbURL, _ := url.Parse(cbResp.Header().Get("Location"))
	tokResp := h.do(http.MethodPost, "/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {cbURL.Query().Get("code")},
		"redirect_uri":  {"https://app.example.com/cb"},
		"code_verifier": {verifier},
	}, nil)
	if tokResp.Code != 200 {
		t.Fatalf("POST /oauth2/token = %d: %s", tokResp.Code, tokResp.Body.String())
	}
	var tr zoidc.AccessTokenResponse
	_ = json.Unmarshal(tokResp.Body.Bytes(), &tr)
	claims := decodeJWTPayload(t, tr.IDToken)
	if claims["acr"] != "aal2" {
		t.Fatalf("expected id_token acr=aal2, got %v (claims=%v)", claims["acr"], claims)
	}
	amrRaw, _ := claims["amr"].([]any)
	if len(amrRaw) != 2 || amrRaw[0] != "pwd" || amrRaw[1] != "otp" {
		t.Fatalf("expected id_token amr=[pwd otp], got %v", claims["amr"])
	}

	// 4. Logout -> login again -> same-window TOTP replay rejected; single-use recovery code works once.
	lg3 := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lg3.Body.String())}}, nil)

	now = now.Add(5 * time.Second)
	lgPage2 := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lgPage2.Body.String())},
		"email":    {"alice@example.com"},
		"password": {"AlicePass123"},
	}, nil)
	mfaGet2 := h.do(http.MethodGet, "/mfa", nil, nil)
	mfaReplay2 := h.do(http.MethodPost, "/mfa", url.Values{
		"csrf": {extractCSRF(t, mfaGet2.Body.String())},
		"mode": {"totp"},
		"code": {loginCode},
	}, nil)
	if mfaReplay2.Code != 200 || h.cookies[SessionCookie] != nil {
		t.Fatalf("same-window TOTP replay across logins must fail")
	}

	// Use recovery code 0 -> succeeds with aal2 & amr=["pwd","recovery"].
	dirtyRC := strings.ToLower(strings.ReplaceAll(recoveryCodes[0], "-", " "))
	rcOK := h.do(http.MethodPost, "/mfa", url.Values{
		"csrf":          {extractCSRF(t, mfaReplay2.Body.String())},
		"mode":          {"recovery"},
		"recovery_code": {dirtyRC},
	}, nil)
	if rcOK.Code != http.StatusSeeOther || h.cookies[SessionCookie] == nil {
		t.Fatalf("recovery code login failed: %d", rcOK.Code)
	}
	aliceActiveCookie := h.cookies[SessionCookie]
	sessRC, _, err := h.srv.Auth.AuthenticateSession(ctx, aliceActiveCookie.Value)
	if err != nil || sessRC.AAL != "aal2" || len(sessRC.AMR) != 2 || sessRC.AMR[1] != "recovery" {
		t.Fatalf("unexpected recovery session: %+v, %v", sessRC, err)
	}

	// Clear only client cookie jar so Alice's session stays active in DB while checking reuse + admin reset.
	delete(h.cookies, SessionCookie)
	lgPage3 := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lgPage3.Body.String())},
		"email":    {"alice@example.com"},
		"password": {"AlicePass123"},
	}, nil)
	mfaGet3 := h.do(http.MethodGet, "/mfa", nil, nil)
	rcReplay := h.do(http.MethodPost, "/mfa", url.Values{
		"csrf":          {extractCSRF(t, mfaGet3.Body.String())},
		"mode":          {"recovery"},
		"recovery_code": {recoveryCodes[0]},
	}, nil)
	if rcReplay.Code != 200 || h.cookies[SessionCookie] != nil {
		t.Fatalf("replaying used recovery code must fail")
	}

	// 5. Admin inspects Alice and resets MFA -> revokes active session and allows direct login.
	delete(h.cookies, MFACookie)
	admLoginPage := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, admLoginPage.Body.String())},
		"email":    {"admin@example.com"},
		"password": {"AdminPass123"},
	}, nil)
	admDetail := h.do(http.MethodGet, "/admin/identities/"+alice.ID, nil, nil)
	if admDetail.Code != 200 || !strings.Contains(admDetail.Body.String(), "重置两步验证") || !strings.Contains(admDetail.Body.String(), "totp") {
		t.Fatalf("admin detail missing MFA indicator/button: %d", admDetail.Code)
	}
	resetResp := h.do(http.MethodPost, "/admin/identities/"+alice.ID+"/mfa/reset", url.Values{
		"csrf": {extractCSRF(t, admDetail.Body.String())},
	}, nil)
	if resetResp.Code != http.StatusSeeOther || !strings.Contains(resetResp.Header().Get("Location"), "msg=") {
		t.Fatalf("POST admin MFA reset = %d %q", resetResp.Code, resetResp.Header().Get("Location"))
	}

	// Verify Alice's previously active session is now revoked.
	if _, _, err := h.srv.Auth.AuthenticateSession(ctx, aliceActiveCookie.Value); err == nil {
		t.Fatal("admin MFA reset must revoke target user active sessions")
	}

	// Alice now logs in with password directly without /mfa.
	h.cookies = map[string]*http.Cookie{}
	directLoginPage := h.do(http.MethodGet, "/login", nil, nil)
	directLogin := h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, directLoginPage.Body.String())},
		"email":    {"alice@example.com"},
		"password": {"AlicePass123"},
	}, nil)
	if directLogin.Code != http.StatusSeeOther || !strings.HasSuffix(directLogin.Header().Get("Location"), "/welcome") || h.cookies[SessionCookie] == nil {
		t.Fatalf("Alice should log in directly after admin MFA reset: %d %q", directLogin.Code, directLogin.Header().Get("Location"))
	}
}

func (h *webHarness) doJSON(method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://id.example.com")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range h.cookies {
		if c.MaxAge >= 0 {
			req.AddCookie(c)
		}
	}
	rr := httptest.NewRecorder()
	h.handler.ServeHTTP(rr, req)
	for _, c := range rr.Result().Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(h.cookies, c.Name)
		} else {
			h.cookies[c.Name] = c
		}
	}
	return rr
}

type webSoftAuth struct {
	rpID           string
	origin         string
	credID         []byte
	privKey        *ecdsa.PrivateKey
	signCount      uint32
	backupEligible bool
	backupState    bool
	userHandle     []byte
}

func newWebSoftAuth(t *testing.T, rpID, origin string, be, bs bool) *webSoftAuth {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cid := make([]byte, 16)
	if _, err := rand.Read(cid); err != nil {
		t.Fatal(err)
	}
	return &webSoftAuth{rpID: rpID, origin: origin, credID: cid, privKey: pk, backupEligible: be, backupState: bs}
}

func (a *webSoftAuth) createJSON(t *testing.T, challenge string, uv bool) json.RawMessage {
	t.Helper()
	x := make([]byte, 32)
	y := make([]byte, 32)
	a.privKey.PublicKey.X.FillBytes(x)
	a.privKey.PublicKey.Y.FillBytes(y)
	cosePub, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})

	flags := byte(0x01 | 0x40)
	if uv {
		flags |= 0x04
	}
	if a.backupEligible {
		flags |= 0x08
	}
	if a.backupState {
		flags |= 0x10
	}
	rpHash := sha256.Sum256([]byte(a.rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, a.signCount)
	authData.Write(make([]byte, 16))
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(a.credID)))
	authData.Write(a.credID)
	authData.Write(cosePub)

	attObj, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData.Bytes()})
	clientData, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   challenge,
		"origin":      a.origin,
		"crossOrigin": false,
	})
	raw, _ := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(a.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(a.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
	})
	return raw
}

func (a *webSoftAuth) assertJSON(t *testing.T, challenge string, uv bool, nextCount uint32) json.RawMessage {
	t.Helper()
	a.signCount = nextCount
	flags := byte(0x01)
	if uv {
		flags |= 0x04
	}
	if a.backupEligible {
		flags |= 0x08
	}
	if a.backupState {
		flags |= 0x10
	}
	rpHash := sha256.Sum256([]byte(a.rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, a.signCount)

	clientData, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challenge,
		"origin":      a.origin,
		"crossOrigin": false,
	})
	cHash := sha256.Sum256(clientData)
	sigInput := append(append([]byte(nil), authData.Bytes()...), cHash[:]...)
	digest := sha256.Sum256(sigInput)
	sig, err := ecdsa.SignASN1(rand.Reader, a.privKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	resp := map[string]any{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData.Bytes()),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if len(a.userHandle) > 0 {
		resp["userHandle"] = base64.RawURLEncoding.EncodeToString(a.userHandle)
	}
	raw, _ := json.Marshal(map[string]any{
		"id":       base64.RawURLEncoding.EncodeToString(a.credID),
		"rawId":    base64.RawURLEncoding.EncodeToString(a.credID),
		"type":     "public-key",
		"response": resp,
	})
	return raw
}

func extractChallenge(t *testing.T, rr *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var resp struct {
		ChallengeID string `json:"challenge_id"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode begin response: %v body=%s", err, rr.Body.String())
	}
	if resp.ChallengeID == "" || resp.PublicKey.Challenge == "" {
		t.Fatalf("missing challenge fields in %s", rr.Body.String())
	}
	return resp.ChallengeID, resp.PublicKey.Challenge
}

func TestEndToEndPasskeyAndWebAuthnMFA(t *testing.T) {
	ctx := context.Background()
	h := newWebHarness(t, false)

	// 1. Register admin & create OIDC PKCE client.
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regGet.Body.String())},
		"email":    {"admin@example.com"},
		"name":     {"Admin"},
		"password": {"AdminPass123"},
	}, nil)

	clList := h.do(http.MethodGet, "/admin/clients", nil, nil)
	clPost := h.do(http.MethodPost, "/admin/clients", url.Values{
		"csrf":          {extractCSRF(t, clList.Body.String())},
		"client_name":   {"WebAuthn App"},
		"redirect_uris": {"https://app.example.com/cb"},
		"auth_method":   {"none"},
		"scope":         {"openid profile email"},
	}, nil)
	if clPost.Code != 200 {
		t.Fatalf("create client = %d", clPost.Code)
	}
	clients, _ := h.st.ListClients(ctx, "WebAuthn App")
	clientID := clients[0].ClientID

	lgAdm := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lgAdm.Body.String())}}, nil)

	// 2. Register Bob and enroll Passkey + Hardware Security Key in /settings?tab=webauthn.
	regBobGet := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regBobGet.Body.String())},
		"email":    {"bob@example.com"},
		"name":     {"Bob"},
		"password": {"BobPass123"},
	}, nil)
	bob, err := h.st.GetUserByEmail(ctx, "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}

	settingsPage := h.do(http.MethodGet, "/settings?tab=webauthn", nil, nil)
	if settingsPage.Code != 200 {
		t.Fatalf("GET /settings = %d", settingsPage.Code)
	}
	csrf := extractCSRF(t, settingsPage.Body.String())

	// Missing X-CSRF-Token on JSON endpoint must fail 403.
	noCSRF := h.doJSON(http.MethodPost, "/settings/webauthn/begin", map[string]any{"kind": "passkey"}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-CSRF-Token, got %d", noCSRF.Code)
	}

	// Enroll Passkey.
	pkAuth := newWebSoftAuth(t, "id.example.com", "https://id.example.com", true, true)
	pkAuth.signCount = 1
	pkAuth.userHandle = []byte(bob.ID)
	pkBegin := h.doJSON(http.MethodPost, "/settings/webauthn/begin", map[string]any{"kind": "passkey"}, map[string]string{"X-CSRF-Token": csrf})
	if pkBegin.Code != 200 {
		t.Fatalf("begin passkey register = %d: %s", pkBegin.Code, pkBegin.Body.String())
	}
	pkChID, pkChal := extractChallenge(t, pkBegin)
	pkFinish := h.doJSON(http.MethodPost, "/settings/webauthn/finish", map[string]any{
		"challenge_id": pkChID,
		"kind":         "passkey",
		"name":         "MacBook Pro",
		"credential":   pkAuth.createJSON(t, pkChal, true),
	}, map[string]string{"X-CSRF-Token": csrf})
	if pkFinish.Code != 200 {
		t.Fatalf("finish passkey register = %d: %s", pkFinish.Code, pkFinish.Body.String())
	}

	// Enroll Security Key.
	skAuth := newWebSoftAuth(t, "id.example.com", "https://id.example.com", false, false)
	skAuth.signCount = 10
	skBegin := h.doJSON(http.MethodPost, "/settings/webauthn/begin", map[string]any{"kind": "webauthn"}, map[string]string{"X-CSRF-Token": csrf})
	if skBegin.Code != 200 {
		t.Fatalf("begin security key register = %d: %s", skBegin.Code, skBegin.Body.String())
	}
	skChID, skChal := extractChallenge(t, skBegin)
	skFinish := h.doJSON(http.MethodPost, "/settings/webauthn/finish", map[string]any{
		"challenge_id": skChID,
		"kind":         "webauthn",
		"name":         "YubiKey 5",
		"credential":   skAuth.createJSON(t, skChal, false),
	}, map[string]string{"X-CSRF-Token": csrf})
	if skFinish.Code != 200 {
		t.Fatalf("finish security key register = %d: %s", skFinish.Code, skFinish.Body.String())
	}

	settingsAfter := h.do(http.MethodGet, "/settings?tab=webauthn", nil, nil)
	if !strings.Contains(settingsAfter.Body.String(), "MacBook Pro") || !strings.Contains(settingsAfter.Body.String(), "YubiKey 5") {
		t.Fatalf("settings page missing registered credentials")
	}

	// 3. Logout -> OIDC PKCE flow -> Passkey passwordless login -> id_token has acr=aal2, amr=["hwk","user"].
	lgBob1 := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lgBob1.Body.String())}}, nil)

	verifier := "wa-pkce-verifier-0123456789abcdefghijkl"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	authResp := h.do(http.MethodGet, "/oauth2/auth?"+url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://app.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"wa-st"},
		"nonce":                 {"wa-nc"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil, nil)
	loginLoc, _ := url.Parse(authResp.Header().Get("Location"))
	authReqID := loginLoc.Query().Get("auth_req")

	loginPage := h.do(http.MethodGet, loginLoc.RequestURI(), nil, nil)
	if !strings.Contains(loginPage.Body.String(), "btn-passkey-login") {
		t.Fatalf("login page missing passkey login button")
	}
	loginCSRF := extractCSRF(t, loginPage.Body.String())

	waBegin := h.doJSON(http.MethodPost, "/webauthn/login/begin", map[string]any{}, map[string]string{"X-CSRF-Token": loginCSRF})
	if waBegin.Code != 200 {
		t.Fatalf("POST /webauthn/login/begin = %d: %s", waBegin.Code, waBegin.Body.String())
	}
	waChID, waChal := extractChallenge(t, waBegin)
	waFinish := h.doJSON(http.MethodPost, "/webauthn/login/finish", map[string]any{
		"challenge_id": waChID,
		"auth_req":     authReqID,
		"credential":   pkAuth.assertJSON(t, waChal, true, 2),
	}, map[string]string{"X-CSRF-Token": loginCSRF})
	if waFinish.Code != 200 || h.cookies[SessionCookie] == nil {
		t.Fatalf("POST /webauthn/login/finish = %d: %s", waFinish.Code, waFinish.Body.String())
	}
	var waFinResp struct {
		Redirect string `json:"redirect"`
	}
	_ = json.Unmarshal(waFinish.Body.Bytes(), &waFinResp)
	if !strings.Contains(waFinResp.Redirect, "/consent?auth_req=") {
		t.Fatalf("expected consent redirect from passkey login, got %q", waFinResp.Redirect)
	}

	consentGet := h.do(http.MethodGet, "/consent?auth_req="+url.QueryEscape(authReqID), nil, nil)
	consentPost := h.do(http.MethodPost, "/consent", url.Values{
		"csrf":     {extractCSRF(t, consentGet.Body.String())},
		"auth_req": {authReqID},
		"decision": {"accept"},
	}, nil)
	cbResp := h.do(http.MethodGet, consentPost.Header().Get("Location"), nil, nil)
	cbURL, _ := url.Parse(cbResp.Header().Get("Location"))
	tokResp := h.do(http.MethodPost, "/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {cbURL.Query().Get("code")},
		"redirect_uri":  {"https://app.example.com/cb"},
		"code_verifier": {verifier},
	}, nil)
	var tr zoidc.AccessTokenResponse
	_ = json.Unmarshal(tokResp.Body.Bytes(), &tr)
	claims := decodeJWTPayload(t, tr.IDToken)
	if claims["acr"] != "aal2" {
		t.Fatalf("expected id_token acr=aal2, got %v", claims["acr"])
	}
	amrRaw, _ := claims["amr"].([]any)
	if len(amrRaw) != 2 || amrRaw[0] != "hwk" || amrRaw[1] != "user" {
		t.Fatalf("expected id_token amr=[hwk user], got %v", claims["amr"])
	}

	// 4. Logout -> password login -> /mfa -> Security Key 2FA -> succeeds with amr=["pwd","hwk"].
	lgBob2 := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lgBob2.Body.String())}}, nil)

	lgPage2 := h.do(http.MethodGet, "/login", nil, nil)
	pwRes := h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lgPage2.Body.String())},
		"email":    {"bob@example.com"},
		"password": {"BobPass123"},
	}, nil)
	if pwRes.Code != http.StatusSeeOther || !strings.HasSuffix(pwRes.Header().Get("Location"), "/mfa") || h.cookies[MFACookie] == nil || h.cookies[SessionCookie] != nil {
		t.Fatalf("expected /mfa challenge without session: %d %q", pwRes.Code, pwRes.Header().Get("Location"))
	}

	mfaPage := h.do(http.MethodGet, "/mfa", nil, nil)
	if mfaPage.Code != 200 || !strings.Contains(mfaPage.Body.String(), "btn-mfa-webauthn") {
		t.Fatalf("GET /mfa missing security key button: %d", mfaPage.Code)
	}
	mfaCSRF := extractDataCSRF(t, mfaPage.Body.String())
	mfaBegin := h.doJSON(http.MethodPost, "/mfa/webauthn/begin", map[string]any{}, map[string]string{"X-CSRF-Token": mfaCSRF})
	if mfaBegin.Code != 200 {
		t.Fatalf("POST /mfa/webauthn/begin = %d: %s", mfaBegin.Code, mfaBegin.Body.String())
	}
	mfaChID, mfaChal := extractChallenge(t, mfaBegin)
	mfaFinish := h.doJSON(http.MethodPost, "/mfa/webauthn/finish", map[string]any{
		"challenge_id": mfaChID,
		"credential":   skAuth.assertJSON(t, mfaChal, false, 11),
	}, map[string]string{"X-CSRF-Token": mfaCSRF})
	if mfaFinish.Code != 200 || h.cookies[SessionCookie] == nil || h.cookies[MFACookie] != nil {
		t.Fatalf("POST /mfa/webauthn/finish failed = %d: %s", mfaFinish.Code, mfaFinish.Body.String())
	}
	mfaSess, _, err := h.srv.Auth.AuthenticateSession(ctx, h.cookies[SessionCookie].Value)
	if err != nil || mfaSess.AAL != "aal2" || len(mfaSess.AMR) != 2 || mfaSess.AMR[0] != "pwd" || mfaSess.AMR[1] != "hwk" {
		t.Fatalf("unexpected MFA security key session: %+v, %v", mfaSess, err)
	}

	// 5. Clone detection over HTTP: stale signCount (11 <= 11) rejects MFA completion with 400 and no session.
	lgBob3 := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lgBob3.Body.String())}}, nil)
	lgPage3 := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lgPage3.Body.String())},
		"email":    {"bob@example.com"},
		"password": {"BobPass123"},
	}, nil)
	mfaPage2 := h.do(http.MethodGet, "/mfa", nil, nil)
	mfaCSRF2 := extractDataCSRF(t, mfaPage2.Body.String())
	mfaBegin2 := h.doJSON(http.MethodPost, "/mfa/webauthn/begin", map[string]any{}, map[string]string{"X-CSRF-Token": mfaCSRF2})
	mfaChID2, mfaChal2 := extractChallenge(t, mfaBegin2)
	cloneFinish := h.doJSON(http.MethodPost, "/mfa/webauthn/finish", map[string]any{
		"challenge_id": mfaChID2,
		"credential":   skAuth.assertJSON(t, mfaChal2, false, 11),
	}, map[string]string{"X-CSRF-Token": mfaCSRF2})
	if cloneFinish.Code != http.StatusBadRequest || !strings.Contains(cloneFinish.Body.String(), "克隆") || h.cookies[SessionCookie] != nil {
		t.Fatalf("expected 400 clone error without session, got %d: %s", cloneFinish.Code, cloneFinish.Body.String())
	}

	// 6. Admin views WebAuthn credentials & clone warning, resets MFA (clearing Security Key while preserving Passkey), then deletes Passkey.
	h.cookies = map[string]*http.Cookie{}
	admLoginPage := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, admLoginPage.Body.String())},
		"email":    {"admin@example.com"},
		"password": {"AdminPass123"},
	}, nil)
	admDetail := h.do(http.MethodGet, "/admin/identities/"+bob.ID, nil, nil)
	detailHTML := admDetail.Body.String()
	if admDetail.Code != 200 || !strings.Contains(detailHTML, "MacBook Pro") || !strings.Contains(detailHTML, "YubiKey 5") || !strings.Contains(detailHTML, "异常") {
		t.Fatalf("admin detail missing WebAuthn credentials or clone flag: %d", admDetail.Code)
	}
	admCSRF := extractCSRF(t, detailHTML)
	resetMFA := h.do(http.MethodPost, "/admin/identities/"+bob.ID+"/mfa/reset", url.Values{"csrf": {admCSRF}}, nil)
	if resetMFA.Code != http.StatusSeeOther {
		t.Fatalf("admin MFA reset = %d", resetMFA.Code)
	}
	admDetailAfterReset := h.do(http.MethodGet, "/admin/identities/"+bob.ID, nil, nil)
	afterResetHTML := admDetailAfterReset.Body.String()
	if strings.Contains(afterResetHTML, "YubiKey 5") || !strings.Contains(afterResetHTML, "MacBook Pro") {
		t.Fatalf("admin MFA reset should delete security key while keeping passkey")
	}

	pks, _ := h.st.ListWebAuthnCredentialsByUserAndKind(ctx, bob.ID, auth.WebAuthnKindPasskey)
	if len(pks) != 1 {
		t.Fatalf("expected 1 remaining passkey, got %d", len(pks))
	}
	delPK := h.do(http.MethodPost, "/admin/identities/"+bob.ID+"/webauthn/"+pks[0].ID+"/delete", url.Values{
		"csrf": {extractCSRF(t, afterResetHTML)},
	}, nil)
	if delPK.Code != http.StatusSeeOther {
		t.Fatalf("admin delete passkey = %d", delPK.Code)
	}
	admDetailFinal := h.do(http.MethodGet, "/admin/identities/"+bob.ID, nil, nil)
	if strings.Contains(admDetailFinal.Body.String(), "MacBook Pro") {
		t.Fatalf("passkey should be deleted by admin")
	}
}

func TestAuthenticatedRedirectsFromLoginAndRegistration(t *testing.T) {
	h := newWebHarness(t, false)
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	if regGet.Code != http.StatusOK {
		t.Fatalf("unauthenticated GET /registration = %d", regGet.Code)
	}
	regPost := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regGet.Body.String())},
		"email":    {"user@example.com"},
		"name":     {"User"},
		"password": {"StrongPass123"},
	}, nil)
	if regPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /registration = %d", regPost.Code)
	}

	loginGet := h.do(http.MethodGet, "/login", nil, nil)
	if loginGet.Code != http.StatusSeeOther || !strings.HasSuffix(loginGet.Header().Get("Location"), "/welcome") {
		t.Fatalf("authenticated GET /login = %d loc=%q, want 303 -> /welcome", loginGet.Code, loginGet.Header().Get("Location"))
	}

	regAfter := h.do(http.MethodGet, "/registration", nil, nil)
	if regAfter.Code != http.StatusSeeOther || !strings.HasSuffix(regAfter.Header().Get("Location"), "/welcome") {
		t.Fatalf("authenticated GET /registration = %d loc=%q, want 303 -> /welcome", regAfter.Code, regAfter.Header().Get("Location"))
	}

	reauthGet := h.do(http.MethodGet, "/login?reauth=1", nil, nil)
	if reauthGet.Code != http.StatusOK {
		t.Fatalf("authenticated GET /login?reauth=1 = %d, want 200", reauthGet.Code)
	}
}

func TestSettingsReauthDialogAndWebAuthn(t *testing.T) {
	h := newWebHarness(t, false)
	ctx := context.Background()

	// Unauthenticated POST /settings/reauth must return 401.
	unauth := h.doJSON(http.MethodPost, "/settings/reauth", map[string]any{"password": "any"}, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /settings/reauth = %d, want 401", unauth.Code)
	}

	// Register a user and load /settings?tab=webauthn.
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	regPost := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regGet.Body.String())},
		"email":    {"dlg@example.com"},
		"name":     {"Dialog User"},
		"password": {"DialogPass123"},
	}, nil)
	if regPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /registration = %d", regPost.Code)
	}

	settingsGet := h.do(http.MethodGet, "/settings?tab=webauthn", nil, nil)
	if settingsGet.Code != http.StatusOK {
		t.Fatalf("GET /settings = %d", settingsGet.Code)
	}
	body := settingsGet.Body.String()
	if !strings.Contains(body, `id="dlg-reauth"`) || !strings.Contains(body, `id="dlg-wa-add"`) {
		t.Fatalf("settings page missing reauth/webauthn dialogs")
	}
	if strings.Contains(body, `id="f_pk_name"`) || strings.Contains(body, `id="f_sk_name"`) {
		t.Fatalf("settings page should not render flat inline key name inputs")
	}
	csrf := extractCSRF(t, body)

	// Expire the privileged window on the active session.
	sess, _, err := h.srv.Auth.AuthenticateSession(ctx, h.cookies[SessionCookie].Value)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
	if err := h.st.UpdateSessionReauth(ctx, sess.ID, time.Now().UTC().Add(-auth.PrivilegedWindow-time.Minute)); err != nil {
		t.Fatalf("UpdateSessionReauth: %v", err)
	}

	// Calling WebAuthn begin while stale must return 403 with reauth_required=true.
	staleBegin := h.doJSON(http.MethodPost, "/settings/webauthn/begin", map[string]any{"kind": "passkey"}, map[string]string{"X-CSRF-Token": csrf})
	if staleBegin.Code != http.StatusForbidden {
		t.Fatalf("stale POST /settings/webauthn/begin = %d, want 403", staleBegin.Code)
	}
	var stalePayload map[string]any
	if err := json.Unmarshal(staleBegin.Body.Bytes(), &stalePayload); err != nil {
		t.Fatalf("decode staleBegin: %v", err)
	}
	if stalePayload["reauth_required"] != true {
		t.Fatalf("expected reauth_required=true, got %v", stalePayload)
	}

	// Missing CSRF on POST /settings/reauth must return 403.
	noCSRF := h.doJSON(http.MethodPost, "/settings/reauth", map[string]any{"password": "DialogPass123"}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("POST /settings/reauth without CSRF = %d, want 403", noCSRF.Code)
	}

	// Empty password must return 400.
	emptyPw := h.doJSON(http.MethodPost, "/settings/reauth", map[string]any{"password": ""}, map[string]string{"X-CSRF-Token": csrf})
	if emptyPw.Code != http.StatusBadRequest {
		t.Fatalf("POST /settings/reauth empty pw = %d, want 400", emptyPw.Code)
	}

	// Wrong password must return 400.
	badPw := h.doJSON(http.MethodPost, "/settings/reauth", map[string]any{"password": "WrongPassword!"}, map[string]string{"X-CSRF-Token": csrf})
	if badPw.Code != http.StatusBadRequest {
		t.Fatalf("POST /settings/reauth wrong pw = %d, want 400", badPw.Code)
	}

	// Correct password refreshes privileged window and unblocks WebAuthn begin.
	okReauth := h.doJSON(http.MethodPost, "/settings/reauth", map[string]any{"password": "DialogPass123"}, map[string]string{"X-CSRF-Token": csrf})
	if okReauth.Code != http.StatusOK {
		t.Fatalf("POST /settings/reauth valid pw = %d: %s", okReauth.Code, okReauth.Body.String())
	}

	freshBegin := h.doJSON(http.MethodPost, "/settings/webauthn/begin", map[string]any{"kind": "passkey"}, map[string]string{"X-CSRF-Token": csrf})
	if freshBegin.Code != http.StatusOK {
		t.Fatalf("POST /settings/webauthn/begin after reauth = %d: %s", freshBegin.Code, freshBegin.Body.String())
	}
}
