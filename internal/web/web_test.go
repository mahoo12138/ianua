package web

import (
	"archive/zip"
	"bufio"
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
	"io/fs"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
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
	cookies      map[string]*http.Cookie
	lastMailCode string
	lastMagicURL string
}

type captureRenderer struct {
	*ui.Renderer
	lastCode     *string
	lastMagicURL *string
}

func (c captureRenderer) RenderEmail(name string, data any) (string, string, error) {
	if m, ok := data.(map[string]any); ok {
		if code, ok := m["Code"].(string); ok {
			*c.lastCode = code
		}
		if mu, ok := m["MagicURL"].(string); ok {
			*c.lastMagicURL = mu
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
	customDir := filepath.Join(t.TempDir(), "custom-templates")
	renderer, err := ui.NewRenderer(ui.Options{
		EmbedTemplates: fsys,
		EmbedStatic:    fsys,
		CustomDir:      customDir,
		BasePath:       cfg.BasePath,
		SiteName:       cfg.SiteName,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := &webHarness{
		st:      st,
		cfg:     cfg,
		cookies: map[string]*http.Cookie{},
	}
	cr := captureRenderer{Renderer: renderer, lastCode: &h.lastMailCode, lastMagicURL: &h.lastMagicURL}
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
				if r.URL.Path == "/api/v1/challenge" {
					b := `{"algorithm":"SHA-256","challenge":"deadbeef","maxnumber":10000,"salt":"s1","signature":"sig1"}`
					return &http.Response{
						StatusCode: 200,
						Body:       io.NopCloser(strings.NewReader(b)),
						Header:     make(http.Header),
					}, nil
				}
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
		WebDistFS:    loadTestWebDistFS(),
		OIDCProvider: prov,
		OIDCStorage:  oidcStore,
	}
	h.srv = srv
	h.handler = srv.Handler()
	return h
}

func (h *webHarness) sessionCookie() *http.Cookie { return h.cookies[h.srv.sessionCookieName()] }
func (h *webHarness) csrfCookie() *http.Cookie    { return h.cookies[h.srv.csrfCookieName()] }
func (h *webHarness) mfaCookie() *http.Cookie     { return h.cookies[h.srv.mfaCookieName()] }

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

func loadTestWebDistFS() fs.FS {
	if _, err := os.Stat("../../web/dist/index.html"); err == nil {
		return os.DirFS("../../web/dist")
	}
	return fstest.MapFS{
		"index.html": {
			Data: []byte(`<!doctype html><html><head><title>ianua</title></head><body><script type="module" src="./assets/app.js"></script></body></html>`),
		},
		"assets/app.js": {
			Data: []byte(`console.log("ianua");`),
		},
	}
}

func mustDecodeJSON(t *testing.T, rr *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rr.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode JSON (%d): %v\nbody=%s", rr.Code, err, rr.Body.String())
	}
}

func decodeAPIError(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	mustDecodeJSON(t, rr, &env)
	return env.Error.Code
}

func (h *webHarness) bootstrapCSRF(t *testing.T) string {
	t.Helper()
	rr := h.do(http.MethodGet, "/api/v1/bootstrap", nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/bootstrap = %d %s", rr.Code, rr.Body.String())
	}
	var res struct {
		CSRFToken string `json:"csrf_token"`
	}
	mustDecodeJSON(t, rr, &res)
	if res.CSRFToken == "" {
		t.Fatal("empty csrf_token from bootstrap")
	}
	return res.CSRFToken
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

	// Unauthenticated SPA routes: /, /welcome, /settings and /admin redirect 303 to /login.
	if idx := h.do(http.MethodGet, "/", nil, nil); idx.Code != http.StatusSeeOther || !strings.HasSuffix(idx.Header().Get("Location"), "/login") {
		t.Fatalf("unauthenticated GET / = %d %q", idx.Code, idx.Header().Get("Location"))
	}
	if wlc := h.do(http.MethodGet, "/welcome", nil, nil); wlc.Code != http.StatusSeeOther || !strings.HasSuffix(wlc.Header().Get("Location"), "/login") {
		t.Fatalf("unauthenticated GET /welcome = %d %q", wlc.Code, wlc.Header().Get("Location"))
	}
	if setRedir := h.do(http.MethodGet, "/settings", nil, nil); setRedir.Code != http.StatusSeeOther || !strings.Contains(setRedir.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("unauthenticated GET /settings = %d %q", setRedir.Code, setRedir.Header().Get("Location"))
	}
	if admRedir := h.do(http.MethodGet, "/admin", nil, nil); admRedir.Code != http.StatusSeeOther || !strings.Contains(admRedir.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("unauthenticated GET /admin = %d %q", admRedir.Code, admRedir.Header().Get("Location"))
	}
	if meUnauth := h.do(http.MethodGet, "/api/v1/me", nil, nil); meUnauth.Code != http.StatusUnauthorized || decodeAPIError(t, meUnauth) != "unauthenticated" {
		t.Fatalf("unauthenticated GET /api/v1/me = %d body=%s", meUnauth.Code, meUnauth.Body.String())
	}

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
	if idxAuth := h.do(http.MethodGet, "/", nil, nil); idxAuth.Code != http.StatusOK || !strings.Contains(idxAuth.Body.String(), `<meta name="ianua-base" content="">`) {
		t.Fatalf("authenticated GET / = %d", idxAuth.Code)
	}

	// 2. Owner bootstrap & Admin JSON API checks
	boot := h.do(http.MethodGet, "/api/v1/bootstrap", nil, nil)
	if boot.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/bootstrap = %d", boot.Code)
	}
	var bootPayload struct {
		CSRFToken     string `json:"csrf_token"`
		Authenticated bool   `json:"authenticated"`
		User          struct {
			Email   string `json:"email"`
			IsOwner bool   `json:"is_owner"`
			IsAdmin bool   `json:"is_admin"`
		} `json:"user"`
	}
	mustDecodeJSON(t, boot, &bootPayload)
	if !bootPayload.Authenticated || bootPayload.User.Email != "owner@example.com" || !bootPayload.User.IsOwner || !bootPayload.User.IsAdmin {
		t.Fatalf("unexpected bootstrap payload: %+v", bootPayload)
	}
	apiCSRF := bootPayload.CSRFToken

	admDash := h.do(http.MethodGet, "/api/v1/admin/dashboard", nil, nil)
	if admDash.Code != http.StatusOK || !strings.Contains(admDash.Body.String(), "owner@example.com") {
		t.Fatalf("GET /api/v1/admin/dashboard failed: %d %s", admDash.Code, admDash.Body.String())
	}

	// API CSRF / Origin guards
	noCSRF := h.doJSON(http.MethodPatch, "/api/v1/admin/settings", map[string]any{"registration_enabled": false}, nil)
	if noCSRF.Code != http.StatusForbidden || decodeAPIError(t, noCSRF) != "csrf_invalid" {
		t.Fatalf("expected 403 csrf_invalid, got %d %s", noCSRF.Code, noCSRF.Body.String())
	}
	badAPIOrigin := h.doJSON(http.MethodPatch, "/api/v1/admin/settings", map[string]any{"registration_enabled": false}, map[string]string{
		"X-CSRF-Token": apiCSRF,
		"Origin":       "https://evil.example.com",
	})
	if badAPIOrigin.Code != http.StatusForbidden || decodeAPIError(t, badAPIOrigin) != "origin_mismatch" {
		t.Fatalf("expected 403 origin_mismatch, got %d %s", badAPIOrigin.Code, badAPIOrigin.Body.String())
	}

	// Disable self-registration
	savePolicy := h.doJSON(http.MethodPatch, "/api/v1/admin/settings", map[string]any{
		"registration_enabled":       false,
		"email_verification_enabled": false,
	}, map[string]string{"X-CSRF-Token": apiCSRF})
	if savePolicy.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/admin/settings = %d %s", savePolicy.Code, savePolicy.Body.String())
	}

	// 3. GET /logout MUST NOT destroy session (CSRF safety)
	sessBefore := h.sessionCookie().Value
	getLogout := h.do(http.MethodGet, "/logout", nil, nil)
	if getLogout.Code != 200 {
		t.Fatalf("GET /logout = %d", getLogout.Code)
	}
	if h.sessionCookie() == nil || h.sessionCookie().Value != sessBefore {
		t.Fatal("GET /logout must not destroy session")
	}
	if bootStill := h.do(http.MethodGet, "/api/v1/bootstrap", nil, nil); bootStill.Code != 200 || !strings.Contains(bootStill.Body.String(), `"authenticated":true`) {
		t.Fatal("session should still be active after GET /logout")
	}

	// 4. POST /logout destroys session
	logoutCSRF := extractCSRF(t, getLogout.Body.String())
	postLogout := h.do(http.MethodPost, "/logout", url.Values{"csrf": {logoutCSRF}}, nil)
	if postLogout.Code != http.StatusSeeOther {
		t.Fatalf("POST /logout = %d", postLogout.Code)
	}
	if h.sessionCookie() != nil {
		t.Fatal("POST /logout must clear session cookie")
	}

	// Registration is now closed!
	rr2 := h.do(http.MethodGet, "/registration", nil, nil)
	if !strings.Contains(rr2.Body.String(), "已关闭自助注册") {
		t.Fatalf("GET /registration should show disabled notice")
	}
	regClosed := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {h.csrfCookie().Value},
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
	tokAfterLogin := h.sessionCookie().Value
	if tokAfterLogin == "" || tokAfterLogin == sessBefore {
		t.Fatal("login must issue a fresh session token")
	}

	pwCSRF := h.bootstrapCSRF(t)
	pwResp := h.doJSON(http.MethodPost, "/api/v1/me/password", map[string]any{
		"current_password": "StrongPass123",
		"new_password":     "UpdatedPass123",
	}, map[string]string{"X-CSRF-Token": pwCSRF})
	if pwResp.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/me/password = %d %s", pwResp.Code, pwResp.Body.String())
	}
	tokAfterPW := h.sessionCookie().Value
	if tokAfterPW == "" || tokAfterPW == tokAfterLogin {
		t.Fatal("password change must rotate session token")
	}
	var pwResBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	mustDecodeJSON(t, pwResp, &pwResBody)
	if pwResBody.CSRFToken == "" || pwResBody.CSRFToken == pwCSRF {
		t.Fatal("password change must rotate session-bound CSRF token")
	}

	// 6. Avatar upload via multipart form to /api/v1/me/avatar
	var mbuf bytes.Buffer
	mw := multipart.NewWriter(&mbuf)
	_ = mw.WriteField("csrf", pwResBody.CSRFToken)
	fw, _ := mw.CreateFormFile("file", "a.png")
	_, _ = fw.Write(append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{1}, 32)...))
	_ = mw.Close()
	avReq := httptest.NewRequest(http.MethodPost, "/api/v1/me/avatar", &mbuf)
	avReq.Header.Set("Content-Type", mw.FormDataContentType())
	avReq.Header.Set("Origin", "https://id.example.com")
	for _, c := range h.cookies {
		if c.MaxAge >= 0 {
			avReq.AddCookie(c)
		}
	}
	avRR := httptest.NewRecorder()
	h.handler.ServeHTTP(avRR, avReq)
	if avRR.Code != http.StatusOK || !strings.Contains(avRR.Body.String(), `"picture"`) {
		t.Fatalf("POST /api/v1/me/avatar = %d %s", avRR.Code, avRR.Body.String())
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
	delete(h.cookies, h.srv.sessionCookieName())

	// 2. Login blocked without valid PoW
	loginGet := h.do(http.MethodGet, "/login", nil, nil)
	lcsrf := extractCSRF(t, loginGet.Body.String())
	badLogin := h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {lcsrf},
		"email":    {"u@example.com"},
		"password": {"StrongPass123"},
	}, nil)
	if badLogin.Code != 200 || !strings.Contains(badLogin.Body.String(), "人机验证未完成") || h.sessionCookie() != nil {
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

	// Create a public PKCE client via Admin API
	cCSRF := h.bootstrapCSRF(t)
	createClient := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name":                "SPA App",
		"redirect_uris":              []string{"https://spa.example.com/callback"},
		"post_logout_redirect_uris":  []string{"https://spa.example.com/bye"},
		"scope":                      "openid profile email",
		"token_endpoint_auth_method": "none",
		"theme":                      "aurora",
	}, map[string]string{"X-CSRF-Token": cCSRF})
	if createClient.Code != http.StatusCreated {
		t.Fatalf("create client = %d %s", createClient.Code, createClient.Body.String())
	}
	var createdClient struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
	}
	mustDecodeJSON(t, createClient, &createdClient)
	clientID := createdClient.Client.ClientID
	_ = ctx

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
	if h.sessionCookie() != nil {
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

	// Create second user via admin API
	admCSRF := h.bootstrapCSRF(t)
	createU2 := h.doJSON(http.MethodPost, "/api/v1/admin/users", map[string]any{
		"email":    "owner2@example.com",
		"name":     "Second",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if createU2.Code != http.StatusCreated {
		t.Fatalf("create user2 = %d %s", createU2.Code, createU2.Body.String())
	}
	var createdU2 struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	mustDecodeJSON(t, createU2, &createdU2)
	u2ID := createdU2.User.ID

	// Create confidential client and reset secret via API
	createC := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name":                "Grafana",
		"redirect_uris":              []string{"https://grafana.example.com/login/generic_oauth"},
		"token_endpoint_auth_method": "client_secret_basic",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if createC.Code != http.StatusCreated {
		t.Fatalf("create confidential client = %d %s", createC.Code, createC.Body.String())
	}
	var createdClient struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
		ClientSecret string `json:"client_secret"`
	}
	mustDecodeJSON(t, createC, &createdClient)
	if createdClient.ClientSecret == "" {
		t.Fatal("expected non-empty client_secret on create")
	}
	cid := createdClient.Client.ClientID
	cBefore, _ := h.st.GetClient(ctx, cid)
	oldHash := cBefore.ClientSecretHash

	resetResp := h.doJSON(http.MethodPost, "/api/v1/admin/clients/"+cid+"/secret/reset", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if resetResp.Code != http.StatusOK {
		t.Fatalf("reset secret = %d %s", resetResp.Code, resetResp.Body.String())
	}
	var resetBody struct {
		ClientSecret string `json:"client_secret"`
	}
	mustDecodeJSON(t, resetResp, &resetBody)
	if resetBody.ClientSecret == "" || resetBody.ClientSecret == createdClient.ClientSecret {
		t.Fatal("expected rotated client_secret")
	}
	csAfter, _ := h.st.GetClient(ctx, cid)
	if csAfter.ClientSecretHash == "" || csAfter.ClientSecretHash == oldHash {
		t.Fatal("client secret hash must rotate on reset")
	}

	// Transfer ownership to owner2 -> owner1 immediately loses /api/v1/admin/* (403 forbidden)
	txResp := h.doJSON(http.MethodPost, "/api/v1/admin/owner", map[string]any{
		"user_id": u2ID,
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if txResp.Code != http.StatusOK {
		t.Fatalf("owner transfer = %d %s", txResp.Code, txResp.Body.String())
	}
	admForbidden := h.do(http.MethodGet, "/api/v1/admin/dashboard", nil, nil)
	if admForbidden.Code != http.StatusForbidden || decodeAPIError(t, admForbidden) != "forbidden" {
		t.Fatalf("former owner should get 403 forbidden after transfer, got %d %s", admForbidden.Code, admForbidden.Body.String())
	}

	// Subpath routing check: UI_BASE_PATH=/ui keeps OIDC at root and portal/SPA at /ui/*
	h.cfg.BasePath = "/ui"
	h.UIOptionsCheck(t)
}

func (h *webHarness) UIOptionsCheck(t *testing.T) {
	t.Helper()
	distFS := loadTestWebDistFS()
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
		WebDistFS:    distFS,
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

	unauthSubRoot := httptest.NewRecorder()
	handler.ServeHTTP(unauthSubRoot, httptest.NewRequest(http.MethodGet, "/ui/", nil))
	if unauthSubRoot.Code != http.StatusSeeOther || !strings.HasSuffix(unauthSubRoot.Header().Get("Location"), "/ui/login") {
		t.Fatalf("subpath unauthenticated /ui/ = %d %q", unauthSubRoot.Code, unauthSubRoot.Header().Get("Location"))
	}

	spaReq := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	if sc := h.sessionCookie(); sc != nil {
		spaReq.AddCookie(sc)
	}
	spaRoot := httptest.NewRecorder()
	handler.ServeHTTP(spaRoot, spaReq)
	if spaRoot.Code != http.StatusOK || !strings.Contains(spaRoot.Body.String(), `<meta name="ianua-base" content="/ui">`) || !strings.Contains(spaRoot.Body.String(), "/ui/app-assets/") {
		t.Fatalf("subpath /ui/ SPA failed: %d\n%s", spaRoot.Code, spaRoot.Body.String())
	}

	subAdminRedir := httptest.NewRecorder()
	handler.ServeHTTP(subAdminRedir, httptest.NewRequest(http.MethodGet, "/ui/admin", nil))
	if subAdminRedir.Code != http.StatusSeeOther || !strings.Contains(subAdminRedir.Header().Get("Location"), "/ui/login?return_to=") {
		t.Fatalf("subpath unauthenticated /ui/admin = %d %q", subAdminRedir.Code, subAdminRedir.Header().Get("Location"))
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

	// Create OIDC client with PKCE via Admin API.
	clPost := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name":                "MFA App",
		"redirect_uris":              []string{"https://app.example.com/cb"},
		"token_endpoint_auth_method": "none",
		"scope":                      "openid profile email",
	}, map[string]string{"X-CSRF-Token": h.bootstrapCSRF(t)})
	if clPost.Code != http.StatusCreated {
		t.Fatalf("create client = %d %s", clPost.Code, clPost.Body.String())
	}
	var clCreated struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
	}
	mustDecodeJSON(t, clPost, &clCreated)
	clientID := clCreated.Client.ClientID

	// Log out admin.
	lg := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lg.Body.String())}}, nil)

	// 2. Register regular user and enroll TOTP via /api/v1/me/totp/*.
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

	aliceCSRF := h.bootstrapCSRF(t)
	beginResp := h.doJSON(http.MethodPost, "/api/v1/me/totp/begin", map[string]any{}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if beginResp.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/me/totp/begin = %d: %s", beginResp.Code, beginResp.Body.String())
	}
	var totpBegin struct {
		Secret    string `json:"secret"`
		QRDataURI string `json:"qr_data_uri"`
	}
	mustDecodeJSON(t, beginResp, &totpBegin)
	if !strings.HasPrefix(totpBegin.QRDataURI, "data:image/png;base64,") || totpBegin.Secret == "" {
		t.Fatalf("unexpected TOTP begin payload: %+v", totpBegin)
	}
	secret := totpBegin.Secret

	confirmCode, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	confirmResp := h.doJSON(http.MethodPost, "/api/v1/me/totp/confirm", map[string]any{
		"code": confirmCode,
	}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if confirmResp.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/me/totp/confirm = %d: %s", confirmResp.Code, confirmResp.Body.String())
	}
	var confirmBody struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	mustDecodeJSON(t, confirmResp, &confirmBody)
	if len(confirmBody.RecoveryCodes) != auth.RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes returned directly on confirm, got %d", auth.RecoveryCodeCount, len(confirmBody.RecoveryCodes))
	}
	recoveryCodes := confirmBody.RecoveryCodes

	// Privileged window enforcement on sensitive TOTP action.
	aliceSess, _, err := h.srv.Auth.AuthenticateSession(ctx, h.sessionCookie().Value)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.UpdateSessionReauth(ctx, aliceSess.ID, now.Add(-auth.PrivilegedWindow-time.Second)); err != nil {
		t.Fatal(err)
	}
	staleRegen := h.doJSON(http.MethodPost, "/api/v1/me/totp/recovery-codes", map[string]any{}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if staleRegen.Code != http.StatusForbidden || decodeAPIError(t, staleRegen) != "reauth_required" {
		t.Fatalf("expected 403 reauth_required when privileged window expired, got %d %s", staleRegen.Code, staleRegen.Body.String())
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
	if h.mfaCookie() == nil || h.sessionCookie() != nil {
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
	if mfaReplay.Code != 200 || h.sessionCookie() != nil {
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
	if h.sessionCookie() == nil || h.mfaCookie() != nil {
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
	if mfaReplay2.Code != 200 || h.sessionCookie() != nil {
		t.Fatalf("same-window TOTP replay across logins must fail")
	}

	// Use recovery code 0 -> succeeds with aal2 & amr=["pwd","recovery"].
	dirtyRC := strings.ToLower(strings.ReplaceAll(recoveryCodes[0], "-", " "))
	rcOK := h.do(http.MethodPost, "/mfa", url.Values{
		"csrf":          {extractCSRF(t, mfaReplay2.Body.String())},
		"mode":          {"recovery"},
		"recovery_code": {dirtyRC},
	}, nil)
	if rcOK.Code != http.StatusSeeOther || h.sessionCookie() == nil {
		t.Fatalf("recovery code login failed: %d", rcOK.Code)
	}
	aliceActiveCookie := h.sessionCookie()
	sessRC, _, err := h.srv.Auth.AuthenticateSession(ctx, aliceActiveCookie.Value)
	if err != nil || sessRC.AAL != "aal2" || len(sessRC.AMR) != 2 || sessRC.AMR[1] != "recovery" {
		t.Fatalf("unexpected recovery session: %+v, %v", sessRC, err)
	}

	// Clear only client cookie jar so Alice's session stays active in DB while checking reuse + admin reset.
	delete(h.cookies, h.srv.sessionCookieName())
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
	if rcReplay.Code != 200 || h.sessionCookie() != nil {
		t.Fatalf("replaying used recovery code must fail")
	}

	// 5. Admin inspects Alice and resets MFA -> revokes active session and allows direct login.
	delete(h.cookies, h.srv.mfaCookieName())
	admLoginPage := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, admLoginPage.Body.String())},
		"email":    {"admin@example.com"},
		"password": {"AdminPass123"},
	}, nil)
	admDetail := h.do(http.MethodGet, "/api/v1/admin/users/"+alice.ID, nil, nil)
	if admDetail.Code != http.StatusOK || !strings.Contains(admDetail.Body.String(), `"totp"`) {
		t.Fatalf("admin detail missing MFA indicator: %d %s", admDetail.Code, admDetail.Body.String())
	}
	admCSRF := h.bootstrapCSRF(t)
	resetResp := h.doJSON(http.MethodPost, "/api/v1/admin/users/"+alice.ID+"/mfa/reset", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if resetResp.Code != http.StatusOK {
		t.Fatalf("POST admin MFA reset = %d %s", resetResp.Code, resetResp.Body.String())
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
	if directLogin.Code != http.StatusSeeOther || !strings.HasSuffix(directLogin.Header().Get("Location"), "/welcome") || h.sessionCookie() == nil {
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

	clPost := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name":                "WebAuthn App",
		"redirect_uris":              []string{"https://app.example.com/cb"},
		"token_endpoint_auth_method": "none",
		"scope":                      "openid profile email",
	}, map[string]string{"X-CSRF-Token": h.bootstrapCSRF(t)})
	if clPost.Code != http.StatusCreated {
		t.Fatalf("create client = %d %s", clPost.Code, clPost.Body.String())
	}
	var clCreated struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
	}
	mustDecodeJSON(t, clPost, &clCreated)
	clientID := clCreated.Client.ClientID

	lgAdm := h.do(http.MethodGet, "/logout", nil, nil)
	_ = h.do(http.MethodPost, "/logout", url.Values{"csrf": {extractCSRF(t, lgAdm.Body.String())}}, nil)

	// 2. Register Bob and enroll Passkey + Hardware Security Key via /api/v1/me/webauthn/*.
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

	csrf := h.bootstrapCSRF(t)

	// Missing X-CSRF-Token on JSON endpoint must fail 403 csrf_invalid.
	noCSRF := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/begin", map[string]any{"kind": "passkey"}, nil)
	if noCSRF.Code != http.StatusForbidden || decodeAPIError(t, noCSRF) != "csrf_invalid" {
		t.Fatalf("expected 403 csrf_invalid without X-CSRF-Token, got %d %s", noCSRF.Code, noCSRF.Body.String())
	}

	// Enroll Passkey.
	pkAuth := newWebSoftAuth(t, "id.example.com", "https://id.example.com", true, true)
	pkAuth.signCount = 1
	pkAuth.userHandle = []byte(bob.ID)
	pkBegin := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/begin", map[string]any{"kind": "passkey"}, map[string]string{"X-CSRF-Token": csrf})
	if pkBegin.Code != 200 {
		t.Fatalf("begin passkey register = %d: %s", pkBegin.Code, pkBegin.Body.String())
	}
	pkChID, pkChal := extractChallenge(t, pkBegin)
	pkFinish := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/finish", map[string]any{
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
	skBegin := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/begin", map[string]any{"kind": "webauthn"}, map[string]string{"X-CSRF-Token": csrf})
	if skBegin.Code != 200 {
		t.Fatalf("begin security key register = %d: %s", skBegin.Code, skBegin.Body.String())
	}
	skChID, skChal := extractChallenge(t, skBegin)
	skFinish := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/finish", map[string]any{
		"challenge_id": skChID,
		"kind":         "webauthn",
		"name":         "YubiKey 5",
		"credential":   skAuth.createJSON(t, skChal, false),
	}, map[string]string{"X-CSRF-Token": csrf})
	if skFinish.Code != 200 {
		t.Fatalf("finish security key register = %d: %s", skFinish.Code, skFinish.Body.String())
	}

	meAfter := h.do(http.MethodGet, "/api/v1/me", nil, nil)
	if meAfter.Code != http.StatusOK || !strings.Contains(meAfter.Body.String(), "MacBook Pro") || !strings.Contains(meAfter.Body.String(), "YubiKey 5") {
		t.Fatalf("GET /api/v1/me missing registered credentials: %d %s", meAfter.Code, meAfter.Body.String())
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
	if waFinish.Code != 200 || h.sessionCookie() == nil {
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
	if pwRes.Code != http.StatusSeeOther || !strings.HasSuffix(pwRes.Header().Get("Location"), "/mfa") || h.mfaCookie() == nil || h.sessionCookie() != nil {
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
	if mfaFinish.Code != 200 || h.sessionCookie() == nil || h.mfaCookie() != nil {
		t.Fatalf("POST /mfa/webauthn/finish failed = %d: %s", mfaFinish.Code, mfaFinish.Body.String())
	}
	mfaSess, _, err := h.srv.Auth.AuthenticateSession(ctx, h.sessionCookie().Value)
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
	if cloneFinish.Code != http.StatusBadRequest || !strings.Contains(cloneFinish.Body.String(), "克隆") || h.sessionCookie() != nil {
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
	admDetail := h.do(http.MethodGet, "/api/v1/admin/users/"+bob.ID, nil, nil)
	detailJSON := admDetail.Body.String()
	if admDetail.Code != 200 || !strings.Contains(detailJSON, "MacBook Pro") || !strings.Contains(detailJSON, "YubiKey 5") || !strings.Contains(detailJSON, `"clone_warning":true`) {
		t.Fatalf("admin detail missing WebAuthn credentials or clone flag: %d %s", admDetail.Code, detailJSON)
	}
	admCSRF := h.bootstrapCSRF(t)
	resetMFA := h.doJSON(http.MethodPost, "/api/v1/admin/users/"+bob.ID+"/mfa/reset", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if resetMFA.Code != http.StatusOK {
		t.Fatalf("admin MFA reset = %d %s", resetMFA.Code, resetMFA.Body.String())
	}
	admDetailAfterReset := h.do(http.MethodGet, "/api/v1/admin/users/"+bob.ID, nil, nil)
	afterResetJSON := admDetailAfterReset.Body.String()
	if strings.Contains(afterResetJSON, "YubiKey 5") || !strings.Contains(afterResetJSON, "MacBook Pro") {
		t.Fatalf("admin MFA reset should delete security key while keeping passkey: %s", afterResetJSON)
	}

	pks, _ := h.st.ListWebAuthnCredentialsByUserAndKind(ctx, bob.ID, auth.WebAuthnKindPasskey)
	if len(pks) != 1 {
		t.Fatalf("expected 1 remaining passkey, got %d", len(pks))
	}
	delPK := h.doJSON(http.MethodDelete, "/api/v1/admin/users/"+bob.ID+"/webauthn/"+pks[0].ID, map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if delPK.Code != http.StatusOK {
		t.Fatalf("admin delete passkey = %d %s", delPK.Code, delPK.Body.String())
	}
	admDetailFinal := h.do(http.MethodGet, "/api/v1/admin/users/"+bob.ID, nil, nil)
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

	// Unauthenticated POST /api/v1/me/reauth must return 401 unauthenticated.
	unauth := h.doJSON(http.MethodPost, "/api/v1/me/reauth", map[string]any{"password": "any"}, nil)
	if unauth.Code != http.StatusUnauthorized || decodeAPIError(t, unauth) != "unauthenticated" {
		t.Fatalf("unauthenticated POST /api/v1/me/reauth = %d %s, want 401", unauth.Code, unauth.Body.String())
	}

	// Register a user and verify /settings SPA shell loads cleanly.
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

	settingsGet := h.do(http.MethodGet, "/settings", nil, nil)
	if settingsGet.Code != http.StatusOK || !strings.Contains(settingsGet.Body.String(), `<meta name="ianua-base" content="">`) {
		t.Fatalf("GET /settings = %d", settingsGet.Code)
	}
	csrf := h.bootstrapCSRF(t)

	// Expire the privileged window on the active session.
	sess, _, err := h.srv.Auth.AuthenticateSession(ctx, h.sessionCookie().Value)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
	if err := h.st.UpdateSessionReauth(ctx, sess.ID, time.Now().UTC().Add(-auth.PrivilegedWindow-time.Minute)); err != nil {
		t.Fatalf("UpdateSessionReauth: %v", err)
	}

	// Calling WebAuthn begin while stale must return 403 with error.code == "reauth_required".
	staleBegin := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/begin", map[string]any{"kind": "passkey"}, map[string]string{"X-CSRF-Token": csrf})
	if staleBegin.Code != http.StatusForbidden || decodeAPIError(t, staleBegin) != "reauth_required" {
		t.Fatalf("stale POST /api/v1/me/webauthn/begin = %d %s, want 403 reauth_required", staleBegin.Code, staleBegin.Body.String())
	}

	// Missing CSRF on POST /api/v1/me/reauth must return 403 csrf_invalid.
	noCSRF := h.doJSON(http.MethodPost, "/api/v1/me/reauth", map[string]any{"password": "DialogPass123"}, nil)
	if noCSRF.Code != http.StatusForbidden || decodeAPIError(t, noCSRF) != "csrf_invalid" {
		t.Fatalf("POST /api/v1/me/reauth without CSRF = %d %s, want 403", noCSRF.Code, noCSRF.Body.String())
	}

	// Empty password must return 400 invalid_request.
	emptyPw := h.doJSON(http.MethodPost, "/api/v1/me/reauth", map[string]any{"password": ""}, map[string]string{"X-CSRF-Token": csrf})
	if emptyPw.Code != http.StatusBadRequest || decodeAPIError(t, emptyPw) != "invalid_request" {
		t.Fatalf("POST /api/v1/me/reauth empty pw = %d %s, want 400", emptyPw.Code, emptyPw.Body.String())
	}

	// Wrong password must return 400 invalid_credentials.
	badPw := h.doJSON(http.MethodPost, "/api/v1/me/reauth", map[string]any{"password": "WrongPassword!"}, map[string]string{"X-CSRF-Token": csrf})
	if badPw.Code != http.StatusBadRequest || decodeAPIError(t, badPw) != "invalid_credentials" {
		t.Fatalf("POST /api/v1/me/reauth wrong pw = %d %s, want 400", badPw.Code, badPw.Body.String())
	}

	// Correct password refreshes privileged window and unblocks WebAuthn begin.
	okReauth := h.doJSON(http.MethodPost, "/api/v1/me/reauth", map[string]any{"password": "DialogPass123"}, map[string]string{"X-CSRF-Token": csrf})
	if okReauth.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/me/reauth valid pw = %d: %s", okReauth.Code, okReauth.Body.String())
	}
	var reauthBody struct {
		Privileged      bool   `json:"privileged"`
		PrivilegedUntil string `json:"privileged_until"`
	}
	mustDecodeJSON(t, okReauth, &reauthBody)
	if !reauthBody.Privileged || reauthBody.PrivilegedUntil == "" {
		t.Fatalf("unexpected reauth payload: %+v", reauthBody)
	}

	freshBegin := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/begin", map[string]any{"kind": "passkey"}, map[string]string{"X-CSRF-Token": csrf})
	if freshBegin.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/me/webauthn/begin after reauth = %d: %s", freshBegin.Code, freshBegin.Body.String())
	}
}

func (h *webHarness) attachMockSMTP() {
	cr := captureRenderer{Renderer: h.srv.UI, lastCode: &h.lastMailCode}
	mailer := mail.New("smtp://user:pass@smtp.local:1025/?disable_starttls=true", "noreply@example.com", h.cfg.SiteName, h.st, cr)
	mailer.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			w := bufio.NewWriter(serverConn)
			r := bufio.NewReader(serverConn)
			writeLine := func(s string) {
				_, _ = w.WriteString(s + "\r\n")
				_ = w.Flush()
			}
			writeLine("220 smtp.local ESMTP")
			inData := false
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if inData {
					if line == ".\r\n" {
						inData = false
						writeLine("250 2.0.0 Ok")
					}
					continue
				}
				upper := strings.ToUpper(strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
					writeLine("250-smtp.local")
					writeLine("250 AUTH PLAIN")
				case strings.HasPrefix(upper, "AUTH PLAIN"):
					writeLine("235 2.7.0 Authentication successful")
				case strings.HasPrefix(upper, "MAIL FROM:"), strings.HasPrefix(upper, "RCPT TO:"):
					writeLine("250 Ok")
				case upper == "DATA":
					inData = true
					writeLine("354 End data with <CR><LF>.<CR><LF>")
				case upper == "QUIT":
					writeLine("221 Bye")
					return
				default:
					writeLine("250 Ok")
				}
			}
		}()
		return clientConn, nil
	}
	h.srv.Auth.Mailer = mailer
}

func TestProfileEmailChangeResetsVerificationStatus(t *testing.T) {
	h := newWebHarness(t, false)
	h.attachMockSMTP()
	ctx := context.Background()

	// Register bootstrap owner (initially verified).
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	regPost := h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regGet.Body.String())},
		"email":    {"owner@example.com"},
		"name":     {"Owner"},
		"password": {"StrongPass123"},
	}, nil)
	if regPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /registration = %d", regPost.Code)
	}

	// Create a second user to test email_exists 409 conflict.
	csrf := h.bootstrapCSRF(t)
	_ = h.doJSON(http.MethodPost, "/api/v1/admin/users", map[string]any{
		"email":    "taken@example.com",
		"name":     "Taken",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": csrf})

	// 1. With email verification disabled, PATCH /api/v1/me/profile updates email directly.
	_ = h.srv.Auth.SetSitePolicy(ctx, true, false)
	directResp := h.doJSON(http.MethodPatch, "/api/v1/me/profile", map[string]any{
		"email": "owner-direct@example.com",
		"name":  "Owner",
	}, map[string]string{"X-CSRF-Token": csrf})
	if directResp.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/me/profile (verify off) = %d %s", directResp.Code, directResp.Body.String())
	}
	// Restore owner@example.com and enable email verification policy.
	_ = h.srv.Auth.SetSitePolicy(ctx, true, true)
	if err := h.st.UpdateUserEmailVerified(ctx, h.bootstrapOwnerID(t), "owner@example.com"); err != nil {
		t.Fatal(err)
	}

	// 2. Conflicting email returns 409 email_exists.
	conflictResp := h.doJSON(http.MethodPatch, "/api/v1/me/profile", map[string]any{
		"email": "taken@example.com",
		"name":  "Owner",
	}, map[string]string{"X-CSRF-Token": csrf})
	if conflictResp.Code != http.StatusConflict || decodeAPIError(t, conflictResp) != "email_exists" {
		t.Fatalf("expected 409 email_exists, got %d %s", conflictResp.Code, conflictResp.Body.String())
	}

	// 3. Same-email name update preserves verified status and does not request verification.
	sameEmailResp := h.doJSON(http.MethodPatch, "/api/v1/me/profile", map[string]any{
		"email": "owner@example.com",
		"name":  "Owner V2",
	}, map[string]string{"X-CSRF-Token": csrf})
	if sameEmailResp.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/me/profile (same email) = %d %s", sameEmailResp.Code, sameEmailResp.Body.String())
	}
	var sameBody struct {
		EmailChanged      bool `json:"email_changed"`
		NeedsVerification bool `json:"needs_verification"`
	}
	mustDecodeJSON(t, sameEmailResp, &sameBody)
	if sameBody.EmailChanged || sameBody.NeedsVerification {
		t.Fatalf("unexpected flags on name-only update: %+v", sameBody)
	}
	uSame, err := h.st.GetUserByEmail(ctx, "owner@example.com")
	if err != nil || uSame.EmailVerifiedAt == nil {
		t.Fatalf("expected verified status preserved on name-only update: %+v, err=%v", uSame, err)
	}

	// 4. Direct PATCH to new email when verification is ON returns 400 email_change_verification_required
	// and must keep the old email intact until verified via /me/email-change/*.
	blockedPatch := h.doJSON(http.MethodPatch, "/api/v1/me/profile", map[string]any{
		"email": "owner-new@example.com",
		"name":  "Owner V2",
	}, map[string]string{"X-CSRF-Token": csrf})
	if blockedPatch.Code != http.StatusBadRequest || decodeAPIError(t, blockedPatch) != "email_change_verification_required" {
		t.Fatalf("expected 400 email_change_verification_required, got %d %s", blockedPatch.Code, blockedPatch.Body.String())
	}

	reqChg := h.doJSON(http.MethodPost, "/api/v1/me/email-change/request", map[string]any{
		"email": "owner-new@example.com",
	}, map[string]string{"X-CSRF-Token": csrf})
	if reqChg.Code != http.StatusOK || h.lastMailCode == "" {
		t.Fatalf("POST /api/v1/me/email-change/request = %d %s", reqChg.Code, reqChg.Body.String())
	}
	if _, err := h.st.GetUserByEmail(ctx, "owner@example.com"); err != nil {
		t.Fatal("old email must remain active prior to confirmation")
	}

	badConf := h.doJSON(http.MethodPost, "/api/v1/me/email-change/confirm", map[string]any{
		"email": "owner-new@example.com",
		"code":  "000000",
	}, map[string]string{"X-CSRF-Token": csrf})
	if badConf.Code != http.StatusBadRequest || decodeAPIError(t, badConf) != "invalid_code" {
		t.Fatalf("expected invalid_code, got %d %s", badConf.Code, badConf.Body.String())
	}

	okConf := h.doJSON(http.MethodPost, "/api/v1/me/email-change/confirm", map[string]any{
		"email": "owner-new@example.com",
		"code":  h.lastMailCode,
	}, map[string]string{"X-CSRF-Token": csrf})
	if okConf.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/me/email-change/confirm = %d %s", okConf.Code, okConf.Body.String())
	}
	uNew, err := h.st.GetUserByEmail(ctx, "owner-new@example.com")
	if err != nil || uNew.EmailVerifiedAt == nil {
		t.Fatalf("expected EmailVerifiedAt set on new email after confirmation: %+v, err=%v", uNew, err)
	}
}

func TestAPIErrorCodesPaginationAndSPA(t *testing.T) {
	h := newWebHarness(t, false)
	ctx := context.Background()

	// Configure ADMIN_EMAILS so we can also test self_delete_forbidden on a non-owner admin.
	h.cfg.AdminEmails = map[string]bool{"admin2@example.com": true}

	// Register bootstrap owner.
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regGet.Body.String())},
		"email":    {"owner@example.com"},
		"name":     {"Owner"},
		"password": {"StrongPass123"},
	}, nil)
	owner, err := h.st.GetUserByEmail(ctx, "owner@example.com")
	if err != nil {
		t.Fatal(err)
	}
	csrf := h.bootstrapCSRF(t)

	// 1. owner_protected when attempting to disable or delete site owner.
	disOwner := h.doJSON(http.MethodPatch, "/api/v1/admin/users/"+owner.ID+"/state", map[string]any{"state": "inactive"}, map[string]string{"X-CSRF-Token": csrf})
	if disOwner.Code != http.StatusBadRequest || decodeAPIError(t, disOwner) != "owner_protected" {
		t.Fatalf("disable owner = %d %s, want owner_protected", disOwner.Code, disOwner.Body.String())
	}
	delOwner := h.doJSON(http.MethodDelete, "/api/v1/admin/users/"+owner.ID, map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if delOwner.Code != http.StatusBadRequest || decodeAPIError(t, delOwner) != "owner_protected" {
		t.Fatalf("delete owner = %d %s, want owner_protected", delOwner.Code, delOwner.Body.String())
	}

	// 2. not_found on unknown API route and missing user.
	nfRoute := h.do(http.MethodGet, "/api/v1/does-not-exist", nil, nil)
	if nfRoute.Code != http.StatusNotFound || decodeAPIError(t, nfRoute) != "not_found" {
		t.Fatalf("unknown api route = %d %s", nfRoute.Code, nfRoute.Body.String())
	}

	// 3. Seed multiple users, clients, and mail logs for pagination & search tests.
	for _, email := range []string{"admin2@example.com", "alpha@example.com", "beta@example.com", "gamma@example.com"} {
		resp := h.doJSON(http.MethodPost, "/api/v1/admin/users", map[string]any{
			"email":    email,
			"name":     email,
			"password": "StrongPass123",
		}, map[string]string{"X-CSRF-Token": csrf})
		if resp.Code != http.StatusCreated {
			t.Fatalf("create user %s = %d %s", email, resp.Code, resp.Body.String())
		}
	}

	// Users pagination (5 total, page_size=2)
	uPage1 := h.do(http.MethodGet, "/api/v1/admin/users?page=1&page_size=2", nil, nil)
	var uPaged struct {
		Items    []json.RawMessage `json:"items"`
		Total    int               `json:"total"`
		Page     int               `json:"page"`
		PageSize int               `json:"page_size"`
	}
	mustDecodeJSON(t, uPage1, &uPaged)
	if uPaged.Total != 5 || len(uPaged.Items) != 2 || uPaged.Page != 1 || uPaged.PageSize != 2 {
		t.Fatalf("unexpected users pagination: %+v", uPaged)
	}
	uSearch := h.do(http.MethodGet, "/api/v1/admin/users?q=beta", nil, nil)
	mustDecodeJSON(t, uSearch, &uPaged)
	if uPaged.Total != 1 || len(uPaged.Items) != 1 {
		t.Fatalf("unexpected users search total=%d len=%d", uPaged.Total, len(uPaged.Items))
	}

	// Create 3 clients (one public PKCE) & verify client_public_no_secret + pagination.
	cPub := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name":                "PublicCli",
		"redirect_uris":              []string{"https://pub.example.com/cb"},
		"token_endpoint_auth_method": "none",
	}, map[string]string{"X-CSRF-Token": csrf})
	var pubRes struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
	}
	mustDecodeJSON(t, cPub, &pubRes)
	resetPub := h.doJSON(http.MethodPost, "/api/v1/admin/clients/"+pubRes.Client.ClientID+"/secret/reset", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if resetPub.Code != http.StatusBadRequest || decodeAPIError(t, resetPub) != "client_public_no_secret" {
		t.Fatalf("reset public client = %d %s", resetPub.Code, resetPub.Body.String())
	}
	for _, cname := range []string{"AppTwo", "AppThree"} {
		_ = h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
			"client_name":   cname,
			"redirect_uris": []string{"https://example.com/" + cname},
		}, map[string]string{"X-CSRF-Token": csrf})
	}
	cPagedResp := h.do(http.MethodGet, "/api/v1/admin/clients?page=2&page_size=2", nil, nil)
	mustDecodeJSON(t, cPagedResp, &uPaged)
	if uPaged.Total != 3 || len(uPaged.Items) != 1 || uPaged.Page != 2 {
		t.Fatalf("unexpected clients pagination: %+v", uPaged)
	}

	// Mail logs pagination & status filter
	if err := h.st.InsertMailLog(ctx, &store.MailLog{ID: "ml-1", Recipient: "alpha@example.com", TemplateType: "recovery", Subject: "Code 1", Status: "sent"}); err != nil {
		t.Fatal(err)
	}
	if err := h.st.InsertMailLog(ctx, &store.MailLog{ID: "ml-2", Recipient: "beta@example.com", TemplateType: "verification", Subject: "Code 2", Status: "failed", ErrorMsg: "smtp down"}); err != nil {
		t.Fatal(err)
	}
	mFailed := h.do(http.MethodGet, "/api/v1/admin/mail?status=failed&q=beta", nil, nil)
	mustDecodeJSON(t, mFailed, &uPaged)
	if uPaged.Total != 1 || len(uPaged.Items) != 1 {
		t.Fatalf("unexpected filtered mail logs: total=%d len=%d", uPaged.Total, len(uPaged.Items))
	}

	// 4. self_delete_forbidden when whitelist admin attempts to delete their own account.
	h.cookies = map[string]*http.Cookie{}
	lp := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lp.Body.String())},
		"email":    {"admin2@example.com"},
		"password": {"StrongPass123"},
	}, nil)
	adm2, _ := h.st.GetUserByEmail(ctx, "admin2@example.com")
	adm2CSRF := h.bootstrapCSRF(t)
	selfDel := h.doJSON(http.MethodDelete, "/api/v1/admin/users/"+adm2.ID, map[string]any{}, map[string]string{"X-CSRF-Token": adm2CSRF})
	if selfDel.Code != http.StatusBadRequest || decodeAPIError(t, selfDel) != "self_delete_forbidden" {
		t.Fatalf("self delete = %d %s, want self_delete_forbidden", selfDel.Code, selfDel.Body.String())
	}

	// 5. SPA /app-assets/ serving & traversal protection
	idxResp := h.do(http.MethodGet, "/", nil, nil)
	assetRe := regexp.MustCompile(`/app-assets/([^"'>\s]+)`)
	m := assetRe.FindStringSubmatch(idxResp.Body.String())
	if len(m) != 2 {
		t.Fatalf("expected rewritten /app-assets/ URL in SPA HTML:\n%s", idxResp.Body.String())
	}
	assetOK := h.do(http.MethodGet, "/app-assets/"+m[1], nil, nil)
	if assetOK.Code != http.StatusOK || assetOK.Body.Len() == 0 {
		t.Fatalf("GET /app-assets/%s = %d", m[1], assetOK.Code)
	}
	assetMissing := h.do(http.MethodGet, "/app-assets/does-not-exist.js", nil, nil)
	if assetMissing.Code != http.StatusNotFound {
		t.Fatalf("missing /app-assets/does-not-exist.js = %d, want 404", assetMissing.Code)
	}
	// ServeMux canonicalizes `..` with 307 -> /index.html (which 404s); calling handleSPAAsset directly must also 404.
	assetTraversal := h.do(http.MethodGet, "/app-assets/../index.html", nil, nil)
	if assetTraversal.Code != http.StatusTemporaryRedirect && assetTraversal.Code != http.StatusNotFound {
		t.Fatalf("mux path traversal /app-assets/../index.html = %d", assetTraversal.Code)
	}
	directTrav := httptest.NewRecorder()
	h.srv.handleSPAAsset(directTrav, httptest.NewRequest(http.MethodGet, "/app-assets/..%2findex.html", nil))
	if directTrav.Code != http.StatusNotFound {
		t.Fatalf("direct handleSPAAsset traversal = %d, want 404", directTrav.Code)
	}
}

func TestAPIAuthFlowsEndToEnd(t *testing.T) {
	h := newWebHarness(t, true)
	ctx := context.Background()
	now := time.Now().UTC()
	h.srv.Auth.NowFn = func() time.Time { return now }

	// Attach an in-memory SMTP DialFunc so verification & recovery mail sends succeed cleanly.
	h.attachMockSMTP()

	// 1. Register first owner via /api/v1/auth/registration with GateCHA checks
	csrf := h.bootstrapCSRF(t)
	noCap := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "owner@example.com",
		"name":     "Owner",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": csrf})
	if noCap.Code != http.StatusBadRequest || decodeAPIError(t, noCap) != "captcha_unfinished" {
		t.Fatalf("expected captcha_unfinished, got %d %s", noCap.Code, noCap.Body.String())
	}

	badCap := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "owner@example.com",
		"name":     "Owner",
		"password": "StrongPass123",
		"altcha":   "wrong-pow",
	}, map[string]string{"X-CSRF-Token": csrf})
	if badCap.Code != http.StatusBadRequest || decodeAPIError(t, badCap) != "captcha_failed" {
		t.Fatalf("expected captcha_failed, got %d %s", badCap.Code, badCap.Body.String())
	}

	okReg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "owner@example.com",
		"name":     "Owner",
		"password": "StrongPass123",
		"altcha":   "valid-pow",
	}, map[string]string{"X-CSRF-Token": csrf})
	if okReg.Code != http.StatusCreated || h.sessionCookie() == nil {
		t.Fatalf("POST /api/v1/auth/registration = %d %s", okReg.Code, okReg.Body.String())
	}
	csrf = h.csrfCookie().Value

	// Create PKCE client
	clResp := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name":                "SDK App",
		"redirect_uris":              []string{"https://sdk.example.com/cb"},
		"token_endpoint_auth_method": "none",
		"scope":                      "openid profile email",
	}, map[string]string{"X-CSRF-Token": csrf})
	if clResp.Code != http.StatusCreated {
		t.Fatalf("create client = %d", clResp.Code)
	}
	var clCreated struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
	}
	mustDecodeJSON(t, clResp, &clCreated)
	clientID := clCreated.Client.ClientID

	// Enable email verification policy and create user Alice via /api/v1/auth/registration
	_ = h.srv.Auth.SetSitePolicy(ctx, true, true)
	out1 := h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if out1.Code != http.StatusOK || h.sessionCookie() != nil {
		t.Fatalf("POST /api/v1/auth/logout = %d %s", out1.Code, out1.Body.String())
	}
	csrf = h.csrfCookie().Value

	aliceReg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "alice@example.com",
		"name":     "Alice",
		"password": "AlicePass123",
		"altcha":   "valid-pow",
	}, map[string]string{"X-CSRF-Token": csrf})
	var aliceRegBody struct {
		NeedsVerification bool   `json:"needs_verification"`
		Redirect          string `json:"redirect"`
		CSRFToken         string `json:"csrf_token"`
	}
	mustDecodeJSON(t, aliceReg, &aliceRegBody)
	if aliceReg.Code != http.StatusCreated || !aliceRegBody.NeedsVerification || !strings.Contains(aliceRegBody.Redirect, "/verification") {
		t.Fatalf("expected verification redirect for Alice, got %d %+v", aliceReg.Code, aliceRegBody)
	}
	csrf = aliceRegBody.CSRFToken

	// Verification resend + confirm via /api/v1/auth/verification/*
	flowVerif := h.do(http.MethodGet, "/api/v1/auth/flow?kind=verification", nil, nil)
	if flowVerif.Code != http.StatusOK || !strings.Contains(flowVerif.Body.String(), `"email_verified":false`) {
		t.Fatalf("GET /api/v1/auth/flow?kind=verification = %d %s", flowVerif.Code, flowVerif.Body.String())
	}
	if h.lastMailCode == "" {
		t.Fatal("expected verification mail code to be sent")
	}
	resendResp := h.doJSON(http.MethodPost, "/api/v1/auth/verification/resend", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if resendResp.Code != http.StatusOK || h.lastMailCode == "" {
		t.Fatalf("verification resend = %d %s", resendResp.Code, resendResp.Body.String())
	}
	confirmVerif := h.doJSON(http.MethodPost, "/api/v1/auth/verification/confirm", map[string]any{
		"code": h.lastMailCode,
	}, map[string]string{"X-CSRF-Token": csrf})
	if confirmVerif.Code != http.StatusOK {
		t.Fatalf("verification confirm = %d %s", confirmVerif.Code, confirmVerif.Body.String())
	}

	// Enroll TOTP and Passkey for Alice
	tBegin := h.doJSON(http.MethodPost, "/api/v1/me/totp/begin", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	var tBeginBody struct {
		Secret string `json:"secret"`
	}
	mustDecodeJSON(t, tBegin, &tBeginBody)
	totpCode1, _ := totp.GenerateCode(tBeginBody.Secret, now)
	if res := h.doJSON(http.MethodPost, "/api/v1/me/totp/confirm", map[string]any{"code": totpCode1}, map[string]string{"X-CSRF-Token": csrf}); res.Code != http.StatusOK {
		t.Fatalf("totp confirm = %d %s", res.Code, res.Body.String())
	}
	alice, _ := h.st.GetUserByEmail(ctx, "alice@example.com")
	pkAuth := newWebSoftAuth(t, "id.example.com", "https://id.example.com", true, true)
	pkAuth.userHandle = []byte(alice.ID)
	pkBegin := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/begin", map[string]any{"kind": "passkey"}, map[string]string{"X-CSRF-Token": csrf})
	pkChID, pkChal := extractChallenge(t, pkBegin)
	_ = h.doJSON(http.MethodPost, "/api/v1/me/webauthn/finish", map[string]any{
		"challenge_id": pkChID,
		"kind":         "passkey",
		"name":         "Alice Key",
		"credential":   pkAuth.createJSON(t, pkChal, true),
	}, map[string]string{"X-CSRF-Token": csrf})

	// 2. Logout -> login via /api/v1/auth/login -> mfa_required -> /api/v1/auth/mfa/totp
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	csrf = h.csrfCookie().Value
	now = now.Add(35 * time.Second)

	apiLogin := h.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email":    "alice@example.com",
		"password": "AlicePass123",
		"altcha":   "valid-pow",
	}, map[string]string{"X-CSRF-Token": csrf})
	var loginBody struct {
		Status    string `json:"status"`
		Redirect  string `json:"redirect"`
		CSRFToken string `json:"csrf_token"`
	}
	mustDecodeJSON(t, apiLogin, &loginBody)
	if apiLogin.Code != http.StatusOK || loginBody.Status != "mfa_required" || h.mfaCookie() == nil {
		t.Fatalf("expected mfa_required, got %d %+v", apiLogin.Code, loginBody)
	}
	csrf = loginBody.CSRFToken

	mfaFlow := h.do(http.MethodGet, "/api/v1/auth/flow?kind=mfa", nil, nil)
	if mfaFlow.Code != http.StatusOK || !strings.Contains(mfaFlow.Body.String(), `"mfa_has_totp":true`) {
		t.Fatalf("GET /api/v1/auth/flow?kind=mfa = %d %s", mfaFlow.Code, mfaFlow.Body.String())
	}
	totpCode2, _ := totp.GenerateCode(tBeginBody.Secret, now)
	mfaTOTP := h.doJSON(http.MethodPost, "/api/v1/auth/mfa/totp", map[string]any{
		"code": totpCode2,
	}, map[string]string{"X-CSRF-Token": csrf})
	if mfaTOTP.Code != http.StatusOK || h.sessionCookie() == nil || h.mfaCookie() != nil {
		t.Fatalf("POST /api/v1/auth/mfa/totp = %d %s", mfaTOTP.Code, mfaTOTP.Body.String())
	}
	csrf = h.csrfCookie().Value

	// 3. Logout -> Passkey login via /api/v1/auth/passkey/* + OIDC /api/v1/auth/consent
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	csrf = h.csrfCookie().Value

	verifier := "api-auth-pkce-verifier-0123456789abcdef"
	sum := sha256.Sum256([]byte(verifier))
	authResp := h.do(http.MethodGet, "/oauth2/auth?"+url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://sdk.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"st-sdk"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}.Encode(), nil, nil)
	loginLoc, _ := url.Parse(authResp.Header().Get("Location"))
	authReqID := loginLoc.Query().Get("auth_req")

	pkLoginBeg := h.doJSON(http.MethodPost, "/api/v1/auth/passkey/begin", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if pkLoginBeg.Code != http.StatusOK {
		t.Fatalf("passkey begin = %d %s", pkLoginBeg.Code, pkLoginBeg.Body.String())
	}
	pkLogID, pkLogChal := extractChallenge(t, pkLoginBeg)
	pkLoginFin := h.doJSON(http.MethodPost, "/api/v1/auth/passkey/finish", map[string]any{
		"challenge_id": pkLogID,
		"auth_req":     authReqID,
		"credential":   pkAuth.assertJSON(t, pkLogChal, true, 2),
	}, map[string]string{"X-CSRF-Token": csrf})
	if pkLoginFin.Code != http.StatusOK || !strings.Contains(pkLoginFin.Body.String(), "/consent?auth_req=") {
		t.Fatalf("passkey finish = %d %s", pkLoginFin.Code, pkLoginFin.Body.String())
	}
	csrf = h.csrfCookie().Value

	consentFlow := h.do(http.MethodGet, "/api/v1/auth/flow?kind=consent&auth_req="+url.QueryEscape(authReqID), nil, nil)
	if consentFlow.Code != http.StatusOK || !strings.Contains(consentFlow.Body.String(), `"client_name":"SDK App"`) {
		t.Fatalf("consent flow = %d %s", consentFlow.Code, consentFlow.Body.String())
	}
	consentOK := h.doJSON(http.MethodPost, "/api/v1/auth/consent", map[string]any{
		"auth_req": authReqID,
		"decision": "accept",
	}, map[string]string{"X-CSRF-Token": csrf})
	var conRes struct {
		Redirect string `json:"redirect"`
	}
	mustDecodeJSON(t, consentOK, &conRes)
	if consentOK.Code != http.StatusOK || !strings.Contains(conRes.Redirect, "/oauth2/auth/callback") {
		t.Fatalf("POST /api/v1/auth/consent = %d %s", consentOK.Code, consentOK.Body.String())
	}

	// 4. Recovery request + confirm via /api/v1/auth/recovery/*
	h.lastMailCode = ""
	recReq := h.doJSON(http.MethodPost, "/api/v1/auth/recovery/request", map[string]any{
		"email":  "alice@example.com",
		"altcha": "valid-pow",
	}, map[string]string{"X-CSRF-Token": csrf})
	if recReq.Code != http.StatusOK || h.lastMailCode == "" {
		t.Fatalf("recovery request = %d code=%q body=%s", recReq.Code, h.lastMailCode, recReq.Body.String())
	}
	recConf := h.doJSON(http.MethodPost, "/api/v1/auth/recovery/confirm", map[string]any{
		"email":    "alice@example.com",
		"code":     h.lastMailCode,
		"password": "AliceNewPass456",
	}, map[string]string{"X-CSRF-Token": csrf})
	if recConf.Code != http.StatusOK {
		t.Fatalf("recovery confirm = %d %s", recConf.Code, recConf.Body.String())
	}
}

func TestBrandingThemeImportExportAndStrictCSP(t *testing.T) {
	h := newWebHarness(t, true)

	// 1. Strict CSP verification on HTML responses (nonce-based script-src, no 'unsafe-inline', matches <meta name="csp-nonce">)
	loginRR := h.do(http.MethodGet, "/login", nil, nil)
	csp := loginRR.Header().Get("Content-Security-Policy")
	nonceRe := regexp.MustCompile(`<meta name="csp-nonce" content="([^"]+)">`)
	nm := nonceRe.FindStringSubmatch(loginRR.Body.String())
	if len(nm) != 2 {
		t.Fatalf("CSP nonce meta missing: csp=%q body=\n%s", csp, loginRR.Body.String())
	}
	if !strings.Contains(csp, "script-src 'nonce-"+nm[1]+"' 'strict-dynamic'") ||
		strings.Contains(csp, "script-src 'self'") ||
		strings.Contains(csp, "'unsafe-eval'") ||
		strings.Contains(strings.Split(csp, "style-src")[0], "'unsafe-inline'") ||
		!strings.Contains(csp, "connect-src 'self';") ||
		strings.Contains(csp, "cap.example.com") ||
		!strings.Contains(csp, "worker-src 'self' blob: data:") {
		t.Fatalf("unexpected Strict CSP header: %q", csp)
	}
	if strings.Contains(loginRR.Body.String(), "gk_test") {
		t.Fatalf("login HTML must never leak GateCHA API key")
	}
	if !strings.Contains(loginRR.Body.String(), `nonce="`+nm[1]+`"`) {
		t.Fatalf("login page scripts missing CSP nonce attribute")
	}

	// Register bootstrap admin
	regRR := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regRR.Body.String())},
		"email":    {"admin@example.com"},
		"name":     {"Admin"},
		"password": {"StrongPass123"},
		"altcha":   {"valid-pow"},
	}, nil)
	spaRR := h.do(http.MethodGet, "/", nil, nil)
	spaCSP := spaRR.Header().Get("Content-Security-Policy")
	snm := nonceRe.FindStringSubmatch(spaRR.Body.String())
	if len(snm) != 2 || !strings.Contains(spaCSP, "'nonce-"+snm[1]+"'") {
		t.Fatalf("SPA CSP nonce mismatch: csp=%q", spaCSP)
	}
	csrf := h.bootstrapCSRF(t)

	// 2. Branding PATCH + /branding.css + logo upload/delete
	brandResp := h.doJSON(http.MethodPatch, "/api/v1/admin/appearance/branding", map[string]any{
		"site_name":     "Acme ID",
		"logo_url":      "https://cdn.example.com/logo.png",
		"primary_color": "#1a73e8",
		"footer_text":   "Acme Corp Identity",
	}, map[string]string{"X-CSRF-Token": csrf})
	if brandResp.Code != http.StatusOK {
		t.Fatalf("PATCH branding = %d %s", brandResp.Code, brandResp.Body.String())
	}
	cssResp := h.do(http.MethodGet, "/branding.css", nil, nil)
	if cssResp.Code != http.StatusOK || !strings.Contains(cssResp.Body.String(), "--ianua-brand-primary:#1a73e8") {
		t.Fatalf("GET /branding.css = %d %q", cssResp.Code, cssResp.Body.String())
	}
	bootAfter := h.do(http.MethodGet, "/api/v1/bootstrap", nil, nil)
	if !strings.Contains(bootAfter.Body.String(), `"site_name":"Acme ID"`) || !strings.Contains(bootAfter.Body.String(), `"footer_text":"Acme Corp Identity"`) {
		t.Fatalf("bootstrap missing updated branding: %s", bootAfter.Body.String())
	}

	// Upload logo
	var lbuf bytes.Buffer
	lw := multipart.NewWriter(&lbuf)
	_ = lw.WriteField("csrf", csrf)
	fw, _ := lw.CreateFormFile("file", "logo.png")
	_, _ = fw.Write(append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{2}, 32)...))
	_ = lw.Close()
	logoReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/appearance/branding/logo", &lbuf)
	logoReq.Header.Set("Content-Type", lw.FormDataContentType())
	logoReq.Header.Set("Origin", "https://id.example.com")
	for _, c := range h.cookies {
		if c.MaxAge >= 0 {
			logoReq.AddCookie(c)
		}
	}
	logoRR := httptest.NewRecorder()
	h.handler.ServeHTTP(logoRR, logoReq)
	if logoRR.Code != http.StatusOK || !strings.Contains(logoRR.Body.String(), "/avatars/_branding/") {
		t.Fatalf("POST branding logo = %d %s", logoRR.Code, logoRR.Body.String())
	}

	// Delete logo
	delLogo := h.doJSON(http.MethodDelete, "/api/v1/admin/appearance/branding/logo", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if delLogo.Code != http.StatusOK {
		t.Fatalf("DELETE branding logo = %d %s", delLogo.Code, delLogo.Body.String())
	}

	// 3. Theme ZIP export, gated import (disabled by default, enabled explicitly), preview render, and delete
	expRR := h.do(http.MethodGet, "/api/v1/admin/themes/default/export", nil, nil)
	if expRR.Code != http.StatusOK || !strings.Contains(expRR.Header().Get("Content-Type"), "application/zip") || expRR.Body.Len() < 100 {
		t.Fatalf("export theme = %d ct=%q len=%d", expRR.Code, expRR.Header().Get("Content-Type"), expRR.Body.Len())
	}

	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for k, v := range map[string]string{
		"theme.json":       `{"api_version":2,"mode":"spa","label":"Custom Portal","entry":"index.html"}`,
		"index.html":       `<!DOCTYPE html><html><head><title>Portal</title><link rel="stylesheet" href="./assets/portal.css"></head><body><div id="custom-spa"></div></body></html>`,
		"assets/portal.css": `body { background: #101418; }`,
		"assets/logo.svg":   `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><circle cx="4" cy="4" r="3"/></svg>`,
	} {
		w, _ := zw.Create(k)
		_, _ = w.Write([]byte(v))
	}
	_ = zw.Close()

	sendImport := func() *httptest.ResponseRecorder {
		var ibuf bytes.Buffer
		iw := multipart.NewWriter(&ibuf)
		_ = iw.WriteField("csrf", csrf)
		_ = iw.WriteField("name", "custom-portal")
		zf, _ := iw.CreateFormFile("file", "custom-portal.zip")
		_, _ = zf.Write(zbuf.Bytes())
		_ = iw.Close()
		impReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/themes/import", &ibuf)
		impReq.Header.Set("Content-Type", iw.FormDataContentType())
		impReq.Header.Set("Origin", "https://id.example.com")
		for _, c := range h.cookies {
			if c.MaxAge >= 0 {
				impReq.AddCookie(c)
			}
		}
		rr := httptest.NewRecorder()
		h.handler.ServeHTTP(rr, impReq)
		return rr
	}

	// Disabled by default (ALLOW_THEME_UPLOAD=false)
	disabledRR := sendImport()
	if disabledRR.Code != http.StatusForbidden || decodeAPIError(t, disabledRR) != "theme_upload_disabled" {
		t.Fatalf("import theme while disabled = %d %s, want 403 theme_upload_disabled", disabledRR.Code, disabledRR.Body.String())
	}

	// Enable ALLOW_THEME_UPLOAD for site owner
	h.cfg.AllowThemeUpload = true
	impRR := sendImport()
	if impRR.Code != http.StatusCreated || !strings.Contains(impRR.Body.String(), `"name":"custom-portal"`) {
		t.Fatalf("import theme = %d %s", impRR.Code, impRR.Body.String())
	}

	// Render imported Headless v2 theme (CSS rewritten + SVG sandboxed + ianua-auth.js nonced)
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	customLogin := h.do(http.MethodGet, "/login?theme=custom-portal", nil, nil)
	if customLogin.Code != http.StatusOK ||
		!strings.Contains(customLogin.Body.String(), `<div id="custom-spa"></div>`) ||
		!strings.Contains(customLogin.Body.String(), `/themes-assets/custom-portal/portal.css`) ||
		!strings.Contains(customLogin.Body.String(), `<script id="ianua-context"`) {
		t.Fatalf("GET /login?theme=custom-portal unexpected:\n%s", customLogin.Body.String())
	}
	assetRR := h.do(http.MethodGet, "/themes-assets/custom-portal/portal.css", nil, nil)
	if assetRR.Code != http.StatusOK || !strings.Contains(assetRR.Body.String(), `#101418`) {
		t.Fatalf("GET /themes-assets/custom-portal/portal.css = %d %s", assetRR.Code, assetRR.Body.String())
	}
	svgRR := h.do(http.MethodGet, "/themes-assets/custom-portal/logo.svg", nil, nil)
	if svgRR.Code != http.StatusOK || svgRR.Header().Get("Content-Security-Policy") != "sandbox" || !strings.HasPrefix(svgRR.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("GET /themes-assets/custom-portal/logo.svg = %d csp=%q cd=%q", svgRR.Code, svgRR.Header().Get("Content-Security-Policy"), svgRR.Header().Get("Content-Disposition"))
	}

	// Sign back in as admin and delete custom theme
	lp := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lp.Body.String())},
		"email":    {"admin@example.com"},
		"password": {"StrongPass123"},
		"altcha":   {"valid-pow"},
	}, nil)
	admCSRF := h.bootstrapCSRF(t)
	delTheme := h.doJSON(http.MethodDelete, "/api/v1/admin/themes/custom-portal", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if delTheme.Code != http.StatusOK {
		t.Fatalf("DELETE theme = %d %s", delTheme.Code, delTheme.Body.String())
	}
	// Built-in theme cannot be deleted
	delBuiltin := h.doJSON(http.MethodDelete, "/api/v1/admin/themes/aurora", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if delBuiltin.Code != http.StatusBadRequest || decodeAPIError(t, delBuiltin) != "theme_not_custom" {
		t.Fatalf("DELETE builtin theme = %d %s, want theme_not_custom", delBuiltin.Code, delBuiltin.Body.String())
	}
}

func (h *webHarness) bootstrapOwnerID(t *testing.T) string {
	t.Helper()
	id, _, _, _ := h.srv.Auth.SiteOwner(context.Background())
	return id
}

func TestM3GroupsACLSessionsConsentsInvitesAndPasskeyReauth(t *testing.T) {
	h := newWebHarness(t, false)
	ctx := context.Background()

	// Register bootstrap owner
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regGet.Body.String())},
		"email":    {"owner@example.com"},
		"name":     {"Owner"},
		"password": {"StrongPass123"},
	}, nil)
	csrf := h.bootstrapCSRF(t)

	// 1. Groups CRUD
	gResp := h.doJSON(http.MethodPost, "/api/v1/admin/groups", map[string]any{
		"name":        "dev-team",
		"description": "Developers",
	}, map[string]string{"X-CSRF-Token": csrf})
	if gResp.Code != http.StatusCreated {
		t.Fatalf("create group = %d %s", gResp.Code, gResp.Body.String())
	}
	var gCreated struct {
		Group struct {
			ID string `json:"id"`
		} `json:"group"`
	}
	mustDecodeJSON(t, gResp, &gCreated)
	groupID := gCreated.Group.ID

	// Duplicate group returns 409 group_exists
	dupG := h.doJSON(http.MethodPost, "/api/v1/admin/groups", map[string]any{
		"name": "Dev-Team",
	}, map[string]string{"X-CSRF-Token": csrf})
	if dupG.Code != http.StatusConflict || decodeAPIError(t, dupG) != "group_exists" {
		t.Fatalf("expected 409 group_exists, got %d %s", dupG.Code, dupG.Body.String())
	}

	// 2. Settings session TTL update + closing self-registration
	setBad := h.doJSON(http.MethodPatch, "/api/v1/admin/settings", map[string]any{
		"registration_enabled":       false,
		"email_verification_enabled": true,
		"session_idle_hours":         100,
		"session_max_hours":          50,
	}, map[string]string{"X-CSRF-Token": csrf})
	if setBad.Code != http.StatusBadRequest || decodeAPIError(t, setBad) != "invalid_session_policy" {
		t.Fatalf("expected invalid_session_policy, got %d %s", setBad.Code, setBad.Body.String())
	}
	setOK := h.doJSON(http.MethodPatch, "/api/v1/admin/settings", map[string]any{
		"registration_enabled":       false,
		"email_verification_enabled": true,
		"session_idle_hours":         72,
		"session_max_hours":          240,
	}, map[string]string{"X-CSRF-Token": csrf})
	if setOK.Code != http.StatusOK || !strings.Contains(setOK.Body.String(), `"session_idle_hours":72`) {
		t.Fatalf("PATCH settings = %d %s", setOK.Code, setOK.Body.String())
	}

	// 3. Create group-restricted portal app + upload logo
	clResp := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name":                "Dev Portal",
		"redirect_uris":              []string{"https://dev.example.com/cb"},
		"token_endpoint_auth_method": "none",
		"scope":                      "openid profile email groups",
		"client_uri":                 "https://dev.example.com",
		"description":                "Internal dev tools",
		"show_in_portal":             true,
		"access_policy":              "groups",
		"allowed_group_ids":          []string{groupID},
	}, map[string]string{"X-CSRF-Token": csrf})
	if clResp.Code != http.StatusCreated {
		t.Fatalf("create client = %d %s", clResp.Code, clResp.Body.String())
	}
	var clCreated struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
	}
	mustDecodeJSON(t, clResp, &clCreated)
	clientID := clCreated.Client.ClientID

	var lbuf bytes.Buffer
	lw := multipart.NewWriter(&lbuf)
	_ = lw.WriteField("csrf", csrf)
	fw, _ := lw.CreateFormFile("file", "app.png")
	_, _ = fw.Write(append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{3}, 32)...))
	_ = lw.Close()
	logoReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/clients/"+clientID+"/logo", &lbuf)
	logoReq.Header.Set("Content-Type", lw.FormDataContentType())
	logoReq.Header.Set("Origin", "https://id.example.com")
	for _, c := range h.cookies {
		if c.MaxAge >= 0 {
			logoReq.AddCookie(c)
		}
	}
	logoRR := httptest.NewRecorder()
	h.handler.ServeHTTP(logoRR, logoReq)
	if logoRR.Code != http.StatusOK || !strings.Contains(logoRR.Body.String(), "/avatars/client-") {
		t.Fatalf("POST client logo = %d %s", logoRR.Code, logoRR.Body.String())
	}

	// Owner is NOT in dev-team -> /api/v1/me/apps excludes Dev Portal; adding owner exposes it
	appsBefore := h.do(http.MethodGet, "/api/v1/me/apps", nil, nil)
	if strings.Contains(appsBefore.Body.String(), clientID) {
		t.Fatalf("expected restricted app hidden before group membership: %s", appsBefore.Body.String())
	}

	// 4. Create invitation bound to dev-team + email while public registration is closed
	invResp := h.doJSON(http.MethodPost, "/api/v1/admin/invitations", map[string]any{
		"note":             "Invite Bob",
		"email":            "bob@example.com",
		"max_uses":         1,
		"group_ids":        []string{groupID},
		"expires_in_hours": 24,
	}, map[string]string{"X-CSRF-Token": csrf})
	if invResp.Code != http.StatusCreated {
		t.Fatalf("create invitation = %d %s", invResp.Code, invResp.Body.String())
	}
	var invCreated struct {
		Token string `json:"token"`
	}
	mustDecodeJSON(t, invResp, &invCreated)

	// Logout owner and register Bob using invite link
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	csrf = h.csrfCookie().Value

	// SSR registration page with valid invite shows registration form even though registration_enabled=false
	invPage := h.do(http.MethodGet, "/registration?invite="+url.QueryEscape(invCreated.Token), nil, nil)
	if invPage.Code != http.StatusOK || !strings.Contains(invPage.Body.String(), `name="invite"`) || !strings.Contains(invPage.Body.String(), "bob@example.com") {
		t.Fatalf("GET /registration?invite=... unexpected:\n%s", invPage.Body.String())
	}

	bobReg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "bob@example.com",
		"name":     "Bob",
		"password": "BobPassword123",
		"invite":   invCreated.Token,
	}, map[string]string{"X-CSRF-Token": csrf})
	if bobReg.Code != http.StatusCreated {
		t.Fatalf("invited registration failed = %d %s", bobReg.Code, bobReg.Body.String())
	}
	csrf = h.csrfCookie().Value
	var bobRegBody struct {
		NeedsVerification bool `json:"needs_verification"`
	}
	mustDecodeJSON(t, bobReg, &bobRegBody)
	if bobRegBody.NeedsVerification {
		t.Fatal("bound invite registration should auto-verify email")
	}

	// Bob IS in dev-team -> /api/v1/me/apps shows Dev Portal with logo & description
	bobApps := h.do(http.MethodGet, "/api/v1/me/apps", nil, nil)
	if bobApps.Code != http.StatusOK || !strings.Contains(bobApps.Body.String(), "Dev Portal") || !strings.Contains(bobApps.Body.String(), "/avatars/client-") {
		t.Fatalf("Bob /api/v1/me/apps = %d %s", bobApps.Code, bobApps.Body.String())
	}

	// 5. Bob registers a passkey and performs Passkey Reauth (/me/reauth/webauthn/{begin,finish})
	noPk := h.doJSON(http.MethodPost, "/api/v1/me/reauth/webauthn/begin", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if noPk.Code != http.StatusBadRequest || decodeAPIError(t, noPk) != "no_passkeys" {
		t.Fatalf("expected no_passkeys before passkey registration, got %d %s", noPk.Code, noPk.Body.String())
	}
	bobUser, _ := h.st.GetUserByEmail(ctx, "bob@example.com")
	bobPK := newWebSoftAuth(t, "id.example.com", "https://id.example.com", true, true)
	bobPK.userHandle = []byte(bobUser.ID)
	waBeg := h.doJSON(http.MethodPost, "/api/v1/me/webauthn/begin", map[string]any{"kind": "passkey"}, map[string]string{"X-CSRF-Token": csrf})
	waCh, waChal := extractChallenge(t, waBeg)
	_ = h.doJSON(http.MethodPost, "/api/v1/me/webauthn/finish", map[string]any{
		"challenge_id": waCh,
		"kind":         "passkey",
		"name":         "Bob Mac",
		"credential":   bobPK.createJSON(t, waChal, true),
	}, map[string]string{"X-CSRF-Token": csrf})

	// Now passkey reauth succeeds
	reBeg := h.doJSON(http.MethodPost, "/api/v1/me/reauth/webauthn/begin", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if reBeg.Code != http.StatusOK {
		t.Fatalf("reauth webauthn begin = %d %s", reBeg.Code, reBeg.Body.String())
	}
	reCh, reChal := extractChallenge(t, reBeg)
	reFin := h.doJSON(http.MethodPost, "/api/v1/me/reauth/webauthn/finish", map[string]any{
		"challenge_id": reCh,
		"credential":   bobPK.assertJSON(t, reChal, true, 2),
	}, map[string]string{"X-CSRF-Token": csrf})
	if reFin.Code != http.StatusOK || !strings.Contains(reFin.Body.String(), `"privileged":true`) {
		t.Fatalf("reauth webauthn finish = %d %s", reFin.Code, reFin.Body.String())
	}

	// 6. Bob authorizes Dev Portal -> Consent appears in /api/v1/me/consents -> revoke it
	verifier := "m3-bob-pkce-verifier-0123456789abcdefghijk"
	sum := sha256.Sum256([]byte(verifier))
	authRR := h.do(http.MethodGet, "/oauth2/auth?"+url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://dev.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email groups"},
		"state":                 {"st-m3"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}.Encode(), nil, nil)
	loc, _ := url.Parse(authRR.Header().Get("Location"))
	authReqID := loc.Query().Get("auth_req")

	consentPost := h.doJSON(http.MethodPost, "/api/v1/auth/consent", map[string]any{
		"auth_req": authReqID,
		"decision": "accept",
	}, map[string]string{"X-CSRF-Token": csrf})
	if consentPost.Code != http.StatusOK {
		t.Fatalf("consent accept = %d %s", consentPost.Code, consentPost.Body.String())
	}
	consList := h.do(http.MethodGet, "/api/v1/me/consents", nil, nil)
	if consList.Code != http.StatusOK || !strings.Contains(consList.Body.String(), "Dev Portal") {
		t.Fatalf("GET /api/v1/me/consents = %d %s", consList.Code, consList.Body.String())
	}
	revCons := h.doJSON(http.MethodDelete, "/api/v1/me/consents/"+clientID, map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if revCons.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/me/consents = %d %s", revCons.Code, revCons.Body.String())
	}

	// 7. Bob opens a second session via password login, lists /me/sessions, cannot revoke current, can revoke others
	bobCookiesSaved := map[string]*http.Cookie{}
	for k, v := range h.cookies {
		bobCookiesSaved[k] = v
	}
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email":    "bob@example.com",
		"password": "BobPassword123",
	}, map[string]string{"X-CSRF-Token": csrf})
	csrf = h.csrfCookie().Value
	sessList := h.do(http.MethodGet, "/api/v1/me/sessions", nil, nil)
	var sessBody struct {
		Items []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"items"`
	}
	mustDecodeJSON(t, sessList, &sessBody)
	if len(sessBody.Items) < 2 {
		t.Fatalf("expected >= 2 sessions for Bob, got %+v", sessBody.Items)
	}
	var currentID, otherID string
	for _, it := range sessBody.Items {
		if it.Current {
			currentID = it.ID
		} else {
			otherID = it.ID
		}
	}
	revCur := h.doJSON(http.MethodDelete, "/api/v1/me/sessions/"+currentID, map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if revCur.Code != http.StatusBadRequest || decodeAPIError(t, revCur) != "cannot_revoke_current_session" {
		t.Fatalf("expected cannot_revoke_current_session, got %d %s", revCur.Code, revCur.Body.String())
	}
	revOther := h.doJSON(http.MethodDelete, "/api/v1/me/sessions/"+otherID, map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	if revOther.Code != http.StatusOK {
		t.Fatalf("revoke other session = %d %s", revOther.Code, revOther.Body.String())
	}
	_ = bobCookiesSaved

	// 8. Admin role promotion & ACL denial on /consent when user is NOT in allowed group
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	csrf = h.csrfCookie().Value
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email":    "owner@example.com",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": csrf})
	admCSRF := h.bootstrapCSRF(t)

	// Owner denied on /consent for group-restricted Dev Portal
	authDeniedRR := h.do(http.MethodGet, "/oauth2/auth?"+url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://dev.example.com/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"st-deny"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}.Encode(), nil, nil)
	dLoc, _ := url.Parse(authDeniedRR.Header().Get("Location"))
	deniedAuthReqID := dLoc.Query().Get("auth_req")
	consentDenied := h.do(http.MethodGet, "/consent?auth_req="+url.QueryEscape(deniedAuthReqID), nil, nil)
	if consentDenied.Code != http.StatusForbidden || !strings.Contains(consentDenied.Body.String(), "group_access_denied") {
		t.Fatalf("expected 403 group_access_denied on /consent, got %d %s", consentDenied.Code, consentDenied.Body.String())
	}

	// Owner promotes Bob to admin and deletes invitation
	roleResp := h.doJSON(http.MethodPatch, "/api/v1/admin/users/"+bobUser.ID+"/role", map[string]any{
		"role": "admin",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if roleResp.Code != http.StatusOK || !strings.Contains(roleResp.Body.String(), `"is_admin":true`) {
		t.Fatalf("promote Bob role = %d %s", roleResp.Code, roleResp.Body.String())
	}
}

func TestMilestone4EndToEndFlows(t *testing.T) {
	h := newWebHarness(t, false)
	csrf := h.bootstrapCSRF(t)

	// 1. Register owner & promote email login setting
	reg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "owner@example.com",
		"name":     "Owner",
		"password": "StrongPass123",
	}, map[string]string{"X-CSRF-Token": csrf})
	if reg.Code != http.StatusCreated {
		t.Fatalf("owner reg = %d %s", reg.Code, reg.Body.String())
	}
	admCSRF := h.bootstrapCSRF(t)

	// Disabled by default -> 403 email_login_disabled
	disResp := h.doJSON(http.MethodPost, "/api/v1/auth/email-login/request", map[string]any{
		"email": "owner@example.com",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if disResp.Code != http.StatusForbidden || decodeAPIError(t, disResp) != "email_login_disabled" {
		t.Fatalf("expected 403 email_login_disabled, got %d %s", disResp.Code, disResp.Body.String())
	}

	// Enable email_login_enabled via /api/v1/admin/settings
	setResp := h.doJSON(http.MethodPatch, "/api/v1/admin/settings", map[string]any{
		"registration_enabled":       true,
		"email_verification_enabled": false,
		"email_login_enabled":        true,
		"session_idle_hours":         168,
		"session_max_hours":          720,
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if setResp.Code != http.StatusOK || !strings.Contains(setResp.Body.String(), `"email_login_enabled":true`) {
		t.Fatalf("settings patch = %d %s", setResp.Code, setResp.Body.String())
	}

	// 2. Hybrid Config Center (S3, GateCHA, SMTP) + reset to .env
	s3Patch := h.doJSON(http.MethodPatch, "/api/v1/admin/config/s3", map[string]any{
		"endpoint":   "https://s3.custom.local",
		"bucket":     "ianua-bkt",
		"region":     "us-east-1",
		"access_key": "ak-custom",
		"secret_key": "sk-super-secret",
		"public_url": "https://cdn.custom.local",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if s3Patch.Code != http.StatusOK || strings.Contains(s3Patch.Body.String(), "sk-super-secret") {
		t.Fatalf("s3 patch must succeed without echoing secret: %d %s", s3Patch.Code, s3Patch.Body.String())
	}
	if !strings.Contains(s3Patch.Body.String(), `"source":"database"`) || !strings.Contains(s3Patch.Body.String(), `"has_secret_key":true`) {
		t.Fatalf("unexpected s3 config payload: %s", s3Patch.Body.String())
	}
	s3Test := h.doJSON(http.MethodPost, "/api/v1/admin/config/s3/test", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if s3Test.Code != http.StatusOK {
		t.Fatalf("s3 test = %d %s", s3Test.Code, s3Test.Body.String())
	}
	s3Reset := h.doJSON(http.MethodPatch, "/api/v1/admin/config/s3", map[string]any{"reset_to_env": true}, map[string]string{"X-CSRF-Token": admCSRF})
	if s3Reset.Code != http.StatusOK || !strings.Contains(s3Reset.Body.String(), `"source":"none"`) {
		t.Fatalf("s3 reset = %d %s", s3Reset.Code, s3Reset.Body.String())
	}

	// GateCHA patch + test via mocked HTTP client (keeping publicURL/internalURL before enabling captcha check globally)
	h.srv.Captcha.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			b := `{"challenge":"abc","salt":"xyz"}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(b)), Header: make(http.Header)}, nil
		}),
	}
	gcPatch := h.doJSON(http.MethodPatch, "/api/v1/admin/config/gatecha", map[string]any{
		"public_url":   "https://cap.custom.local",
		"internal_url": "http://cap.internal",
		"api_key":      "gk_secret_123",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if gcPatch.Code != http.StatusOK || strings.Contains(gcPatch.Body.String(), "gk_secret_123") {
		t.Fatalf("gatecha patch = %d %s", gcPatch.Code, gcPatch.Body.String())
	}
	gcTest := h.doJSON(http.MethodPost, "/api/v1/admin/config/gatecha/test", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if gcTest.Code != http.StatusOK {
		t.Fatalf("gatecha test = %d %s", gcTest.Code, gcTest.Body.String())
	}
	_ = h.doJSON(http.MethodPatch, "/api/v1/admin/config/gatecha", map[string]any{"reset_to_env": true}, map[string]string{"X-CSRF-Token": admCSRF})

	// SMTP config stores masked URI and clears safely on reset
	smtpPatch := h.doJSON(http.MethodPatch, "/api/v1/admin/config/smtp", map[string]any{
		"smtp_uri":  "smtp://alice:verysecret@mail.example.com:587",
		"smtp_from": "noreply@example.com",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if smtpPatch.Code != http.StatusOK || strings.Contains(smtpPatch.Body.String(), "verysecret") || !strings.Contains(smtpPatch.Body.String(), "********") {
		t.Fatalf("smtp patch should mask password: %d %s", smtpPatch.Code, smtpPatch.Body.String())
	}

	// 3. Key rotation & SQLite hot backup endpoints
	keysBefore := h.do(http.MethodGet, "/api/v1/admin/ops/keys", nil, nil)
	if keysBefore.Code != http.StatusOK {
		t.Fatalf("GET ops/keys = %d", keysBefore.Code)
	}
	rotResp := h.doJSON(http.MethodPost, "/api/v1/admin/ops/keys/rotate", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if rotResp.Code != http.StatusOK {
		t.Fatalf("rotate key = %d %s", rotResp.Code, rotResp.Body.String())
	}
	var rotBody struct {
		ActiveKID string `json:"active_kid"`
		Items     []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"items"`
	}
	mustDecodeJSON(t, rotResp, &rotBody)
	if len(rotBody.Items) != 2 {
		t.Fatalf("expected 2 keys after rotate, got %+v", rotBody.Items)
	}
	// Deleting active key -> 400 active_key_protected
	delActive := h.doJSON(http.MethodDelete, "/api/v1/admin/ops/keys/"+rotBody.ActiveKID, map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if delActive.Code != http.StatusBadRequest || decodeAPIError(t, delActive) != "active_key_protected" {
		t.Fatalf("expected 400 active_key_protected, got %d %s", delActive.Code, delActive.Body.String())
	}
	// Deleting verify_only key succeeds
	var verifyOnlyID string
	for _, it := range rotBody.Items {
		if it.Status == "verify_only" {
			verifyOnlyID = it.ID
		}
	}
	delOld := h.doJSON(http.MethodDelete, "/api/v1/admin/ops/keys/"+verifyOnlyID, map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if delOld.Code != http.StatusOK {
		t.Fatalf("delete verify_only key = %d %s", delOld.Code, delOld.Body.String())
	}

	// Backup download returns valid SQLite header
	bkResp := h.doJSON(http.MethodPost, "/api/v1/admin/ops/backup", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if bkResp.Code != http.StatusOK || !strings.HasPrefix(bkResp.Body.String(), "SQLite format 3") {
		t.Fatalf("backup response invalid: code=%d len=%d", bkResp.Code, bkResp.Body.Len())
	}

	// 4. Audit logs & user activity reflect recorded actions; email passwordless magic link GET doesn't burn token
	_ = h.doJSON(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	guestCSRF := h.bootstrapCSRF(t)
	h.lastMailCode = ""
	h.lastMagicURL = ""
	reqLogin := h.doJSON(http.MethodPost, "/api/v1/auth/email-login/request", map[string]any{
		"email": "owner@example.com",
	}, map[string]string{"X-CSRF-Token": guestCSRF})
	if reqLogin.Code != http.StatusOK || h.lastMagicURL == "" {
		t.Fatalf("email-login request = %d %s magic=%q", reqLogin.Code, reqLogin.Body.String(), h.lastMagicURL)
	}
	uMagic, _ := url.Parse(h.lastMagicURL)
	rawTok := uMagic.Query().Get("token")

	// GET confirmation page does NOT consume token or set session cookie
	getMagic := h.do(http.MethodGet, "/login?mode=magic&token="+url.QueryEscape(rawTok), nil, nil)
	if getMagic.Code != http.StatusOK || !strings.Contains(getMagic.Body.String(), "email-magic-confirm") {
		t.Fatalf("GET magic confirm page = %d %s", getMagic.Code, getMagic.Body.String())
	}
	if h.sessionCookie() != nil {
		t.Fatal("GET magic link page must NOT issue session cookie")
	}

	// POST confirm consumes token and signs in owner
	confMagic := h.doJSON(http.MethodPost, "/api/v1/auth/email-login/confirm", map[string]any{
		"token": rawTok,
	}, map[string]string{"X-CSRF-Token": guestCSRF})
	if confMagic.Code != http.StatusOK || !strings.Contains(confMagic.Body.String(), `"status":"authenticated"`) {
		t.Fatalf("magic confirm = %d %s", confMagic.Code, confMagic.Body.String())
	}

	// Check /api/v1/me/activity & /api/v1/admin/audit
	actResp := h.do(http.MethodGet, "/api/v1/me/activity", nil, nil)
	if actResp.Code != http.StatusOK || !strings.Contains(actResp.Body.String(), "auth.login.email_magic") {
		t.Fatalf("GET /api/v1/me/activity = %d %s", actResp.Code, actResp.Body.String())
	}
	audResp := h.do(http.MethodGet, "/api/v1/admin/audit?action=admin.oidc_key", nil, nil)
	if audResp.Code != http.StatusOK || !strings.Contains(audResp.Body.String(), "admin.oidc_key.rotate") {
		t.Fatalf("GET /api/v1/admin/audit = %d %s", audResp.Code, audResp.Body.String())
	}
}

func TestFaviconAndBrandLogoAssets(t *testing.T) {
	h := newWebHarness(t, false)

	// Root favicon.svg, favicon.ico and portal-assets SVG files
	favSVG := h.do(http.MethodGet, "/favicon.svg", nil, nil)
	if favSVG.Code != http.StatusOK || !strings.Contains(favSVG.Header().Get("Content-Type"), "image/svg+xml") || !strings.Contains(favSVG.Body.String(), "<svg") {
		t.Fatalf("GET /favicon.svg = %d ct=%q", favSVG.Code, favSVG.Header().Get("Content-Type"))
	}
	favICO := h.do(http.MethodGet, "/favicon.ico", nil, nil)
	if favICO.Code != http.StatusOK || !strings.Contains(favICO.Header().Get("Content-Type"), "image/x-icon") || favICO.Body.Len() < 100 {
		t.Fatalf("GET /favicon.ico = %d ct=%q len=%d", favICO.Code, favICO.Header().Get("Content-Type"), favICO.Body.Len())
	}
	markSVG := h.do(http.MethodGet, "/portal-assets/logo-mark.svg", nil, nil)
	if markSVG.Code != http.StatusOK || !strings.Contains(markSVG.Header().Get("Content-Type"), "image/svg+xml") || !strings.Contains(markSVG.Body.String(), "viewBox=\"0 0 64 64\"") {
		t.Fatalf("GET /portal-assets/logo-mark.svg = %d ct=%q", markSVG.Code, markSVG.Header().Get("Content-Type"))
	}

	// Login page embeds brand-mark SVG and favicon link
	loginRR := h.do(http.MethodGet, "/login", nil, nil)
	if loginRR.Code != http.StatusOK || !strings.Contains(loginRR.Body.String(), `class="brand-mark"`) || !strings.Contains(loginRR.Body.String(), "/portal-assets/favicon.svg") {
		t.Fatalf("GET /login missing brand-mark or favicon link")
	}

	// SPA index includes rewritten favicon links
	regRR := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regRR.Body.String())},
		"email":    {"brand@example.com"},
		"name":     {"Brand"},
		"password": {"StrongPass123"},
	}, nil)
	spaRR := h.do(http.MethodGet, "/", nil, nil)
	if spaRR.Code != http.StatusOK || !strings.Contains(spaRR.Body.String(), "/portal-assets/favicon.svg") || !strings.Contains(spaRR.Body.String(), "/portal-assets/favicon.ico") {
		t.Fatalf("SPA index missing favicon links: %s", spaRR.Body.String())
	}
}
