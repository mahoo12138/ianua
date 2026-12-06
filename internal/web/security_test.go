package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"ianua/internal/auth"
	"ianua/internal/safenet"
	"ianua/internal/store"
)

// TestSecurityItem1OwnerIsolationAndAdminReauth verifies audit item #1:
// - Regular admins cannot transfer site ownership or tamper with the site owner / other admins.
// - Sensitive admin actions enforce the privileged reauth window (IsPrivileged).
func TestSecurityItem1OwnerIsolationAndAdminReauth(t *testing.T) {
	h := newWebHarness(t, false)
	ctx := context.Background()

	// 1. Register bootstrap owner.
	regGet := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regGet.Body.String())},
		"email":    {"owner@example.com"},
		"name":     {"Site Owner"},
		"password": {"OwnerPass123!"},
	}, nil)
	owner, err := h.st.GetUserByEmail(ctx, "owner@example.com")
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := h.bootstrapCSRF(t)

	// Create two regular admins and one normal user.
	createUser := func(email, pw string) *store.User {
		t.Helper()
		resp := h.doJSON(http.MethodPost, "/api/v1/admin/users", map[string]any{
			"email":    email,
			"name":     email,
			"password": pw,
		}, map[string]string{"X-CSRF-Token": ownerCSRF})
		if resp.Code != http.StatusCreated {
			t.Fatalf("create %s = %d %s", email, resp.Code, resp.Body.String())
		}
		u, err := h.st.GetUserByEmail(ctx, email)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	admin1 := createUser("admin1@example.com", "Admin1Pass123!")
	admin2 := createUser("admin2@example.com", "Admin2Pass123!")
	member := createUser("member@example.com", "MemberPass123!")

	// Owner promotes admin1 and admin2.
	for _, adm := range []*store.User{admin1, admin2} {
		r := h.doJSON(http.MethodPatch, "/api/v1/admin/users/"+adm.ID+"/role", map[string]any{"role": "admin"}, map[string]string{"X-CSRF-Token": ownerCSRF})
		if r.Code != http.StatusOK {
			t.Fatalf("promote %s = %d %s", adm.Email, r.Code, r.Body.String())
		}
	}

	// Capture an active owner session ID to test single-session revoke protection.
	ownerSessions, err := h.st.ListActiveSessionsByUser(ctx, owner.ID)
	if err != nil || len(ownerSessions) == 0 {
		t.Fatalf("expected active owner session, err=%v", err)
	}
	ownerSessID := ownerSessions[0].ID

	// 2. Switch to admin1 (non-owner admin) with a fresh privileged session.
	h.cookies = map[string]*http.Cookie{}
	lp := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lp.Body.String())},
		"email":    {"admin1@example.com"},
		"password": {"Admin1Pass123!"},
	}, nil)
	adm1CSRF := h.bootstrapCSRF(t)

	// admin1 MUST NOT transfer ownership to self.
	txResp := h.doJSON(http.MethodPost, "/api/v1/admin/owner", map[string]any{"user_id": admin1.ID}, map[string]string{"X-CSRF-Token": adm1CSRF})
	if txResp.Code != http.StatusForbidden || decodeAPIError(t, txResp) != "owner_required" {
		t.Fatalf("non-owner transfer = %d %s, want 403 owner_required", txResp.Code, txResp.Body.String())
	}

	// admin1 MUST NOT modify owner (password, mfa, webauthn, profile/email, state, delete, sessions, role).
	ownerChecks := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"reset owner password", http.MethodPost, "/api/v1/admin/users/" + owner.ID + "/password", map[string]any{"password": "HackedPass123!"}},
		{"reset owner mfa", http.MethodPost, "/api/v1/admin/users/" + owner.ID + "/mfa/reset", map[string]any{}},
		{"delete owner webauthn", http.MethodDelete, "/api/v1/admin/users/" + owner.ID + "/webauthn/fake-cred", map[string]any{}},
		{"patch owner email", http.MethodPatch, "/api/v1/admin/users/" + owner.ID, map[string]any{"email": "hijack@example.com", "name": "Hijack"}},
		{"disable owner", http.MethodPatch, "/api/v1/admin/users/" + owner.ID + "/state", map[string]any{"state": "inactive"}},
		{"delete owner", http.MethodDelete, "/api/v1/admin/users/" + owner.ID, map[string]any{}},
		{"revoke all owner sessions", http.MethodDelete, "/api/v1/admin/users/" + owner.ID + "/sessions", map[string]any{}},
		{"revoke single owner session", http.MethodDelete, "/api/v1/admin/sessions/" + ownerSessID, map[string]any{}},
		{"promote member to admin", http.MethodPatch, "/api/v1/admin/users/" + member.ID + "/role", map[string]any{"role": "admin"}},
		{"reset other admin password", http.MethodPost, "/api/v1/admin/users/" + admin2.ID + "/password", map[string]any{"password": "HackedPass123!"}},
		{"reset other admin mfa", http.MethodPost, "/api/v1/admin/users/" + admin2.ID + "/mfa/reset", map[string]any{}},
		{"patch other admin profile", http.MethodPatch, "/api/v1/admin/users/" + admin2.ID, map[string]any{"email": "admin2-x@example.com", "name": "X"}},
		{"delete other admin", http.MethodDelete, "/api/v1/admin/users/" + admin2.ID, map[string]any{}},
		{"download db backup as non-owner", http.MethodPost, "/api/v1/admin/ops/backup", map[string]any{}},
	}
	for _, tc := range ownerChecks {
		rr := h.doJSON(tc.method, tc.path, tc.body, map[string]string{"X-CSRF-Token": adm1CSRF})
		if rr.Code != http.StatusForbidden || decodeAPIError(t, rr) != "owner_required" {
			t.Fatalf("%s: got %d %s, want 403 owner_required", tc.name, rr.Code, rr.Body.String())
		}
	}

	// admin1 CAN still manage a regular member when privileged.
	okReset := h.doJSON(http.MethodPost, "/api/v1/admin/users/"+member.ID+"/password", map[string]any{"password": "NewMemberPass123!"}, map[string]string{"X-CSRF-Token": adm1CSRF})
	if okReset.Code != http.StatusOK {
		t.Fatalf("admin1 reset member password = %d %s", okReset.Code, okReset.Body.String())
	}

	// 3. Switch back to owner, expire privileged window, and verify 403 reauth_required on sensitive operations.
	h.cookies = map[string]*http.Cookie{}
	lp2 := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lp2.Body.String())},
		"email":    {"owner@example.com"},
		"password": {"OwnerPass123!"},
	}, nil)
	ownerCSRF2 := h.bootstrapCSRF(t)

	// Create an OIDC client while privileged so we can test client secret reset after expiry.
	clientResp := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name":                "SecApp",
		"redirect_uris":              []string{"https://app.example.com/cb"},
		"token_endpoint_auth_method": "client_secret_basic",
	}, map[string]string{"X-CSRF-Token": ownerCSRF2})
	if clientResp.Code != http.StatusCreated {
		t.Fatalf("create client = %d %s", clientResp.Code, clientResp.Body.String())
	}
	var createdClient struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
	}
	mustDecodeJSON(t, clientResp, &createdClient)

	// Expire owner's privileged window beyond auth.PrivilegedWindow.
	sessionsNow, err := h.st.ListActiveSessionsByUser(ctx, owner.ID)
	if err != nil || len(sessionsNow) == 0 {
		t.Fatal("missing owner session")
	}
	staleAt := time.Now().UTC().Add(-(auth.PrivilegedWindow + 5*time.Minute))
	for _, s := range sessionsNow {
		if err := h.st.UpdateSessionReauth(ctx, s.ID, staleAt); err != nil {
			t.Fatal(err)
		}
	}

	reauthChecks := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"owner transfer", http.MethodPost, "/api/v1/admin/owner", map[string]any{"user_id": admin1.ID}},
		{"db backup", http.MethodPost, "/api/v1/admin/ops/backup", map[string]any{}},
		{"oidc key rotate", http.MethodPost, "/api/v1/admin/ops/keys/rotate", map[string]any{}},
		{"user password reset", http.MethodPost, "/api/v1/admin/users/" + member.ID + "/password", map[string]any{"password": "AnotherPass123!"}},
		{"user mfa reset", http.MethodPost, "/api/v1/admin/users/" + member.ID + "/mfa/reset", map[string]any{}},
		{"user webauthn delete", http.MethodDelete, "/api/v1/admin/users/" + member.ID + "/webauthn/cid", map[string]any{}},
		{"user role change", http.MethodPatch, "/api/v1/admin/users/" + member.ID + "/role", map[string]any{"role": "admin"}},
		{"user email change", http.MethodPatch, "/api/v1/admin/users/" + member.ID, map[string]any{"email": "member2@example.com", "name": "Member"}},
		{"user delete", http.MethodDelete, "/api/v1/admin/users/" + member.ID, map[string]any{}},
		{"client secret reset", http.MethodPost, "/api/v1/admin/clients/" + createdClient.Client.ClientID + "/secret/reset", map[string]any{}},
	}
	for _, tc := range reauthChecks {
		rr := h.doJSON(tc.method, tc.path, tc.body, map[string]string{"X-CSRF-Token": ownerCSRF2})
		if rr.Code != http.StatusForbidden || decodeAPIError(t, rr) != "reauth_required" {
			t.Fatalf("stale privileged %s: got %d %s, want 403 reauth_required", tc.name, rr.Code, rr.Body.String())
		}
	}

	// After re-authenticating, owner succeeds in rotating key and transferring ownership.
	reauthResp := h.doJSON(http.MethodPost, "/api/v1/me/reauth", map[string]any{"password": "OwnerPass123!"}, map[string]string{"X-CSRF-Token": ownerCSRF2})
	if reauthResp.Code != http.StatusOK {
		t.Fatalf("reauth = %d %s", reauthResp.Code, reauthResp.Body.String())
	}
	rotResp := h.doJSON(http.MethodPost, "/api/v1/admin/ops/keys/rotate", map[string]any{}, map[string]string{"X-CSRF-Token": ownerCSRF2})
	if rotResp.Code != http.StatusOK {
		t.Fatalf("rotate after reauth = %d %s", rotResp.Code, rotResp.Body.String())
	}
	okTx := h.doJSON(http.MethodPost, "/api/v1/admin/owner", map[string]any{"user_id": admin1.ID}, map[string]string{"X-CSRF-Token": ownerCSRF2})
	if okTx.Code != http.StatusOK {
		t.Fatalf("owner transfer after reauth = %d %s", okTx.Code, okTx.Body.String())
	}
}

// TestSecurityItem2EmailChangeReauthAndAdminEmailsGuard verifies audit item #2:
// - Changing email via PATCH /api/v1/me/profile or email-change endpoints requires IsPrivileged(sess).
// - Regular users cannot change their email to an address in ADMIN_EMAILS.
// - Unverified accounts matching ADMIN_EMAILS do NOT gain admin privileges.
func TestSecurityItem2EmailChangeReauthAndAdminEmailsGuard(t *testing.T) {
	h := newWebHarness(t, false)
	ctx := context.Background()

	// Configure ADMIN_EMAILS with a not-yet-registered email address.
	h.cfg.AdminEmails = map[string]bool{"boss@example.com": true}

	// Register bootstrap owner first.
	reg1 := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, reg1.Body.String())},
		"email":    {"owner@example.com"},
		"name":     {"Owner"},
		"password": {"OwnerPass123!"},
	}, nil)

	// 1. Even if an attacker directly registers using boss@example.com while EMAIL_VERIFICATION_ENABLED=false,
	//    their email is unverified (EmailVerifiedAt == nil), so IsAdmin MUST be false!
	h.cookies = map[string]*http.Cookie{}
	regBoss := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regBoss.Body.String())},
		"email":    {"boss@example.com"},
		"name":     {"Fake Boss"},
		"password": {"FakeBoss123!"},
	}, nil)
	dashDenied := h.do(http.MethodGet, "/api/v1/admin/dashboard", nil, nil)
	if dashDenied.Code != http.StatusForbidden {
		t.Fatalf("unverified ADMIN_EMAILS user accessed admin dashboard: %d %s", dashDenied.Code, dashDenied.Body.String())
	}

	// 2. Register a regular user and try to switch email to another ADMIN_EMAILS address.
	h.cfg.AdminEmails["ceo@example.com"] = true
	h.cookies = map[string]*http.Cookie{}
	regUser := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, regUser.Body.String())},
		"email":    {"alice@example.com"},
		"name":     {"Alice"},
		"password": {"AlicePass123!"},
	}, nil)
	alice, err := h.st.GetUserByEmail(ctx, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	aliceCSRF := h.bootstrapCSRF(t)

	// Attempting to change email to reserved ADMIN_EMAILS address must be blocked even while privileged.
	escResp := h.doJSON(http.MethodPatch, "/api/v1/me/profile", map[string]any{
		"email": "ceo@example.com",
		"name":  "Alice",
	}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if escResp.Code != http.StatusForbidden || decodeAPIError(t, escResp) != "reserved_admin_email" {
		t.Fatalf("profile patch to ADMIN_EMAILS = %d %s, want 403 reserved_admin_email", escResp.Code, escResp.Body.String())
	}

	// Expire Alice's privileged window.
	sessList, err := h.st.ListActiveSessionsByUser(ctx, alice.ID)
	if err != nil || len(sessList) == 0 {
		t.Fatal("missing alice session")
	}
	staleAt := time.Now().UTC().Add(-(auth.PrivilegedWindow + 5*time.Minute))
	_ = h.st.UpdateSessionReauth(ctx, sessList[0].ID, staleAt)

	// Changing display name WITHOUT changing email still succeeds without reauth.
	nameOnly := h.doJSON(http.MethodPatch, "/api/v1/me/profile", map[string]any{
		"email": "alice@example.com",
		"name":  "Alice Updated",
	}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if nameOnly.Code != http.StatusOK {
		t.Fatalf("name-only profile patch with stale privileged window = %d %s", nameOnly.Code, nameOnly.Body.String())
	}

	// Changing email via PATCH /api/v1/me/profile requires reauth.
	staleEmail := h.doJSON(http.MethodPatch, "/api/v1/me/profile", map[string]any{
		"email": "alice2@example.com",
		"name":  "Alice Updated",
	}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if staleEmail.Code != http.StatusForbidden || decodeAPIError(t, staleEmail) != "reauth_required" {
		t.Fatalf("stale profile email change = %d %s, want 403 reauth_required", staleEmail.Code, staleEmail.Body.String())
	}

	// Requesting verified email change also requires reauth.
	staleReq := h.doJSON(http.MethodPost, "/api/v1/me/email-change/request", map[string]any{
		"email": "alice2@example.com",
	}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if staleReq.Code != http.StatusForbidden || decodeAPIError(t, staleReq) != "reauth_required" {
		t.Fatalf("stale email-change request = %d %s, want 403 reauth_required", staleReq.Code, staleReq.Body.String())
	}

	// Confirming email change also requires reauth.
	staleConf := h.doJSON(http.MethodPost, "/api/v1/me/email-change/confirm", map[string]any{
		"email": "alice2@example.com",
		"code":  "123456",
	}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if staleConf.Code != http.StatusForbidden || decodeAPIError(t, staleConf) != "reauth_required" {
		t.Fatalf("stale email-change confirm = %d %s, want 403 reauth_required", staleConf.Code, staleConf.Body.String())
	}

	// After reauth, Alice can change to a normal (non-ADMIN_EMAILS) email.
	reauthResp := h.doJSON(http.MethodPost, "/api/v1/me/reauth", map[string]any{"password": "AlicePass123!"}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if reauthResp.Code != http.StatusOK {
		t.Fatalf("reauth = %d %s", reauthResp.Code, reauthResp.Body.String())
	}
	okEmail := h.doJSON(http.MethodPatch, "/api/v1/me/profile", map[string]any{
		"email": "alice2@example.com",
		"name":  "Alice Updated",
	}, map[string]string{"X-CSRF-Token": aliceCSRF})
	if okEmail.Code != http.StatusOK {
		t.Fatalf("profile email change after reauth = %d %s", okEmail.Code, okEmail.Body.String())
	}

	// Once boss@example.com IS verified, ADMIN_EMAILS grants admin access as intended.
	bossUser, err := h.st.GetUserByEmail(ctx, "boss@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.MarkEmailVerified(ctx, bossUser.ID); err != nil {
		t.Fatal(err)
	}
	bossLoaded, _ := h.st.GetUserByID(ctx, bossUser.ID)
	if !h.srv.Auth.IsAdmin(ctx, bossLoaded) {
		t.Fatal("verified ADMIN_EMAILS user should be admin")
	}
}

func buildZipArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for k, v := range files {
		w, err := zw.Create(k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestSecurityItem3ThemeImportOwnerReauthAndXSS verifies audit item #3:
// - Theme upload is disabled by default (ALLOW_THEME_UPLOAD=false).
// - When enabled, only the Site Owner with an active privileged window can import/delete themes.
// - Uploaded ZIP packages cannot contain .js/.mjs, inline/script HTML, or active SVG payloads.
// - Theme SVGs are served with CSP: sandbox and Content-Disposition: attachment.
func TestSecurityItem3ThemeImportOwnerReauthAndXSS(t *testing.T) {
	h := newWebHarness(t, false)
	ctx := context.Background()

	// Bootstrap owner
	reg1 := h.do(http.MethodGet, "/registration", nil, nil)
	_ = h.do(http.MethodPost, "/registration", url.Values{
		"csrf":     {extractCSRF(t, reg1.Body.String())},
		"email":    {"owner@example.com"},
		"name":     {"Owner"},
		"password": {"OwnerPass123!"},
	}, nil)
	owner, _ := h.st.GetUserByEmail(ctx, "owner@example.com")
	ownerCSRF := h.bootstrapCSRF(t)

	// Create a non-owner admin
	_ = h.doJSON(http.MethodPost, "/api/v1/admin/users", map[string]any{
		"email": "admin2@example.com", "name": "Admin2", "password": "Admin2Pass123!",
	}, map[string]string{"X-CSRF-Token": ownerCSRF})
	admin2, _ := h.st.GetUserByEmail(ctx, "admin2@example.com")
	_ = h.doJSON(http.MethodPatch, "/api/v1/admin/users/"+admin2.ID+"/role", map[string]any{"role": "admin"}, map[string]string{"X-CSRF-Token": ownerCSRF})

	postThemeZip := func(csrf, name string, zipData []byte) *httptest.ResponseRecorder {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		_ = mw.WriteField("csrf", csrf)
		_ = mw.WriteField("name", name)
		fw, _ := mw.CreateFormFile("file", name+".zip")
		_, _ = fw.Write(zipData)
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/themes/import", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Origin", "https://id.example.com")
		for _, c := range h.cookies {
			if c.MaxAge >= 0 {
				req.AddCookie(c)
			}
		}
		rr := httptest.NewRecorder()
		h.handler.ServeHTTP(rr, req)
		return rr
	}

	safeZip := buildZipArchive(t, map[string]string{
		"theme.json":      `{"api_version":2,"mode":"spa","label":"Safe","entry":"index.html"}`,
		"index.html":      `<!DOCTYPE html><html><head><link rel="stylesheet" href="./assets/a.css"></head><body><div>ok</div></body></html>`,
		"assets/a.css":    `body{color:#000;}`,
	})

	// 1. Enable theme upload and verify non-owner admin is rejected with 403 owner_required.
	h.cfg.AllowThemeUpload = true
	h.cookies = map[string]*http.Cookie{}
	lp := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lp.Body.String())},
		"email":    {"admin2@example.com"},
		"password": {"Admin2Pass123!"},
	}, nil)
	adm2CSRF := h.bootstrapCSRF(t)
	if rr := postThemeZip(adm2CSRF, "safe-theme", safeZip); rr.Code != http.StatusForbidden || decodeAPIError(t, rr) != "owner_required" {
		t.Fatalf("non-owner theme import = %d %s, want 403 owner_required", rr.Code, rr.Body.String())
	}

	// 2. Owner with expired privileged window gets 403 reauth_required.
	h.cookies = map[string]*http.Cookie{}
	lp2 := h.do(http.MethodGet, "/login", nil, nil)
	_ = h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {extractCSRF(t, lp2.Body.String())},
		"email":    {"owner@example.com"},
		"password": {"OwnerPass123!"},
	}, nil)
	ownerCSRF2 := h.bootstrapCSRF(t)
	sessions, _ := h.st.ListActiveSessionsByUser(ctx, owner.ID)
	staleAt := time.Now().UTC().Add(-(auth.PrivilegedWindow + 5*time.Minute))
	for _, s := range sessions {
		_ = h.st.UpdateSessionReauth(ctx, s.ID, staleAt)
	}
	if rr := postThemeZip(ownerCSRF2, "safe-theme", safeZip); rr.Code != http.StatusForbidden || decodeAPIError(t, rr) != "reauth_required" {
		t.Fatalf("stale owner theme import = %d %s, want 403 reauth_required", rr.Code, rr.Body.String())
	}

	// 3. Reauth owner -> malicious ZIPs (.js, <script>, active .svg) are rejected.
	_ = h.doJSON(http.MethodPost, "/api/v1/me/reauth", map[string]any{"password": "OwnerPass123!"}, map[string]string{"X-CSRF-Token": ownerCSRF2})
	malicious := map[string][]byte{
		"evil-js": buildZipArchive(t, map[string]string{
			"theme.json":     `{"api_version":2,"mode":"spa","entry":"index.html"}`,
			"index.html":     `<html><body></body></html>`,
			"assets/evil.js": `fetch('/api/v1/admin/users')`,
		}),
		"evil-html": buildZipArchive(t, map[string]string{
			"theme.json": `{"api_version":2,"mode":"spa","entry":"index.html"}`,
			"index.html": `<html><body onload="alert(1)"></body></html>`,
		}),
		"evil-svg": buildZipArchive(t, map[string]string{
			"theme.json":      `{"api_version":2,"mode":"spa","entry":"index.html"}`,
			"index.html":      `<html><body></body></html>`,
			"assets/xss.svg":  `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`,
		}),
	}
	for name, z := range malicious {
		if rr := postThemeZip(ownerCSRF2, name, z); rr.Code != http.StatusBadRequest || decodeAPIError(t, rr) != "invalid_theme_package" {
			t.Fatalf("malicious zip %s = %d %s, want 400 invalid_theme_package", name, rr.Code, rr.Body.String())
		}
	}

	// 4. Built-in theme SVG is served with sandbox CSP and attachment disposition.
	svgRR := h.do(http.MethodGet, "/themes-assets/mc/oak-left.svg", nil, nil)
	if svgRR.Code != http.StatusOK || svgRR.Header().Get("Content-Security-Policy") != "sandbox" || !strings.HasPrefix(svgRR.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("built-in svg headers = %d csp=%q cd=%q", svgRR.Code, svgRR.Header().Get("Content-Security-Policy"), svgRR.Header().Get("Content-Disposition"))
	}
}

// TestSecurityItem4OutboundSSRFAndRedirectDefense verifies audit item #4:
// - Configuring loopback / cloud metadata / unapproved private IPs for SMTP, S3, or GateCHA is blocked.
// - Integration connectivity tests never leak raw upstream response bodies to the API response.
// - S3 client refuses 3xx redirects.
func TestSecurityItem4OutboundSSRFAndRedirectDefense(t *testing.T) {
	h := newWebHarness(t, false)
	csrf := h.bootstrapCSRF(t)

	reg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "owner@example.com",
		"name":     "Owner",
		"password": "OwnerPass123!",
	}, map[string]string{"X-CSRF-Token": csrf})
	if reg.Code != http.StatusCreated {
		t.Fatalf("reg = %d %s", reg.Code, reg.Body.String())
	}
	admCSRF := h.bootstrapCSRF(t)

	// 1. Pre-save SSRF rejections for S3, GateCHA, SMTP.
	ssrfCases := []struct {
		name string
		path string
		body map[string]any
	}{
		{"S3 cloud metadata", "/api/v1/admin/config/s3", map[string]any{"endpoint": "http://169.254.169.254", "bucket": "b"}},
		{"S3 loopback", "/api/v1/admin/config/s3", map[string]any{"endpoint": "http://127.0.0.1:9000", "bucket": "b"}},
		{"S3 private RFC1918", "/api/v1/admin/config/s3", map[string]any{"endpoint": "http://10.0.0.5:9000", "bucket": "b"}},
		{"GateCHA metadata", "/api/v1/admin/config/gatecha", map[string]any{"public_url": "https://cap.example.com", "internal_url": "http://169.254.169.254/latest"}},
		{"GateCHA localhost", "/api/v1/admin/config/gatecha", map[string]any{"public_url": "https://cap.example.com", "internal_url": "http://localhost:18084"}},
		{"SMTP loopback", "/api/v1/admin/config/smtp", map[string]any{"smtp_uri": "smtp://127.0.0.1:25/", "smtp_from": "a@example.com"}},
		{"SMTP cloud metadata", "/api/v1/admin/config/smtp", map[string]any{"smtp_uri": "smtp://169.254.169.254:25/", "smtp_from": "a@example.com"}},
	}
	for _, tc := range ssrfCases {
		rr := h.doJSON(http.MethodPatch, tc.path, tc.body, map[string]string{"X-CSRF-Token": admCSRF})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d %s, want 400", tc.name, rr.Code, rr.Body.String())
		}
	}

	// 2. Allowlisted private CIDR allows private S3/GateCHA config, while metadata stays blocked.
	h.cfg.OutboundAllowCIDRs = safenet.ParseCIDRList("10.0.0.0/8")
	allowPriv := h.doJSON(http.MethodPatch, "/api/v1/admin/config/s3", map[string]any{
		"endpoint": "http://10.0.0.5:9000", "bucket": "b", "access_key": "ak", "secret_key": "sk",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if allowPriv.Code != http.StatusOK {
		t.Fatalf("allowlisted private S3 = %d %s, want 200", allowPriv.Code, allowPriv.Body.String())
	}
	stillMeta := h.doJSON(http.MethodPatch, "/api/v1/admin/config/s3", map[string]any{
		"endpoint": "http://169.254.169.254", "bucket": "b",
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if stillMeta.Code != http.StatusBadRequest {
		t.Fatalf("metadata must stay blocked even with allowlist: %d %s", stillMeta.Code, stillMeta.Body.String())
	}

	// 3. GateCHA test endpoint MUST NOT echo raw upstream response body to the client.
	h.srv.Captcha.Configure("gk_secret", "https://cap.example.com", "https://cap.example.com")
	h.srv.Captcha.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Body:       io.NopCloser(strings.NewReader("INTERNAL_SECRET_BANNER_AWS_IAM_CREDS")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	gcTest := h.doJSON(http.MethodPost, "/api/v1/admin/config/gatecha/test", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if gcTest.Code != http.StatusBadRequest {
		t.Fatalf("gatecha test = %d %s", gcTest.Code, gcTest.Body.String())
	}
	if strings.Contains(gcTest.Body.String(), "INTERNAL_SECRET_BANNER") {
		t.Fatalf("gatecha test leaked raw upstream body: %s", gcTest.Body.String())
	}
	if !strings.Contains(gcTest.Body.String(), "HTTP 403") {
		t.Fatalf("expected sanitized HTTP status in response, got: %s", gcTest.Body.String())
	}

	// 4. S3 default HTTPClient refuses 3xx redirects without following SigV4-signed requests.
	redirected := false
	s3HC := safenet.DefaultPolicy().NewHTTPClient(5 * time.Second)
	s3HC.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/followed" {
			redirected = true
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
				Request:    r,
			}, nil
		}
		hdr := make(http.Header)
		hdr.Set("Location", "https://internal.example.com/followed")
		return &http.Response{
			StatusCode: http.StatusFound,
			Body:       io.NopCloser(strings.NewReader("")),
			Header:     hdr,
			Request:    r,
		}, nil
	})
	h.srv.S3.Configure("https://s3.example.com", "bkt", "us-east-1", "ak", "sk", "")
	h.srv.S3.HTTPClient = s3HC
	s3Test := h.doJSON(http.MethodPost, "/api/v1/admin/config/s3/test", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if s3Test.Code != http.StatusBadRequest || redirected || !strings.Contains(s3Test.Body.String(), "重定向") {
		t.Fatalf("S3 test must reject redirect without following: code=%d redirected=%v body=%s", s3Test.Code, redirected, s3Test.Body.String())
	}
}

// TestSecurityItem5ClientIPProxyTrust verifies audit item #5:
// - With default settings (TRUST_PROXY=false, no TRUSTED_PROXY_CIDRS), proxy headers are ignored.
// - With TRUST_PROXY=true (single-hop legacy mode), rightmost XFF IP is used (defeating client spoofing).
// - With TRUSTED_PROXY_CIDRS, headers are only honored from trusted peers and stripped right-to-left.
func TestSecurityItem5ClientIPProxyTrust(t *testing.T) {
	h := newWebHarness(t, false)

	mkReq := func(remoteAddr string, xff []string, xri string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/login", nil)
		r.RemoteAddr = remoteAddr
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if xri != "" {
			r.Header.Set("X-Real-IP", xri)
		}
		return r
	}

	// 1. Default: TrustProxy=false, no CIDRs -> always ignore XFF & X-Real-IP.
	h.cfg.TrustProxy = false
	h.cfg.TrustedProxyCIDRs = nil
	if got := h.srv.clientIP(mkReq("198.51.100.10:54321", []string{"1.2.3.4"}, "5.6.7.8")); got != "198.51.100.10" {
		t.Fatalf("default mode clientIP = %q, want 198.51.100.10", got)
	}

	// 2. Single-hop TrustProxy=true without CIDRs -> use rightmost IP (ignores spoofed leftmost IP).
	h.cfg.TrustProxy = true
	h.cfg.TrustedProxyCIDRs = nil
	if got := h.srv.clientIP(mkReq("172.18.0.2:1234", []string{"9.9.9.9, 203.0.113.55"}, "")); got != "203.0.113.55" {
		t.Fatalf("legacy single-hop TrustProxy clientIP = %q, want 203.0.113.55", got)
	}

	// 3. TRUSTED_PROXY_CIDRS allowlist -> untrusted direct peer cannot spoof headers.
	h.cfg.TrustProxy = false
	h.cfg.TrustedProxyCIDRs = safenet.ParseCIDRList("10.0.0.0/8,172.16.0.0/12")
	if got := h.srv.clientIP(mkReq("198.51.100.9:9999", []string{"1.1.1.1"}, "2.2.2.2")); got != "198.51.100.9" {
		t.Fatalf("untrusted peer with spoofed XFF clientIP = %q, want 198.51.100.9", got)
	}

	// 4. Multi-hop trusted proxies -> strip trusted hops right-to-left and stop at real client IP.
	reqMulti := mkReq("172.18.0.2:443", []string{"8.8.8.8, 203.0.113.42", "10.0.1.5"}, "")
	if got := h.srv.clientIP(reqMulti); got != "203.0.113.42" {
		t.Fatalf("multi-hop trusted XFF clientIP = %q, want 203.0.113.42", got)
	}

	// 5. Malformed XFF entry falls back safely to RemoteAddr.
	reqBad := mkReq("172.18.0.2:443", []string{"1.2.3.4, not-an-ip"}, "")
	if got := h.srv.clientIP(reqBad); got != "172.18.0.2" {
		t.Fatalf("malformed XFF clientIP = %q, want 172.18.0.2", got)
	}

	// 6. Trusted peer without XFF falls back to X-Real-IP.
	if got := h.srv.clientIP(mkReq("172.18.0.2:443", nil, "203.0.113.77")); got != "203.0.113.77" {
		t.Fatalf("trusted X-Real-IP clientIP = %q, want 203.0.113.77", got)
	}
}

// TestSecurityItem7ReauthAndChangePasswordRateLimit verifies audit item #7:
// - All reauth entrypoints (/api/v1/auth/login reauth:true, /login reauth=1, /api/v1/me/reauth)
//   share the unified rate limit inside Service.ReauthenticatePassword.
// - POST /api/v1/me/password is also rate-limited against current-password brute force.
func TestSecurityItem7ReauthAndChangePasswordRateLimit(t *testing.T) {
	h := newWebHarness(t, false)
	csrf := h.bootstrapCSRF(t)

	reg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "victim@example.com",
		"name":     "Victim",
		"password": "RealPassword123!",
	}, map[string]string{"X-CSRF-Token": csrf})
	if reg.Code != http.StatusCreated {
		t.Fatalf("reg = %d %s", reg.Code, reg.Body.String())
	}
	userCSRF := h.bootstrapCSRF(t)

	// 1. Exhaust 10 attempts via POST /api/v1/auth/login with reauth:true (previously unlimited!).
	for i := 0; i < 10; i++ {
		rr := h.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{
			"reauth":   true,
			"password": "WrongGuessPassword1!",
		}, map[string]string{"X-CSRF-Token": userCSRF})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: got %d %s, want 400", i+1, rr.Code, rr.Body.String())
		}
	}

	// 11th attempt via JSON /api/v1/auth/login must return 429 rate_limited.
	rlJSON := h.doJSON(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"reauth":   true,
		"password": "RealPassword123!",
	}, map[string]string{"X-CSRF-Token": userCSRF})
	if rlJSON.Code != http.StatusTooManyRequests || decodeAPIError(t, rlJSON) != "rate_limited" {
		t.Fatalf("11th JSON reauth = %d %s, want 429 rate_limited", rlJSON.Code, rlJSON.Body.String())
	}

	// SSR POST /login with reauth=1 must ALSO be rate-limited immediately (shared bucket).
	ssrRR := h.do(http.MethodPost, "/login", url.Values{
		"csrf":     {userCSRF},
		"reauth":   {"1"},
		"password": {"RealPassword123!"},
	}, nil)
	if !strings.Contains(ssrRR.Body.String(), auth.ErrRateLimited.Error()) {
		t.Fatalf("SSR reauth should show rate limit error, got %d %s", ssrRR.Code, ssrRR.Body.String())
	}

	// 2. POST /api/v1/me/password must also enforce rate limiting on current_password guesses.
	for i := 0; i < 10; i++ {
		rr := h.doJSON(http.MethodPost, "/api/v1/me/password", map[string]any{
			"current_password": "WrongCurrent123!",
			"new_password":     "NewStrongPass456!",
		}, map[string]string{"X-CSRF-Token": userCSRF})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("pwchg attempt %d: got %d %s, want 400", i+1, rr.Code, rr.Body.String())
		}
	}
	rlPW := h.doJSON(http.MethodPost, "/api/v1/me/password", map[string]any{
		"current_password": "RealPassword123!",
		"new_password":     "NewStrongPass456!",
	}, map[string]string{"X-CSRF-Token": userCSRF})
	if rlPW.Code != http.StatusTooManyRequests || decodeAPIError(t, rlPW) != "rate_limited" {
		t.Fatalf("11th password change = %d %s, want 429 rate_limited", rlPW.Code, rlPW.Body.String())
	}
}

// TestSecurityItem9OIDCBoundariesAndRedirectSafe verifies audit item #9:
// - redirectSafe never redirects to external origins or protocol-relative URLs.
// - OIDC client registration rejects dangerous redirect URI schemes, #fragments, and non-loopback http:// in HTTPS mode.
// - OIDC post-logout redirect only allows registered post_logout_redirect_uris (including appended ?state=...).
func TestSecurityItem9OIDCBoundariesAndRedirectSafe(t *testing.T) {
	h := newWebHarness(t, false)
	csrf := h.bootstrapCSRF(t)

	// 1. redirectSafe blocks external & scheme-relative URLs and falls back to PublicBaseURL + "/".
	for _, target := range []string{
		"https://evil.example.com/phish",
		"http://evil.example.com/phish",
		"//evil.example.com/phish",
		"/\\evil.example.com/phish",
		"javascript:alert(1)",
	} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://id.example.com/", nil)
		h.srv.redirectSafe(rr, req, target)
		if loc := rr.Header().Get("Location"); loc != "https://id.example.com/" {
			t.Fatalf("redirectSafe(%q) -> %q, want https://id.example.com/", target, loc)
		}
	}
	// Local relative & same-origin URLs remain allowed.
	rrSame := httptest.NewRecorder()
	h.srv.redirectSafe(rrSame, httptest.NewRequest(http.MethodGet, "https://id.example.com/", nil), "/settings?tab=security")
	if loc := rrSame.Header().Get("Location"); loc != "/settings?tab=security" {
		t.Fatalf("redirectSafe relative -> %q", loc)
	}

	// 2. Register owner to test admin client URI validation.
	reg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "owner9@example.com",
		"name":     "Owner9",
		"password": "OwnerPassword123!",
	}, map[string]string{"X-CSRF-Token": csrf})
	if reg.Code != http.StatusCreated {
		t.Fatalf("owner reg = %d %s", reg.Code, reg.Body.String())
	}
	adminCSRF := h.bootstrapCSRF(t)

	badCases := []struct {
		name       string
		authMethod string
		uris       []string
	}{
		{"javascript_scheme", "client_secret_basic", []string{"javascript:alert(1)"}},
		{"data_scheme", "none", []string{"data:text/html,<script>alert(1)</script>"}},
		{"fragment", "client_secret_basic", []string{"https://app.example.com/cb#frag"}},
		{"non_loopback_http", "client_secret_basic", []string{"http://app.example.com/cb"}},
		{"custom_scheme_confidential", "client_secret_basic", []string{"myapp://callback"}},
	}
	for _, tc := range badCases {
		rr := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
			"client_name":                "Bad " + tc.name,
			"redirect_uris":              tc.uris,
			"token_endpoint_auth_method": tc.authMethod,
		}, map[string]string{"X-CSRF-Token": adminCSRF})
		if rr.Code != http.StatusBadRequest || decodeAPIError(t, rr) != "invalid_redirect_uris" {
			t.Fatalf("case %s: got %d %s, want 400 invalid_redirect_uris", tc.name, rr.Code, rr.Body.String())
		}
	}

	// Valid HTTPS, loopback http://localhost & 127.0.0.1, and custom native scheme for public client succeed.
	goodRR := h.doJSON(http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"client_name": "Good Native",
		"redirect_uris": []string{
			"https://app.example.com/cb",
			"http://localhost:3000/cb",
			"http://127.0.0.1:8080/cb",
			"myapp://auth/callback",
		},
		"post_logout_redirect_uris":  []string{"https://app.example.com/logged-out"},
		"token_endpoint_auth_method": "none",
	}, map[string]string{"X-CSRF-Token": adminCSRF})
	if goodRR.Code != http.StatusCreated {
		t.Fatalf("good client create = %d %s", goodRR.Code, goodRR.Body.String())
	}
	var created struct {
		Client struct {
			ClientID string `json:"client_id"`
		} `json:"client"`
	}
	_ = json.Unmarshal(goodRR.Body.Bytes(), &created)

	// 3. validateOIDCLogoutRedirect allows registered post_logout_redirect_uri (exact or + ?state=...)
	// and rejects unregistered external destinations.
	ctx := context.Background()
	if got := h.srv.validateOIDCLogoutRedirect(ctx, created.Client.ClientID, "https://app.example.com/logged-out"); got != "https://app.example.com/logged-out" {
		t.Fatalf("exact post-logout URI rejected: got %q", got)
	}
	if got := h.srv.validateOIDCLogoutRedirect(ctx, created.Client.ClientID, "https://app.example.com/logged-out?state=xyz"); got != "https://app.example.com/logged-out?state=xyz" {
		t.Fatalf("post-logout URI with state rejected: got %q", got)
	}
	if got := h.srv.validateOIDCLogoutRedirect(ctx, created.Client.ClientID, "https://evil.example.com/phish"); got != "" {
		t.Fatalf("unregistered external post-logout URI should be rejected, got %q", got)
	}
	if got := h.srv.validateOIDCLogoutRedirect(ctx, created.Client.ClientID, "https://app.example.com/logged-out?extra=1"); got != "" {
		t.Fatalf("post-logout URI with unexpected query param should be rejected, got %q", got)
	}
}

// TestSecurityItem10TransportCookiesAndCSRFBinding verifies audit item #10:
// - HTTPS mode sets Strict-Transport-Security and uses __Host- cookie prefixes with Secure+Path=/+no Domain.
// - HTTP mode omits HSTS and uses unprefixed cookie names.
// - Mutating requests missing Origin/Referer/Sec-Fetch-Site or sending Sec-Fetch-Site: same-site are rejected.
// - Forged/unsigned CSRF cookie values and pre-login/cross-session CSRF tokens are rejected.
func TestSecurityItem10TransportCookiesAndCSRFBinding(t *testing.T) {
	h := newWebHarness(t, false)

	// 1. HTTPS mode emits HSTS and __Host- CSRF cookie.
	bootRR := h.do(http.MethodGet, "/api/v1/bootstrap", nil, nil)
	if bootRR.Code != http.StatusOK {
		t.Fatalf("bootstrap = %d", bootRR.Code)
	}
	if hsts := bootRR.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=31536000") {
		t.Fatalf("missing or weak HSTS header under HTTPS: %q", hsts)
	}
	csrfCookie := h.csrfCookie()
	if csrfCookie == nil || csrfCookie.Name != "__Host-ianua_csrf" || !csrfCookie.Secure || csrfCookie.Path != "/" || csrfCookie.Domain != "" {
		t.Fatalf("unexpected CSRF cookie under HTTPS: %+v", csrfCookie)
	}
	anonCSRF := csrfCookie.Value

	// 2. Origin / Sec-Fetch-Site / Referer enforcement on mutating requests.
	sendRawMutation := func(headers map[string]string, csrfTok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrfTok)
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
		return rr
	}
	// Missing Origin, Referer, and Sec-Fetch-Site must be rejected (403 origin_mismatch).
	if rr := sendRawMutation(nil, anonCSRF); rr.Code != http.StatusForbidden || decodeAPIError(t, rr) != "origin_mismatch" {
		t.Fatalf("mutation with no Origin/Referer/Sec-Fetch-Site = %d %s, want 403 origin_mismatch", rr.Code, rr.Body.String())
	}
	// Sibling subdomain Sec-Fetch-Site: same-site must be rejected.
	if rr := sendRawMutation(map[string]string{
		"Origin":         "https://id.example.com",
		"Sec-Fetch-Site": "same-site",
	}, anonCSRF); rr.Code != http.StatusForbidden || decodeAPIError(t, rr) != "origin_mismatch" {
		t.Fatalf("mutation with Sec-Fetch-Site=same-site = %d %s, want 403 origin_mismatch", rr.Code, rr.Body.String())
	}
	// Matching Referer fallback works when Origin is omitted.
	if rr := sendRawMutation(map[string]string{
		"Referer": "https://id.example.com/settings",
	}, anonCSRF); rr.Code != http.StatusOK {
		t.Fatalf("mutation with same-origin Referer = %d %s, want 200", rr.Code, rr.Body.String())
	}
	// Re-sync anonCSRF since logout rotated it.
	anonCSRF = h.bootstrapCSRF(t)

	// 3. Forged/unsigned double-submit cookie (cookie-tossing attack) must be rejected.
	forged := strings.Repeat("a", 48) + "." + strings.Repeat("b", 64)
	forgedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", strings.NewReader(`{}`))
	forgedReq.Header.Set("Content-Type", "application/json")
	forgedReq.Header.Set("Origin", "https://id.example.com")
	forgedReq.Header.Set("X-CSRF-Token", forged)
	forgedReq.AddCookie(&http.Cookie{Name: "__Host-ianua_csrf", Value: forged})
	forgedRR := httptest.NewRecorder()
	h.handler.ServeHTTP(forgedRR, forgedReq)
	if forgedRR.Code != http.StatusForbidden || decodeAPIError(t, forgedRR) != "csrf_invalid" {
		t.Fatalf("forged CSRF cookie = %d %s, want 403 csrf_invalid", forgedRR.Code, forgedRR.Body.String())
	}

	// 4. Register user -> session cookie uses __Host-ianua_session and pre-login anonCSRF cannot be reused!
	reg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "sec10@example.com",
		"name":     "Sec10",
		"password": "Sec10Password123!",
	}, map[string]string{"X-CSRF-Token": anonCSRF})
	if reg.Code != http.StatusCreated {
		t.Fatalf("reg = %d %s", reg.Code, reg.Body.String())
	}
	sessCookie := h.sessionCookie()
	if sessCookie == nil || sessCookie.Name != "__Host-ianua_session" || !sessCookie.Secure || !sessCookie.HttpOnly {
		t.Fatalf("unexpected session cookie under HTTPS: %+v", sessCookie)
	}

	// Attempting to reuse pre-login anonCSRF cookie + header with authenticated session must fail!
	replayReq := httptest.NewRequest(http.MethodPatch, "/api/v1/me/profile", strings.NewReader(`{"email":"sec10@example.com","name":"Hacked"}`))
	replayReq.Header.Set("Content-Type", "application/json")
	replayReq.Header.Set("Origin", "https://id.example.com")
	replayReq.Header.Set("X-CSRF-Token", anonCSRF)
	replayReq.AddCookie(sessCookie)
	replayReq.AddCookie(&http.Cookie{Name: "__Host-ianua_csrf", Value: anonCSRF})
	replayRR := httptest.NewRecorder()
	h.handler.ServeHTTP(replayRR, replayReq)
	if replayRR.Code != http.StatusForbidden || decodeAPIError(t, replayRR) != "csrf_invalid" {
		t.Fatalf("pre-login CSRF token replayed on authenticated session = %d %s, want 403 csrf_invalid", replayRR.Code, replayRR.Body.String())
	}

	// 5. HTTP mode omits HSTS and uses unprefixed cookie names.
	h.cfg.PublicBaseURL = "http://localhost:3000"
	httpBoot := httptest.NewRecorder()
	h.handler.ServeHTTP(httpBoot, httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap", nil))
	if hsts := httpBoot.Header().Get("Strict-Transport-Security"); hsts != "" {
		t.Fatalf("HTTP mode should not emit HSTS, got %q", hsts)
	}
	foundUnprefixed := false
	for _, c := range httpBoot.Result().Cookies() {
		if c.Name == CSRFCookie && !c.Secure {
			foundUnprefixed = true
		}
	}
	if !foundUnprefixed {
		t.Fatalf("HTTP mode should issue unprefixed non-Secure %s cookie, got %+v", CSRFCookie, httpBoot.Result().Cookies())
	}
}

// TestSecurityItem12GatechaProxyHidesAPIKey verifies audit item #12:
// - Auth pages and /api/v1/auth/flow never expose GATECHA_API_KEY or third-party GateCHA URLs.
// - GET /api/v1/auth/captcha/challenge proxies challenges server-side and enforces per-IP rate limiting.
func TestSecurityItem12GatechaProxyHidesAPIKey(t *testing.T) {
	h := newWebHarness(t, true)

	for _, ep := range []string{"/login", "/registration", "/recovery", "/api/v1/auth/flow?kind=login"} {
		rr := h.do(http.MethodGet, ep, nil, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", ep, rr.Code)
		}
		body := rr.Body.String()
		if strings.Contains(body, "gk_test") {
			t.Fatalf("GET %s leaked GateCHA API key", ep)
		}
		if strings.Contains(body, "cap.example.com") {
			t.Fatalf("GET %s should not expose external GateCHA public URL directly", ep)
		}
		if !strings.Contains(body, "/api/v1/auth/captcha/challenge") {
			t.Fatalf("GET %s missing backend proxy challenge URL", ep)
		}
	}

	// Proxy returns valid challenge JSON without leaking API key.
	chRR := h.do(http.MethodGet, "/api/v1/auth/captcha/challenge", nil, nil)
	if chRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/captcha/challenge = %d %s", chRR.Code, chRR.Body.String())
	}
	if !strings.Contains(chRR.Body.String(), `"challenge":"deadbeef"`) || strings.Contains(chRR.Body.String(), "gk_test") {
		t.Fatalf("unexpected proxied challenge payload: %s", chRR.Body.String())
	}

	// Exhaust 60/15m IP rate limit (1 already used above -> 59 more succeed, 61st returns 429).
	for i := 0; i < 59; i++ {
		if rr := h.do(http.MethodGet, "/api/v1/auth/captcha/challenge", nil, nil); rr.Code != http.StatusOK {
			t.Fatalf("challenge attempt %d = %d, want 200", i+2, rr.Code)
		}
	}
	rlRR := h.do(http.MethodGet, "/api/v1/auth/captcha/challenge", nil, nil)
	if rlRR.Code != http.StatusTooManyRequests || decodeAPIError(t, rlRR) != "rate_limited" {
		t.Fatalf("61st challenge request = %d %s, want 429 rate_limited", rlRR.Code, rlRR.Body.String())
	}
}

// TestSecurityItem13AuditPermsAndBackupLimit verifies audit item #13:
// - Admin user avatar upload writes admin.user.avatar_update audit log.
// - WebAuthn reauth finish writes auth.reauth.webauthn audit log (failure & success).
// - POST /api/v1/admin/ops/backup enforces concurrency lock (409) and per-user rate limit (429).
func TestSecurityItem13AuditPermsAndBackupLimit(t *testing.T) {
	h := newWebHarness(t, false)
	ctx := context.Background()
	csrf := h.bootstrapCSRF(t)

	// Register bootstrap owner.
	reg := h.doJSON(http.MethodPost, "/api/v1/auth/registration", map[string]any{
		"email":    "owner13@example.com",
		"name":     "Owner13",
		"password": "Owner13Password!",
	}, map[string]string{"X-CSRF-Token": csrf})
	if reg.Code != http.StatusCreated {
		t.Fatalf("reg = %d %s", reg.Code, reg.Body.String())
	}
	admCSRF := h.bootstrapCSRF(t)
	owner, _ := h.st.GetUserByEmail(ctx, "owner13@example.com")

	// 1. Admin user avatar upload records admin.user.avatar_update audit log.
	var mbuf bytes.Buffer
	mw := multipart.NewWriter(&mbuf)
	_ = mw.WriteField("csrf", admCSRF)
	fw, _ := mw.CreateFormFile("file", "u.png")
	_, _ = fw.Write(append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{1}, 32)...))
	_ = mw.Close()
	avReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/"+owner.ID+"/avatar", &mbuf)
	avReq.Header.Set("Content-Type", mw.FormDataContentType())
	avReq.Header.Set("Origin", "https://id.example.com")
	for _, c := range h.cookies {
		if c.MaxAge >= 0 {
			avReq.AddCookie(c)
		}
	}
	avRR := httptest.NewRecorder()
	h.handler.ServeHTTP(avRR, avReq)
	if avRR.Code != http.StatusOK {
		t.Fatalf("admin avatar upload = %d %s", avRR.Code, avRR.Body.String())
	}

	// 2. Failed WebAuthn reauth finish records auth.reauth.webauthn failure audit log.
	badWA := h.doJSON(http.MethodPost, "/api/v1/me/reauth/webauthn/finish", map[string]any{
		"challenge_id": "invalid-challenge",
		"credential":   map[string]any{"id": "bad"},
	}, map[string]string{"X-CSRF-Token": admCSRF})
	if badWA.Code != http.StatusBadRequest {
		t.Fatalf("bad webauthn reauth finish = %d %s", badWA.Code, badWA.Body.String())
	}

	logs, _, err := h.st.ListAuditLogsPaged(ctx, "", "", "", 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	hasAvatarAudit, hasWAReauthAudit := false, false
	for _, l := range logs {
		if l.Action == "admin.user.avatar_update" && l.Status == "success" {
			hasAvatarAudit = true
		}
		if l.Action == "auth.reauth.webauthn" && l.Status == "failure" {
			hasWAReauthAudit = true
		}
	}
	if !hasAvatarAudit {
		t.Fatal("missing admin.user.avatar_update audit log")
	}
	if !hasWAReauthAudit {
		t.Fatal("missing auth.reauth.webauthn audit log")
	}

	// 3. Concurrent backup returns 409 backup_in_progress when backupMu is held.
	h.srv.backupMu.Lock()
	busyRR := h.doJSON(http.MethodPost, "/api/v1/admin/ops/backup", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	h.srv.backupMu.Unlock()
	if busyRR.Code != http.StatusConflict || decodeAPIError(t, busyRR) != "backup_in_progress" {
		t.Fatalf("concurrent backup = %d %s, want 409 backup_in_progress", busyRR.Code, busyRR.Body.String())
	}

	// 4. Backup rate limit allows 3 backups per 10 minutes, rejects 4th with 429 rate_limited.
	for i := 0; i < 3; i++ {
		rr := h.doJSON(http.MethodPost, "/api/v1/admin/ops/backup", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
		if rr.Code != http.StatusOK || rr.Body.Len() == 0 {
			t.Fatalf("backup %d = %d len=%d", i+1, rr.Code, rr.Body.Len())
		}
	}
	rlBackup := h.doJSON(http.MethodPost, "/api/v1/admin/ops/backup", map[string]any{}, map[string]string{"X-CSRF-Token": admCSRF})
	if rlBackup.Code != http.StatusTooManyRequests || decodeAPIError(t, rlBackup) != "rate_limited" {
		t.Fatalf("4th backup = %d %s, want 429 rate_limited", rlBackup.Code, rlBackup.Body.String())
	}
}
