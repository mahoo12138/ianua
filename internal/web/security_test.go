package web

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"ianua/internal/auth"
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
