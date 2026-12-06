package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestMigrationsIdempotentAndCRUD(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ianua.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Re-open should be idempotent
	s, err = Open(path)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer s.Close()

	// Create user (case-insensitive unique email)
	u := &User{
		ID:           "user-1",
		Email:        "Alice@Example.com",
		Name:         "Alice",
		PasswordHash: "$argon2id$dummy",
		State:        "active",
	}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := s.CreateUser(ctx, &User{ID: "user-2", Email: "alice@example.com"}); err != ErrEmailExists {
		t.Fatalf("expected ErrEmailExists, got %v", err)
	}

	got, err := s.GetUserByEmail(ctx, "ALICE@EXAMPLE.COM")
	if err != nil || got.ID != "user-1" {
		t.Fatalf("GetUserByEmail: %+v, err=%v", got, err)
	}

	// Session + cascade delete
	sess := &Session{
		ID:        "sess-1",
		UserID:    u.ID,
		TokenHash: "hash-1",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := s.GetSessionByTokenHash(ctx, "hash-1"); err != nil {
		t.Fatalf("GetSessionByTokenHash: %v", err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := s.GetSessionByTokenHash(ctx, "hash-1"); err != ErrNotFound {
		t.Fatalf("expected session cascade delete, got %v", err)
	}
}

func TestClaimOwnerConcurrentRace(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	const n = 8
	var wg sync.WaitGroup
	wins := make(chan string, n)
	for i := 0; i < n; i++ {
		id := string(rune('a' + i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			won, err := s.ClaimOwnerIfUnset(ctx, id, "bootstrap")
			if err != nil {
				t.Errorf("ClaimOwnerIfUnset: %v", err)
				return
			}
			if won {
				wins <- id
			}
		}()
	}
	wg.Wait()
	close(wins)

	var winners []string
	for w := range wins {
		winners = append(winners, w)
	}
	if len(winners) != 1 {
		t.Fatalf("expected exactly 1 owner claim winner, got %d (%v)", len(winners), winners)
	}
	ownerID, ok, err := s.GetSetting(ctx, SettingOwnerID)
	if err != nil || !ok || ownerID != winners[0] {
		t.Fatalf("GetSetting owner_id = (%q, %v, %v), want %q", ownerID, ok, err, winners[0])
	}
}

func TestAuthRequestCodeSingleUse(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	c := &OIDCClient{
		ClientID:     "c1",
		ClientName:   "App",
		RedirectURIs: []string{"https://app.example.com/cb"},
		GrantTypes:   []string{"authorization_code"},
	}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	req := &OIDCAuthRequest{
		ID:           "req-1",
		ClientID:     "c1",
		RedirectURI:  "https://app.example.com/cb",
		ResponseType: "code",
		Scopes:       []string{"openid", "email"},
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
	}
	if err := s.CreateAuthRequest(ctx, req); err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}
	if err := s.SaveAuthRequestCode(ctx, "req-1", "codehash-1"); err != nil {
		t.Fatalf("SaveAuthRequestCode: %v", err)
	}
	consumed, err := s.ConsumeAuthRequestByCode(ctx, "codehash-1")
	if err != nil || consumed.ID != "req-1" {
		t.Fatalf("ConsumeAuthRequestByCode: %+v, %v", consumed, err)
	}
	// Second use must fail!
	if _, err := s.ConsumeAuthRequestByCode(ctx, "codehash-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound on code reuse, got %v", err)
	}
}

func TestMFATOTPStepReplayAndRecoveryCodeSingleUse(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	u := &User{
		ID:           "u-mfa-1",
		Email:        "mfa@example.com",
		Name:         "MFA User",
		PasswordHash: "hash",
		State:        "active",
	}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	if err := s.UpsertPendingTOTP(ctx, u.ID, []byte("enc-secret-1")); err != nil {
		t.Fatalf("UpsertPendingTOTP: %v", err)
	}
	// Replacing pending TOTP before verification must succeed.
	if err := s.UpsertPendingTOTP(ctx, u.ID, []byte("enc-secret-2")); err != nil {
		t.Fatalf("UpsertPendingTOTP overwrite pending: %v", err)
	}
	// Cannot consume step before activation.
	ok, err := s.ConsumeTOTPStep(ctx, u.ID, 100)
	if err != nil || ok {
		t.Fatalf("expected false before verify, got (%v, %v)", ok, err)
	}

	activated, err := s.ActivateUserTOTP(ctx, u.ID, 100)
	if err != nil || !activated {
		t.Fatalf("ActivateUserTOTP: (%v, %v)", activated, err)
	}
	// Second activation fails.
	if again, err := s.ActivateUserTOTP(ctx, u.ID, 101); err != nil || again {
		t.Fatalf("expected second ActivateUserTOTP false, got (%v, %v)", again, err)
	}
	// UpsertPendingTOTP refuses to overwrite verified TOTP.
	if err := s.UpsertPendingTOTP(ctx, u.ID, []byte("enc-secret-3")); err != ErrTOTPAlreadyVerified {
		t.Fatalf("expected ErrTOTPAlreadyVerified, got %v", err)
	}

	// Same or earlier step must be rejected; newer step succeeds once.
	if ok, err := s.ConsumeTOTPStep(ctx, u.ID, 100); err != nil || ok {
		t.Fatalf("expected replay at step 100 rejected, got (%v, %v)", ok, err)
	}
	if ok, err := s.ConsumeTOTPStep(ctx, u.ID, 99); err != nil || ok {
		t.Fatalf("expected older step 99 rejected, got (%v, %v)", ok, err)
	}
	if ok, err := s.ConsumeTOTPStep(ctx, u.ID, 101); err != nil || !ok {
		t.Fatalf("expected newer step 101 accepted, got (%v, %v)", ok, err)
	}
	if ok, err := s.ConsumeTOTPStep(ctx, u.ID, 101); err != nil || ok {
		t.Fatalf("expected replay at step 101 rejected, got (%v, %v)", ok, err)
	}

	// Recovery codes single-use & admin credential types.
	err = s.ReplaceRecoveryCodes(ctx, u.ID, []RecoveryCode{
		{ID: "rc-1", CodeHash: "h1"},
		{ID: "rc-2", CodeHash: "h2"},
	})
	if err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}
	unused, err := s.ListUnusedRecoveryCodes(ctx, u.ID)
	if err != nil || len(unused) != 2 {
		t.Fatalf("ListUnusedRecoveryCodes: %d, %v", len(unused), err)
	}
	creds, err := s.GetUserCredentialTypes(ctx, u)
	if err != nil {
		t.Fatalf("GetUserCredentialTypes: %v", err)
	}
	if len(creds) != 3 || creds[0] != "password" || creds[1] != "totp" || creds[2] != "lookup_secret" {
		t.Fatalf("unexpected creds: %v", creds)
	}

	if ok, err := s.ConsumeRecoveryCode(ctx, "rc-1"); err != nil || !ok {
		t.Fatalf("ConsumeRecoveryCode first: (%v, %v)", ok, err)
	}
	if ok, err := s.ConsumeRecoveryCode(ctx, "rc-1"); err != nil || ok {
		t.Fatalf("ConsumeRecoveryCode replay: (%v, %v)", ok, err)
	}
	if n, err := s.CountUnusedRecoveryCodes(ctx, u.ID); err != nil || n != 1 {
		t.Fatalf("CountUnusedRecoveryCodes = (%d, %v), want 1", n, err)
	}
}

func TestWebAuthnCredentialCRUDAndChallengeSingleUse(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	u := &User{
		ID:           "u-wa-1",
		Email:        "wa@example.com",
		Name:         "WA User",
		PasswordHash: "hash",
		State:        "active",
	}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	cPasskey := &WebAuthnCredential{
		ID:             "cred-pk-1",
		UserID:         u.ID,
		Kind:           "passkey",
		Name:           "MacBook Touch ID",
		CredentialID:   []byte{1, 2, 3, 4},
		PublicKey:      []byte{5, 6, 7, 8},
		Attestation:    "none",
		AAGUID:         make([]byte, 16),
		SignCount:      1,
		BackupEligible: true,
		BackupState:    true,
		Transports:     []string{"internal", "hybrid"},
	}
	cKey := &WebAuthnCredential{
		ID:           "cred-sk-1",
		UserID:       u.ID,
		Kind:         "webauthn",
		Name:         "YubiKey 5C",
		CredentialID: []byte{9, 10, 11, 12},
		PublicKey:    []byte{13, 14, 15, 16},
		Attestation:  "none",
		SignCount:    5,
		Transports:   []string{"usb", "nfc"},
	}
	if err := s.CreateWebAuthnCredential(ctx, cPasskey); err != nil {
		t.Fatalf("CreateWebAuthnCredential passkey: %v", err)
	}
	if err := s.CreateWebAuthnCredential(ctx, cKey); err != nil {
		t.Fatalf("CreateWebAuthnCredential webauthn: %v", err)
	}

	all, err := s.ListWebAuthnCredentialsByUser(ctx, u.ID)
	if err != nil || len(all) != 2 {
		t.Fatalf("ListWebAuthnCredentialsByUser = (%d, %v), want 2", len(all), err)
	}
	pks, err := s.ListWebAuthnCredentialsByUserAndKind(ctx, u.ID, "passkey")
	if err != nil || len(pks) != 1 || len(pks[0].Transports) != 2 {
		t.Fatalf("ListWebAuthnCredentialsByUserAndKind passkey = (%+v, %v)", pks, err)
	}
	byCred, err := s.GetWebAuthnCredentialByCredID(ctx, []byte{9, 10, 11, 12})
	if err != nil || byCred.ID != "cred-sk-1" || byCred.SignCount != 5 {
		t.Fatalf("GetWebAuthnCredentialByCredID = (%+v, %v)", byCred, err)
	}

	usedAt := time.Now().UTC()
	if err := s.UpdateWebAuthnCredentialUsage(ctx, "cred-sk-1", 6, true, false, false, usedAt); err != nil {
		t.Fatalf("UpdateWebAuthnCredentialUsage: %v", err)
	}
	updated, err := s.GetWebAuthnCredentialByCredID(ctx, []byte{9, 10, 11, 12})
	if err != nil || updated.SignCount != 6 || !updated.CloneWarning || updated.LastUsedAt == nil {
		t.Fatalf("updated credential mismatch: %+v, %v", updated, err)
	}

	creds, err := s.GetUserCredentialTypes(ctx, u)
	if err != nil {
		t.Fatalf("GetUserCredentialTypes: %v", err)
	}
	if len(creds) != 3 {
		t.Fatalf("expected password + passkey + webauthn, got %v", creds)
	}

	// Deleting under another user must fail with ErrNotFound.
	if err := s.DeleteWebAuthnCredential(ctx, "other-user", "cred-pk-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for cross-user delete, got %v", err)
	}
	if err := s.DeleteWebAuthnCredential(ctx, u.ID, "cred-pk-1"); err != nil {
		t.Fatalf("DeleteWebAuthnCredential: %v", err)
	}
	if n, err := s.CountWebAuthnCredentialsByUserAndKind(ctx, u.ID, "passkey"); err != nil || n != 0 {
		t.Fatalf("Count passkey after delete = (%d, %v)", n, err)
	}

	// Challenge is single-use and purpose-scoped.
	ch := &WebAuthnChallenge{
		ID:          "wa-ch-1",
		Purpose:     "login_passkey",
		UserID:      u.ID,
		SessionJSON: `{"challenge":"abc"}`,
		ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
	}
	if err := s.CreateWebAuthnChallenge(ctx, ch); err != nil {
		t.Fatalf("CreateWebAuthnChallenge: %v", err)
	}
	if _, err := s.ConsumeWebAuthnChallenge(ctx, "wa-ch-1", "register_passkey"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound on wrong purpose, got %v", err)
	}
	gotCh, err := s.ConsumeWebAuthnChallenge(ctx, "wa-ch-1", "login_passkey")
	if err != nil || gotCh.SessionJSON != `{"challenge":"abc"}` {
		t.Fatalf("ConsumeWebAuthnChallenge: %+v, %v", gotCh, err)
	}
	if _, err := s.ConsumeWebAuthnChallenge(ctx, "wa-ch-1", "login_passkey"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound on replay, got %v", err)
	}
}

func TestCleanupExpiredPrunesOldMailLogs(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	now := time.Now().UTC()
	if err := s.InsertMailLog(ctx, &MailLog{
		ID:           "mail-old",
		Recipient:    "old@example.com",
		TemplateType: "recovery_code",
		Subject:      "Old",
		Status:       "sent",
		CreatedAt:    now.Add(-(MailLogRetention + 24*time.Hour)),
	}); err != nil {
		t.Fatalf("InsertMailLog old: %v", err)
	}
	if err := s.InsertMailLog(ctx, &MailLog{
		ID:           "mail-recent",
		Recipient:    "new@example.com",
		TemplateType: "recovery_code",
		Subject:      "Recent",
		Status:       "sent",
		CreatedAt:    now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("InsertMailLog recent: %v", err)
	}

	if err := s.CleanupExpired(ctx); err != nil {
		t.Fatalf("CleanupExpired: %v", err)
	}

	logs, err := s.ListMailLogs(ctx, 10)
	if err != nil {
		t.Fatalf("ListMailLogs: %v", err)
	}
	if len(logs) != 1 || logs[0].ID != "mail-recent" {
		t.Fatalf("expected only mail-recent to remain, got %+v", logs)
	}
}

func TestPagedQueriesAndCounts(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	// Users pagination & search
	base := time.Now().UTC().Add(-time.Hour)
	for i := 1; i <= 5; i++ {
		name := "User"
		if i%2 == 0 {
			name = "TeamMember"
		}
		err := s.CreateUser(ctx, &User{
			ID:        uuidForTest("u", i),
			Email:     uuidForTest("user", i) + "@example.com",
			Name:      name,
			State:     "active",
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
			UpdatedAt: base.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("CreateUser %d: %v", i, err)
		}
	}
	uPage1, uTotal, err := s.ListUsersPaged(ctx, "", 1, 2)
	if err != nil || uTotal != 5 || len(uPage1) != 2 || uPage1[0].ID != "u-5" {
		t.Fatalf("ListUsersPaged page1 = (%d, total=%d, err=%v)", len(uPage1), uTotal, err)
	}
	uPage3, uTotal3, err := s.ListUsersPaged(ctx, "", 3, 2)
	if err != nil || uTotal3 != 5 || len(uPage3) != 1 || uPage3[0].ID != "u-1" {
		t.Fatalf("ListUsersPaged page3 = (%d, total=%d, err=%v)", len(uPage3), uTotal3, err)
	}
	uSearch, uSearchTotal, err := s.ListUsersPaged(ctx, "TeamMember", 1, 10)
	if err != nil || uSearchTotal != 2 || len(uSearch) != 2 {
		t.Fatalf("ListUsersPaged search = (%d, total=%d, err=%v)", len(uSearch), uSearchTotal, err)
	}

	// Clients pagination & count
	for i := 1; i <= 3; i++ {
		err := s.CreateClient(ctx, &OIDCClient{
			ClientID:     uuidForTest("cid", i),
			ClientName:   uuidForTest("App", i),
			RedirectURIs: []string{"https://app.example.com/cb"},
			GrantTypes:   []string{"authorization_code"},
			CreatedAt:    base.Add(time.Duration(i) * time.Minute),
			UpdatedAt:    base.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("CreateClient %d: %v", i, err)
		}
	}
	cTotal, err := s.CountClients(ctx)
	if err != nil || cTotal != 3 {
		t.Fatalf("CountClients = (%d, %v)", cTotal, err)
	}
	cPage2, cPagedTotal, err := s.ListClientsPaged(ctx, "", 2, 2)
	if err != nil || cPagedTotal != 3 || len(cPage2) != 1 || cPage2[0].ClientID != "cid-1" {
		t.Fatalf("ListClientsPaged = (%d, total=%d, err=%v)", len(cPage2), cPagedTotal, err)
	}
	cSearch, cSearchTotal, err := s.ListClientsPaged(ctx, "App-2", 1, 10)
	if err != nil || cSearchTotal != 1 || len(cSearch) != 1 || cSearch[0].ClientID != "cid-2" {
		t.Fatalf("ListClientsPaged search = (%d, total=%d, err=%v)", len(cSearch), cSearchTotal, err)
	}

	// Mail logs pagination, filter & counts
	for i := 1; i <= 4; i++ {
		st := "sent"
		if i == 2 || i == 4 {
			st = "failed"
		}
		err := s.InsertMailLog(ctx, &MailLog{
			ID:           uuidForTest("mail", i),
			Recipient:    uuidForTest("rcpt", i) + "@example.com",
			TemplateType: "recovery_code",
			Subject:      uuidForTest("Subj", i),
			Status:       st,
			CreatedAt:    base.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("InsertMailLog %d: %v", i, err)
		}
	}
	mTotal, mFailed, err := s.CountMailLogs(ctx)
	if err != nil || mTotal != 4 || mFailed != 2 {
		t.Fatalf("CountMailLogs = (%d, %d, %v)", mTotal, mFailed, err)
	}
	mFiltered, mFiltTotal, err := s.ListMailLogsPaged(ctx, "rcpt-4", "failed", 1, 10)
	if err != nil || mFiltTotal != 1 || len(mFiltered) != 1 || mFiltered[0].ID != "mail-4" {
		t.Fatalf("ListMailLogsPaged filter = (%d, total=%d, err=%v)", len(mFiltered), mFiltTotal, err)
	}
}

func uuidForTest(prefix string, n int) string {
	return prefix + "-" + string(rune('0'+n))
}

func TestGroupsPortalSessionsConsentsAndInvitations(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	// Users & Groups CRUD + case-insensitive uniqueness
	u := &User{ID: "u-g-1", Email: "alice@example.com", Name: "Alice", State: "active", Role: "admin"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	uLoaded, err := s.GetUserByID(ctx, u.ID)
	if err != nil || uLoaded.Role != "admin" {
		t.Fatalf("GetUserByID role = (%+v, %v)", uLoaded, err)
	}
	if err := s.CreateGroup(ctx, &Group{ID: "g-1", Name: "Engineers", Description: "Eng"}); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := s.CreateGroup(ctx, &Group{ID: "g-dup", Name: "engineers"}); err != ErrGroupExists {
		t.Fatalf("expected ErrGroupExists on case-insensitive duplicate, got %v", err)
	}
	if err := s.SetUserGroups(ctx, u.ID, []string{"g-1", "missing-group"}); err != nil {
		t.Fatalf("SetUserGroups: %v", err)
	}
	names, err := s.ListUserGroupNames(ctx, u.ID)
	if err != nil || len(names) != 1 || names[0] != "Engineers" {
		t.Fatalf("ListUserGroupNames = (%v, %v)", names, err)
	}

	// Portal & ACL clients
	if err := s.CreateClient(ctx, &OIDCClient{
		ClientID: "c-open", ClientName: "Wiki", RedirectURIs: []string{"https://wiki.example.com/cb"},
		ClientURI: "https://wiki.example.com", ShowInPortal: true, AccessPolicy: "all",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateClient(ctx, &OIDCClient{
		ClientID: "c-restricted", ClientName: "Ops", RedirectURIs: []string{"https://ops.example.com/cb"},
		ClientURI: "https://ops.example.com", ShowInPortal: true, AccessPolicy: "groups",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClientAllowedGroups(ctx, "c-restricted", []string{"g-1"}); err != nil {
		t.Fatal(err)
	}
	allowed, err := s.UserAllowedForClient(ctx, u.ID, "c-restricted")
	if err != nil || !allowed {
		t.Fatalf("UserAllowedForClient = (%v, %v), want true", allowed, err)
	}
	portalApps, err := s.ListPortalClientsForUser(ctx, u.ID)
	if err != nil || len(portalApps) != 2 {
		t.Fatalf("ListPortalClientsForUser = (%d, %v), want 2", len(portalApps), err)
	}
	// Remove user from g-1 -> denied and excluded from portal list
	if err := s.SetUserGroups(ctx, u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if allowed, _ := s.UserAllowedForClient(ctx, u.ID, "c-restricted"); allowed {
		t.Fatal("expected user without group to be denied")
	}
	portalApps2, _ := s.ListPortalClientsForUser(ctx, u.ID)
	if len(portalApps2) != 1 || portalApps2[0].ClientID != "c-open" {
		t.Fatalf("ListPortalClientsForUser after removal = %+v", portalApps2)
	}

	// Sliding sessions & RevokeUserSession
	now := time.Now().UTC()
	sess := &Session{
		ID: "s-slide", UserID: u.ID, TokenHash: "th-slide",
		ExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(10 * time.Hour), LastSeenAt: now,
	}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchSession(ctx, sess.ID, now.Add(30*time.Minute), now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	sGot, err := s.GetSessionByTokenHash(ctx, "th-slide")
	if err != nil || sGot.AbsoluteExpiresAt.IsZero() || sGot.ExpiresAt.Before(now.Add(90*time.Minute)) {
		t.Fatalf("TouchSession did not update: %+v, err=%v", sGot, err)
	}
	if err := s.RevokeUserSession(ctx, "other-user", sess.ID); err != ErrNotFound {
		t.Fatalf("RevokeUserSession wrong user = %v, want ErrNotFound", err)
	}
	if err := s.RevokeUserSession(ctx, u.ID, sess.ID); err != nil {
		t.Fatalf("RevokeUserSession: %v", err)
	}

	// Consents list & delete
	if err := s.UpsertConsent(ctx, u.ID, "c-open", []string{"openid", "groups"}, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	consents, err := s.ListUserConsents(ctx, u.ID)
	if err != nil || len(consents) != 1 || consents[0].ClientName != "Wiki" {
		t.Fatalf("ListUserConsents = (%+v, %v)", consents, err)
	}
	if err := s.DeleteConsent(ctx, u.ID, "c-open"); err != nil {
		t.Fatalf("DeleteConsent: %v", err)
	}

	// Atomic Invitation consumption + rollback on duplicate email
	if err := s.CreateInvitation(ctx, &Invitation{
		ID: "inv-1", TokenHash: "invhash-1", MaxUses: 1, GroupIDs: []string{"g-1"},
	}); err != nil {
		t.Fatal(err)
	}
	// Duplicate email must fail AND keep used_count at 0
	err = s.CreateUserWithInvitation(ctx, &User{ID: "u-dup", Email: "alice@example.com"}, "inv-1", []string{"g-1"}, now)
	if err != ErrEmailExists {
		t.Fatalf("expected ErrEmailExists rollback, got %v", err)
	}
	invAfterDup, _ := s.GetInvitationByID(ctx, "inv-1")
	if invAfterDup.UsedCount != 0 {
		t.Fatalf("invitation used_count should roll back on user insert failure, got %d", invAfterDup.UsedCount)
	}
	// Valid invited user succeeds & joins g-1
	if err := s.CreateUserWithInvitation(ctx, &User{ID: "u-bob", Email: "bob@example.com"}, "inv-1", []string{"g-1"}, now); err != nil {
		t.Fatalf("CreateUserWithInvitation bob: %v", err)
	}
	bobGroups, _ := s.ListUserGroupNames(ctx, "u-bob")
	if len(bobGroups) != 1 || bobGroups[0] != "Engineers" {
		t.Fatalf("expected Bob in Engineers group, got %v", bobGroups)
	}
	// Second use fails with ErrInvitationExhausted
	err = s.CreateUserWithInvitation(ctx, &User{ID: "u-charlie", Email: "charlie@example.com"}, "inv-1", nil, now)
	if err != ErrInvitationExhausted {
		t.Fatalf("expected ErrInvitationExhausted, got %v", err)
	}
}

func TestMilestone4AuditRotateBackupAndSettings(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	// 1. Audit logs insert, paged query, user activity & 90-day retention cleanup
	if err := s.InsertAuditLog(ctx, &AuditLog{
		ID: "aud-1", ActorID: "u1", ActorEmail: "u1@example.com",
		TargetType: "user", TargetID: "u1", Action: "auth.login.password",
		Status: "success", IP: "1.2.3.4", UserAgent: "ua", DetailJSON: `{}`,
	}); err != nil {
		t.Fatalf("InsertAuditLog aud-1: %v", err)
	}
	if err := s.InsertAuditLog(ctx, &AuditLog{
		ID: "aud-2", ActorID: "u2", ActorEmail: "u2@example.com",
		TargetType: "config", TargetID: "smtp", Action: "admin.config.smtp.update",
		Status: "failure", IP: "5.6.7.8", UserAgent: "ua", DetailJSON: `{"err":"bad"}`,
	}); err != nil {
		t.Fatalf("InsertAuditLog aud-2: %v", err)
	}
	oldTS := time.Now().UTC().Add(-95 * 24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (id, actor_id, actor_email, target_id, target_type, action, status, ip, user_agent, detail_json, created_at)
		VALUES ('aud-old', 'u1', 'u1@example.com', 'u1', 'user', 'auth.logout', 'success', '', '', '{}', ?)
	`, oldTS); err != nil {
		t.Fatal(err)
	}

	items, total, err := s.ListAuditLogsPaged(ctx, "smtp", "admin.config", "failure", 1, 10)
	if err != nil || total != 1 || len(items) != 1 || items[0].ID != "aud-2" {
		t.Fatalf("ListAuditLogsPaged = (%+v, %d, %v)", items, total, err)
	}
	u1Act, err := s.ListUserSecurityActivity(ctx, "u1", 10)
	if err != nil || len(u1Act) != 2 {
		t.Fatalf("ListUserSecurityActivity before cleanup = (%d, %v)", len(u1Act), err)
	}
	if err := s.CleanupExpired(ctx); err != nil {
		t.Fatalf("CleanupExpired: %v", err)
	}
	u1ActAfter, _ := s.ListUserSecurityActivity(ctx, "u1", 10)
	if len(u1ActAfter) != 1 || u1ActAfter[0].ID != "aud-1" {
		t.Fatalf("expected expired audit log (>90d) pruned, got %+v", u1ActAfter)
	}

	// 2. DeleteSettings
	_ = s.SetSetting(ctx, "cfg_a", "1")
	_ = s.SetSetting(ctx, "cfg_b", "2")
	if err := s.DeleteSettings(ctx, "cfg_a"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.GetSetting(ctx, "cfg_a"); ok {
		t.Fatal("cfg_a should be deleted")
	}
	if v, ok, _ := s.GetSetting(ctx, "cfg_b"); !ok || v != "2" {
		t.Fatalf("cfg_b should stay intact, got (%q, %v)", v, ok)
	}

	// 3. Key rotation & active key deletion guard
	if err := s.CreateOIDCKey(ctx, &OIDCKey{ID: "k1", Algorithm: "RS256", PublicJWKJSON: "{}", PrivatePEMEnc: []byte("1"), Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RotateOIDCKey(ctx, &OIDCKey{ID: "k2", Algorithm: "RS256", PublicJWKJSON: "{}", PrivatePEMEnc: []byte("2"), Status: "active"}); err != nil {
		t.Fatal(err)
	}
	keys, _ := s.ListOIDCKeys(ctx)
	if len(keys) != 2 {
		t.Fatalf("expected 2 OIDC keys, got %d", len(keys))
	}
	if err := s.DeleteVerifyOnlyOIDCKey(ctx, "k2"); !errors.Is(err, ErrActiveKeyProtected) {
		t.Fatalf("expected ErrActiveKeyProtected for active key k2, got %v", err)
	}
	if err := s.DeleteVerifyOnlyOIDCKey(ctx, "k1"); err != nil {
		t.Fatalf("DeleteVerifyOnlyOIDCKey k1: %v", err)
	}

	// 4. Online backup via VACUUM INTO
	backupPath := filepath.Join(t.TempDir(), "sub", "backup.db")
	if err := s.BackupTo(ctx, backupPath); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	if info, err := os.Stat(backupPath); err != nil || info.Size() == 0 {
		t.Fatalf("backup file invalid: info=%v err=%v", info, err)
	}
	bStore, err := Open(backupPath)
	if err != nil {
		t.Fatalf("Open backup db: %v", err)
	}
	defer bStore.Close()
	if v, ok, _ := bStore.GetSetting(ctx, "cfg_b"); !ok || v != "2" {
		t.Fatalf("backup DB missing expected setting, got (%q, %v)", v, ok)
	}

	// 5. Verify tightened permissions (0700 dir, 0600 db/backup files).
	if dirInfo, err := os.Stat(filepath.Dir(backupPath)); err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("backup dir perm = %v (err=%v), want 0700", dirInfo.Mode().Perm(), err)
	}
	if fileInfo, err := os.Stat(backupPath); err != nil || fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("backup file perm = %v (err=%v), want 0600", fileInfo.Mode().Perm(), err)
	}
}
