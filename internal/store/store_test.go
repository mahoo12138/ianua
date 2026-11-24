package store

import (
	"context"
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
