package auth

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"ianua/internal/config"
	icrypto "ianua/internal/crypto"
	imail "ianua/internal/mail"
	"ianua/internal/store"
)

type captureMailRenderer struct {
	lastCode string
}

func (c *captureMailRenderer) RenderEmail(name string, data any) (string, string, error) {
	m := data.(map[string]any)
	c.lastCode, _ = m["Code"].(string)
	return "Code: " + c.lastCode, "Your code is " + c.lastCode, nil
}

func newTestService(t *testing.T) (*Service, *captureMailRenderer) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &config.Config{
		PublicBaseURL:       "https://id.example.com",
		OIDCIssuer:          "https://id.example.com",
		SiteName:            "ianua",
		RegistrationEnabled: true,
		AdminEmails:         map[string]bool{},
	}
	mr := &captureMailRenderer{}
	mailer := imail.New("", "noreply@example.com", "ianua", st, mr)
	return NewService(cfg, st, mailer), mr
}

func TestBootstrapOwnerAndRegistrationToggle(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)

	if !svc.SiteUninitialized(ctx) {
		t.Fatal("fresh site should be uninitialized")
	}

	// First user claims ownership even if policy sets registration off?
	// First user always succeeds, then toggle off blocks second user.
	res1, err := svc.Register(ctx, "owner@example.com", "Owner", "StrongPass123", "1.2.3.4", "ua")
	if err != nil {
		t.Fatalf("Register first user: %v", err)
	}
	if svc.SiteUninitialized(ctx) {
		t.Fatal("site should be initialized after first user")
	}
	if !svc.IsOwner(ctx, res1.User) || !svc.IsAdmin(ctx, res1.User) {
		t.Fatal("first user must be owner & admin")
	}

	// Disable self-registration
	if err := svc.SetSitePolicy(ctx, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, "user2@example.com", "U2", "StrongPass123", "1.2.3.4", "ua"); !errors.Is(err, ErrRegistrationDisabled) {
		t.Fatalf("expected ErrRegistrationDisabled, got %v", err)
	}

	// Re-enable and check duplicate email anti-enumeration error
	if err := svc.SetSitePolicy(ctx, true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, "OWNER@example.com", "Dup", "StrongPass123", "1.2.3.4", "ua"); !errors.Is(err, ErrRegistrationFailed) {
		t.Fatalf("expected generic ErrRegistrationFailed, got %v", err)
	}
}

func TestLoginAntiEnumerationAndSessionRotation(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)

	_, err := svc.Register(ctx, "alice@example.com", "Alice", "InitialPass99", "10.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}

	// Non-existent user vs wrong password produce identical error
	_, errMissing := svc.LoginPassword(ctx, "nobody@example.com", "InitialPass99", "10.0.0.2", "ua")
	_, errWrong := svc.LoginPassword(ctx, "alice@example.com", "WrongPass99", "10.0.0.2", "ua")
	if errMissing != ErrInvalidCredentials || errWrong != ErrInvalidCredentials {
		t.Fatalf("expected identical ErrInvalidCredentials, got %v vs %v", errMissing, errWrong)
	}

	// Login twice produces distinct session IDs & tokens (anti-session-fixation)
	r1, err := svc.LoginPassword(ctx, "alice@example.com", "InitialPass99", "10.0.0.2", "ua")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := svc.LoginPassword(ctx, "alice@example.com", "InitialPass99", "10.0.0.2", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if r1.Session.ID == r2.Session.ID || r1.RawSessionToken == r2.RawSessionToken {
		t.Fatal("each login must mint a fresh session ID & token")
	}

	// ChangePassword rotates current session and revokes other sessions
	newSess, newTok, err := svc.ChangePassword(ctx, r1.Session, r1.User, "InitialPass99", "UpdatedPass99", "10.0.0.2", "ua")
	if err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if newSess.ID == r1.Session.ID || newTok == r1.RawSessionToken {
		t.Fatal("ChangePassword must rotate session ID & token")
	}
	if _, _, err := svc.AuthenticateSession(ctx, r1.RawSessionToken); err == nil {
		t.Fatal("old r1 session must be revoked")
	}
	if _, _, err := svc.AuthenticateSession(ctx, r2.RawSessionToken); err == nil {
		t.Fatal("other r2 session must be revoked")
	}
	if _, _, err := svc.AuthenticateSession(ctx, newTok); err != nil {
		t.Fatalf("new session should authenticate: %v", err)
	}
}

func TestPasswordRecoveryAndAttemptLimit(t *testing.T) {
	ctx := context.Background()
	svc, mr := newTestService(t)

	reg, err := svc.Register(ctx, "bob@example.com", "Bob", "OldSecret123", "10.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}

	// Unknown email request silently succeeds (anti-enumeration)
	if err := svc.RequestRecovery(ctx, "ghost@example.com", "10.0.0.1"); err != nil {
		t.Fatalf("RequestRecovery for unknown email should return nil, got %v", err)
	}

	// Valid user generates a 6-digit code
	if err := svc.RequestRecovery(ctx, "bob@example.com", "10.0.0.1"); err != nil {
		t.Fatalf("RequestRecovery: %v", err)
	}
	code := mr.lastCode
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}

	// Wrong code 5 times exhausts attempts -> even right code fails afterwards
	for i := 0; i < MaxCodeAttempts; i++ {
		if err := svc.ConfirmRecovery(ctx, "bob@example.com", "000000", "NewSecret123"); err == nil {
			t.Fatal("wrong code must fail")
		}
	}
	if err := svc.ConfirmRecovery(ctx, "bob@example.com", code, "NewSecret123"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("exhausted code should be rejected, got %v", err)
	}

	// Request a fresh code and confirm recovery
	if err := svc.RequestRecovery(ctx, "bob@example.com", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	fresh := mr.lastCode
	if err := svc.ConfirmRecovery(ctx, "bob@example.com", fresh, "BrandNewPass99"); err != nil {
		t.Fatalf("ConfirmRecovery: %v", err)
	}
	// Old session revoked
	if _, _, err := svc.AuthenticateSession(ctx, reg.RawSessionToken); err == nil {
		t.Fatal("recovery must revoke existing sessions")
	}
	// Replay of same code fails
	if err := svc.ConfirmRecovery(ctx, "bob@example.com", fresh, "AnotherPass99"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("code replay must fail, got %v", err)
	}
	// Login with new password succeeds
	if _, err := svc.LoginPassword(ctx, "bob@example.com", "BrandNewPass99", "10.0.0.2", "ua"); err != nil {
		t.Fatalf("login with new password failed: %v", err)
	}
}

func TestRateLimiterWindow(t *testing.T) {
	now := time.Now().UTC()
	rl := NewRateLimiter()
	rl.nowFn = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !rl.Allow("k", 3, time.Minute) {
			t.Fatalf("attempt %d should be allowed", i)
		}
	}
	if rl.Allow("k", 3, time.Minute) {
		t.Fatal("4th attempt in window must be blocked")
	}
	now = now.Add(61 * time.Second)
	if !rl.Allow("k", 3, time.Minute) {
		t.Fatal("attempt after window expires should be allowed")
	}
	_ = icrypto.SHA256Hex("x")
}
