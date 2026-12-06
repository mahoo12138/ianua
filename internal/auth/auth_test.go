package auth

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"ianua/internal/config"
	icrypto "ianua/internal/crypto"
	imail "ianua/internal/mail"
	"ianua/internal/store"
)

type captureMailRenderer struct {
	lastCode     string
	lastMagicURL string
}

func (c *captureMailRenderer) RenderEmail(name string, data any) (string, string, error) {
	m := data.(map[string]any)
	c.lastCode, _ = m["Code"].(string)
	c.lastMagicURL, _ = m["MagicURL"].(string)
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

func TestUpdateProfileResetsVerificationOnEmailChange(t *testing.T) {
	ctx := context.Background()
	svc, mr := newTestService(t)

	reg, err := svc.Register(ctx, "owner@example.com", "Owner", "StrongPass123", "10.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if reg.User.EmailVerifiedAt == nil {
		t.Fatal("bootstrap owner should start verified")
	}

	// Updating only name must preserve EmailVerifiedAt.
	if err := svc.UpdateProfile(ctx, reg.User, "owner@example.com", "Owner Renamed", "", true); err != nil {
		t.Fatalf("UpdateProfile same email: %v", err)
	}
	reloaded, err := svc.Store.GetUserByID(ctx, reg.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.EmailVerifiedAt == nil || reloaded.Name != "Owner Renamed" {
		t.Fatalf("same-email update should keep verified status and update name: %+v", reloaded)
	}

	// Issue a verification code before changing email (SMTP is unconfigured in test harness,
	// so RenderEmail captures the code and SendCode returns "SMTP 未配置").
	if err := svc.RequestVerification(ctx, reg.User, "10.0.0.1"); err != nil && err.Error() != "SMTP 未配置" {
		t.Fatalf("RequestVerification: %v", err)
	}
	oldCode := mr.lastCode
	if len(oldCode) != 6 {
		t.Fatalf("expected 6-digit code, got %q", oldCode)
	}

	// Changing email must clear EmailVerifiedAt and invalidate old verification codes.
	if err := svc.UpdateProfile(ctx, reg.User, "new@example.com", "Owner Renamed", "", true); err != nil {
		t.Fatalf("UpdateProfile new email: %v", err)
	}
	if reg.User.Email != "new@example.com" || reg.User.EmailVerifiedAt != nil {
		t.Fatalf("in-memory user not updated properly: %+v", reg.User)
	}
	reloaded2, err := svc.Store.GetUserByID(ctx, reg.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded2.Email != "new@example.com" || reloaded2.EmailVerifiedAt != nil {
		t.Fatalf("expected email_verified_at cleared in store after email change: %+v", reloaded2)
	}
	if err := svc.ConfirmVerification(ctx, reloaded2, oldCode); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("old verification code should be invalidated after email change, got %v", err)
	}
}

func TestRolesSlidingSessionsEmailChangeAndInvite(t *testing.T) {
	ctx := context.Background()
	svc, mr := newTestService(t)
	now := time.Now().UTC()
	svc.NowFn = func() time.Time { return now }

	// 1. Owner + admin role promotion + owner protection
	ownerRes, err := svc.Register(ctx, "owner@example.com", "Owner", "StrongPass123", "10.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AdminSetUserRole(ctx, ownerRes.User.ID, "user"); !errors.Is(err, ErrOwnerProtected) {
		t.Fatalf("expected ErrOwnerProtected demoting owner, got %v", err)
	}

	// Disable public registration & create an invitation bound to a group + email
	if err := svc.SetSitePolicy(ctx, false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, "blocked@example.com", "Blocked", "StrongPass123", "10.0.0.2", "ua"); !errors.Is(err, ErrRegistrationDisabled) {
		t.Fatalf("expected ErrRegistrationDisabled, got %v", err)
	}
	if err := svc.Store.CreateGroup(ctx, &store.Group{ID: "g-devs", Name: "devs"}); err != nil {
		t.Fatal(err)
	}
	exp := now.Add(24 * time.Hour)
	if err := svc.Store.CreateInvitation(ctx, &store.Invitation{
		ID: "inv-dev", TokenHash: icrypto.SHA256Hex("secret-invite-token"),
		Email: "bob@example.com", MaxUses: 1, GroupIDs: []string{"g-devs"}, ExpiresAt: &exp,
	}); err != nil {
		t.Fatal(err)
	}

	// Wrong email rejected; right email allowed while public reg is off & auto-verified + assigned group
	if _, err := svc.RegisterWithInvite(ctx, "secret-invite-token", "other@example.com", "Other", "StrongPass123", "10.0.0.2", "ua"); !errors.Is(err, ErrInvitationEmailMismatch) {
		t.Fatalf("expected ErrInvitationEmailMismatch, got %v", err)
	}
	bobRes, err := svc.RegisterWithInvite(ctx, "secret-invite-token", "bob@example.com", "Bob", "StrongPass123", "10.0.0.2", "ua")
	if err != nil {
		t.Fatalf("RegisterWithInvite bob: %v", err)
	}
	if bobRes.NeedsVerification || bobRes.User.EmailVerifiedAt == nil {
		t.Fatalf("bound invite email should be auto-verified: %+v", bobRes.User)
	}
	if svc.IsAdmin(ctx, bobRes.User) {
		t.Fatal("Bob should not start as admin")
	}
	if err := svc.AdminSetUserRole(ctx, bobRes.User.ID, "admin"); err != nil {
		t.Fatalf("AdminSetUserRole: %v", err)
	}
	bobLoaded, _ := svc.Store.GetUserByID(ctx, bobRes.User.ID)
	if !svc.IsAdmin(ctx, bobLoaded) {
		t.Fatal("Bob should be admin after role update")
	}
	bobGroups, _ := svc.Store.ListUserGroupNames(ctx, bobRes.User.ID)
	if len(bobGroups) != 1 || bobGroups[0] != "devs" {
		t.Fatalf("expected Bob in devs group, got %v", bobGroups)
	}

	// 2. Sliding session policy with 10-minute touch throttle & absolute ceiling
	if err := svc.SetSessionPolicy(ctx, 2, 1); !errors.Is(err, ErrInvalidSessionPolicy) {
		t.Fatalf("expected ErrInvalidSessionPolicy when max < idle, got %v", err)
	}
	if err := svc.SetSessionPolicy(ctx, 2, 5); err != nil {
		t.Fatal(err)
	}
	loginRes, err := svc.LoginPassword(ctx, "bob@example.com", "StrongPass123", "10.0.0.3", "ua")
	if err != nil {
		t.Fatal(err)
	}
	origExp := loginRes.Session.ExpiresAt

	// Within 5 min (< 10m throttle): AuthenticateSession should NOT extend ExpiresAt
	now = now.Add(5 * time.Minute)
	s1, _, err := svc.AuthenticateSession(ctx, loginRes.RawSessionToken)
	if err != nil || !s1.ExpiresAt.Equal(origExp) {
		t.Fatalf("within touch interval expected unchanged ExpiresAt (%v vs %v, err=%v)", s1.ExpiresAt, origExp, err)
	}

	// After 15 min (>= 10m throttle): ExpiresAt slides forward
	now = now.Add(15 * time.Minute)
	s2, _, err := svc.AuthenticateSession(ctx, loginRes.RawSessionToken)
	if err != nil || !s2.ExpiresAt.After(origExp) {
		t.Fatalf("after touch interval expected slid ExpiresAt > %v, got %+v (err=%v)", origExp, s2, err)
	}

	// Past idle timeout -> rejected & revoked
	now = now.Add(3 * time.Hour)
	if _, _, err := svc.AuthenticateSession(ctx, loginRes.RawSessionToken); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after idle timeout, got %v", err)
	}

	// 3. Verified email change requires privileged session and keeps old email until OTP code confirmed
	staleSess := &store.Session{ReauthenticatedAt: now.Add(-PrivilegedWindow - time.Minute)}
	if _, err := svc.RequestEmailChange(ctx, staleSess, bobLoaded, "bob-new@example.com", "10.0.0.3"); !errors.Is(err, ErrPrivilegedRequired) {
		t.Fatalf("stale RequestEmailChange = %v, want ErrPrivilegedRequired", err)
	}
	privSess := &store.Session{ReauthenticatedAt: now}
	if _, err := svc.RequestEmailChange(ctx, privSess, bobLoaded, "bob-new@example.com", "10.0.0.3"); err != nil && err.Error() != "SMTP 未配置" {
		t.Fatalf("RequestEmailChange: %v", err)
	}
	code := mr.lastCode
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}
	if err := svc.ConfirmEmailChange(ctx, staleSess, bobLoaded, "bob-new@example.com", code); !errors.Is(err, ErrPrivilegedRequired) {
		t.Fatalf("stale ConfirmEmailChange = %v, want ErrPrivilegedRequired", err)
	}
	if err := svc.ConfirmEmailChange(ctx, privSess, bobLoaded, "bob-new@example.com", "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong email change code = %v, want ErrInvalidCode", err)
	}
	bobBefore, _ := svc.Store.GetUserByID(ctx, bobLoaded.ID)
	if bobBefore.Email != "bob@example.com" {
		t.Fatalf("old email should remain unchanged before confirmation, got %s", bobBefore.Email)
	}
	if err := svc.ConfirmEmailChange(ctx, privSess, bobLoaded, "bob-new@example.com", code); err != nil {
		t.Fatalf("ConfirmEmailChange: %v", err)
	}
	bobAfter, _ := svc.Store.GetUserByID(ctx, bobLoaded.ID)
	if bobAfter.Email != "bob-new@example.com" || bobAfter.EmailVerifiedAt == nil {
		t.Fatalf("expected new verified email after confirmation, got %+v", bobAfter)
	}
}

func TestMilestone4EmailPasswordlessLoginAndMagicLink(t *testing.T) {
	ctx := context.Background()
	svc, mr := newTestService(t)

	// Disabled by default
	if svc.EmailLoginEnabled(ctx) {
		t.Fatal("email login should be disabled by default")
	}
	if _, err := svc.RequestEmailLogin(ctx, "alice@example.com", "", "", "1.2.3.4"); !errors.Is(err, ErrEmailLoginDisabled) {
		t.Fatalf("expected ErrEmailLoginDisabled, got %v", err)
	}

	if err := svc.SetEmailLoginEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}

	// Register Alice (owner)
	regRes, err := svc.Register(ctx, "alice@example.com", "Alice", "StrongPass123", "1.2.3.4", "ua")
	if err != nil {
		t.Fatal(err)
	}

	// Anti-enumeration for unknown email
	matched, err := svc.RequestEmailLogin(ctx, "nobody@example.com", "", "", "1.2.3.4")
	if err != nil || matched {
		t.Fatalf("unknown email RequestEmailLogin = (%v, %v), want (false, nil)", matched, err)
	}

	// Request login code + magic URL for Alice
	matched, err = svc.RequestEmailLogin(ctx, "alice@example.com", "ar-1", "/welcome", "1.2.3.4")
	if err != nil || !matched {
		t.Fatalf("RequestEmailLogin alice = (%v, %v)", matched, err)
	}
	if len(mr.lastCode) != 6 || mr.lastMagicURL == "" {
		t.Fatalf("expected 6-digit code and magic URL, got code=%q magic=%q", mr.lastCode, mr.lastMagicURL)
	}

	// Wrong code rejected
	if _, err := svc.ConfirmEmailLoginCode(ctx, "alice@example.com", "000000", "1.2.3.4", "ua", "", ""); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong OTP code = %v, want ErrInvalidCode", err)
	}

	// Valid OTP code succeeds and cannot be reused
	res, err := svc.ConfirmEmailLoginCode(ctx, "alice@example.com", mr.lastCode, "1.2.3.4", "ua", "/welcome", "ar-1")
	if err != nil || res.RawSessionToken == "" || res.MFARequired {
		t.Fatalf("ConfirmEmailLoginCode failed: res=%+v err=%v", res, err)
	}
	if _, err := svc.ConfirmEmailLoginCode(ctx, "alice@example.com", mr.lastCode, "1.2.3.4", "ua", "", ""); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("reused OTP code must fail, got %v", err)
	}

	// Paired magic token from the same request is invalidated once OTP code is confirmed
	uFirst, err := url.Parse(mr.lastMagicURL)
	if err != nil {
		t.Fatal(err)
	}
	firstMagic := uFirst.Query().Get("token")
	if _, err := svc.ConfirmEmailMagicToken(ctx, firstMagic, "1.2.3.4", "ua", "", ""); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("paired magic token after OTP confirm should be invalidated, got %v", err)
	}

	// Request a fresh email login and verify single-use magic token succeeds once
	mr.lastMagicURL = ""
	if _, err := svc.RequestEmailLogin(ctx, "alice@example.com", "", "", "1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	uParsed, err := url.Parse(mr.lastMagicURL)
	if err != nil {
		t.Fatal(err)
	}
	rawMagic := uParsed.Query().Get("token")
	if rawMagic == "" {
		t.Fatalf("magic URL missing token: %s", mr.lastMagicURL)
	}
	mRes, err := svc.ConfirmEmailMagicToken(ctx, rawMagic, "1.2.3.4", "ua", "", "")
	if err != nil || mRes.RawSessionToken == "" {
		t.Fatalf("ConfirmEmailMagicToken failed: %+v err=%v", mRes, err)
	}
	if _, err := svc.ConfirmEmailMagicToken(ctx, rawMagic, "1.2.3.4", "ua", "", ""); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("reused magic token must fail, got %v", err)
	}

	// MFA enforcement still applies after email passwordless login
	setup, err := svc.BeginTOTPEnroll(ctx, regRes.Session, regRes.User)
	if err != nil {
		t.Fatal(err)
	}
	totpCode, err := totp.GenerateCode(setup.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfirmTOTPEnroll(ctx, regRes.Session, regRes.User, totpCode); err != nil {
		t.Fatal(err)
	}
	mr.lastCode = ""
	if _, err := svc.RequestEmailLogin(ctx, "alice@example.com", "", "", "1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	mfaRes, err := svc.ConfirmEmailLoginCode(ctx, "alice@example.com", mr.lastCode, "1.2.3.4", "ua", "", "")
	if err != nil || !mfaRes.MFARequired || mfaRes.RawMFAToken == "" || mfaRes.RawSessionToken != "" {
		t.Fatalf("expected MFA challenge after passwordless email login, got %+v err=%v", mfaRes, err)
	}
}

func TestSecurityItem11PasswordRuneLengthAndWeakDefense(t *testing.T) {
	// Multibyte CJK shorter than 8 runes (3 chars = 9 UTF-8 bytes) must be rejected.
	if err := ValidatePassword("密码啊", "alice@example.com"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("3-rune / 9-byte CJK password must be rejected, got %v", err)
	}
	// 8 distinct CJK runes is valid.
	if err := ValidatePassword("安全身份认证密码", "alice@example.com"); err != nil {
		t.Fatalf("8-rune CJK passphrase should be accepted, got %v", err)
	}
	// Weak / common / sequential / repeating / whitespace / email-local passwords rejected.
	weakCases := []struct {
		pw    string
		email string
	}{
		{"        ", "alice@example.com"},
		{"aaaaaaaa", "alice@example.com"},
		{"好好好好好好好好", "alice@example.com"},
		{"12345678", "alice@example.com"},
		{"87654321", "alice@example.com"},
		{"abcdefgh", "alice@example.com"},
		{"Password123", "alice@example.com"},
		{"qwerty123", "alice@example.com"},
		{"alice@example.com", "alice@example.com"},
		{"longlocalpart", "longlocalpart@example.com"},
		{strings.Repeat("a", 129), "alice@example.com"},
	}
	for _, tc := range weakCases {
		if err := ValidatePassword(tc.pw, tc.email); !errors.Is(err, ErrWeakPassword) {
			t.Fatalf("ValidatePassword(%q, %q) = %v, want ErrWeakPassword", tc.pw, tc.email, err)
		}
	}
	// Strong passwords & passphrases accepted.
	for _, good := range []string{
		"CorrectHorseBatteryStaple!",
		"StrongPass123",
		"My#Homelab2026!",
	} {
		if err := ValidatePassword(good, "alice@example.com"); err != nil {
			t.Fatalf("ValidatePassword(%q) unexpected err: %v", good, err)
		}
	}
}
