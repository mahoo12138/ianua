package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestTOTPEnrollLoginReplayAndRecoveryCodes(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	now := time.Now().UTC().Truncate(time.Second)
	svc.NowFn = func() time.Time { return now }

	res, err := svc.Register(ctx, "totp@example.com", "TOTP User", "StrongPass123", "10.0.0.1", "ua")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Privileged check enforced before BeginTOTPEnroll.
	oldSess := *res.Session
	oldSess.ReauthenticatedAt = now.Add(-PrivilegedWindow - time.Second)
	if _, err := svc.BeginTOTPEnroll(ctx, &oldSess, res.User); !errors.Is(err, ErrPrivilegedRequired) {
		t.Fatalf("expected ErrPrivilegedRequired, got %v", err)
	}

	// Begin TOTP enroll produces secret + PNG data URI.
	setup, err := svc.BeginTOTPEnroll(ctx, res.Session, res.User)
	if err != nil {
		t.Fatalf("BeginTOTPEnroll: %v", err)
	}
	if setup.Secret == "" || !strings.HasPrefix(setup.QRDataURI, "data:image/png;base64,") {
		t.Fatalf("unexpected setup: %+v", setup)
	}
	if !strings.HasPrefix(setup.OTPAuthURL, "otpauth://totp/") {
		t.Fatalf("unexpected otpauth url: %q", setup.OTPAuthURL)
	}
	if svc.HasMFA(ctx, res.User.ID) {
		t.Fatal("pending TOTP must not enable MFA yet")
	}

	// Confirm enrollment with valid code returns 10 XXXX-XXXX backup codes.
	confirmCode, err := totp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	codes, err := svc.ConfirmTOTPEnroll(ctx, res.Session, res.User, confirmCode)
	if err != nil {
		t.Fatalf("ConfirmTOTPEnroll: %v", err)
	}
	if len(codes) != RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", RecoveryCodeCount, len(codes))
	}
	for _, c := range codes {
		if len(c) != 9 || c[4] != '-' {
			t.Fatalf("unexpected recovery code format: %q", c)
		}
	}
	if !svc.HasMFA(ctx, res.User.ID) {
		t.Fatal("MFA should now be enabled")
	}

	// Password login returns MFARequired without minting a session.
	login1, err := svc.LoginPasswordFor(ctx, "totp@example.com", "StrongPass123", "10.0.0.1", "ua", "/settings", "oidc-req-1")
	if err != nil {
		t.Fatalf("LoginPasswordFor: %v", err)
	}
	if !login1.MFARequired || login1.RawMFAToken == "" || login1.Session != nil || login1.RawSessionToken != "" {
		t.Fatalf("expected MFA challenge without session, got %+v", login1)
	}

	// Confirmation step code must be rejected as replay on immediate login!
	if _, err := svc.CompleteMFATOTP(ctx, login1.RawMFAToken, confirmCode, "10.0.0.1", "ua"); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("expected ErrMFACodeInvalid replaying confirmation step, got %v", err)
	}

	// Advance +30s to next TOTP window: login succeeds with aal2 & amr=["pwd","otp"].
	now = now.Add(30 * time.Second)
	loginCode, err := totp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode step 2: %v", err)
	}
	completed, err := svc.CompleteMFATOTP(ctx, login1.RawMFAToken, loginCode, "10.0.0.1", "ua")
	if err != nil {
		t.Fatalf("CompleteMFATOTP: %v", err)
	}
	if completed.Session.AAL != "aal2" || len(completed.Session.AMR) != 2 || completed.Session.AMR[0] != "pwd" || completed.Session.AMR[1] != "otp" {
		t.Fatalf("unexpected session AAL/AMR: %+v", completed.Session)
	}
	if completed.ReturnTo != "/settings" || completed.OIDCReqID != "oidc-req-1" {
		t.Fatalf("unexpected challenge metadata: %+v", completed)
	}

	// Replay the exact same step in a new MFA challenge must be rejected even +5s later.
	now = now.Add(5 * time.Second)
	login2, err := svc.LoginPasswordFor(ctx, "totp@example.com", "StrongPass123", "10.0.0.2", "ua", "", "")
	if err != nil {
		t.Fatalf("LoginPasswordFor 2: %v", err)
	}
	if _, err := svc.CompleteMFATOTP(ctx, login2.RawMFAToken, loginCode, "10.0.0.2", "ua"); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("expected ErrMFACodeInvalid on TOTP replay, got %v", err)
	}

	// Single-use recovery code works with case/hyphen normalization -> amr=["pwd","recovery"].
	dirtyRecovery := strings.ToLower(strings.ReplaceAll(codes[0], "-", " "))
	rcDone, err := svc.CompleteMFARecoveryCode(ctx, login2.RawMFAToken, dirtyRecovery, "10.0.0.2", "ua")
	if err != nil {
		t.Fatalf("CompleteMFARecoveryCode: %v", err)
	}
	if rcDone.Session.AAL != "aal2" || rcDone.Session.AMR[1] != "recovery" {
		t.Fatalf("unexpected recovery session: %+v", rcDone.Session)
	}
	if svc.RemainingRecoveryCodes(ctx, res.User.ID) != RecoveryCodeCount-1 {
		t.Fatalf("remaining recovery codes = %d, want %d", svc.RemainingRecoveryCodes(ctx, res.User.ID), RecoveryCodeCount-1)
	}

	// Used recovery code cannot be reused, and 5 failed attempts invalidate the challenge.
	login3, err := svc.LoginPasswordFor(ctx, "totp@example.com", "StrongPass123", "10.0.0.3", "ua", "", "")
	if err != nil {
		t.Fatalf("LoginPasswordFor 3: %v", err)
	}
	for i := 0; i < MaxMFAChallengeAttempts-1; i++ {
		if _, err := svc.CompleteMFARecoveryCode(ctx, login3.RawMFAToken, codes[0], "10.0.0.3", "ua"); !errors.Is(err, ErrMFACodeInvalid) {
			t.Fatalf("attempt %d expected ErrMFACodeInvalid, got %v", i+1, err)
		}
	}
	if _, err := svc.CompleteMFATOTP(ctx, login3.RawMFAToken, "000000", "10.0.0.3", "ua"); !errors.Is(err, ErrMFAChallengeInvalid) {
		t.Fatalf("5th bad attempt expected ErrMFAChallengeInvalid, got %v", err)
	}
	if _, _, err := svc.GetMFAChallenge(ctx, login3.RawMFAToken); !errors.Is(err, ErrMFAChallengeInvalid) {
		t.Fatalf("locked challenge should fail lookup, got %v", err)
	}

	// AdminResetMFA clears TOTP, recovery codes, and revokes sessions.
	if err := svc.AdminResetMFA(ctx, res.User.ID); err != nil {
		t.Fatalf("AdminResetMFA: %v", err)
	}
	if svc.HasMFA(ctx, res.User.ID) || svc.RemainingRecoveryCodes(ctx, res.User.ID) != 0 {
		t.Fatal("AdminResetMFA did not clear MFA state")
	}
	if _, _, err := svc.AuthenticateSession(ctx, completed.RawSessionToken); err == nil {
		t.Fatal("AdminResetMFA should revoke existing sessions")
	}

	// Re-enroll -> RegenerateRecoveryCodes -> DisableTOTP.
	freshLogin, err := svc.LoginPasswordFor(ctx, "totp@example.com", "StrongPass123", "10.0.0.4", "ua", "", "")
	if err != nil || freshLogin.MFARequired {
		t.Fatalf("expected direct login after AdminResetMFA, got %+v, %v", freshLogin, err)
	}
	setup2, err := svc.BeginTOTPEnroll(ctx, freshLogin.Session, res.User)
	if err != nil {
		t.Fatalf("BeginTOTPEnroll 2: %v", err)
	}
	code2, _ := totp.GenerateCode(setup2.Secret, now)
	codes1, err := svc.ConfirmTOTPEnroll(ctx, freshLogin.Session, res.User, code2)
	if err != nil {
		t.Fatalf("ConfirmTOTPEnroll 2: %v", err)
	}
	codes2, err := svc.RegenerateRecoveryCodes(ctx, freshLogin.Session, res.User)
	if err != nil || len(codes2) != RecoveryCodeCount {
		t.Fatalf("RegenerateRecoveryCodes: %d, %v", len(codes2), err)
	}
	if codes2[0] == codes1[0] {
		t.Fatalf("regenerated codes should differ")
	}
	staleSess := *freshLogin.Session
	staleSess.ReauthenticatedAt = now.Add(-PrivilegedWindow - time.Second)
	if err := svc.DisableTOTP(ctx, &staleSess, res.User); !errors.Is(err, ErrPrivilegedRequired) {
		t.Fatalf("expected ErrPrivilegedRequired on DisableTOTP, got %v", err)
	}
	if err := svc.DisableTOTP(ctx, freshLogin.Session, res.User); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	if svc.HasMFA(ctx, res.User.ID) || svc.RemainingRecoveryCodes(ctx, res.User.ID) != 0 {
		t.Fatal("DisableTOTP did not clear MFA and recovery codes")
	}
}
