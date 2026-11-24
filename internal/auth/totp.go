package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	qrcode "github.com/skip2/go-qrcode"

	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
)

const recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // unambiguous 32-char Crockford-like alphabet

type TOTPEnrollSetup struct {
	Secret     string
	OTPAuthURL string
	QRDataURI  string
}

type MFACompleteResult struct {
	User            *store.User
	Session         *store.Session
	RawSessionToken string
	ReturnTo        string
	OIDCReqID       string
}

func (s *Service) HasMFA(ctx context.Context, userID string) bool {
	return s.IsTOTPEnabled(ctx, userID) || s.HasWebAuthnMFA(ctx, userID)
}

func (s *Service) IsTOTPEnabled(ctx context.Context, userID string) bool {
	t, err := s.Store.GetUserTOTP(ctx, userID)
	return err == nil && t.Verified
}

func (s *Service) RemainingRecoveryCodes(ctx context.Context, userID string) int {
	n, err := s.Store.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return 0
	}
	return n
}

func (s *Service) GetPendingTOTPEnroll(ctx context.Context, u *store.User) (*TOTPEnrollSetup, error) {
	t, err := s.Store.GetUserTOTP(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if t.Verified {
		return nil, ErrTOTPAlreadyEnabled
	}
	secretBytes, err := icrypto.Decrypt(s.Cfg.AEADKey(), t.SecretEnc)
	if err != nil {
		return nil, err
	}
	return s.buildTOTPEnrollSetup(ctx, u.Email, string(secretBytes))
}

func (s *Service) BeginTOTPEnroll(ctx context.Context, sess *store.Session, u *store.User) (*TOTPEnrollSetup, error) {
	if !s.IsPrivileged(sess) {
		return nil, ErrPrivilegedRequired
	}
	if s.IsTOTPEnabled(ctx, u.ID) {
		return nil, ErrTOTPAlreadyEnabled
	}
	issuer := s.totpIssuer(ctx)
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: u.Email,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return nil, err
	}
	enc, err := icrypto.Encrypt(s.Cfg.AEADKey(), []byte(key.Secret()))
	if err != nil {
		return nil, err
	}
	if err := s.Store.UpsertPendingTOTP(ctx, u.ID, enc); err != nil {
		if errors.Is(err, store.ErrTOTPAlreadyVerified) {
			return nil, ErrTOTPAlreadyEnabled
		}
		return nil, err
	}
	return s.buildTOTPEnrollSetupWithURL(key.Secret(), key.URL())
}

func (s *Service) ConfirmTOTPEnroll(ctx context.Context, sess *store.Session, u *store.User, code string) ([]string, error) {
	if !s.IsPrivileged(sess) {
		return nil, ErrPrivilegedRequired
	}
	if !s.Limiter.Allow("totp:confirm:"+u.ID, 10, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	t, err := s.Store.GetUserTOTP(ctx, u.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrTOTPNotEnabled
		}
		return nil, err
	}
	if t.Verified {
		return nil, ErrTOTPAlreadyEnabled
	}
	secretBytes, err := icrypto.Decrypt(s.Cfg.AEADKey(), t.SecretEnc)
	if err != nil {
		return nil, err
	}
	step, ok := validateTOTPCode(string(secretBytes), code, s.now(), -1)
	if !ok {
		return nil, ErrMFACodeInvalid
	}
	activated, err := s.Store.ActivateUserTOTP(ctx, u.ID, step)
	if err != nil {
		return nil, err
	}
	if !activated {
		return nil, ErrTOTPAlreadyEnabled
	}
	return s.generateAndStoreRecoveryCodes(ctx, u.ID)
}

func (s *Service) RegenerateRecoveryCodes(ctx context.Context, sess *store.Session, u *store.User) ([]string, error) {
	if !s.IsPrivileged(sess) {
		return nil, ErrPrivilegedRequired
	}
	if !s.IsTOTPEnabled(ctx, u.ID) {
		return nil, ErrTOTPNotEnabled
	}
	return s.generateAndStoreRecoveryCodes(ctx, u.ID)
}

func (s *Service) DisableTOTP(ctx context.Context, sess *store.Session, u *store.User) error {
	if !s.IsPrivileged(sess) {
		return ErrPrivilegedRequired
	}
	if !s.IsTOTPEnabled(ctx, u.ID) {
		return ErrTOTPNotEnabled
	}
	if err := s.Store.DeleteUserTOTP(ctx, u.ID); err != nil {
		return err
	}
	if err := s.Store.DeleteRecoveryCodes(ctx, u.ID); err != nil {
		return err
	}
	return s.Store.DeleteMFAChallengesByUser(ctx, u.ID)
}

func (s *Service) AdminResetMFA(ctx context.Context, userID string) error {
	if _, err := s.Store.GetUserByID(ctx, userID); err != nil {
		return err
	}
	if err := s.Store.DeleteUserTOTP(ctx, userID); err != nil {
		return err
	}
	if err := s.Store.DeleteRecoveryCodes(ctx, userID); err != nil {
		return err
	}
	if err := s.Store.DeleteWebAuthnCredentialsByUserAndKind(ctx, userID, WebAuthnKindSecurityKey); err != nil {
		return err
	}
	if err := s.Store.DeleteMFAChallengesByUser(ctx, userID); err != nil {
		return err
	}
	_ = s.Store.RevokeAllUserSessions(ctx, userID)
	_ = s.Store.RevokeTokensByUser(ctx, userID)
	return nil
}

// ---------- MFA Login Challenge ----------

func (s *Service) createMFAChallenge(ctx context.Context, userID, returnTo, oidcReqID string) (string, error) {
	rawTok, err := icrypto.RandomBase64URL(32)
	if err != nil {
		return "", err
	}
	now := s.now()
	ch := &store.MFAChallenge{
		ID:        uuid.NewString(),
		UserID:    userID,
		TokenHash: icrypto.SHA256Hex(rawTok),
		ReturnTo:  returnTo,
		OIDCReqID: oidcReqID,
		ExpiresAt: now.Add(MFAChallengeTTL),
		CreatedAt: now,
	}
	if err := s.Store.CreateMFAChallenge(ctx, ch); err != nil {
		return "", err
	}
	return rawTok, nil
}

func (s *Service) GetMFAChallenge(ctx context.Context, rawToken string) (*store.MFAChallenge, *store.User, error) {
	if rawToken == "" {
		return nil, nil, ErrMFAChallengeInvalid
	}
	ch, err := s.Store.GetMFAChallengeByTokenHash(ctx, icrypto.SHA256Hex(rawToken))
	if err != nil {
		return nil, nil, ErrMFAChallengeInvalid
	}
	if ch.Attempts >= MaxMFAChallengeAttempts {
		_ = s.Store.DeleteMFAChallenge(ctx, ch.ID)
		return nil, nil, ErrMFAChallengeInvalid
	}
	u, err := s.Store.GetUserByID(ctx, ch.UserID)
	if err != nil || u.State != "active" {
		return nil, nil, ErrMFAChallengeInvalid
	}
	return ch, u, nil
}

func (s *Service) CompleteMFATOTP(ctx context.Context, rawToken, code, ip, ua string) (*MFACompleteResult, error) {
	if !s.Limiter.Allow("mfa:ip:"+ip, 30, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	ch, u, err := s.GetMFAChallenge(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if !s.Limiter.Allow("mfa:user:"+u.ID, 15, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	t, err := s.Store.GetUserTOTP(ctx, u.ID)
	if err != nil || !t.Verified {
		return nil, ErrMFAChallengeInvalid
	}
	secretBytes, err := icrypto.Decrypt(s.Cfg.AEADKey(), t.SecretEnc)
	if err != nil {
		return nil, err
	}

	step, ok := validateTOTPCode(string(secretBytes), code, s.now(), t.LastUsedStep)
	if !ok {
		return nil, s.failMFAChallenge(ctx, ch)
	}
	consumed, err := s.Store.ConsumeTOTPStep(ctx, u.ID, step)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, s.failMFAChallenge(ctx, ch)
	}

	return s.finishMFAChallenge(ctx, ch, u, []string{"pwd", "otp"}, ip, ua)
}

func (s *Service) CompleteMFARecoveryCode(ctx context.Context, rawToken, recoveryCode, ip, ua string) (*MFACompleteResult, error) {
	if !s.Limiter.Allow("mfa:ip:"+ip, 30, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	ch, u, err := s.GetMFAChallenge(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if !s.Limiter.Allow("mfa:user:"+u.ID, 15, 15*time.Minute) {
		return nil, ErrRateLimited
	}

	norm := normalizeRecoveryCode(recoveryCode)
	if len(norm) == 0 {
		return nil, s.failMFAChallenge(ctx, ch)
	}
	unused, err := s.Store.ListUnusedRecoveryCodes(ctx, u.ID)
	if err != nil {
		return nil, err
	}

	targetDigest := s.hashRecoveryCode(norm)
	var matchedID string
	for _, rc := range unused {
		if subtle.ConstantTimeCompare([]byte(targetDigest), []byte(rc.CodeHash)) == 1 {
			matchedID = rc.ID
		}
	}
	if matchedID == "" {
		return nil, s.failMFAChallenge(ctx, ch)
	}
	consumed, err := s.Store.ConsumeRecoveryCode(ctx, matchedID)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, s.failMFAChallenge(ctx, ch)
	}

	return s.finishMFAChallenge(ctx, ch, u, []string{"pwd", "recovery"}, ip, ua)
}

func (s *Service) failMFAChallenge(ctx context.Context, ch *store.MFAChallenge) error {
	_ = s.Store.IncrementMFAChallengeAttempts(ctx, ch.ID)
	if ch.Attempts+1 >= MaxMFAChallengeAttempts {
		_ = s.Store.DeleteMFAChallenge(ctx, ch.ID)
		return ErrMFAChallengeInvalid
	}
	return ErrMFACodeInvalid
}

func (s *Service) finishMFAChallenge(ctx context.Context, ch *store.MFAChallenge, u *store.User, amr []string, ip, ua string) (*MFACompleteResult, error) {
	_ = s.Store.DeleteMFAChallenge(ctx, ch.ID)
	sess, rawTok, err := s.issueSession(ctx, u.ID, "aal2", amr, ip, ua)
	if err != nil {
		return nil, err
	}
	return &MFACompleteResult{
		User:            u,
		Session:         sess,
		RawSessionToken: rawTok,
		ReturnTo:        ch.ReturnTo,
		OIDCReqID:       ch.OIDCReqID,
	}, nil
}

// ---------- Helpers ----------

func (s *Service) totpIssuer(_ context.Context) string {
	name := strings.TrimSpace(s.Cfg.SiteName)
	if name == "" {
		return "ianua"
	}
	return name
}

func (s *Service) buildTOTPEnrollSetup(ctx context.Context, email, secret string) (*TOTPEnrollSetup, error) {
	issuer := s.totpIssuer(ctx)
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("period", "30")
	otpURL := (&url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + issuer + ":" + email,
		RawQuery: v.Encode(),
	}).String()
	return s.buildTOTPEnrollSetupWithURL(secret, otpURL)
}

func (s *Service) buildTOTPEnrollSetupWithURL(secret, otpURL string) (*TOTPEnrollSetup, error) {
	png, err := qrcode.Encode(otpURL, qrcode.Medium, 220)
	if err != nil {
		return nil, err
	}
	return &TOTPEnrollSetup{
		Secret:     secret,
		OTPAuthURL: otpURL,
		QRDataURI:  "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	}, nil
}

// validateTOTPCode checks the 6-digit TOTP code across skew {-1, 0, +1} (each 30s period)
// and picks a matching step strictly greater than minExclusiveStep when possible.
func validateTOTPCode(secret, passcode string, now time.Time, minExclusiveStep int64) (int64, bool) {
	clean := strings.ReplaceAll(strings.TrimSpace(passcode), " ", "")
	if len(clean) != 6 {
		return 0, false
	}
	baseStep := now.UTC().Unix() / 30
	opts := totp.ValidateOpts{
		Period:    30,
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	}
	var matchedStep int64
	matched := false
	for _, offset := range []int64{0, -1, 1} {
		step := baseStep + offset
		if step <= 0 {
			continue
		}
		ok, err := totp.ValidateCustom(clean, secret, time.Unix(step*30, 0).UTC(), opts)
		if err != nil || !ok {
			continue
		}
		if step > minExclusiveStep {
			return step, true
		}
		matchedStep = step
		matched = true
	}
	return matchedStep, matched
}

func (s *Service) generateAndStoreRecoveryCodes(ctx context.Context, userID string) ([]string, error) {
	plain := make([]string, 0, RecoveryCodeCount)
	rows := make([]store.RecoveryCode, 0, RecoveryCodeCount)
	now := s.now()
	for i := 0; i < RecoveryCodeCount; i++ {
		code, err := randomRecoveryCode()
		if err != nil {
			return nil, err
		}
		plain = append(plain, code)
		rows = append(rows, store.RecoveryCode{
			ID:        uuid.NewString(),
			UserID:    userID,
			CodeHash:  s.hashRecoveryCode(normalizeRecoveryCode(code)),
			CreatedAt: now,
		})
	}
	if err := s.Store.ReplaceRecoveryCodes(ctx, userID, rows); err != nil {
		return nil, err
	}
	return plain, nil
}

func (s *Service) hashRecoveryCode(normalized string) string {
	aead := s.Cfg.AEADKey()
	key := icrypto.DeriveKey(aead[:], "ianua/recovery-code-v1")
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(normalized))
	return hex.EncodeToString(mac.Sum(nil))
}

func randomRecoveryCode() (string, error) {
	max := big.NewInt(int64(len(recoveryAlphabet)))
	var b strings.Builder
	b.Grow(9)
	for i := 0; i < 8; i++ {
		if i == 4 {
			b.WriteByte('-')
		}
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(recoveryAlphabet[v.Int64()])
	}
	return b.String(), nil
}

func normalizeRecoveryCode(raw string) string {
	raw = strings.ToUpper(strings.TrimSpace(raw))
	raw = strings.ReplaceAll(raw, "-", "")
	raw = strings.ReplaceAll(raw, " ", "")
	return raw
}
