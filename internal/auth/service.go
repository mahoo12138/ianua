package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"log"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
	"ianua/internal/config"
	icrypto "ianua/internal/crypto"
	imail "ianua/internal/mail"
	"ianua/internal/store"
)

const (
	SessionTTL              = 24 * time.Hour
	PrivilegedWindow        = 15 * time.Minute
	CodeTTL                 = 15 * time.Minute
	MFAChallengeTTL         = 5 * time.Minute
	MaxCodeAttempts         = 5
	MaxMFAChallengeAttempts = 5
	RecoveryCodeCount       = 10
	MinPasswordLength       = 8
	MaxPasswordLength       = 128
	MaxNameLength           = 64
	MaxPictureLength        = 512
)

var (
	ErrInvalidCredentials   = errors.New("邮箱或密码不正确。")
	ErrRateLimited          = errors.New("操作过于频繁，请稍后再试。")
	ErrRegistrationDisabled = errors.New("当前站点已关闭自助注册，请联系管理员创建账号。")
	ErrRegistrationFailed   = errors.New("无法完成注册，请检查邮箱或直接尝试登录、找回密码。")
	ErrWeakPassword         = errors.New("密码长度需在 8 到 128 个字符之间，且不能与邮箱相同。")
	ErrInvalidEmail         = errors.New("请输入有效的邮箱地址。")
	ErrInvalidCode          = errors.New("验证码无效或已过期，请重新获取。")
	ErrPrivilegedRequired   = errors.New("出于安全考虑，请先确认当前密码后再执行此操作。")
	ErrInvalidOwner         = errors.New("目标账号不存在。")
	ErrInactiveOwner        = errors.New("该账号已停用，无法设为站点所有者。")
	ErrMFACodeInvalid       = errors.New("验证码无效或已使用，请重试。")
	ErrMFAChallengeInvalid  = errors.New("两步验证会话已失效或尝试次数过多，请重新登录。")
	ErrTOTPAlreadyEnabled   = errors.New("已启用身份验证器。")
	ErrTOTPNotEnabled       = errors.New("尚未启用身份验证器。")
	ErrWebAuthnInvalid          = errors.New("通行密钥或安全密钥校验失败，请重试。")
	ErrWebAuthnCloned           = errors.New("检测到安全密钥计数异常（可能已被克隆），已拒绝登录。")
	ErrWebAuthnChallengeInvalid = errors.New("验证请求已过期或失效，请重新发起。")
	ErrWebAuthnKindInvalid      = errors.New("不支持的凭据类型。")
)

type Service struct {
	Cfg     *config.Config
	Store   *store.Store
	Mailer  *imail.Mailer
	Limiter *RateLimiter
	NowFn   func() time.Time
}

func NewService(cfg *config.Config, st *store.Store, mailer *imail.Mailer) *Service {
	return &Service{
		Cfg:     cfg,
		Store:   st,
		Mailer:  mailer,
		Limiter: NewRateLimiter(),
	}
}

func (s *Service) now() time.Time {
	if s.NowFn != nil {
		return s.NowFn().UTC()
	}
	return time.Now().UTC()
}

// ---------- Startup Owner Hygiene ----------

// ReconcileOwner ensures owner_id does not point to a deleted user, and adopts an existing
// active user when owner_id is unset on a non-empty database.
func (s *Service) ReconcileOwner(ctx context.Context) {
	ownerID, _, _, _ := s.SiteOwner(ctx)
	if ownerID != "" {
		if _, err := s.Store.GetUserByID(ctx, ownerID); errors.Is(err, store.ErrNotFound) {
			log.Printf("站点所有者账号 %s 已不存在，清空所有权记录等待重新认领", ownerID)
			_ = s.Store.SetOwner(ctx, "", "")
			ownerID = ""
		}
	}
	if ownerID != "" {
		return
	}
	users, err := s.Store.ListUsers(ctx, "", 250)
	if err != nil || len(users) == 0 {
		return
	}
	var earliest, earliestAdmin *store.User
	for _, u := range users {
		if u.State != "active" {
			continue
		}
		if earliest == nil || u.CreatedAt.Before(earliest.CreatedAt) {
			earliest = u
		}
		if s.Cfg.AdminEmails[strings.ToLower(u.Email)] {
			if earliestAdmin == nil || u.CreatedAt.Before(earliestAdmin.CreatedAt) {
				earliestAdmin = u
			}
		}
	}
	chosen := earliestAdmin
	if chosen == nil {
		chosen = earliest
	}
	if chosen != nil {
		if claimed, err := s.Store.ClaimOwnerIfUnset(ctx, chosen.ID, "adopt"); err == nil && claimed {
			log.Printf("站点所有者已自动认领: %s (adopt)", chosen.Email)
		}
	}
}

// ---------- Site Ownership & Policies ----------

func (s *Service) SiteUninitialized(ctx context.Context) bool {
	id, ok, err := s.Store.GetSetting(ctx, store.SettingOwnerID)
	return err == nil && (!ok || id == "")
}

func (s *Service) SiteOwner(ctx context.Context) (id, email, mode, claimedAt string) {
	id, _, _ = s.Store.GetSetting(ctx, store.SettingOwnerID)
	mode, _, _ = s.Store.GetSetting(ctx, store.SettingOwnerClaimMode)
	claimedAt, _, _ = s.Store.GetSetting(ctx, store.SettingOwnerClaimedAt)
	if id != "" {
		if u, err := s.Store.GetUserByID(ctx, id); err == nil {
			email = u.Email
		}
	}
	return
}

func (s *Service) IsOwner(ctx context.Context, u *store.User) bool {
	if u == nil || u.ID == "" {
		return false
	}
	ownerID, _, err := s.Store.GetSetting(ctx, store.SettingOwnerID)
	return err == nil && ownerID != "" && ownerID == u.ID
}

func (s *Service) IsAdmin(ctx context.Context, u *store.User) bool {
	if u == nil {
		return false
	}
	if s.IsOwner(ctx, u) {
		return true
	}
	return s.Cfg.AdminEmails[strings.ToLower(strings.TrimSpace(u.Email))]
}

func (s *Service) TransferOwner(ctx context.Context, targetUserID string) error {
	u, err := s.Store.GetUserByID(ctx, targetUserID)
	if err != nil {
		return ErrInvalidOwner
	}
	if u.State != "active" {
		return ErrInactiveOwner
	}
	if err := s.Store.SetOwner(ctx, u.ID, "manual"); err != nil {
		return err
	}
	log.Printf("站点所有权已转移至: %s", u.Email)
	return nil
}

func (s *Service) RegistrationEnabled(ctx context.Context) bool {
	v, ok, err := s.Store.GetSetting(ctx, store.SettingRegistrationEnabled)
	if err != nil || !ok {
		return s.Cfg.RegistrationEnabled
	}
	return v == "true" || v == "1"
}

func (s *Service) EmailVerificationEnabled(ctx context.Context) bool {
	v, ok, err := s.Store.GetSetting(ctx, store.SettingEmailVerificationEnabled)
	if err != nil || !ok {
		return s.Cfg.EmailVerificationEnabled
	}
	return v == "true" || v == "1"
}

func (s *Service) SetSitePolicy(ctx context.Context, regEnabled, verifyEnabled bool) error {
	if err := s.Store.SetSetting(ctx, store.SettingRegistrationEnabled, boolStr(regEnabled)); err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, store.SettingEmailVerificationEnabled, boolStr(verifyEnabled))
}

// ---------- Registration & Login ----------

type AuthResult struct {
	User              *store.User
	Session           *store.Session
	RawSessionToken   string
	NeedsVerification bool
	MFARequired       bool
	RawMFAToken       string
}

func (s *Service) Register(ctx context.Context, email, name, password, ip, ua string) (*AuthResult, error) {
	if !s.Limiter.Allow("reg:ip:"+ip, 10, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	uninit := s.SiteUninitialized(ctx)
	if !uninit && !s.RegistrationEnabled(ctx) {
		return nil, ErrRegistrationDisabled
	}

	normEmail, err := ValidateEmail(email)
	if err != nil {
		return nil, err
	}
	if err := ValidatePassword(password, normEmail); err != nil {
		return nil, err
	}
	cleanName := strings.TrimSpace(name)
	if len([]rune(cleanName)) > MaxNameLength {
		cleanName = string([]rune(cleanName)[:MaxNameLength])
	}

	pwHash, err := icrypto.HashPassword(password)
	if err != nil {
		return nil, err
	}

	u := &store.User{
		ID:           uuid.NewString(),
		Email:        normEmail,
		Name:         cleanName,
		PasswordHash: pwHash,
		State:        "active",
	}
	if err := s.Store.CreateUser(ctx, u); err != nil {
		if errors.Is(err, store.ErrEmailExists) {
			return nil, ErrRegistrationFailed
		}
		return nil, err
	}

	claimedOwner, err := s.Store.ClaimOwnerIfUnset(ctx, u.ID, "bootstrap")
	if err != nil {
		log.Printf("claim owner failed for %s: %v", u.ID, err)
	}
	if claimedOwner {
		// Bootstrap owner is automatically verified so admin setup is never blocked by SMTP config.
		_ = s.Store.MarkEmailVerified(ctx, u.ID)
		now := time.Now().UTC()
		u.EmailVerifiedAt = &now
	}

	needsVerify := !claimedOwner && s.EmailVerificationEnabled(ctx)
	if needsVerify {
		if err := s.sendCode(ctx, u, "verification", "verification_code"); err != nil {
			log.Printf("send verification code to %s: %v", u.Email, err)
		}
	}

	sess, rawTok, err := s.issueSession(ctx, u.ID, "aal1", []string{"pwd"}, ip, ua)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		User:              u,
		Session:           sess,
		RawSessionToken:   rawTok,
		NeedsVerification: needsVerify,
	}, nil
}

func (s *Service) LoginPassword(ctx context.Context, email, password, ip, ua string) (*AuthResult, error) {
	return s.LoginPasswordFor(ctx, email, password, ip, ua, "", "")
}

func (s *Service) LoginPasswordFor(ctx context.Context, email, password, ip, ua, returnTo, oidcReqID string) (*AuthResult, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if !s.Limiter.Allow("login:ip:"+ip, 30, 15*time.Minute) ||
		!s.Limiter.Allow("login:email:"+icrypto.SHA256Hex(normEmail), 10, 15*time.Minute) {
		return nil, ErrRateLimited
	}

	u, err := s.Store.GetUserByEmail(ctx, normEmail)
	if err != nil || u.PasswordHash == "" {
		icrypto.DummyVerifyPassword(password)
		return nil, ErrInvalidCredentials
	}
	if !icrypto.VerifyPassword(password, u.PasswordHash) {
		return nil, ErrInvalidCredentials
	}
	if u.State != "active" {
		return nil, ErrInvalidCredentials
	}

	_, _ = s.Store.ClaimOwnerIfUnset(ctx, u.ID, "bootstrap")

	if s.HasMFA(ctx, u.ID) {
		rawMFA, err := s.createMFAChallenge(ctx, u.ID, returnTo, oidcReqID)
		if err != nil {
			return nil, err
		}
		return &AuthResult{
			User:        u,
			MFARequired: true,
			RawMFAToken: rawMFA,
		}, nil
	}

	sess, rawTok, err := s.issueSession(ctx, u.ID, "aal1", []string{"pwd"}, ip, ua)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		User:              u,
		Session:           sess,
		RawSessionToken:   rawTok,
		NeedsVerification: s.EmailVerificationEnabled(ctx) && u.EmailVerifiedAt == nil,
	}, nil
}

// ---------- Sessions ----------

func (s *Service) issueSession(ctx context.Context, userID, aal string, amr []string, ip, ua string) (*store.Session, string, error) {
	rawTok, err := icrypto.RandomBase64URL(32)
	if err != nil {
		return nil, "", err
	}
	now := s.now()
	sess := &store.Session{
		ID:                uuid.NewString(),
		UserID:            userID,
		TokenHash:         icrypto.SHA256Hex(rawTok),
		AAL:               aal,
		AMR:               amr,
		AuthenticatedAt:   now,
		ReauthenticatedAt: now,
		ExpiresAt:         now.Add(SessionTTL),
		IP:                ip,
		UserAgent:         ua,
		CreatedAt:         now,
	}
	if err := s.Store.CreateSession(ctx, sess); err != nil {
		return nil, "", err
	}
	return sess, rawTok, nil
}

func (s *Service) AuthenticateSession(ctx context.Context, rawToken string) (*store.Session, *store.User, error) {
	if rawToken == "" {
		return nil, nil, store.ErrNotFound
	}
	sess, err := s.Store.GetSessionByTokenHash(ctx, icrypto.SHA256Hex(rawToken))
	if err != nil {
		return nil, nil, err
	}
	if s.now().After(sess.ExpiresAt) {
		_ = s.Store.RevokeSession(ctx, sess.ID)
		return nil, nil, store.ErrNotFound
	}
	u, err := s.Store.GetUserByID(ctx, sess.UserID)
	if err != nil || u.State != "active" {
		return nil, nil, store.ErrNotFound
	}
	return sess, u, nil
}

func (s *Service) LogoutSession(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	return s.Store.RevokeSessionByTokenHash(ctx, icrypto.SHA256Hex(rawToken))
}

func (s *Service) IsPrivileged(sess *store.Session) bool {
	if sess == nil {
		return false
	}
	return s.now().Sub(sess.ReauthenticatedAt) <= PrivilegedWindow
}

func (s *Service) ReauthenticatePassword(ctx context.Context, sess *store.Session, u *store.User, password string) error {
	if u.PasswordHash == "" || !icrypto.VerifyPassword(password, u.PasswordHash) {
		return ErrInvalidCredentials
	}
	now := s.now()
	if err := s.Store.UpdateSessionReauth(ctx, sess.ID, now); err != nil {
		return err
	}
	sess.ReauthenticatedAt = now
	return nil
}

// ---------- Profile & Password ----------

func (s *Service) UpdateProfile(ctx context.Context, u *store.User, email, name, picture string, preservePicture bool) error {
	normEmail, err := ValidateEmail(email)
	if err != nil {
		return err
	}
	cleanName := strings.TrimSpace(name)
	if len([]rune(cleanName)) > MaxNameLength {
		return errors.New("昵称长度不能超过 64 个字符。")
	}
	pic := u.Picture
	if !preservePicture {
		pic = strings.TrimSpace(picture)
		if len(pic) > MaxPictureLength {
			return errors.New("头像链接长度不能超过 512 个字符。")
		}
		if pic != "" && !strings.HasPrefix(pic, "http://") && !strings.HasPrefix(pic, "https://") {
			return errors.New("头像链接仅支持 http:// 或 https:// 地址。")
		}
	}
	err = s.Store.UpdateUserProfile(ctx, u.ID, normEmail, cleanName, pic)
	if errors.Is(err, store.ErrEmailExists) {
		return errors.New("该邮箱已被其他账号使用。")
	}
	return err
}

func (s *Service) ChangePassword(ctx context.Context, sess *store.Session, u *store.User, currentPassword, newPassword, ip, ua string) (*store.Session, string, error) {
	if u.PasswordHash != "" {
		if !icrypto.VerifyPassword(currentPassword, u.PasswordHash) {
			return nil, "", errors.New("当前密码不正确。")
		}
	} else if !s.IsPrivileged(sess) {
		return nil, "", ErrPrivilegedRequired
	}

	if err := ValidatePassword(newPassword, u.Email); err != nil {
		return nil, "", err
	}
	newHash, err := icrypto.HashPassword(newPassword)
	if err != nil {
		return nil, "", err
	}
	if err := s.Store.UpdateUserPassword(ctx, u.ID, newHash); err != nil {
		return nil, "", err
	}
	// Rotate all sessions + revoke OIDC tokens to prevent session fixation and stale token reuse.
	_ = s.Store.RevokeAllUserSessions(ctx, u.ID)
	_ = s.Store.RevokeTokensByUser(ctx, u.ID)
	return s.issueSession(ctx, u.ID, sess.AAL, sess.AMR, ip, ua)
}

// ---------- Recovery & Verification Codes ----------

func (s *Service) RequestRecovery(ctx context.Context, email, ip string) error {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if !s.Limiter.Allow("rec:ip:"+ip, 10, 15*time.Minute) ||
		!s.Limiter.Allow("rec:email:"+icrypto.SHA256Hex(normEmail), 3, 15*time.Minute) {
		return ErrRateLimited
	}
	if _, err := ValidateEmail(normEmail); err != nil {
		return err
	}
	u, err := s.Store.GetUserByEmail(ctx, normEmail)
	if err != nil || u.State != "active" {
		// Strict anti-enumeration: pretend success when email does not exist or is inactive.
		return nil
	}
	if err := s.sendCode(ctx, u, "recovery", "recovery_code"); err != nil {
		log.Printf("send recovery code to %s: %v", u.Email, err)
	}
	return nil
}

func (s *Service) ConfirmRecovery(ctx context.Context, email, code, newPassword string) error {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if err := ValidatePassword(newPassword, normEmail); err != nil {
		return err
	}
	u, err := s.verifyOneTimeCode(ctx, "recovery", normEmail, code)
	if err != nil {
		return err
	}
	newHash, err := icrypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.Store.UpdateUserPassword(ctx, u.ID, newHash); err != nil {
		return err
	}
	_ = s.Store.RevokeAllUserSessions(ctx, u.ID)
	_ = s.Store.RevokeTokensByUser(ctx, u.ID)
	return nil
}

func (s *Service) RequestVerification(ctx context.Context, u *store.User, ip string) error {
	if !s.Limiter.Allow("ver:ip:"+ip, 10, 15*time.Minute) ||
		!s.Limiter.Allow("ver:email:"+icrypto.SHA256Hex(strings.ToLower(u.Email)), 3, 15*time.Minute) {
		return ErrRateLimited
	}
	return s.sendCode(ctx, u, "verification", "verification_code")
}

func (s *Service) ConfirmVerification(ctx context.Context, u *store.User, code string) error {
	verifiedUser, err := s.verifyOneTimeCode(ctx, "verification", u.Email, code)
	if err != nil {
		return err
	}
	if verifiedUser.ID != u.ID {
		return ErrInvalidCode
	}
	return s.Store.MarkEmailVerified(ctx, u.ID)
}

func (s *Service) sendCode(ctx context.Context, u *store.User, purpose, templateType string) error {
	_ = s.Store.InvalidateCodesForUser(ctx, u.ID, purpose)
	code, err := icrypto.RandomDigits(6)
	if err != nil {
		return err
	}
	id := uuid.NewString()
	err = s.Store.CreateOneTimeCode(ctx, &store.OneTimeCode{
		ID:        id,
		UserID:    u.ID,
		Purpose:   purpose,
		Email:     u.Email,
		CodeHash:  icrypto.SHA256Hex(id + ":" + code),
		ExpiresAt: time.Now().UTC().Add(CodeTTL),
	})
	if err != nil {
		return err
	}
	if s.Mailer == nil {
		return nil
	}
	return s.Mailer.SendCode(ctx, templateType, u.Email, code, int(CodeTTL.Minutes()))
}

func (s *Service) verifyOneTimeCode(ctx context.Context, purpose, email, code string) (*store.User, error) {
	c, err := s.Store.GetLatestActiveCode(ctx, purpose, email)
	if err != nil {
		return nil, ErrInvalidCode
	}
	if c.Attempts >= MaxCodeAttempts {
		return nil, ErrInvalidCode
	}
	expected := icrypto.SHA256Hex(c.ID + ":" + strings.TrimSpace(code))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(c.CodeHash)) != 1 {
		_ = s.Store.IncrementCodeAttempts(ctx, c.ID)
		return nil, ErrInvalidCode
	}
	ok, err := s.Store.ConsumeCodeUsed(ctx, c.ID)
	if err != nil || !ok {
		return nil, ErrInvalidCode
	}
	u, err := s.Store.GetUserByID(ctx, c.UserID)
	if err != nil || u.State != "active" {
		return nil, ErrInvalidCode
	}
	return u, nil
}

// ---------- Validation & Admin Helpers ----------

func ValidateEmail(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > 254 {
		return "", ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s || !strings.Contains(s, "@") {
		return "", ErrInvalidEmail
	}
	parts := strings.Split(s, "@")
	if len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") {
		return "", ErrInvalidEmail
	}
	return s, nil
}

func ValidatePassword(password, email string) error {
	if len(password) < MinPasswordLength || len(password) > MaxPasswordLength {
		return ErrWeakPassword
	}
	if email != "" && strings.EqualFold(strings.TrimSpace(password), strings.TrimSpace(email)) {
		return ErrWeakPassword
	}
	return nil
}

// AdminCreateUser creates a user from the admin panel.
func (s *Service) AdminCreateUser(ctx context.Context, email, name, password string) (*store.User, error) {
	normEmail, err := ValidateEmail(email)
	if err != nil {
		return nil, err
	}
	var pwHash string
	if password != "" {
		if err := ValidatePassword(password, normEmail); err != nil {
			return nil, err
		}
		pwHash, err = icrypto.HashPassword(password)
		if err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	u := &store.User{
		ID:              uuid.NewString(),
		Email:           normEmail,
		Name:            strings.TrimSpace(name),
		PasswordHash:    pwHash,
		State:           "active",
		EmailVerifiedAt: &now,
	}
	if err := s.Store.CreateUser(ctx, u); err != nil {
		if errors.Is(err, store.ErrEmailExists) {
			return nil, errors.New("该邮箱已存在。")
		}
		return nil, err
	}
	return u, nil
}

func (s *Service) AdminResetPassword(ctx context.Context, userID, newPassword string) error {
	u, err := s.Store.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if err := ValidatePassword(newPassword, u.Email); err != nil {
		return err
	}
	hash, err := icrypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.Store.UpdateUserPassword(ctx, userID, hash); err != nil {
		return err
	}
	_ = s.Store.RevokeAllUserSessions(ctx, userID)
	_ = s.Store.RevokeTokensByUser(ctx, userID)
	return nil
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
