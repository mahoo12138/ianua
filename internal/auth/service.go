package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"log"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"ianua/internal/config"
	icrypto "ianua/internal/crypto"
	imail "ianua/internal/mail"
	"ianua/internal/store"
)

const (
	SessionTTL              = 24 * time.Hour
	DefaultSessionIdleHours = 168 // 7 days
	DefaultSessionMaxHours  = 720 // 30 days
	MinSessionHours         = 1
	MaxSessionHours         = 8760 // 365 days
	SessionTouchInterval    = 10 * time.Minute
	PrivilegedWindow        = 15 * time.Minute
	CodeTTL                 = 15 * time.Minute
	MFAChallengeTTL         = 5 * time.Minute
	MaxCodeAttempts         = 5
	MaxMFAChallengeAttempts = 5
	RecoveryCodeCount       = 10
	MinPasswordLength       = 8
	MaxPasswordLength       = 128
	MaxPasswordBytes        = 512
	MaxNameLength           = 64
	MaxPictureLength        = 512
)

var (
	ErrInvalidCredentials        = errors.New("邮箱或密码不正确。")
	ErrRateLimited               = errors.New("操作过于频繁，请稍后再试。")
	ErrRegistrationDisabled      = errors.New("当前站点已关闭自助注册，请联系管理员创建账号。")
	ErrRegistrationFailed        = errors.New("无法完成注册，请检查邮箱或直接尝试登录、找回密码。")
	ErrWeakPassword              = errors.New("密码长度需在 8 到 128 个字符之间，且不能使用常见弱口令或与邮箱相同。")
	ErrInvalidEmail              = errors.New("请输入有效的邮箱地址。")
	ErrEmailExists               = errors.New("该邮箱已被其他账号使用。")
	ErrInvalidName               = errors.New("昵称长度不能超过 64 个字符。")
	ErrInvalidPicture            = errors.New("头像链接无效（仅支持 512 字符以内的 http:// 或 https:// 地址）。")
	ErrCurrentPasswordInvalid    = errors.New("当前密码不正确。")
	ErrInvalidCode               = errors.New("验证码无效或已过期，请重新获取。")
	ErrPrivilegedRequired        = errors.New("出于安全考虑，请先确认当前密码后再执行此操作。")
	ErrInvalidOwner              = errors.New("目标账号不存在。")
	ErrInactiveOwner             = errors.New("该账号已停用，无法设为站点所有者。")
	ErrMFACodeInvalid            = errors.New("验证码无效或已使用，请重试。")
	ErrMFAChallengeInvalid       = errors.New("两步验证会话已失效或尝试次数过多，请重新登录。")
	ErrTOTPAlreadyEnabled        = errors.New("已启用身份验证器。")
	ErrTOTPNotEnabled            = errors.New("尚未启用身份验证器。")
	ErrWebAuthnInvalid           = errors.New("通行密钥或安全密钥校验失败，请重试。")
	ErrWebAuthnCloned            = errors.New("检测到安全密钥计数异常（可能已被克隆），已拒绝登录。")
	ErrWebAuthnChallengeInvalid  = errors.New("验证请求已过期或失效，请重新发起。")
	ErrWebAuthnKindInvalid       = errors.New("不支持的凭据类型。")
	ErrInvalidSessionPolicy      = errors.New("会话有效期配置无效：空闲超时与最大有效期需在 1–8760 小时之间，且最大有效期不能小于空闲超时。")
	ErrInvalidRole               = errors.New("角色值仅支持 user 或 admin。")
	ErrOwnerProtected            = errors.New("站点所有者不可取消管理员权限。")
	ErrOwnerRequired             = errors.New("仅站点所有者可执行此操作。")
	ErrReservedAdminEmail        = errors.New("该邮箱受管理员策略保留，无法直接更换。")
	ErrEmailUnchanged            = errors.New("新邮箱与当前邮箱相同。")
	ErrEmailChangeVerifyRequired = errors.New("当前站点已开启邮箱验证，请先验证新邮箱后再更换。")
	ErrInvitationInvalid         = errors.New("邀请链接无效、已过期或已达使用次数上限。")
	ErrInvitationEmailMismatch   = errors.New("该邀请链接仅限指定邮箱注册。")
	ErrNoPasskeys                = errors.New("当前账号尚未绑定通行密钥。")
	ErrEmailLoginDisabled        = errors.New("当前站点未启用邮箱免密登录。")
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
		if s.IsEnvAdmin(u) {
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

// IsReservedAdminEmail reports whether email is listed in ADMIN_EMAILS.
func (s *Service) IsReservedAdminEmail(email string) bool {
	return s.Cfg.AdminEmails[strings.ToLower(strings.TrimSpace(email))]
}

// IsEnvAdmin reports whether u matches ADMIN_EMAILS with a verified email address.
// Unverified emails are never trusted for ADMIN_EMAILS privilege elevation.
func (s *Service) IsEnvAdmin(u *store.User) bool {
	if u == nil || u.EmailVerifiedAt == nil {
		return false
	}
	return s.IsReservedAdminEmail(u.Email)
}

func (s *Service) IsAdmin(ctx context.Context, u *store.User) bool {
	if u == nil {
		return false
	}
	if s.IsOwner(ctx, u) || u.Role == "admin" {
		return true
	}
	return s.IsEnvAdmin(u)
}

func (s *Service) AdminSetUserRole(ctx context.Context, targetUserID, role string) error {
	if role != "user" && role != "admin" {
		return ErrInvalidRole
	}
	u, err := s.Store.GetUserByID(ctx, targetUserID)
	if err != nil {
		return err
	}
	if role != "admin" && s.IsOwner(ctx, u) {
		return ErrOwnerProtected
	}
	return s.Store.UpdateUserRole(ctx, targetUserID, role)
}

func (s *Service) TransferOwner(ctx context.Context, actor *store.User, targetUserID string) error {
	if !s.IsOwner(ctx, actor) {
		return ErrOwnerRequired
	}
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

func (s *Service) EmailLoginEnabled(ctx context.Context) bool {
	v, ok, err := s.Store.GetSetting(ctx, store.SettingEmailLoginEnabled)
	if err != nil || !ok {
		return false
	}
	return v == "true" || v == "1"
}

func (s *Service) SetEmailLoginEnabled(ctx context.Context, enabled bool) error {
	return s.Store.SetSetting(ctx, store.SettingEmailLoginEnabled, boolStr(enabled))
}

func (s *Service) SessionPolicy(ctx context.Context) (idleHours, maxHours int) {
	idleHours = DefaultSessionIdleHours
	maxHours = DefaultSessionMaxHours
	if v, ok, err := s.Store.GetSetting(ctx, store.SettingSessionIdleHours); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= MinSessionHours && n <= MaxSessionHours {
			idleHours = n
		}
	}
	if v, ok, err := s.Store.GetSetting(ctx, store.SettingSessionMaxHours); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= MinSessionHours && n <= MaxSessionHours {
			maxHours = n
		}
	}
	if maxHours < idleHours {
		maxHours = idleHours
	}
	return idleHours, maxHours
}

func (s *Service) SetSessionPolicy(ctx context.Context, idleHours, maxHours int) error {
	if idleHours < MinSessionHours || idleHours > MaxSessionHours ||
		maxHours < MinSessionHours || maxHours > MaxSessionHours ||
		maxHours < idleHours {
		return ErrInvalidSessionPolicy
	}
	if err := s.Store.SetSetting(ctx, store.SettingSessionIdleHours, strconv.Itoa(idleHours)); err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, store.SettingSessionMaxHours, strconv.Itoa(maxHours))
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

func (s *Service) ValidateInvitation(ctx context.Context, rawToken string) (*store.Invitation, error) {
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return nil, ErrInvitationInvalid
	}
	inv, err := s.Store.GetInvitationByTokenHash(ctx, icrypto.SHA256Hex(tok))
	if err != nil {
		return nil, ErrInvitationInvalid
	}
	if inv.UsedCount >= inv.MaxUses {
		return nil, ErrInvitationInvalid
	}
	if inv.ExpiresAt != nil && !inv.ExpiresAt.IsZero() && s.now().After(*inv.ExpiresAt) {
		return nil, ErrInvitationInvalid
	}
	return inv, nil
}

func (s *Service) Register(ctx context.Context, email, name, password, ip, ua string) (*AuthResult, error) {
	return s.RegisterWithInvite(ctx, "", email, name, password, ip, ua)
}

func (s *Service) RegisterWithInvite(ctx context.Context, inviteToken, email, name, password, ip, ua string) (*AuthResult, error) {
	if !s.Limiter.Allow("reg:ip:"+ip, 10, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	inviteToken = strings.TrimSpace(inviteToken)
	var inv *store.Invitation
	if inviteToken != "" {
		var err error
		inv, err = s.ValidateInvitation(ctx, inviteToken)
		if err != nil {
			return nil, err
		}
	} else {
		uninit := s.SiteUninitialized(ctx)
		if !uninit && !s.RegistrationEnabled(ctx) {
			return nil, ErrRegistrationDisabled
		}
	}

	normEmail, err := ValidateEmail(email)
	if err != nil {
		return nil, err
	}
	if inv != nil && inv.Email != "" && !strings.EqualFold(normEmail, inv.Email) {
		return nil, ErrInvitationEmailMismatch
	}
	if err := ValidatePassword(password, normEmail); err != nil {
		return nil, err
	}
	cleanName := strings.TrimSpace(name)
	if len([]rune(cleanName)) > MaxNameLength {
		cleanName = string([]rune(cleanName)[:MaxNameLength])
	}

	pwHash, err := icrypto.HashPasswordContext(ctx, password)
	if err != nil {
		return nil, err
	}

	now := s.now()
	u := &store.User{
		ID:           uuid.NewString(),
		Email:        normEmail,
		Name:         cleanName,
		PasswordHash: pwHash,
		State:        "active",
		Role:         "user",
	}
	if inv != nil && inv.Email != "" {
		// Pre-bound invite email is admin-verified on creation.
		t := now
		u.EmailVerifiedAt = &t
	}

	if inv != nil {
		if err := s.Store.CreateUserWithInvitation(ctx, u, inv.ID, inv.GroupIDs, now); err != nil {
			if errors.Is(err, store.ErrInvitationExhausted) {
				return nil, ErrInvitationInvalid
			}
			if errors.Is(err, store.ErrEmailExists) {
				return nil, ErrRegistrationFailed
			}
			return nil, err
		}
	} else {
		if err := s.Store.CreateUser(ctx, u); err != nil {
			if errors.Is(err, store.ErrEmailExists) {
				return nil, ErrRegistrationFailed
			}
			return nil, err
		}
	}

	claimedOwner, err := s.Store.ClaimOwnerIfUnset(ctx, u.ID, "bootstrap")
	if err != nil {
		log.Printf("claim owner failed for %s: %v", u.ID, err)
	}
	if claimedOwner {
		// Bootstrap owner is automatically verified so admin setup is never blocked by SMTP config.
		_ = s.Store.MarkEmailVerified(ctx, u.ID)
		t := s.now()
		u.EmailVerifiedAt = &t
	}

	needsVerify := !claimedOwner && u.EmailVerifiedAt == nil && s.EmailVerificationEnabled(ctx)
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
		if err := icrypto.DummyVerifyPasswordContext(ctx, password); err != nil {
			return nil, err
		}
		return nil, ErrInvalidCredentials
	}
	ok, err := icrypto.VerifyPasswordContext(ctx, password, u.PasswordHash)
	if err != nil {
		return nil, err
	}
	if !ok {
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
	idleHours, maxHours := s.SessionPolicy(ctx)
	idleExp := now.Add(time.Duration(idleHours) * time.Hour)
	absExp := now.Add(time.Duration(maxHours) * time.Hour)
	if idleExp.After(absExp) {
		idleExp = absExp
	}
	sess := &store.Session{
		ID:                uuid.NewString(),
		UserID:            userID,
		TokenHash:         icrypto.SHA256Hex(rawTok),
		AAL:               aal,
		AMR:               amr,
		AuthenticatedAt:   now,
		ReauthenticatedAt: now,
		ExpiresAt:         idleExp,
		AbsoluteExpiresAt: absExp,
		LastSeenAt:        now,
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
	now := s.now()
	if now.After(sess.ExpiresAt) || (!sess.AbsoluteExpiresAt.IsZero() && now.After(sess.AbsoluteExpiresAt)) {
		_ = s.Store.RevokeSession(ctx, sess.ID)
		return nil, nil, store.ErrNotFound
	}
	u, err := s.Store.GetUserByID(ctx, sess.UserID)
	if err != nil || u.State != "active" {
		return nil, nil, store.ErrNotFound
	}
	if now.Sub(sess.LastSeenAt) >= SessionTouchInterval {
		idleHours, _ := s.SessionPolicy(ctx)
		newExp := now.Add(time.Duration(idleHours) * time.Hour)
		if !sess.AbsoluteExpiresAt.IsZero() && newExp.After(sess.AbsoluteExpiresAt) {
			newExp = sess.AbsoluteExpiresAt
		}
		if err := s.Store.TouchSession(ctx, sess.ID, now, newExp); err == nil {
			sess.LastSeenAt = now
			sess.ExpiresAt = newExp
		}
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

func (s *Service) PrivilegedUntil(sess *store.Session) time.Time {
	if sess == nil {
		return time.Time{}
	}
	return sess.ReauthenticatedAt.Add(PrivilegedWindow).UTC()
}

func (s *Service) ReauthenticatePassword(ctx context.Context, sess *store.Session, u *store.User, password, ip string) error {
	if !s.Limiter.Allow("reauth:ip:"+ip, 30, 15*time.Minute) ||
		!s.Limiter.Allow("reauth:user:"+u.ID, 10, 15*time.Minute) {
		return ErrRateLimited
	}
	if u.PasswordHash == "" {
		return ErrInvalidCredentials
	}
	ok, err := icrypto.VerifyPasswordContext(ctx, password, u.PasswordHash)
	if err != nil {
		return err
	}
	if !ok {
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
		return ErrInvalidName
	}
	pic := u.Picture
	if !preservePicture {
		pic = strings.TrimSpace(picture)
		if len(pic) > MaxPictureLength {
			return ErrInvalidPicture
		}
		if pic != "" && !strings.HasPrefix(pic, "http://") && !strings.HasPrefix(pic, "https://") {
			return ErrInvalidPicture
		}
	}
	emailChanged := !strings.EqualFold(strings.TrimSpace(u.Email), normEmail)
	err = s.Store.UpdateUserProfile(ctx, u.ID, normEmail, cleanName, pic)
	if errors.Is(err, store.ErrEmailExists) {
		return ErrEmailExists
	}
	if err != nil {
		return err
	}
	if emailChanged {
		_ = s.Store.InvalidateCodesForUser(ctx, u.ID, "verification")
		u.EmailVerifiedAt = nil
	}
	u.Email = normEmail
	u.Name = cleanName
	u.Picture = pic
	return nil
}

func (s *Service) ChangePassword(ctx context.Context, sess *store.Session, u *store.User, currentPassword, newPassword, ip, ua string) (*store.Session, string, error) {
	if !s.Limiter.Allow("pwchg:ip:"+ip, 30, 15*time.Minute) ||
		!s.Limiter.Allow("pwchg:user:"+u.ID, 10, 15*time.Minute) {
		return nil, "", ErrRateLimited
	}
	if u.PasswordHash != "" {
		ok, err := icrypto.VerifyPasswordContext(ctx, currentPassword, u.PasswordHash)
		if err != nil {
			return nil, "", err
		}
		if !ok {
			return nil, "", ErrCurrentPasswordInvalid
		}
	} else if !s.IsPrivileged(sess) {
		return nil, "", ErrPrivilegedRequired
	}

	if err := ValidatePassword(newPassword, u.Email); err != nil {
		return nil, "", err
	}
	newHash, err := icrypto.HashPasswordContext(ctx, newPassword)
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
	newHash, err := icrypto.HashPasswordContext(ctx, newPassword)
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

func (s *Service) PendingEmailChange(ctx context.Context, userID string) string {
	c, err := s.Store.GetLatestActiveCodeForUser(ctx, userID, "email_change")
	if err != nil {
		return ""
	}
	return c.Email
}

func (s *Service) RequestEmailChange(ctx context.Context, sess *store.Session, u *store.User, newEmail, ip string) (string, error) {
	if !s.IsPrivileged(sess) {
		return "", ErrPrivilegedRequired
	}
	if !s.Limiter.Allow("emailchg:ip:"+ip, 10, 15*time.Minute) ||
		!s.Limiter.Allow("emailchg:user:"+u.ID, 5, 15*time.Minute) {
		return "", ErrRateLimited
	}
	normEmail, err := ValidateEmail(newEmail)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(normEmail, u.Email) {
		return "", ErrEmailUnchanged
	}
	if !s.IsAdmin(ctx, u) && s.IsReservedAdminEmail(normEmail) {
		return "", ErrReservedAdminEmail
	}
	if existing, err := s.Store.GetUserByEmail(ctx, normEmail); err == nil && existing.ID != u.ID {
		return "", ErrEmailExists
	}

	_ = s.Store.InvalidateCodesForUser(ctx, u.ID, "email_change")
	code, err := icrypto.RandomDigits(6)
	if err != nil {
		return "", err
	}
	id := uuid.NewString()
	err = s.Store.CreateOneTimeCode(ctx, &store.OneTimeCode{
		ID:        id,
		UserID:    u.ID,
		Purpose:   "email_change",
		Email:     normEmail,
		CodeHash:  icrypto.SHA256Hex(id + ":" + code),
		ExpiresAt: s.now().Add(CodeTTL),
	})
	if err != nil {
		return "", err
	}
	if s.Mailer != nil {
		if err := s.Mailer.SendCode(ctx, "verification_code", normEmail, code, int(CodeTTL.Minutes())); err != nil {
			return "", err
		}
	}
	return normEmail, nil
}

func (s *Service) ConfirmEmailChange(ctx context.Context, sess *store.Session, u *store.User, newEmail, code string) error {
	if !s.IsPrivileged(sess) {
		return ErrPrivilegedRequired
	}
	normEmail, err := ValidateEmail(newEmail)
	if err != nil {
		return err
	}
	if !s.IsAdmin(ctx, u) && s.IsReservedAdminEmail(normEmail) {
		return ErrReservedAdminEmail
	}
	verifiedUser, err := s.verifyOneTimeCode(ctx, "email_change", normEmail, code)
	if err != nil {
		return err
	}
	if verifiedUser.ID != u.ID {
		return ErrInvalidCode
	}
	if err := s.Store.UpdateUserEmailVerified(ctx, u.ID, normEmail); err != nil {
		if errors.Is(err, store.ErrEmailExists) {
			return ErrEmailExists
		}
		return err
	}
	_ = s.Store.InvalidateCodesForUser(ctx, u.ID, "verification")
	_ = s.Store.InvalidateCodesForUser(ctx, u.ID, "email_change")
	now := s.now()
	u.Email = normEmail
	u.EmailVerifiedAt = &now
	return nil
}

func (s *Service) CancelEmailChange(ctx context.Context, userID string) error {
	return s.Store.InvalidateCodesForUser(ctx, userID, "email_change")
}

// RequestEmailLogin sends both a 6-digit OTP code and a single-use magic link for passwordless login.
// Returns matched=true if an active account matched (always return success to HTTP callers to avoid user enumeration).
func (s *Service) RequestEmailLogin(ctx context.Context, email, authReqID, returnTo, ip string) (bool, error) {
	if !s.EmailLoginEnabled(ctx) {
		return false, ErrEmailLoginDisabled
	}
	normEmail, err := ValidateEmail(email)
	if err != nil {
		return false, err
	}
	if !s.Limiter.Allow("emaillogin:ip:"+ip, 10, 15*time.Minute) ||
		!s.Limiter.Allow("emaillogin:email:"+icrypto.SHA256Hex(normEmail), 3, 15*time.Minute) {
		return false, ErrRateLimited
	}
	u, err := s.Store.GetUserByEmail(ctx, normEmail)
	if err != nil || u.State != "active" {
		return false, nil
	}

	_ = s.Store.InvalidateCodesForUser(ctx, u.ID, "email_login")
	_ = s.Store.InvalidateCodesForUser(ctx, u.ID, "email_magic")

	code, err := icrypto.RandomDigits(6)
	if err != nil {
		return true, err
	}
	rawMagic, err := icrypto.RandomBase64URL(24)
	if err != nil {
		return true, err
	}

	exp := s.now().Add(CodeTTL)
	otpID := uuid.NewString()
	if err := s.Store.CreateOneTimeCode(ctx, &store.OneTimeCode{
		ID:        otpID,
		UserID:    u.ID,
		Purpose:   "email_login",
		Email:     normEmail,
		CodeHash:  icrypto.SHA256Hex(otpID + ":" + code),
		ExpiresAt: exp,
	}); err != nil {
		return true, err
	}
	if err := s.Store.CreateOneTimeCode(ctx, &store.OneTimeCode{
		ID:        uuid.NewString(),
		UserID:    u.ID,
		Purpose:   "email_magic",
		Email:     normEmail,
		CodeHash:  icrypto.SHA256Hex("magic:" + rawMagic),
		ExpiresAt: exp,
	}); err != nil {
		return true, err
	}

	q := url.Values{}
	q.Set("mode", "magic")
	q.Set("token", rawMagic)
	if strings.TrimSpace(authReqID) != "" {
		q.Set("auth_req", strings.TrimSpace(authReqID))
	}
	if strings.TrimSpace(returnTo) != "" {
		q.Set("return_to", strings.TrimSpace(returnTo))
	}
	magicURL := s.Cfg.UIURL("/login?" + q.Encode())

	if s.Mailer != nil {
		if err := s.Mailer.SendLoginCode(ctx, normEmail, code, magicURL, int(CodeTTL.Minutes())); err != nil {
			log.Printf("send login code to %s: %v", normEmail, err)
		}
	}
	return true, nil
}

func (s *Service) ConfirmEmailLoginCode(ctx context.Context, email, code, ip, ua, returnTo, oidcReqID string) (*AuthResult, error) {
	if !s.EmailLoginEnabled(ctx) {
		return nil, ErrEmailLoginDisabled
	}
	normEmail, err := ValidateEmail(email)
	if err != nil {
		return nil, err
	}
	if !s.Limiter.Allow("login:ip:"+ip, 30, 15*time.Minute) ||
		!s.Limiter.Allow("login:email:"+icrypto.SHA256Hex(normEmail), 10, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	u, err := s.verifyOneTimeCode(ctx, "email_login", normEmail, code)
	if err != nil {
		return nil, err
	}
	_ = s.Store.InvalidateCodesForUser(ctx, u.ID, "email_magic")
	return s.finishEmailLogin(ctx, u, ip, ua, returnTo, oidcReqID)
}

func (s *Service) ConfirmEmailMagicToken(ctx context.Context, rawToken, ip, ua, returnTo, oidcReqID string) (*AuthResult, error) {
	if !s.EmailLoginEnabled(ctx) {
		return nil, ErrEmailLoginDisabled
	}
	if !s.Limiter.Allow("login:ip:"+ip, 30, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return nil, ErrInvalidCode
	}
	c, err := s.Store.GetActiveCodeByHash(ctx, "email_magic", icrypto.SHA256Hex("magic:"+tok))
	if err != nil {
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
	_ = s.Store.InvalidateCodesForUser(ctx, u.ID, "email_login")
	return s.finishEmailLogin(ctx, u, ip, ua, returnTo, oidcReqID)
}

func (s *Service) finishEmailLogin(ctx context.Context, u *store.User, ip, ua, returnTo, oidcReqID string) (*AuthResult, error) {
	if u.EmailVerifiedAt == nil {
		_ = s.Store.MarkEmailVerified(ctx, u.ID)
		t := s.now()
		u.EmailVerifiedAt = &t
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

	sess, rawTok, err := s.issueSession(ctx, u.ID, "aal1", []string{"otp"}, ip, ua)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		User:              u,
		Session:           sess,
		RawSessionToken:   rawTok,
		NeedsVerification: false,
	}, nil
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

var commonWeakPasswords = map[string]struct{}{
	"password":      {},
	"password1":     {},
	"password12":    {},
	"password123":   {},
	"password1234":  {},
	"password!":     {},
	"passw0rd":      {},
	"p@ssw0rd":      {},
	"p@ssword":      {},
	"12345678":      {},
	"123456789":     {},
	"1234567890":    {},
	"0987654321":    {},
	"987654321":     {},
	"87654321":      {},
	"00000000":      {},
	"11111111":      {},
	"66666666":      {},
	"88888888":      {},
	"99999999":      {},
	"12341234":      {},
	"1234567a":      {},
	"1234abcd":      {},
	"1234qwer":      {},
	"1q2w3e4r":      {},
	"1q2w3e4r5t":    {},
	"1qaz2wsx":      {},
	"qazwsxed":      {},
	"qazwsxedc":     {},
	"zaq12wsx":      {},
	"qwertyui":      {},
	"qwertyuiop":    {},
	"qwerty12":      {},
	"qwerty123":     {},
	"qwerty1234":    {},
	"qwer1234":      {},
	"asdfghjk":      {},
	"asdfghjkl":     {},
	"zxcvbnm1":      {},
	"zxcvbnm123":    {},
	"abc12345":      {},
	"abcd1234":      {},
	"a1234567":      {},
	"a12345678":     {},
	"aa123456":      {},
	"admin123":      {},
	"admin1234":     {},
	"admin888":      {},
	"administrator": {},
	"root1234":      {},
	"test1234":      {},
	"changeme":      {},
	"welcome1":      {},
	"welcome123":    {},
	"iloveyou":      {},
	"letmein1":      {},
	"monkey123":     {},
	"football":      {},
	"baseball":      {},
	"sunshine":      {},
	"princess":      {},
	"dragon123":     {},
	"superman":      {},
	"trustno1":      {},
	"woaini1314":    {},
	"52013140":      {},
	"default1":      {},
	"ianua123":      {},
	"ianua1234":     {},
}

func isTrivialRunePattern(s string) bool {
	runes := []rune(strings.ToLower(s))
	if len(runes) < 2 {
		return true
	}
	allSame := true
	step := runes[1] - runes[0]
	monotonic := step == 1 || step == -1
	for i := 1; i < len(runes); i++ {
		if runes[i] != runes[0] {
			allSame = false
		}
		if monotonic && runes[i]-runes[i-1] != step {
			monotonic = false
		}
	}
	return allSame || monotonic
}

func ValidatePassword(password, email string) error {
	if !utf8.ValidString(password) || len(password) > MaxPasswordBytes {
		return ErrWeakPassword
	}
	runeLen := utf8.RuneCountInString(password)
	if runeLen < MinPasswordLength || runeLen > MaxPasswordLength {
		return ErrWeakPassword
	}
	trimmed := strings.TrimSpace(password)
	if trimmed == "" {
		return ErrWeakPassword
	}
	if isTrivialRunePattern(password) {
		return ErrWeakPassword
	}
	lower := strings.ToLower(trimmed)
	if _, weak := commonWeakPasswords[lower]; weak {
		return ErrWeakPassword
	}
	if normEmail := strings.ToLower(strings.TrimSpace(email)); normEmail != "" {
		if lower == normEmail {
			return ErrWeakPassword
		}
		if local, _, ok := strings.Cut(normEmail, "@"); ok && local != "" && lower == local {
			return ErrWeakPassword
		}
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
		pwHash, err = icrypto.HashPasswordContext(ctx, password)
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
			return nil, ErrEmailExists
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
	hash, err := icrypto.HashPasswordContext(ctx, newPassword)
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
