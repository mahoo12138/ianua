package auth

import (
	"context"
	"errors"
	"log"
	"strings"

	"github.com/google/uuid"
	"ianua/internal/store"
)

var (
	ErrOAuthProviderDisabled = errors.New("该外部登录方式未启用。")
	ErrOAuthStateInvalid     = errors.New("外部登录状态已过期或无效，请重新发起。")
	ErrOAuthEmailConflict    = errors.New("该邮箱已注册本地账号，为保障安全无法自动合并。请先使用原有方式登录后，在「账号设置 -> 外部账号」中手动绑定。")
	ErrOAuthEmailRequired    = errors.New("外部身份提供商未返回有效邮箱，无法自动创建新账号。")
	ErrOAuthSignupDisabled   = errors.New("当前外部登录方式未开启自动注册，请联系管理员或先登录已有账号后手动绑定。")
	ErrExternalIdentityTaken = errors.New("该外部账号已绑定到其他本地账号。")
	ErrLastLoginMethod       = errors.New("无法解绑最后一个外部账号：请先设置登录密码或绑定通行密钥，以免无法登录。")
)

// OAuthProfile represents the normalized identity claims fetched from an upstream OAuth2/OIDC provider.
type OAuthProfile struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Avatar        string
}

// OAuthLoginOrRegister handles the callback for login mode.
//
// Security invariant:
// - If (provider_id, subject) is already linked, log in that bound user (enforcing MFA if enabled).
// - Otherwise, NEVER silently auto-merge with an existing local user by email.
// - Only create a brand-new user if the email is unused AND signup is permitted (allow_signup + registration open / site uninitialized / valid invitation).
func (s *Service) OAuthLoginOrRegister(
	ctx context.Context,
	provider *store.OAuthProvider,
	profile OAuthProfile,
	inviteToken, ip, ua, returnTo, oidcReqID string,
) (*AuthResult, bool, error) {
	if !s.Limiter.Allow("oauth:ip:"+ip, 30, 15*60*1e9) {
		return nil, false, ErrRateLimited
	}
	sub := strings.TrimSpace(profile.Subject)
	if sub == "" {
		return nil, false, ErrOAuthStateInvalid
	}

	normEmail := strings.ToLower(strings.TrimSpace(profile.Email))
	cleanName := strings.TrimSpace(profile.Name)
	if len([]rune(cleanName)) > MaxNameLength {
		cleanName = string([]rune(cleanName)[:MaxNameLength])
	}
	cleanAvatar := strings.TrimSpace(profile.Avatar)
	if len(cleanAvatar) > MaxPictureLength || (cleanAvatar != "" && !strings.HasPrefix(cleanAvatar, "http://") && !strings.HasPrefix(cleanAvatar, "https://")) {
		cleanAvatar = ""
	}

	// 1. Existing link -> log in directly.
	if ext, err := s.Store.GetExternalIdentityByProviderSubject(ctx, provider.ID, sub); err == nil {
		u, err := s.Store.GetUserByID(ctx, ext.UserID)
		if err != nil || u.State != "active" {
			return nil, false, ErrInvalidCredentials
		}
		_ = s.Store.TouchExternalIdentity(ctx, ext.ID, normEmail, cleanName, cleanAvatar, s.now())
		_, _ = s.Store.ClaimOwnerIfUnset(ctx, u.ID, "bootstrap")

		if s.HasMFA(ctx, u.ID) {
			rawMFA, err := s.createMFAChallenge(ctx, u.ID, returnTo, oidcReqID)
			if err != nil {
				return nil, false, err
			}
			return &AuthResult{
				User:        u,
				MFARequired: true,
				RawMFAToken: rawMFA,
			}, false, nil
		}

		sess, rawTok, err := s.issueSession(ctx, u.ID, "aal1", []string{"ext"}, ip, ua)
		if err != nil {
			return nil, false, err
		}
		return &AuthResult{
			User:              u,
			Session:           sess,
			RawSessionToken:   rawTok,
			NeedsVerification: s.EmailVerificationEnabled(ctx) && u.EmailVerifiedAt == nil,
		}, false, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, false, err
	}

	// 2. Unlinked external identity -> strictly forbid silent email auto-merge.
	validEmail, err := ValidateEmail(normEmail)
	if err != nil {
		return nil, false, ErrOAuthEmailRequired
	}
	if _, err := s.Store.GetUserByEmail(ctx, validEmail); err == nil {
		return nil, false, ErrOAuthEmailConflict
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, false, err
	}

	// 3. Check signup eligibility (invitation OR allow_signup + registration open / site uninitialized).
	inviteToken = strings.TrimSpace(inviteToken)
	var inv *store.Invitation
	if inviteToken != "" {
		inv, err = s.ValidateInvitation(ctx, inviteToken)
		if err != nil {
			return nil, false, err
		}
		if inv.Email != "" && !strings.EqualFold(validEmail, inv.Email) {
			return nil, false, ErrInvitationEmailMismatch
		}
	} else {
		if !provider.AllowSignup {
			return nil, false, ErrOAuthSignupDisabled
		}
		if !s.SiteUninitialized(ctx) && !s.RegistrationEnabled(ctx) {
			return nil, false, ErrRegistrationDisabled
		}
	}

	now := s.now()
	u := &store.User{
		ID:      uuid.NewString(),
		Email:   validEmail,
		Name:    cleanName,
		Picture: cleanAvatar,
		State:   "active",
		Role:    "user",
	}
	if profile.EmailVerified || (inv != nil && inv.Email != "") {
		t := now
		u.EmailVerifiedAt = &t
	}

	ext := &store.ExternalIdentity{
		ID:              uuid.NewString(),
		UserID:          u.ID,
		ProviderID:      provider.ID,
		ProviderSubject: sub,
		ProviderEmail:   validEmail,
		AccountName:     cleanName,
		AccountAvatar:   cleanAvatar,
		CreatedAt:       now,
		LastUsedAt:      now,
	}

	var invID string
	var groupIDs []string
	if inv != nil {
		invID = inv.ID
		groupIDs = inv.GroupIDs
	}

	if err := s.Store.CreateUserWithExternalIdentity(ctx, u, ext, invID, groupIDs, now); err != nil {
		if errors.Is(err, store.ErrInvitationExhausted) {
			return nil, false, ErrInvitationInvalid
		}
		if errors.Is(err, store.ErrEmailExists) {
			return nil, false, ErrOAuthEmailConflict
		}
		if errors.Is(err, store.ErrExternalIdentityExists) {
			return nil, false, ErrExternalIdentityTaken
		}
		return nil, false, err
	}

	claimedOwner, err := s.Store.ClaimOwnerIfUnset(ctx, u.ID, "bootstrap")
	if err != nil {
		log.Printf("claim owner failed for %s: %v", u.ID, err)
	}
	if claimedOwner {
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

	sess, rawTok, err := s.issueSession(ctx, u.ID, "aal1", []string{"ext"}, ip, ua)
	if err != nil {
		return nil, false, err
	}
	return &AuthResult{
		User:              u,
		Session:           sess,
		RawSessionToken:   rawTok,
		NeedsVerification: needsVerify,
	}, true, nil
}

// BindExternalIdentity explicitly links an upstream identity to an authenticated local user.
func (s *Service) BindExternalIdentity(ctx context.Context, userID, providerID string, profile OAuthProfile) (*store.ExternalIdentity, error) {
	sub := strings.TrimSpace(profile.Subject)
	if sub == "" {
		return nil, ErrOAuthStateInvalid
	}
	normEmail := strings.ToLower(strings.TrimSpace(profile.Email))
	cleanName := strings.TrimSpace(profile.Name)
	if len([]rune(cleanName)) > MaxNameLength {
		cleanName = string([]rune(cleanName)[:MaxNameLength])
	}
	cleanAvatar := strings.TrimSpace(profile.Avatar)
	if len(cleanAvatar) > MaxPictureLength || (cleanAvatar != "" && !strings.HasPrefix(cleanAvatar, "http://") && !strings.HasPrefix(cleanAvatar, "https://")) {
		cleanAvatar = ""
	}

	if existing, err := s.Store.GetExternalIdentityByProviderSubject(ctx, providerID, sub); err == nil {
		if existing.UserID != userID {
			return nil, ErrExternalIdentityTaken
		}
		_ = s.Store.TouchExternalIdentity(ctx, existing.ID, normEmail, cleanName, cleanAvatar, s.now())
		existing.ProviderEmail = normEmail
		existing.AccountName = cleanName
		existing.AccountAvatar = cleanAvatar
		return existing, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	now := s.now()
	ext := &store.ExternalIdentity{
		ID:              uuid.NewString(),
		UserID:          userID,
		ProviderID:      providerID,
		ProviderSubject: sub,
		ProviderEmail:   normEmail,
		AccountName:     cleanName,
		AccountAvatar:   cleanAvatar,
		CreatedAt:       now,
		LastUsedAt:      now,
	}
	if err := s.Store.CreateExternalIdentity(ctx, ext); err != nil {
		if errors.Is(err, store.ErrExternalIdentityExists) {
			return nil, ErrExternalIdentityTaken
		}
		return nil, err
	}
	return ext, nil
}

// UnbindExternalIdentity removes an external identity link after verifying privileged reauth
// and ensuring the user will not be locked out of their account.
func (s *Service) UnbindExternalIdentity(ctx context.Context, sess *store.Session, user *store.User, extID string) error {
	if !s.IsPrivileged(sess) {
		return ErrPrivilegedRequired
	}
	if user.PasswordHash == "" && !s.HasPasskey(ctx, user.ID) {
		count, err := s.Store.CountExternalIdentitiesByUser(ctx, user.ID)
		if err != nil {
			return err
		}
		if count <= 1 {
			return ErrLastLoginMethod
		}
	}
	return s.Store.DeleteExternalIdentity(ctx, user.ID, extID)
}
