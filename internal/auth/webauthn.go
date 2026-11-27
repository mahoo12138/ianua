package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"ianua/internal/store"
)

const (
	WebAuthnKindPasskey     = "passkey"
	WebAuthnKindSecurityKey = "webauthn"
	WebAuthnChallengeTTL    = 5 * time.Minute
	MaxWebAuthnNameLength   = 64
)

type waUser struct {
	user  *store.User
	creds []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte { return []byte(u.user.ID) }

func (u waUser) WebAuthnName() string { return u.user.Email }

func (u waUser) WebAuthnDisplayName() string {
	if strings.TrimSpace(u.user.Name) != "" {
		return u.user.Name
	}
	return u.user.Email
}

func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Service) newWebAuthn() (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPDisplayName:         s.totpIssuer(context.Background()),
		RPID:                  s.Cfg.RPID(),
		RPOrigins:             s.Cfg.RPOrigins(),
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts: webauthn.TimeoutsConfig{
			Login: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    WebAuthnChallengeTTL,
				TimeoutUVD: WebAuthnChallengeTTL,
			},
			Registration: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    WebAuthnChallengeTTL,
				TimeoutUVD: WebAuthnChallengeTTL,
			},
		},
	})
}

func (s *Service) HasWebAuthnMFA(ctx context.Context, userID string) bool {
	n, err := s.Store.CountWebAuthnCredentialsByUserAndKind(ctx, userID, WebAuthnKindSecurityKey)
	return err == nil && n > 0
}

func (s *Service) HasPasskey(ctx context.Context, userID string) bool {
	n, err := s.Store.CountWebAuthnCredentialsByUserAndKind(ctx, userID, WebAuthnKindPasskey)
	return err == nil && n > 0
}

func (s *Service) ListWebAuthnCredentials(ctx context.Context, userID string) ([]store.WebAuthnCredential, error) {
	return s.Store.ListWebAuthnCredentialsByUser(ctx, userID)
}

// BeginWebAuthnRegister starts registration for either a discoverable passkey ("passkey")
// or a second-factor security key ("webauthn"). Requires an active privileged window.
func (s *Service) BeginWebAuthnRegister(ctx context.Context, sess *store.Session, u *store.User, kind string) (string, *protocol.CredentialCreation, error) {
	if !s.IsPrivileged(sess) {
		return "", nil, ErrPrivilegedRequired
	}
	if kind != WebAuthnKindPasskey && kind != WebAuthnKindSecurityKey {
		return "", nil, ErrWebAuthnKindInvalid
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		return "", nil, err
	}
	existing, err := s.Store.ListWebAuthnCredentialsByUser(ctx, u.ID)
	if err != nil {
		return "", nil, err
	}

	var excludes []protocol.CredentialDescriptor
	for _, c := range existing {
		wc := toWebAuthnCred(c)
		excludes = append(excludes, wc.Descriptor())
	}

	var sel protocol.AuthenticatorSelection
	if kind == WebAuthnKindPasskey {
		req := true
		sel = protocol.AuthenticatorSelection{
			RequireResidentKey: &req,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		}
	} else {
		sel = protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementDiscouraged,
			UserVerification: protocol.VerificationPreferred,
		}
	}

	waU := waUser{user: u, creds: toWebAuthnCreds(existing)}
	opts, sessionData, err := wa.BeginRegistration(
		waU,
		webauthn.WithAuthenticatorSelection(sel),
		webauthn.WithExclusions(excludes),
	)
	if err != nil {
		return "", nil, err
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		return "", nil, err
	}
	chID := uuid.NewString()
	now := s.now()
	if err := s.Store.CreateWebAuthnChallenge(ctx, &store.WebAuthnChallenge{
		ID:          chID,
		Purpose:     "register_" + kind,
		UserID:      u.ID,
		SessionJSON: string(sessJSON),
		ExpiresAt:   now.Add(WebAuthnChallengeTTL),
		CreatedAt:   now,
	}); err != nil {
		return "", nil, err
	}
	return chID, opts, nil
}

func (s *Service) FinishWebAuthnRegister(ctx context.Context, sess *store.Session, u *store.User, kind, challengeID, name string, parsed *protocol.ParsedCredentialCreationData) (*store.WebAuthnCredential, error) {
	if !s.IsPrivileged(sess) {
		return nil, ErrPrivilegedRequired
	}
	if kind != WebAuthnKindPasskey && kind != WebAuthnKindSecurityKey {
		return nil, ErrWebAuthnKindInvalid
	}
	ch, err := s.Store.ConsumeWebAuthnChallenge(ctx, challengeID, "register_"+kind)
	if err != nil || ch.UserID != u.ID {
		return nil, ErrWebAuthnChallengeInvalid
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(ch.SessionJSON), &sessionData); err != nil {
		return nil, ErrWebAuthnChallengeInvalid
	}

	wa, err := s.newWebAuthn()
	if err != nil {
		return nil, err
	}
	existing, err := s.Store.ListWebAuthnCredentialsByUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	waU := waUser{user: u, creds: toWebAuthnCreds(existing)}
	cred, err := wa.CreateCredential(waU, sessionData, parsed)
	if err != nil {
		return nil, ErrWebAuthnInvalid
	}

	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	row := &store.WebAuthnCredential{
		ID:             uuid.NewString(),
		UserID:         u.ID,
		Kind:           kind,
		Name:           sanitizeWebAuthnName(kind, name),
		CredentialID:   cred.ID,
		PublicKey:      cred.PublicKey,
		Attestation:    cred.AttestationFormat,
		AAGUID:         cred.Authenticator.AAGUID,
		SignCount:      cred.Authenticator.SignCount,
		CloneWarning:   cred.Authenticator.CloneWarning,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
		Transports:     transports,
		CreatedAt:      s.now(),
	}
	if row.Attestation == "" {
		row.Attestation = cred.AttestationType
	}
	if err := s.Store.CreateWebAuthnCredential(ctx, row); err != nil {
		return nil, err
	}
	return row, nil
}

// BeginPasskeyLogin starts a discoverable (passwordless) passkey assertion ceremony.
func (s *Service) BeginPasskeyLogin(ctx context.Context, ip string) (string, *protocol.CredentialAssertion, error) {
	if !s.Limiter.Allow("wa:login:ip:"+ip, 30, 15*time.Minute) {
		return "", nil, ErrRateLimited
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		return "", nil, err
	}
	opts, sessionData, err := wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return "", nil, err
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		return "", nil, err
	}
	chID := uuid.NewString()
	now := s.now()
	if err := s.Store.CreateWebAuthnChallenge(ctx, &store.WebAuthnChallenge{
		ID:          chID,
		Purpose:     "login_passkey",
		SessionJSON: string(sessJSON),
		ExpiresAt:   now.Add(WebAuthnChallengeTTL),
		CreatedAt:   now,
	}); err != nil {
		return "", nil, err
	}
	return chID, opts, nil
}

// FinishPasskeyLogin completes discoverable passkey authentication, checks signature counters
// against cloning, claims initial owner if unset, and issues an aal2 session.
func (s *Service) FinishPasskeyLogin(ctx context.Context, challengeID, ip, ua string, parsed *protocol.ParsedCredentialAssertionData) (*AuthResult, error) {
	if !s.Limiter.Allow("wa:login:ip:"+ip, 30, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	ch, err := s.Store.ConsumeWebAuthnChallenge(ctx, challengeID, "login_passkey")
	if err != nil {
		return nil, ErrWebAuthnChallengeInvalid
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(ch.SessionJSON), &sessionData); err != nil {
		return nil, ErrWebAuthnChallengeInvalid
	}

	wa, err := s.newWebAuthn()
	if err != nil {
		return nil, err
	}

	var (
		matchedUser   *store.User
		matchedStored []store.WebAuthnCredential
	)
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		uid := string(userHandle)
		if uid == "" {
			return nil, ErrWebAuthnInvalid
		}
		u, err := s.Store.GetUserByID(ctx, uid)
		if err != nil || u.State != "active" {
			return nil, ErrWebAuthnInvalid
		}
		// Restrict passwordless login strictly to passkey-kind credentials.
		pks, err := s.Store.ListWebAuthnCredentialsByUserAndKind(ctx, u.ID, WebAuthnKindPasskey)
		if err != nil || len(pks) == 0 {
			return nil, ErrWebAuthnInvalid
		}
		matchedUser = u
		matchedStored = pks
		return waUser{user: u, creds: toWebAuthnCreds(pks)}, nil
	}

	_, cred, err := wa.ValidatePasskeyLogin(handler, sessionData, parsed)
	if err != nil || matchedUser == nil {
		return nil, ErrWebAuthnInvalid
	}

	stored := findStoredCredByID(matchedStored, cred.ID)
	if stored == nil {
		return nil, ErrWebAuthnInvalid
	}
	now := s.now()
	if cred.Authenticator.CloneWarning {
		_ = s.Store.UpdateWebAuthnCredentialUsage(ctx, stored.ID, stored.SignCount, true, cred.Flags.BackupEligible, cred.Flags.BackupState, now)
		return nil, ErrWebAuthnCloned
	}
	_ = s.Store.UpdateWebAuthnCredentialUsage(ctx, stored.ID, cred.Authenticator.SignCount, false, cred.Flags.BackupEligible, cred.Flags.BackupState, now)

	_, _ = s.Store.ClaimOwnerIfUnset(ctx, matchedUser.ID, "bootstrap")

	sess, rawTok, err := s.issueSession(ctx, matchedUser.ID, "aal2", []string{"hwk", "user"}, ip, ua)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		User:              matchedUser,
		Session:           sess,
		RawSessionToken:   rawTok,
		NeedsVerification: s.EmailVerificationEnabled(ctx) && matchedUser.EmailVerifiedAt == nil,
	}, nil
}

// BeginMFAWebAuthn starts a second-factor hardware security key assertion ceremony for an active MFA challenge.
func (s *Service) BeginMFAWebAuthn(ctx context.Context, rawMFAToken, ip string) (string, *protocol.CredentialAssertion, error) {
	if !s.Limiter.Allow("mfa:ip:"+ip, 30, 15*time.Minute) {
		return "", nil, ErrRateLimited
	}
	_, u, err := s.GetMFAChallenge(ctx, rawMFAToken)
	if err != nil {
		return "", nil, err
	}
	keys, err := s.Store.ListWebAuthnCredentialsByUserAndKind(ctx, u.ID, WebAuthnKindSecurityKey)
	if err != nil || len(keys) == 0 {
		return "", nil, ErrWebAuthnInvalid
	}

	wa, err := s.newWebAuthn()
	if err != nil {
		return "", nil, err
	}
	opts, sessionData, err := wa.BeginLogin(
		waUser{user: u, creds: toWebAuthnCreds(keys)},
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		return "", nil, err
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		return "", nil, err
	}
	chID := uuid.NewString()
	now := s.now()
	if err := s.Store.CreateWebAuthnChallenge(ctx, &store.WebAuthnChallenge{
		ID:          chID,
		Purpose:     "mfa_webauthn",
		UserID:      u.ID,
		SessionJSON: string(sessJSON),
		ExpiresAt:   now.Add(WebAuthnChallengeTTL),
		CreatedAt:   now,
	}); err != nil {
		return "", nil, err
	}
	return chID, opts, nil
}

// CompleteMFAWebAuthn verifies a second-factor security key assertion and upgrades the pending MFA challenge to an aal2 session.
func (s *Service) CompleteMFAWebAuthn(ctx context.Context, rawMFAToken, challengeID, ip, ua string, parsed *protocol.ParsedCredentialAssertionData) (*MFACompleteResult, error) {
	if !s.Limiter.Allow("mfa:ip:"+ip, 30, 15*time.Minute) {
		return nil, ErrRateLimited
	}
	mfaCh, u, err := s.GetMFAChallenge(ctx, rawMFAToken)
	if err != nil {
		return nil, err
	}
	if !s.Limiter.Allow("mfa:user:"+u.ID, 15, 15*time.Minute) {
		return nil, ErrRateLimited
	}

	waCh, err := s.Store.ConsumeWebAuthnChallenge(ctx, challengeID, "mfa_webauthn")
	if err != nil || waCh.UserID != u.ID {
		return nil, ErrWebAuthnChallengeInvalid
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(waCh.SessionJSON), &sessionData); err != nil {
		return nil, ErrWebAuthnChallengeInvalid
	}

	keys, err := s.Store.ListWebAuthnCredentialsByUserAndKind(ctx, u.ID, WebAuthnKindSecurityKey)
	if err != nil || len(keys) == 0 {
		return nil, ErrWebAuthnInvalid
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		return nil, err
	}
	cred, err := wa.ValidateLogin(waUser{user: u, creds: toWebAuthnCreds(keys)}, sessionData, parsed)
	if err != nil {
		if failErr := s.failMFAChallenge(ctx, mfaCh); errors.Is(failErr, ErrMFAChallengeInvalid) {
			return nil, ErrMFAChallengeInvalid
		}
		return nil, ErrWebAuthnInvalid
	}

	stored := findStoredCredByID(keys, cred.ID)
	if stored == nil {
		_ = s.failMFAChallenge(ctx, mfaCh)
		return nil, ErrWebAuthnInvalid
	}
	now := s.now()
	if cred.Authenticator.CloneWarning {
		_ = s.Store.UpdateWebAuthnCredentialUsage(ctx, stored.ID, stored.SignCount, true, cred.Flags.BackupEligible, cred.Flags.BackupState, now)
		if failErr := s.failMFAChallenge(ctx, mfaCh); errors.Is(failErr, ErrMFAChallengeInvalid) {
			return nil, ErrMFAChallengeInvalid
		}
		return nil, ErrWebAuthnCloned
	}
	_ = s.Store.UpdateWebAuthnCredentialUsage(ctx, stored.ID, cred.Authenticator.SignCount, false, cred.Flags.BackupEligible, cred.Flags.BackupState, now)

	return s.finishMFAChallenge(ctx, mfaCh, u, []string{"pwd", "hwk"}, ip, ua)
}

func (s *Service) DeleteWebAuthnCredential(ctx context.Context, sess *store.Session, u *store.User, credID string) error {
	if !s.IsPrivileged(sess) {
		return ErrPrivilegedRequired
	}
	return s.Store.DeleteWebAuthnCredential(ctx, u.ID, credID)
}

// BeginWebAuthnReauth starts a passkey assertion ceremony to elevate the current session's privileged window.
func (s *Service) BeginWebAuthnReauth(ctx context.Context, _ *store.Session, u *store.User, ip string) (string, *protocol.CredentialAssertion, error) {
	if !s.Limiter.Allow("reauth:ip:"+ip, 30, 15*time.Minute) ||
		!s.Limiter.Allow("reauth:user:"+u.ID, 10, 15*time.Minute) {
		return "", nil, ErrRateLimited
	}
	pks, err := s.Store.ListWebAuthnCredentialsByUserAndKind(ctx, u.ID, WebAuthnKindPasskey)
	if err != nil {
		return "", nil, err
	}
	if len(pks) == 0 {
		return "", nil, ErrNoPasskeys
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		return "", nil, err
	}
	opts, sessionData, err := wa.BeginLogin(
		waUser{user: u, creds: toWebAuthnCreds(pks)},
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return "", nil, err
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		return "", nil, err
	}
	chID := uuid.NewString()
	now := s.now()
	if err := s.Store.CreateWebAuthnChallenge(ctx, &store.WebAuthnChallenge{
		ID:          chID,
		Purpose:     "reauth_passkey",
		UserID:      u.ID,
		SessionJSON: string(sessJSON),
		ExpiresAt:   now.Add(WebAuthnChallengeTTL),
		CreatedAt:   now,
	}); err != nil {
		return "", nil, err
	}
	return chID, opts, nil
}

// FinishWebAuthnReauth verifies a passkey assertion and extends sess.ReauthenticatedAt.
func (s *Service) FinishWebAuthnReauth(ctx context.Context, sess *store.Session, u *store.User, challengeID, ip string, parsed *protocol.ParsedCredentialAssertionData) error {
	if !s.Limiter.Allow("reauth:ip:"+ip, 30, 15*time.Minute) ||
		!s.Limiter.Allow("reauth:user:"+u.ID, 10, 15*time.Minute) {
		return ErrRateLimited
	}
	ch, err := s.Store.ConsumeWebAuthnChallenge(ctx, challengeID, "reauth_passkey")
	if err != nil || ch.UserID != u.ID {
		return ErrWebAuthnChallengeInvalid
	}
	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(ch.SessionJSON), &sessionData); err != nil {
		return ErrWebAuthnChallengeInvalid
	}
	pks, err := s.Store.ListWebAuthnCredentialsByUserAndKind(ctx, u.ID, WebAuthnKindPasskey)
	if err != nil || len(pks) == 0 {
		return ErrNoPasskeys
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		return err
	}
	cred, err := wa.ValidateLogin(waUser{user: u, creds: toWebAuthnCreds(pks)}, sessionData, parsed)
	if err != nil {
		return ErrWebAuthnInvalid
	}
	stored := findStoredCredByID(pks, cred.ID)
	if stored == nil {
		return ErrWebAuthnInvalid
	}
	now := s.now()
	if cred.Authenticator.CloneWarning {
		_ = s.Store.UpdateWebAuthnCredentialUsage(ctx, stored.ID, stored.SignCount, true, cred.Flags.BackupEligible, cred.Flags.BackupState, now)
		return ErrWebAuthnCloned
	}
	_ = s.Store.UpdateWebAuthnCredentialUsage(ctx, stored.ID, cred.Authenticator.SignCount, false, cred.Flags.BackupEligible, cred.Flags.BackupState, now)
	if err := s.Store.UpdateSessionReauth(ctx, sess.ID, now); err != nil {
		return err
	}
	sess.ReauthenticatedAt = now
	return nil
}

func (s *Service) AdminDeleteWebAuthnCredential(ctx context.Context, userID, credID string) error {
	if err := s.Store.DeleteWebAuthnCredential(ctx, userID, credID); err != nil {
		return err
	}
	_ = s.Store.RevokeAllUserSessions(ctx, userID)
	_ = s.Store.RevokeTokensByUser(ctx, userID)
	return nil
}

func toWebAuthnCred(c store.WebAuthnCredential) webauthn.Credential {
	transports := make([]protocol.AuthenticatorTransport, 0, len(c.Transports))
	for _, t := range c.Transports {
		transports = append(transports, protocol.AuthenticatorTransport(t))
	}
	return webauthn.Credential{
		ID:              c.CredentialID,
		PublicKey:       c.PublicKey,
		AttestationType: c.Attestation,
		Transport:       transports,
		Flags: webauthn.CredentialFlags{
			BackupEligible: c.BackupEligible,
			BackupState:    c.BackupState,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:       c.AAGUID,
			SignCount:    c.SignCount,
			CloneWarning: c.CloneWarning,
		},
	}
}

func toWebAuthnCreds(list []store.WebAuthnCredential) []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(list))
	for _, c := range list {
		out = append(out, toWebAuthnCred(c))
	}
	return out
}

func findStoredCredByID(list []store.WebAuthnCredential, credID []byte) *store.WebAuthnCredential {
	for i := range list {
		if bytes.Equal(list[i].CredentialID, credID) {
			return &list[i]
		}
	}
	return nil
}

func sanitizeWebAuthnName(kind, raw string) string {
	clean := strings.TrimSpace(raw)
	runes := []rune(clean)
	if len(runes) > MaxWebAuthnNameLength {
		clean = string(runes[:MaxWebAuthnNameLength])
	}
	if clean != "" {
		return clean
	}
	if kind == WebAuthnKindPasskey {
		return "通行密钥"
	}
	return "安全密钥"
}
