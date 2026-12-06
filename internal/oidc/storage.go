package oidc

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"ianua/internal/config"
	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
)

const (
	authReqTTL      = 15 * time.Minute
	accessTokenTTL  = 1 * time.Hour
	refreshTokenTTL = 30 * 24 * time.Hour
	logoutTokenTTL  = 15 * time.Minute
)

// Storage implements op.Storage, op.ClientCredentialsStorage, and op.CanTerminateSessionFromRequest.
type Storage struct {
	Cfg                      *config.Config
	Store                    *store.Store
	EmailVerificationEnabled func(context.Context) bool
}

var (
	_ op.Storage                       = (*Storage)(nil)
	_ op.ClientCredentialsStorage      = (*Storage)(nil)
	_ op.CanTerminateSessionFromRequest = (*Storage)(nil)
)

// ---------- AuthRequest Adapter ----------

type authReqAdapter struct {
	r *store.OIDCAuthRequest
}

func (a *authReqAdapter) GetID() string       { return a.r.ID }
func (a *authReqAdapter) GetACR() string      { return a.r.ACR }
func (a *authReqAdapter) GetAMR() []string    { return a.r.AMR }
func (a *authReqAdapter) GetAudience() []string { return a.r.Audience }
func (a *authReqAdapter) GetAuthTime() time.Time { return a.r.AuthTime }
func (a *authReqAdapter) GetClientID() string { return a.r.ClientID }
func (a *authReqAdapter) GetCodeChallenge() *oidc.CodeChallenge {
	if a.r.CodeChallenge == "" {
		return nil
	}
	m := oidc.CodeChallengeMethod(a.r.CodeMethod)
	if m == "" {
		m = oidc.CodeChallengeMethodPlain
	}
	return &oidc.CodeChallenge{
		Challenge: a.r.CodeChallenge,
		Method:    m,
	}
}
func (a *authReqAdapter) GetNonce() string                 { return a.r.Nonce }
func (a *authReqAdapter) GetRedirectURI() string           { return a.r.RedirectURI }
func (a *authReqAdapter) GetResponseType() oidc.ResponseType { return oidc.ResponseType(a.r.ResponseType) }
func (a *authReqAdapter) GetResponseMode() oidc.ResponseMode { return oidc.ResponseMode(a.r.ResponseMode) }
func (a *authReqAdapter) GetScopes() []string              { return a.r.Scopes }
func (a *authReqAdapter) GetState() string                 { return a.r.State }
func (a *authReqAdapter) GetSubject() string               { return a.r.UserID }
func (a *authReqAdapter) Done() bool                       { return a.r.Done }

// ---------- RefreshTokenRequest & ClientCredentials TokenRequest ----------

type refreshTokenReq struct {
	tok *store.OIDCToken
}

func (r *refreshTokenReq) GetAMR() []string        { return r.tok.AMR }
func (r *refreshTokenReq) GetAudience() []string   { return r.tok.Audience }
func (r *refreshTokenReq) GetAuthTime() time.Time  { return r.tok.AuthTime }
func (r *refreshTokenReq) GetClientID() string     { return r.tok.ClientID }
func (r *refreshTokenReq) GetScopes() []string     { return r.tok.Scopes }
func (r *refreshTokenReq) GetSubject() string      { return r.tok.UserID }
func (r *refreshTokenReq) SetCurrentScopes(s []string) { r.tok.Scopes = s }

type clientCredsTokenReq struct {
	clientID string
	scopes   []string
	audience []string
}

func (c *clientCredsTokenReq) GetSubject() string    { return c.clientID }
func (c *clientCredsTokenReq) GetAudience() []string { return c.audience }
func (c *clientCredsTokenReq) GetScopes() []string   { return c.scopes }

// ---------- op.AuthStorage ----------

func (s *Storage) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	aud := []string{req.ClientID}
	r := &store.OIDCAuthRequest{
		ID:            uuid.NewString(),
		ClientID:      req.ClientID,
		RedirectURI:   req.RedirectURI,
		State:         req.State,
		Nonce:         req.Nonce,
		ResponseType:  string(req.ResponseType),
		ResponseMode:  string(req.ResponseMode),
		Scopes:        req.Scopes,
		Audience:      aud,
		CodeChallenge: req.CodeChallenge,
		CodeMethod:    string(req.CodeChallengeMethod),
		Prompt:        req.Prompt,
		MaxAge:        req.MaxAge,
		UserID:        userID,
		ExpiresAt:     time.Now().UTC().Add(authReqTTL),
	}
	if err := s.Store.CreateAuthRequest(ctx, r); err != nil {
		return nil, err
	}
	return &authReqAdapter{r: r}, nil
}

func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	r, err := s.Store.GetAuthRequest(ctx, id)
	if err != nil {
		return nil, err
	}
	return &authReqAdapter{r: r}, nil
}

func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	r, err := s.Store.ConsumeAuthRequestByCode(ctx, icrypto.SHA256Hex(code))
	if err != nil {
		return nil, err
	}
	if r.UserID != "" {
		u, err := s.Store.GetUserByID(ctx, r.UserID)
		if err != nil || u.State != "active" {
			return nil, errors.New("user not active")
		}
		if r.ClientID != "" {
			allowed, err := s.Store.UserAllowedForClient(ctx, r.UserID, r.ClientID)
			if err != nil || !allowed {
				return nil, errors.New("access denied by group policy")
			}
		}
	}
	return &authReqAdapter{r: r}, nil
}

func (s *Storage) SaveAuthCode(ctx context.Context, id string, code string) error {
	return s.Store.SaveAuthRequestCode(ctx, id, icrypto.SHA256Hex(code))
}

func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	return s.Store.DeleteAuthRequest(ctx, id)
}

func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	id := uuid.NewString()
	exp := time.Now().UTC().Add(accessTokenTTL)
	clientID, amr, authTime := extractTokenMeta(req)
	tok := &store.OIDCToken{
		ID:        id,
		TokenHash: icrypto.SHA256Hex("access:" + id),
		Kind:      "access",
		ClientID:  clientID,
		UserID:    req.GetSubject(),
		Scopes:    req.GetScopes(),
		Audience:  req.GetAudience(),
		AMR:       amr,
		AuthTime:  authTime,
		ExpiresAt: exp,
	}
	if err := s.Store.CreateToken(ctx, tok); err != nil {
		return "", time.Time{}, err
	}
	return id, exp, nil
}

func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	familyID := uuid.NewString()
	if currentRefreshToken != "" {
		oldTok, err := s.Store.GetTokenByHash(ctx, icrypto.SHA256Hex(currentRefreshToken))
		if err != nil || oldTok.Kind != "refresh" {
			return "", "", time.Time{}, op.ErrInvalidRefreshToken
		}
		if oldTok.Revoked {
			// Refresh token replay detected: revoke entire family!
			_ = s.Store.RevokeTokenFamily(ctx, oldTok.FamilyID)
			return "", "", time.Time{}, op.ErrInvalidRefreshToken
		}
		if oldTok.FamilyID != "" {
			familyID = oldTok.FamilyID
		}
		if err := s.Store.RevokeToken(ctx, oldTok.ID); err != nil {
			return "", "", time.Time{}, err
		}
	}

	clientID, amr, authTime := extractTokenMeta(req)
	now := time.Now().UTC()
	accessID := uuid.NewString()
	accessExp := now.Add(accessTokenTTL)

	if err := s.Store.CreateToken(ctx, &store.OIDCToken{
		ID:        accessID,
		TokenHash: icrypto.SHA256Hex("access:" + accessID),
		Kind:      "access",
		FamilyID:  familyID,
		ClientID:  clientID,
		UserID:    req.GetSubject(),
		Scopes:    req.GetScopes(),
		Audience:  req.GetAudience(),
		AMR:       amr,
		AuthTime:  authTime,
		ExpiresAt: accessExp,
	}); err != nil {
		return "", "", time.Time{}, err
	}

	secret, err := icrypto.RandomBase64URL(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	refreshID := uuid.NewString()
	rawRefresh := refreshID + "." + secret
	if err := s.Store.CreateToken(ctx, &store.OIDCToken{
		ID:        refreshID,
		TokenHash: icrypto.SHA256Hex(rawRefresh),
		Kind:      "refresh",
		FamilyID:  familyID,
		ClientID:  clientID,
		UserID:    req.GetSubject(),
		Scopes:    req.GetScopes(),
		Audience:  req.GetAudience(),
		AMR:       amr,
		AuthTime:  authTime,
		ExpiresAt: now.Add(refreshTokenTTL),
	}); err != nil {
		return "", "", time.Time{}, err
	}
	return accessID, rawRefresh, accessExp, nil
}

func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	tok, err := s.Store.GetTokenByHash(ctx, icrypto.SHA256Hex(refreshToken))
	if err != nil || tok.Kind != "refresh" {
		return nil, op.ErrInvalidRefreshToken
	}
	if tok.Revoked {
		// Replay of a rotated or revoked refresh token revokes the entire token family.
		_ = s.Store.RevokeTokenFamily(ctx, tok.FamilyID)
		return nil, op.ErrInvalidRefreshToken
	}
	if time.Now().UTC().After(tok.ExpiresAt) {
		return nil, op.ErrInvalidRefreshToken
	}
	if tok.UserID != "" {
		u, err := s.Store.GetUserByID(ctx, tok.UserID)
		if err != nil || u.State != "active" {
			return nil, op.ErrInvalidRefreshToken
		}
		if tok.ClientID != "" {
			allowed, err := s.Store.UserAllowedForClient(ctx, tok.UserID, tok.ClientID)
			if err != nil || !allowed {
				return nil, op.ErrInvalidRefreshToken
			}
		}
	}
	return &refreshTokenReq{tok: tok}, nil
}

func (s *Storage) TerminateSession(ctx context.Context, userID string, clientID string) error {
	if userID == "" {
		return nil
	}
	return s.Store.RevokeTokensByClientAndUser(ctx, clientID, userID)
}

// LogoutPayload is signed and passed to /logout?oidc_logout=... to show confirmation
// before terminating the user's browser session on CSRF-protected POST /logout.
type LogoutPayload struct {
	UserID      string `json:"u,omitempty"`
	ClientID    string `json:"c,omitempty"`
	RedirectURI string `json:"r"`
	Exp         int64  `json:"e"`
}

func (s *Storage) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	payload := LogoutPayload{
		UserID:      req.UserID,
		ClientID:    req.ClientID,
		RedirectURI: req.RedirectURI,
		Exp:         time.Now().UTC().Add(logoutTokenTTL).Unix(),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signed := icrypto.SignPayload(s.Cfg.SessionSecret(), b)
	return s.Cfg.UIURL("/logout?oidc_logout=" + signed), nil
}

// DecodeLogoutToken verifies and decodes an oidc_logout token produced by TerminateSessionFromRequest.
func (s *Storage) DecodeLogoutToken(token string) (*LogoutPayload, bool) {
	raw, ok := icrypto.VerifyPayload(s.Cfg.SessionSecret(), token)
	if !ok {
		return nil, false
	}
	var p LogoutPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, false
	}
	if time.Now().UTC().Unix() > p.Exp {
		return nil, false
	}
	return &p, true
}

func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID string, userID string, clientID string) *oidc.Error {
	tok, err := s.Store.GetTokenByID(ctx, tokenOrTokenID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return oidc.ErrServerError().WithParent(err)
	}
	if clientID != "" && tok.ClientID != clientID {
		return oidc.ErrInvalidClient().WithDescription("token does not belong to client")
	}
	if tok.Kind == "refresh" && tok.FamilyID != "" {
		if err := s.Store.RevokeTokenFamily(ctx, tok.FamilyID); err != nil {
			return oidc.ErrServerError().WithParent(err)
		}
		return nil
	}
	if err := s.Store.RevokeToken(ctx, tok.ID); err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	return nil
}

func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID string, token string) (string, string, error) {
	tok, err := s.Store.GetTokenByHash(ctx, icrypto.SHA256Hex(token))
	if err != nil || tok.Kind != "refresh" || (clientID != "" && tok.ClientID != clientID) {
		return "", "", op.ErrInvalidRefreshToken
	}
	return tok.UserID, tok.ID, nil
}

// ---------- Signing Keys & JWKS ----------

type signingKey struct {
	id  string
	alg jose.SignatureAlgorithm
	key *rsa.PrivateKey
}

func (k *signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return k.alg }
func (k *signingKey) Key() any                                  { return k.key }
func (k *signingKey) ID() string                                { return k.id }

type publicKey struct {
	id  string
	alg jose.SignatureAlgorithm
	key *rsa.PublicKey
}

func (k *publicKey) ID() string                                { return k.id }
func (k *publicKey) Algorithm() jose.SignatureAlgorithm        { return k.alg }
func (k *publicKey) Use() string                               { return oidc.KeyUseSignature }
func (k *publicKey) Key() any                                  { return k.key }

func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	k, err := s.Store.GetActiveOIDCKey(ctx)
	if err != nil {
		return nil, err
	}
	pemBytes, err := icrypto.Decrypt(s.Cfg.AEADKey(), k.PrivatePEMEnc)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid PEM block in oidc_keys")
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPriv, ok := priv.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("unexpected non-RSA signing key")
	}
	return &signingKey{
		id:  k.ID,
		alg: jose.SignatureAlgorithm(k.Algorithm),
		key: rsaPriv,
	}, nil
}

func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	keys, err := s.Store.ListOIDCKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]op.Key, 0, len(keys))
	for _, k := range keys {
		var jwk jose.JSONWebKey
		if err := json.Unmarshal([]byte(k.PublicJWKJSON), &jwk); err != nil {
			continue
		}
		rsaPub, ok := jwk.Key.(*rsa.PublicKey)
		if !ok {
			continue
		}
		out = append(out, &publicKey{
			id:  k.ID,
			alg: jose.SignatureAlgorithm(k.Algorithm),
			key: rsaPub,
		})
	}
	return out, nil
}

// ---------- op.OPStorage ----------

func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	c, err := s.Store.GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return &clientAdapter{c: c, cfg: s.Cfg}, nil
}

func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	c, err := s.Store.GetClient(ctx, clientID)
	if err != nil {
		return err
	}
	if c.ClientSecretHash == "" || clientSecret == "" {
		return errors.New("invalid client credentials")
	}
	ok, err := icrypto.VerifyPasswordContext(ctx, clientSecret, c.ClientSecretHash)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("invalid client credentials")
	}
	return nil
}

func (s *Storage) SetUserinfoFromScopes(ctx context.Context, userinfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	u, err := s.Store.GetUserByID(ctx, userID)
	if err != nil || u.State != "active" {
		return errors.New("user not active")
	}
	if clientID != "" && userID != "" {
		allowed, err := s.Store.UserAllowedForClient(ctx, userID, clientID)
		if err != nil || !allowed {
			return errors.New("access denied by group policy")
		}
	}
	verifyEnabled := s.EmailVerificationEnabled != nil && s.EmailVerificationEnabled(ctx)
	PopulateUserInfo(userinfo, u, scopes, verifyEnabled)
	if slices.Contains(scopes, ScopeGroups) {
		groups, err := s.Store.ListUserGroupNames(ctx, userID)
		if err != nil {
			return err
		}
		PopulateUserGroups(userinfo, scopes, groups)
	}
	return nil
}

func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, origin string) error {
	tok, err := s.Store.GetTokenByID(ctx, tokenID)
	if err != nil || tok.Revoked || time.Now().UTC().After(tok.ExpiresAt) {
		return errors.New("access token invalid or revoked")
	}
	u, err := s.Store.GetUserByID(ctx, tok.UserID)
	if err != nil || u.State != "active" {
		return errors.New("user not active")
	}
	if tok.ClientID != "" && tok.UserID != "" {
		allowed, err := s.Store.UserAllowedForClient(ctx, tok.UserID, tok.ClientID)
		if err != nil || !allowed {
			return errors.New("access denied by group policy")
		}
	}
	verifyEnabled := s.EmailVerificationEnabled != nil && s.EmailVerificationEnabled(ctx)
	PopulateUserInfo(userinfo, u, tok.Scopes, verifyEnabled)
	if slices.Contains(tok.Scopes, ScopeGroups) {
		groups, err := s.Store.ListUserGroupNames(ctx, tok.UserID)
		if err != nil {
			return err
		}
		PopulateUserGroups(userinfo, tok.Scopes, groups)
	}
	return nil
}

func (s *Storage) SetIntrospectionFromToken(ctx context.Context, resp *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	tok, err := s.Store.GetTokenByID(ctx, tokenID)
	if err != nil || tok.Revoked || time.Now().UTC().After(tok.ExpiresAt) {
		return errors.New("token invalid or revoked")
	}
	resp.ClientID = tok.ClientID
	resp.Scope = tok.Scopes
	resp.Audience = tok.Audience
	resp.Subject = tok.UserID
	resp.Expiration = oidc.FromTime(tok.ExpiresAt)
	resp.IssuedAt = oidc.FromTime(tok.CreatedAt)
	if !tok.AuthTime.IsZero() {
		resp.AuthTime = oidc.FromTime(tok.AuthTime)
	}
	resp.AuthenticationMethodsReferences = tok.AMR
	resp.TokenType = oidc.BearerToken

	if tok.UserID != "" && tok.UserID != tok.ClientID {
		u, err := s.Store.GetUserByID(ctx, tok.UserID)
		if err != nil || u.State != "active" {
			return errors.New("user not active")
		}
		if tok.ClientID != "" {
			allowed, err := s.Store.UserAllowedForClient(ctx, tok.UserID, tok.ClientID)
			if err != nil || !allowed {
				return errors.New("access denied by group policy")
			}
		}
		ui := new(oidc.UserInfo)
		verifyEnabled := s.EmailVerificationEnabled != nil && s.EmailVerificationEnabled(ctx)
		PopulateUserInfo(ui, u, tok.Scopes, verifyEnabled)
		if slices.Contains(tok.Scopes, ScopeGroups) {
			if groups, err := s.Store.ListUserGroupNames(ctx, tok.UserID); err == nil {
				PopulateUserGroups(ui, tok.Scopes, groups)
			}
		}
		resp.SetUserInfo(ui)
	}
	return nil
}

func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	if !slices.Contains(scopes, ScopeGroups) || userID == "" || userID == clientID {
		return nil, nil
	}
	groups, err := s.Store.ListUserGroupNames(ctx, userID)
	if err != nil {
		return nil, err
	}
	if groups == nil {
		groups = []string{}
	}
	return map[string]any{"groups": groups}, nil
}

func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	return nil, errors.New("client jwt keys not supported")
}

func (s *Storage) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	return scopes, nil
}

func (s *Storage) Health(ctx context.Context) error {
	return s.Store.Ping(ctx)
}

// ---------- op.ClientCredentialsStorage ----------

func (s *Storage) ClientCredentials(ctx context.Context, clientID, clientSecret string) (op.Client, error) {
	c, err := s.Store.GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(c.GrantTypes, string(oidc.GrantTypeClientCredentials)) {
		return nil, errors.New("client_credentials grant not allowed")
	}
	if c.ClientSecretHash == "" {
		return nil, errors.New("invalid client credentials")
	}
	ok, err := icrypto.VerifyPasswordContext(ctx, clientSecret, c.ClientSecretHash)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("invalid client credentials")
	}
	return &clientAdapter{c: c, cfg: s.Cfg}, nil
}

func (s *Storage) ClientCredentialsTokenRequest(ctx context.Context, clientID string, scopes []string) (op.TokenRequest, error) {
	c, err := s.Store.GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	allowed := make([]string, 0, len(scopes))
	adapter := &clientAdapter{c: c, cfg: s.Cfg}
	for _, sc := range scopes {
		if adapter.IsScopeAllowed(sc) {
			allowed = append(allowed, sc)
		}
	}
	return &clientCredsTokenReq{
		clientID: clientID,
		scopes:   allowed,
		audience: []string{clientID},
	}, nil
}

func extractTokenMeta(req op.TokenRequest) (clientID string, amr []string, authTime time.Time) {
	if r, ok := req.(op.IDTokenRequest); ok {
		return r.GetClientID(), r.GetAMR(), r.GetAuthTime()
	}
	if r, ok := req.(*clientCredsTokenReq); ok {
		return r.clientID, nil, time.Time{}
	}
	return "", nil, time.Time{}
}
