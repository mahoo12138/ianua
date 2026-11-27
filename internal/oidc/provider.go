package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/op"
	"ianua/internal/config"
	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
)

// Endpoints returns the standard Hydra-compatible OIDC endpoint configuration.
func Endpoints() *op.Endpoints {
	return &op.Endpoints{
		Authorization: op.NewEndpoint("/oauth2/auth"),
		Token:         op.NewEndpoint("/oauth2/token"),
		Introspection: op.NewEndpoint("/oauth2/introspect"),
		Userinfo:      op.NewEndpoint("/userinfo"),
		Revocation:    op.NewEndpoint("/oauth2/revoke"),
		EndSession:    op.NewEndpoint("/oauth2/sessions/logout"),
		JwksURI:       op.NewEndpoint("/.well-known/jwks.json"),
	}
}

// NewProvider initializes the RSA signing key (if none exists) and creates a configured op.Provider.
func NewProvider(ctx context.Context, cfg *config.Config, st *store.Store, emailVerifyFn func(context.Context) bool) (*op.Provider, *Storage, error) {
	if err := ensureSigningKey(ctx, cfg, st); err != nil {
		return nil, nil, fmt.Errorf("ensure oidc signing key: %w", err)
	}

	storage := &Storage{
		Cfg:                      cfg,
		Store:                    st,
		EmailVerificationEnabled: emailVerifyFn,
	}

	ep := Endpoints()
	opCfg := &op.Config{
		CryptoKey:                cfg.OIDCCryptoKey(),
		DefaultLogoutRedirectURI: cfg.UIURL("/"),
		CodeMethodS256:           true,
		AuthMethodPost:           true,
		GrantTypeRefreshToken:    true,
		SupportedScopes:          []string{"openid", "profile", "email", "groups", "offline_access"},
		SupportedClaims: []string{
			"sub", "aud", "exp", "iat", "iss", "auth_time", "nonce",
			"acr", "amr", "c_hash", "at_hash", "scopes", "client_id", "azp",
			"preferred_username", "name", "nickname", "picture", "email", "email_verified", "groups",
		},
	}

	opts := []op.Option{
		op.WithCustomEndpoints(
			ep.Authorization,
			ep.Token,
			ep.Userinfo,
			ep.Revocation,
			ep.EndSession,
			ep.JwksURI,
		),
		op.WithCustomIntrospectionEndpoint(ep.Introspection),
	}
	if cfg.IsInsecureIssuer() {
		opts = append(opts, op.WithAllowInsecure())
	}

	provider, err := op.NewOpenIDProvider(cfg.OIDCIssuer, opCfg, storage, opts...)
	if err != nil {
		return nil, nil, err
	}
	return provider, storage, nil
}

func ensureSigningKey(ctx context.Context, cfg *config.Config, st *store.Store) error {
	keys, err := st.ListOIDCKeys(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if k.Status == "active" {
			return nil
		}
	}
	k, err := GenerateSigningKey(cfg)
	if err != nil {
		return err
	}
	return st.CreateOIDCKey(ctx, k)
}

// GenerateSigningKey generates a fresh RSA-2048 signing key encrypted with cfg.AEADKey().
func GenerateSigningKey(cfg *config.Config) (*store.OIDCKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	encPEM, err := icrypto.Encrypt(cfg.AEADKey(), pemBytes)
	if err != nil {
		return nil, err
	}

	kid := uuid.NewString()
	jwk := jose.JSONWebKey{
		Key:       &priv.PublicKey,
		KeyID:     kid,
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}
	pubJSON, err := json.Marshal(jwk)
	if err != nil {
		return nil, err
	}

	return &store.OIDCKey{
		ID:            kid,
		Algorithm:     string(jose.RS256),
		PrivatePEMEnc: encPEM,
		PublicJWKJSON: string(pubJSON),
		Status:        "active",
	}, nil
}
