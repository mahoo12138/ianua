package oidc

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"ianua/internal/config"
	"ianua/internal/store"
)

type clientAdapter struct {
	c   *store.OIDCClient
	cfg *config.Config
}

func (a *clientAdapter) GetID() string { return a.c.ClientID }

func (a *clientAdapter) RedirectURIs() []string { return a.c.RedirectURIs }

func (a *clientAdapter) PostLogoutRedirectURIs() []string { return a.c.PostLogoutRedirectURIs }

func (a *clientAdapter) ApplicationType() op.ApplicationType {
	if a.c.TokenEndpointAuthMethod == "none" {
		return op.ApplicationTypeNative
	}
	return op.ApplicationTypeWeb
}

func (a *clientAdapter) AuthMethod() oidc.AuthMethod {
	switch a.c.TokenEndpointAuthMethod {
	case "client_secret_post":
		return oidc.AuthMethodPost
	case "none":
		return oidc.AuthMethodNone
	default:
		return oidc.AuthMethodBasic
	}
}

func (a *clientAdapter) ResponseTypes() []oidc.ResponseType {
	if len(a.c.ResponseTypes) == 0 {
		return []oidc.ResponseType{oidc.ResponseTypeCode}
	}
	out := make([]oidc.ResponseType, 0, len(a.c.ResponseTypes))
	for _, rt := range a.c.ResponseTypes {
		out = append(out, oidc.ResponseType(rt))
	}
	return out
}

func (a *clientAdapter) GrantTypes() []oidc.GrantType {
	if len(a.c.GrantTypes) == 0 {
		return []oidc.GrantType{oidc.GrantTypeCode}
	}
	out := make([]oidc.GrantType, 0, len(a.c.GrantTypes))
	for _, gt := range a.c.GrantTypes {
		out = append(out, oidc.GrantType(gt))
	}
	return out
}

func (a *clientAdapter) LoginURL(authReqID string) string {
	return a.cfg.UIURL("/login?auth_req=" + url.QueryEscape(authReqID))
}

func (a *clientAdapter) AccessTokenType() op.AccessTokenType {
	if slices.Contains(a.c.GrantTypes, string(oidc.GrantTypeClientCredentials)) {
		return op.AccessTokenTypeJWT
	}
	return op.AccessTokenTypeBearer
}

func (a *clientAdapter) IDTokenLifetime() time.Duration { return time.Hour }

func (a *clientAdapter) DevMode() bool {
	return a.cfg.DevMode || a.cfg.IsInsecureIssuer()
}

func (a *clientAdapter) RestrictAdditionalIdTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return scopes }
}

func (a *clientAdapter) RestrictAdditionalAccessTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return scopes }
}

func (a *clientAdapter) IsScopeAllowed(scope string) bool {
	if strings.TrimSpace(a.c.Scope) == "" {
		return scope == oidc.ScopeOpenID || scope == oidc.ScopeProfile || scope == oidc.ScopeEmail || scope == oidc.ScopeOfflineAccess || scope == ScopeGroups
	}
	for _, allowed := range strings.Fields(a.c.Scope) {
		if allowed == scope {
			return true
		}
	}
	return false
}

func (a *clientAdapter) IDTokenUserinfoClaimsAssertion() bool { return true }

func (a *clientAdapter) ClockSkew() time.Duration { return 0 }
