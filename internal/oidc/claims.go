package oidc

import (
	"net/url"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"ianua/internal/store"
)

const ScopeGroups = "groups"

// PopulateUserInfo maps a user's stored identity fields onto an OIDC UserInfo object
// honoring the granted scopes.
func PopulateUserInfo(info *oidc.UserInfo, u *store.User, scopes []string, emailVerificationEnabled bool) {
	if info == nil || u == nil {
		return
	}
	info.Subject = u.ID

	hasOpenID := slices.Contains(scopes, oidc.ScopeOpenID)
	hasEmail := hasOpenID || slices.Contains(scopes, oidc.ScopeEmail)
	hasProfile := hasOpenID || slices.Contains(scopes, oidc.ScopeProfile)

	if hasEmail && u.Email != "" {
		info.Email = u.Email
		// When email verification is disabled globally, match legacy ianua behavior so
		// third-party OIDC clients (e.g. Grafana, Outline) accept the email claim.
		if !emailVerificationEnabled {
			info.EmailVerified = true
		} else {
			info.EmailVerified = u.EmailVerifiedAt != nil
		}
	}

	if hasProfile {
		if u.Email != "" {
			info.PreferredUsername = u.Email
		}
		if name := strings.TrimSpace(u.Name); name != "" {
			info.Name = name
			info.Nickname = name
		}
		if pic := SafePictureURL(u.Picture); pic != "" {
			info.Picture = pic
		}
	}
}

// PopulateUserGroups attaches the "groups" claim array when the groups scope was granted.
func PopulateUserGroups(info *oidc.UserInfo, scopes, groups []string) {
	if info == nil || !slices.Contains(scopes, ScopeGroups) {
		return
	}
	if groups == nil {
		groups = []string{}
	}
	info.AppendClaims("groups", groups)
}

// SafePictureURL only permits absolute http/https URLs.
func SafePictureURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return s
}
