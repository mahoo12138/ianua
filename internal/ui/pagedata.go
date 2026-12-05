package ui

import (
	"encoding/json"
	"html/template"
	"strings"
	"time"
)

// Branding holds configurable white-label branding for portal & SPA headers.
type Branding struct {
	SiteName     string `json:"site_name"`
	LogoURL      string `json:"logo_url"`
	PrimaryColor string `json:"primary_color"`
	FooterText   string `json:"footer_text"`
	Version      string `json:"version,omitempty"`
}

// PageData holds view data shared across auth-flow HTML templates and Headless v2 themes.
type PageData struct {
	Title       string
	Subtitle    string
	Kind        string // login / registration / recovery / verification / consent / logout / error
	SiteName    string
	Branding    Branding
	Prefix      string
	Theme       string
	CSPNonce    string
	Locale      string
	CSRF        string
	At          string
	ContextJSON template.JS

	// Flash & errors
	Msg     string
	ErrMsg  string
	ErrCode string
	Error   string
	Subject string

	// Site policy & session state
	SiteUninitialized        bool
	RegistrationEnabled      bool
	EmailVerificationEnabled bool
	EmailLoginEnabled        bool
	Session                  *SessionView
	Identity                 map[string]any

	// Auth form fields
	Email            string
	Name             string
	AuthReqID        string
	ReturnTo         string
	Reauth           bool
	LoginMode        string // "" | "email" | "magic"
	MagicToken       string
	RecoveryStep     string // "request" | "confirm"
	CaptchaEnabled   bool
	CaptchaChallenge string
	EmailVerified    bool
	MFAMode          string // "totp" | "webauthn" | "recovery"
	PasskeyEnabled   bool
	MFAHasTOTP       bool
	MFAHasWebAuthn   bool
	MFAHasRecovery   bool

	// Invitation registration
	InviteToken string
	InviteValid bool
	InviteEmail string
	InviteNote  string

	// Consent / Logout
	ClientName      string
	ClientID        string
	ClientLogoURI   string
	Scopes          []ScopeItem
	OIDCLogoutToken string
}

type SessionView struct {
	ID       string
	Identity *UserView
}

type UserView struct {
	ID              string
	Email           string
	Name            string
	Picture         string
	EmailVerifiedAt *time.Time
	Traits          map[string]any
}

type ScopeItem struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Desc  string `json:"desc"`
}

type ThemeInfo struct {
	Name       string            `json:"name"`
	APIVersion int               `json:"api_version"`
	Mode       string            `json:"mode"` // "template" | "multipage" | "spa"
	Label      string            `json:"label"`
	Desc       string            `json:"desc"`
	Swatch     []string          `json:"swatch"`
	Flows      []string          `json:"flows,omitempty"`
	Entry      string            `json:"entry,omitempty"`
	Views      map[string]string `json:"views,omitempty"`
	Custom     bool              `json:"custom,omitempty"`
	Builtin    bool              `json:"builtin,omitempty"`
}

// AuthContext is injected into <script id="ianua-context" type="application/json">
// and served by GET /api/v1/auth/flow for Headless v2 themes & custom UIs.
type AuthContext struct {
	APIVersion     int                    `json:"api_version"`
	Flow           string                 `json:"flow"`
	Locale         string                 `json:"locale"`
	BasePath       string                 `json:"base_path"`
	CSRFToken      string                 `json:"csrf_token"`
	Theme          string                 `json:"theme"`
	Branding       Branding               `json:"branding"`
	Policy         AuthPolicyContext      `json:"policy"`
	Captcha        AuthCaptchaContext     `json:"captcha"`
	Passkey        AuthPasskeyContext     `json:"passkey"`
	OAuthProviders []AuthOAuthProviderDTO `json:"oauth_providers"`
	Params         map[string]any         `json:"params"`
	State          AuthStateContext       `json:"state"`
	URLs           map[string]string      `json:"urls"`
}

type AuthPolicyContext struct {
	SiteUninitialized        bool `json:"site_uninitialized"`
	RegistrationEnabled      bool `json:"registration_enabled"`
	EmailVerificationEnabled bool `json:"email_verification_enabled"`
	EmailLoginEnabled        bool `json:"email_login_enabled"`
}

type AuthCaptchaContext struct {
	Enabled      bool   `json:"enabled"`
	ChallengeURL string `json:"challenge_url,omitempty"`
}

type AuthPasskeyContext struct {
	Enabled bool `json:"enabled"`
}

type AuthOAuthProviderDTO struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	Icon string `json:"icon,omitempty"`
	URL  string `json:"url"`
}

type AuthUserDTO struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	Picture       string `json:"picture"`
	Initial       string `json:"initial"`
	EmailVerified bool   `json:"email_verified"`
}

type AuthStateContext struct {
	Title        string       `json:"title,omitempty"`
	Subtitle     string       `json:"subtitle,omitempty"`
	Msg          string       `json:"msg,omitempty"`
	ErrorMessage string       `json:"error_message,omitempty"`
	ErrorCode    string       `json:"error_code,omitempty"`
	ErrorSubject string       `json:"error_subject,omitempty"`
	SessionUser  *AuthUserDTO `json:"session_user,omitempty"`
}

// MarshalContextJSON safely marshals AuthContext for inline <script type="application/json">.
// encoding/json escapes '<', '>', '&' as \u003c/\u003e/\u0026 so </script> breakout is impossible.
func MarshalContextJSON(c AuthContext) template.JS {
	if c.APIVersion == 0 {
		c.APIVersion = 2
	}
	if c.OAuthProviders == nil {
		c.OAuthProviders = []AuthOAuthProviderDTO{}
	}
	if c.Params == nil {
		c.Params = map[string]any{}
	}
	if c.URLs == nil {
		c.URLs = map[string]string{}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return template.JS("{}")
	}
	s := strings.ReplaceAll(string(b), "\u2028", `\u2028`)
	s = strings.ReplaceAll(s, "\u2029", `\u2029`)
	return template.JS(s)
}
