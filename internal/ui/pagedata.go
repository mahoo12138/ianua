package ui

import (
	"html/template"
	"net/url"
	"time"
)

// PageData holds view data shared across all portal and admin HTML templates.
type PageData struct {
	Title    string
	Subtitle string
	Kind     string // login / registration / recovery / verification / settings / consent / logout / welcome / error
	SiteName string
	Prefix   string
	Theme    string
	CSRF     string
	At       string

	// Flash & errors
	Msg    string
	ErrMsg string
	Error  string
	Subject string

	// Site policy & session state
	SiteUninitialized        bool
	RegistrationEnabled      bool
	EmailVerificationEnabled bool
	Session                  *SessionView
	Identity                 map[string]any
	IsAdmin                  bool
	IsOwner                  bool

	// Auth form fields
	Email            string
	Name             string
	AuthReqID        string
	ReturnTo         string
	Reauth           bool
	RecoveryStep     string // "request" | "confirm"
	CaptchaEnabled   bool
	CaptchaChallenge string
	S3Enabled        bool
	Privileged        bool
	SettingsTab       string // active tab ID in settings.html
	EmailVerified     bool
	MFAMode           string // "totp" | "recovery"
	TOTPEnabled       bool
	TOTPPending       bool
	TOTPSecret        string
	TOTPQRDataURI     template.URL
	RecoveryCodesLeft  int
	NewRecoveryCodes   []string
	IdentHasMFA        bool
	PasskeyEnabled     bool
	MFAHasTOTP         bool
	MFAHasWebAuthn     bool
	MFAHasRecovery     bool
	Passkeys           []WebAuthnCredView
	SecurityKeys       []WebAuthnCredView
	IdentWebAuthnCreds []WebAuthnCredView

	// Consent / Logout
	ClientName      string
	ClientID        string
	Scopes          []ScopeItem
	OIDCLogoutToken string
	RedirectTo      string

	// Admin fields
	Nav                   string
	AdminEmail            string
	Issuer                string
	SiteBase              string
	Query                 string
	Secret                string
	Ident                 *AdminUser
	Identities            []AdminUser
	Sessions              []AdminSession
	Clients               []AdminClient
	Client                *AdminClient
	Msgs                  []AdminMailLog
	Counts                map[string]int
	Form                  url.Values
	Themes                []ThemeInfo
	DefaultTheme          string
	ClientThemes          map[string]string
	ClientTheme           string
	OwnerID               string
	OwnerEmail            string
	OwnerClaimMode        string
	OwnerClaimedAt        string
	OpenPanel             string
	IdentIsOwner          bool
	IdentIsAdmin          bool
	AdminRegEnabled       bool
	AdminEmailVerify      bool
	CustomTemplatesDir    string
	CustomTemplatesActive bool
	TemplatesLoadedAt     string
}

type SessionView struct {
	ID       string
	Identity *UserView
}

type WebAuthnCredView struct {
	ID           string
	Kind         string
	Name         string
	CreatedAt    string
	LastUsedAt   string
	CloneWarning bool
	BackupState  bool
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
	Name  string
	Label string
	Desc  string
}

type ThemeInfo struct {
	Name   string   `json:"name"`
	Label  string   `json:"label"`
	Desc   string   `json:"desc"`
	Swatch []string `json:"swatch"`
	Custom bool     `json:"custom,omitempty"`
}

type AdminUser struct {
	ID                  string
	State               string
	Email               string
	Name                string
	Picture             string
	EmailVerified       bool
	Traits              map[string]any
	CreatedAt           string
	UpdatedAt           string
	Credentials         []string
	VerifiableAddresses []AdminAddress
}

type AdminAddress struct {
	Value  string
	Via    string
	Status string
}

type AdminSession struct {
	ID        string
	IssuedAt  string
	ExpiresAt string
	AAL       string
	IP        string
}

type AdminClient struct {
	ClientID                string
	ClientName              string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	GrantTypes              []string
	ResponseTypes           []string
	Scope                   string
	TokenEndpointAuthMethod string
	SkipConsent             bool
	Theme                   string
	CreatedAt               string
}

type AdminMailLog struct {
	ID           string
	Recipient    string
	TemplateType string
	Subject      string
	Status       string
	ErrorMsg     string
	CreatedAt    string
}
