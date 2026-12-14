package store

import "time"

type User struct {
	ID              string
	Email           string
	Name            string
	Picture         string
	PasswordHash    string
	State           string // "active" | "inactive"
	Role            string // "user" | "admin"
	EmailVerifiedAt *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type Session struct {
	ID                string
	UserID            string
	TokenHash         string
	AAL               string // "aal1" | "aal2"
	AMR               []string
	AuthenticatedAt   time.Time
	ReauthenticatedAt time.Time
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
	LastSeenAt        time.Time
	IP                string
	UserAgent         string
	CreatedAt         time.Time
}

type OneTimeCode struct {
	ID        string
	UserID    string
	Purpose   string // "recovery" | "verification"
	Email     string
	CodeHash  string
	Attempts  int
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

type OIDCClient struct {
	ClientID                string
	ClientName              string
	ClientSecretHash        string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	GrantTypes              []string
	ResponseTypes           []string
	Scope                   string
	TokenEndpointAuthMethod string // "client_secret_basic" | "client_secret_post" | "none"
	SkipConsent             bool
	Theme                   string
	ClientURI               string
	LogoURI                 string
	AccessPolicy            string // "all" | "groups"
	ShowInPortal            bool
	Description             string
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

type Group struct {
	ID          string
	Name        string
	Description string
	MemberCount int
	ClientCount int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type UserConsent struct {
	UserID     string
	ClientID   string
	ClientName string
	ClientURI  string
	LogoURI    string
	Scopes     []string
	GrantedAt  time.Time
	ExpiresAt  time.Time
}

type Invitation struct {
	ID        string
	TokenHash string
	Note      string
	Email     string
	MaxUses   int
	UsedCount int
	GroupIDs  []string
	ExpiresAt *time.Time
	CreatedBy string
	CreatedAt time.Time
}

type AuditLog struct {
	ID         string
	ActorID    string
	ActorEmail string
	TargetID   string
	TargetType string
	Action     string
	Status     string // "success" | "failure"
	IP         string
	UserAgent  string
	DetailJSON string
	CreatedAt  time.Time
}

type OIDCKey struct {
	ID            string
	Algorithm     string
	PrivatePEMEnc []byte
	PublicJWKJSON string
	Status        string // "active" | "verify_only"
	CreatedAt     time.Time
}

type OIDCAuthRequest struct {
	ID            string
	ClientID      string
	RedirectURI   string
	State         string
	Nonce         string
	ResponseType  string
	ResponseMode  string
	Scopes        []string
	Audience      []string
	CodeChallenge string
	CodeMethod    string
	Prompt        []string
	MaxAge        *uint
	UserID        string
	SessionID     string
	AuthTime      time.Time
	AMR           []string
	ACR           string
	Done          bool
	ConsentDone   bool
	CodeHash      string
	CodeUsed      bool
	ExpiresAt     time.Time
	CreatedAt     time.Time
}

type OIDCToken struct {
	ID        string
	TokenHash string
	Kind      string // "access" | "refresh"
	FamilyID  string
	ClientID  string
	UserID    string
	Scopes    []string
	Audience  []string
	AMR       []string
	AuthTime  time.Time
	Revoked   bool
	ExpiresAt time.Time
	CreatedAt time.Time
}

type MailLog struct {
	ID           string
	Recipient    string
	TemplateType string
	Subject      string
	Status       string // "sent" | "failed"
	ErrorMsg     string
	CreatedAt    time.Time
}

type MFAChallenge struct {
	ID        string
	UserID    string
	TokenHash string
	ReturnTo  string
	OIDCReqID string
	Attempts  int
	ExpiresAt time.Time
	CreatedAt time.Time
}

type UserTOTP struct {
	UserID       string
	SecretEnc    []byte
	Verified     bool
	LastUsedStep int64
	CreatedAt    time.Time
}

type RecoveryCode struct {
	ID        string
	UserID    string
	CodeHash  string
	UsedAt    *time.Time
	CreatedAt time.Time
}

type WebAuthnCredential struct {
	ID             string
	UserID         string
	Kind           string // "passkey" | "webauthn"
	Name           string
	CredentialID   []byte
	PublicKey      []byte
	Attestation    string
	AAGUID         []byte
	SignCount      uint32
	CloneWarning   bool
	BackupEligible bool
	BackupState    bool
	Transports     []string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

type WebAuthnChallenge struct {
	ID          string
	Purpose     string
	UserID      string
	SessionJSON string
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

type OAuthProvider struct {
	ID              string
	Slug            string
	Name            string
	Kind            string // "github" | "google" | "oidc"
	ClientID        string
	ClientSecretEnc []byte
	IssuerURL       string
	AuthURL         string
	TokenURL        string
	UserInfoURL     string
	Scopes          string
	Icon            string
	Enabled         bool
	AllowSignup     bool
	DisplayOrder    int
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type ExternalIdentity struct {
	ID              string
	UserID          string
	ProviderID      string
	ProviderSlug    string
	ProviderName    string
	ProviderKind    string
	ProviderIcon    string
	ProviderSubject string
	ProviderEmail   string
	AccountName     string
	AccountAvatar   string
	CreatedAt       time.Time
	LastUsedAt      time.Time
}

type OAuthState struct {
	StateHash    string
	ProviderID   string
	Mode         string // "login" | "bind"
	UserID       string
	CodeVerifier string
	Nonce        string
	AuthReqID    string
	ReturnTo     string
	InviteToken  string
	ExpiresAt    time.Time
	CreatedAt    time.Time
}
