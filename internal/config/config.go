package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	icrypto "ianua/internal/crypto"
	"ianua/internal/safenet"
)

// Config holds all runtime configuration loaded from environment variables.
type Config struct {
	ListenAddr         string
	PublicBaseURL      string
	OIDCIssuer         string
	BasePath           string
	SiteName           string
	DBPath             string
	CustomTemplatesDir string
	DevMode            bool
	TrustProxy         bool
	TrustedProxyCIDRs  []netip.Prefix

	// Policy defaults (used when site_settings does not yet contain the key).
	RegistrationEnabled      bool
	EmailVerificationEnabled bool
	AllowThemeUpload         bool

	// Admin whitelist (emergency / multi-admin fallback alongside site owner).
	AdminEmails map[string]bool

	// SMTP
	SMTPURI  string
	SMTPFrom string

	// S3 Avatar storage
	S3Endpoint  string
	S3Bucket    string
	S3Region    string
	S3AccessKey string
	S3SecretKey string
	S3PublicURL string

	// GateCHA / ALTCHA PoW
	GatechaAPIKey      string
	GatechaPublicURL   string
	GatechaInternalURL string

	// Derived 32-byte keys from MASTER_SECRET via HKDF-SHA256.
	aeadKey       [32]byte
	oidcCryptoKey [32]byte
	sessionSecret [32]byte
	csrfSecret    [32]byte

	// Optional outbound allowlist CIDRs for self-hosted internal SMTP/S3/GateCHA services.
	OutboundAllowCIDRs []netip.Prefix

	// Maximum concurrent Argon2id password/secret hashes to bound memory usage.
	Argon2MaxConcurrency int

	// Optional WebAuthn Relying Party overrides (auto-derived from PublicBaseURL when empty).
	WebAuthnRPID      string
	WebAuthnRPOrigins []string
}

// Load parses configuration from environment variables and derives cryptographic subkeys.
func Load() (*Config, error) {
	devMode := os.Getenv("IANUA_DEV") != ""
	defaultBase := "https://id.example.com"
	if devMode {
		defaultBase = "http://localhost:18099"
	}

	publicBase := strings.TrimRight(env("PUBLIC_BASE_URL", defaultBase), "/")
	issuer := strings.TrimRight(env("OIDC_ISSUER", env("HYDRA_ISSUER", publicBase)), "/")
	if issuer == "" {
		issuer = publicBase
	}

	masterBytes, err := loadMasterSecret(devMode)
	if err != nil {
		return nil, err
	}

	smtpURI := env("SMTP_URI", os.Getenv("COURIER_SMTP_CONNECTION_URI"))
	smtpFrom := env("SMTP_FROM", os.Getenv("COURIER_SMTP_FROM_ADDRESS"))

	cfg := &Config{
		ListenAddr:               env("LISTEN_ADDR", ":3000"),
		PublicBaseURL:            publicBase,
		OIDCIssuer:               issuer,
		BasePath:                 NormalizeBase(os.Getenv("UI_BASE_PATH")),
		SiteName:                 env("SITE_NAME", "Mahoo ID"),
		DBPath:                   env("DB_PATH", "/data/ianua.db"),
		CustomTemplatesDir:       env("CUSTOM_TEMPLATES_DIR", "/data/custom-templates"),
		DevMode:                  devMode,
		TrustProxy:               parseBool(os.Getenv("TRUST_PROXY"), false),
		TrustedProxyCIDRs:        safenet.ParseCIDRList(os.Getenv("TRUSTED_PROXY_CIDRS")),
		RegistrationEnabled:      parseBool(os.Getenv("REGISTRATION_ENABLED"), true),
		EmailVerificationEnabled: parseBool(os.Getenv("EMAIL_VERIFICATION_ENABLED"), false),
		AllowThemeUpload:         parseBool(os.Getenv("ALLOW_THEME_UPLOAD"), false),
		AdminEmails:              SplitEmailSet(os.Getenv("ADMIN_EMAILS")),
		SMTPURI:                  smtpURI,
		SMTPFrom:                 smtpFrom,
		S3Endpoint:               strings.TrimRight(os.Getenv("S3_ENDPOINT"), "/"),
		S3Bucket:                 os.Getenv("S3_BUCKET"),
		S3Region:                 env("S3_REGION", "us-east-1"),
		S3AccessKey:              os.Getenv("S3_ACCESS_KEY_ID"),
		S3SecretKey:              os.Getenv("S3_SECRET_ACCESS_KEY"),
		S3PublicURL:              strings.TrimRight(os.Getenv("S3_PUBLIC_URL"), "/"),
		GatechaAPIKey:            os.Getenv("GATECHA_API_KEY"),
		GatechaPublicURL:         strings.TrimRight(os.Getenv("GATECHA_PUBLIC_URL"), "/"),
		GatechaInternalURL:       strings.TrimRight(os.Getenv("GATECHA_INTERNAL_URL"), "/"),
		OutboundAllowCIDRs:       safenet.ParseCIDRList(os.Getenv("OUTBOUND_ALLOW_CIDRS")),
		Argon2MaxConcurrency:     parseIntRange(os.Getenv("ARGON2_MAX_CONCURRENCY"), 2, 1, 32),
		WebAuthnRPID:             strings.TrimSpace(os.Getenv("WEBAUTHN_RP_ID")),
		WebAuthnRPOrigins:        splitCommaList(os.Getenv("WEBAUTHN_RP_ORIGINS")),
		aeadKey:                  icrypto.DeriveKey(masterBytes, "ianua/aead-v1"),
		oidcCryptoKey:            icrypto.DeriveKey(masterBytes, "ianua/oidc-v1"),
		sessionSecret:            icrypto.DeriveKey(masterBytes, "ianua/cookie-v1"),
		csrfSecret:               icrypto.DeriveKey(masterBytes, "ianua/csrf-v1"),
	}
	return cfg, nil
}

func loadMasterSecret(devMode bool) ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("MASTER_SECRET"))
	if raw == "" {
		if !devMode {
			return nil, errors.New("MASTER_SECRET 未设置：生产模式必须配置 32 字节 hex 主密钥（可运行 ./scripts/gen-env.sh 生成）")
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		log.Printf("警告: IANUA_DEV=1 且未设置 MASTER_SECRET，已生成临时开发密钥（重启后会话与加密数据将失效）")
		return buf, nil
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) < 32 {
		return nil, fmt.Errorf("MASTER_SECRET 格式无效：需要至少 64 个 hex 字符（32 字节）")
	}
	return b, nil
}

// UIURL constructs a browser-reachable absolute URL under PublicBaseURL + BasePath.
func (c *Config) UIURL(pathAndQuery string) string {
	return c.PublicBaseURL + c.BasePath + pathAndQuery
}

// SecureCookies reports whether cookies should carry the Secure attribute.
func (c *Config) SecureCookies() bool {
	return strings.HasPrefix(c.PublicBaseURL, "https://")
}

// IsInsecureIssuer reports whether OIDCIssuer uses plain HTTP.
func (c *Config) IsInsecureIssuer() bool {
	return strings.HasPrefix(c.OIDCIssuer, "http://")
}

func (c *Config) AEADKey() [32]byte       { return c.aeadKey }
func (c *Config) OIDCCryptoKey() [32]byte { return c.oidcCryptoKey }
func (c *Config) SessionSecret() [32]byte { return c.sessionSecret }
func (c *Config) CSRFSecret() [32]byte    { return c.csrfSecret }

// RPID returns WEBAUTHN_RP_ID or the hostname extracted from PublicBaseURL.
func (c *Config) RPID() string {
	if r := strings.TrimSpace(c.WebAuthnRPID); r != "" {
		return r
	}
	if u, err := url.Parse(c.PublicBaseURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "localhost"
}

// RPOrigins returns WEBAUTHN_RP_ORIGINS or the single origin derived from PublicBaseURL.
func (c *Config) RPOrigins() []string {
	if len(c.WebAuthnRPOrigins) > 0 {
		out := make([]string, len(c.WebAuthnRPOrigins))
		copy(out, c.WebAuthnRPOrigins)
		return out
	}
	if u, err := url.Parse(c.PublicBaseURL); err == nil && u.Scheme != "" && u.Host != "" {
		return []string{u.Scheme + "://" + u.Host}
	}
	return []string{"http://localhost:18099"}
}

func splitCommaList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimRight(strings.TrimSpace(part), "/"); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// NormalizeBase normalizes UI_BASE_PATH into "" or "/prefix" without trailing slash.
func NormalizeBase(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == "/" {
		return ""
	}
	return "/" + strings.Trim(v, "/")
}

// SplitEmailSet splits a comma-separated email list into a lowercase lookup map.
func SplitEmailSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, v := range strings.Split(s, ",") {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			out[v] = true
		}
	}
	return out
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func parseIntRange(v string, def, minVal, maxVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func parseBool(v string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}
