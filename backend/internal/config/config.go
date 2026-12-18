package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every runtime setting. Nothing secret is ever logged.
type Config struct {
	// HTTP
	HTTPAddr      string
	PublicBaseURL string
	TrustedProxy  []string
	// MetricsToken, when set, must be presented as a Bearer token on
	// /metrics. When it is empty, scrapes are limited to private networks.
	MetricsToken string

	// Database
	DatabaseURL string

	// step-ca
	StepCAServer     string
	StepCAName       string
	StepCARootCAFile string
	StepCATrustFiles []string
	// StepCAServerName is the name the serving certificate of the authority
	// carries. It is needed when the authority is reached through an alias.
	StepCAServerName string
	// StepCAFingerprint is the SHA-256 fingerprint of the serving
	// certificate of the authority. When it is set, the platform refuses
	// to talk to any other certificate, which pins the identity of the
	// authority.
	StepCAFingerprint string
	// PublicCAPath is the certificate of the Root CA, and PublicCABundlePath
	// is the bundle of the authority. Both are public material, and both
	// are served to the clients that join the authority.
	PublicCAPath       string
	PublicCABundlePath string
	// PublicACMEURL is the address of the ACME path as the clients outside
	// see it. The authority answers on an address that only the internal
	// network reaches, so the proxy of the platform rewrites the addresses
	// of the directory to this one.
	PublicACMEURL string
	// The settings of the server of mail, and the addresses that the
	// warnings about the certificates go to.
	SMTPHost     string
	SMTPPort     string
	SMTPUsername string
	SMTPPassword string
	SMTPFrom     string
	SMTPStartTLS bool
	NotifyTo     []string
	// DefaultCertificateProfile is the profile of the certificates that
	// the platform issues, when the request names none.
	DefaultCertificateProfile string
	// SSHAgentURL is the address of the agent that signs the
	// certificates of the ssh. The agent holds the key of the
	// provisioner, so the key never reaches the platform.
	SSHAgentURL   string
	AdminPassword string

	// Auth
	CookieSecure bool
	JWTSecret    string
	// JWTSecretPrevious is the retired signing key. It is used only to
	// verify tokens issued before a rotation, never to sign new ones.
	JWTSecretPrevious  string
	KeyringSecret      string
	SessionTTL         time.Duration
	MaxLoginTries      int
	LockoutWindow      time.Duration
	RateLimitRPS       float64
	RateLimitBurst     int
	MaxSessionsPerUser int

	// Password policy
	MinPasswordLength int
	RequireUppercase  bool
	RequireLowercase  bool
	RequireNumbers    bool
	RequireSymbols    bool

	// Argon2id parameters (env override, floors enforced in Validate)
	ArgonMemory      int
	ArgonIterations  int
	ArgonParallelism int

	// Certificate policy
	DefaultCertDuration time.Duration
	RenewBefore         time.Duration
	AllowWildcards      bool
	AllowIPAddresses    bool

	// Renewal engine
	RenewalInterval time.Duration
	RenewalEnabled  bool

	// Revocation services
	CRLEnabled        bool
	CRLRefresh        time.Duration
	OCSPEnabled       bool
	OCSPIssuerCert    string
	OCSPIssuerKey     string
	OCSPIssuerKeyPass string

	// Multi factor authentication
	MFARequired bool
	MFAIssuer   string

	// Admin bootstrap
	BootstrapAdminUser  string
	BootstrapAdminEmail string
	BootstrapAdminPass  string

	// UI
	AllowedOrigins []string
}

func Load() (*Config, error) {
	c := &Config{
		HTTPAddr:                  env("HORMOZ_HTTP_ADDR", ":8080"),
		MetricsToken:              env("HORMOZ_METRICS_TOKEN", ""),
		PublicBaseURL:             env("HORMOZ_PUBLIC_URL", "https://ca.hormoz-ssl.local"),
		DatabaseURL:               env("HORMOZ_DATABASE_URL", ""),
		StepCAServer:              env("HORMOZ_STEP_CA_URL", "https://step-ca:9000"),
		StepCAName:                env("HORMOZ_STEP_CA_NAME", "acme"),
		StepCARootCAFile:          env("HORMOZ_STEP_CA_ROOT_CA", ""),
		StepCATrustFiles:          envList("HORMOZ_STEP_CA_TRUST_FILES", ""),
		StepCAServerName:          env("HORMOZ_STEP_CA_SERVERNAME", ""),
		StepCAFingerprint:         env("HORMOZ_STEP_CA_CA_FINGERPRINT", ""),
		PublicCAPath:              env("HORMOZ_PUBLIC_CA_PATH", "/etc/hormoz/ca/root_ca.crt"),
		PublicCABundlePath:        env("HORMOZ_PUBLIC_CA_BUNDLE_PATH", "/etc/hormoz/ca/bundle.pem"),
		PublicACMEURL:             env("HORMOZ_PUBLIC_ACME_URL", "https://ca.hormoz-ssl.local:9443"),
		SMTPHost:                  env("HORMOZ_SMTP_HOST", ""),
		SMTPPort:                  env("HORMOZ_SMTP_PORT", "587"),
		SMTPUsername:              env("HORMOZ_SMTP_USERNAME", ""),
		SMTPPassword:              env("HORMOZ_SMTP_PASSWORD", ""),
		SMTPFrom:                  env("HORMOZ_SMTP_FROM", ""),
		SMTPStartTLS:              envBool("HORMOZ_SMTP_STARTTLS", true),
		NotifyTo:                  envList("HORMOZ_NOTIFY_TO", ""),
		DefaultCertificateProfile: env("HORMOZ_DEFAULT_CERTIFICATE_PROFILE", "tlsserver"),
		SSHAgentURL:               env("HORMOZ_SSH_AGENT_URL", "http://ssh-agent:9100"),
		AdminPassword:             env("HORMOZ_ADMIN_PASSWORD", ""),
		CookieSecure:              envBool("HORMOZ_COOKIE_SECURE", true),
		JWTSecret:                 env("HORMOZ_JWT_SECRET", ""),
		JWTSecretPrevious:         env("HORMOZ_JWT_SECRET_PREVIOUS", ""),
		KeyringSecret:             env("HORMOZ_KEYRING_SECRET", ""),
		SessionTTL:                envDuration("HORMOZ_SESSION_TTL", 12*time.Hour),
		MaxLoginTries:             envInt("HORMOZ_MAX_LOGIN_TRIES", 5),
		LockoutWindow:             envDuration("HORMOZ_LOCKOUT_WINDOW", 15*time.Minute),
		RateLimitRPS:              envFloat("HORMOZ_RATE_LIMIT_RPS", 20),
		RateLimitBurst:            envInt("HORMOZ_RATE_LIMIT_BURST", 60),
		MaxSessionsPerUser:        envInt("HORMOZ_MAX_SESSIONS_PER_USER", 10),

		// Password policy defaults
		MinPasswordLength: envInt("HORMOZ_MIN_PASSWORD_LENGTH", 14),
		RequireUppercase:  envBool("HORMOZ_REQUIRE_UPPERCASE", true),
		RequireLowercase:  envBool("HORMOZ_REQUIRE_LOWERCASE", true),
		RequireNumbers:    envBool("HORMOZ_REQUIRE_NUMBERS", true),
		RequireSymbols:    envBool("HORMOZ_REQUIRE_SYMBOLS", true),

		// Argon2id parameters (env override, floors enforced)
		ArgonMemory:      envInt("HORMOZ_ARGON_MEMORY", 65536),
		ArgonIterations:  envInt("HORMOZ_ARGON_ITERATIONS", 3),
		ArgonParallelism: envInt("HORMOZ_ARGON_PARALLELISM", 2),

		DefaultCertDuration: envDuration("HORMOZ_CERT_DURATION", 90*24*time.Hour),
		RenewBefore:         envDuration("HORMOZ_RENEW_BEFORE", 30*24*time.Hour),
		AllowWildcards:      envBool("HORMOZ_ALLOW_WILDCARDS", true),
		AllowIPAddresses:    envBool("HORMOZ_ALLOW_IP_ADDRESSES", true),
		RenewalInterval:     envDuration("HORMOZ_RENEWAL_INTERVAL", 15*time.Minute),
		RenewalEnabled:      envBool("HORMOZ_RENEWAL_ENABLED", true),
		CRLEnabled:          envBool("HORMOZ_CRL_ENABLED", true),
		CRLRefresh:          envDuration("HORMOZ_CRL_REFRESH", 5*time.Minute),
		OCSPEnabled:         envBool("HORMOZ_OCSP_ENABLED", true),
		OCSPIssuerCert:      env("HORMOZ_OCSP_ISSUER_CERT", ""),
		OCSPIssuerKey:       env("HORMOZ_OCSP_ISSUER_KEY", ""),
		OCSPIssuerKeyPass:   env("HORMOZ_OCSP_ISSUER_KEY_PASS", ""),
		MFARequired:         envBool("HORMOZ_MFA_REQUIRED", false),
		MFAIssuer:           env("HORMOZ_MFA_ISSUER", "Hormoz SSL"),
		BootstrapAdminUser:  env("HORMOZ_BOOTSTRAP_ADMIN_USER", "admin"),
		BootstrapAdminEmail: env("HORMOZ_BOOTSTRAP_ADMIN_EMAIL", "admin@hormoz-ssl.local"),
		BootstrapAdminPass:  env("HORMOZ_BOOTSTRAP_ADMIN_PASSWORD", ""),
		TrustedProxy:        envList("HORMOZ_TRUSTED_PROXIES", ""),
		AllowedOrigins:      envList("HORMOZ_ALLOWED_ORIGINS", ""),
	}

	if c.DatabaseURL == "" {
		return nil, fmt.Errorf("HORMOZ_DATABASE_URL is required")
	}
	if len(c.JWTSecret) < 32 {
		return nil, fmt.Errorf("HORMOZ_JWT_SECRET must be at least 32 characters")
	}
	// Validate JWT secret entropy
	if !hasHighEntropy(c.JWTSecret) {
		return nil, fmt.Errorf("HORMOZ_JWT_SECRET must have high entropy (use openssl rand -base64 48)")
	}
	if c.JWTSecretPrevious != "" {
		if c.JWTSecretPrevious == c.JWTSecret {
			return nil, fmt.Errorf("HORMOZ_JWT_SECRET_PREVIOUS must differ from HORMOZ_JWT_SECRET")
		}
		if len(c.JWTSecretPrevious) < 32 {
			return nil, fmt.Errorf("HORMOZ_JWT_SECRET_PREVIOUS must be at least 32 characters")
		}
		if !hasHighEntropy(c.JWTSecretPrevious) {
			return nil, fmt.Errorf("HORMOZ_JWT_SECRET_PREVIOUS must have high entropy (use openssl rand -base64 48)")
		}
	}
	if len(c.KeyringSecret) < 32 {
		return nil, fmt.Errorf("HORMOZ_KEYRING_SECRET must be at least 32 characters")
	}
	if !hasHighEntropy(c.KeyringSecret) {
		return nil, fmt.Errorf("HORMOZ_KEYRING_SECRET must have high entropy (use openssl rand -base64 48)")
	}
	if c.AllowIPAddresses && !c.AllowWildcards {
		// both are independent switches; no implicit coupling.
		_ = c.AllowIPAddresses
	}
	// A secret that still carries the placeholder of the template means the
	// operator never generated the real value. The platform refuses to start.
	for _, pair := range []struct{ name, value string }{
		{"HORMOZ_JWT_SECRET", c.JWTSecret},
		{"HORMOZ_JWT_SECRET_PREVIOUS", c.JWTSecretPrevious},
		{"HORMOZ_KEYRING_SECRET", c.KeyringSecret},
		{"HORMOZ_BOOTSTRAP_ADMIN_PASSWORD", c.BootstrapAdminPass},
		{"HORMOZ_METRICS_TOKEN", c.MetricsToken},
		{"HORMOZ_ADMIN_PASSWORD", c.AdminPassword},
		{"HORMOZ_SMTP_PASSWORD", c.SMTPPassword},
	} {
		if strings.Contains(strings.ToUpper(pair.value), "CHANGE_ME") {
			return nil, fmt.Errorf("%s still carries the placeholder of the template; generate a real secret", pair.name)
		}
	}
	// The salt of the software keyring is required and must decode to at
	// least 16 bytes. A deployment that boots without it refuses to start,
	// because a salt generated at runtime would make every value that an
	// earlier boot sealed unreadable.
	if err := validateKeyringSalt(os.Getenv("HORMOZ_KEYRING_SALT")); err != nil {
		return nil, err
	}
	// Validate trusted proxies
	for _, cidr := range c.TrustedProxy {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return nil, fmt.Errorf("HORMOZ_TRUSTED_PROXIES contains invalid CIDR %q: %w", cidr, err)
		}
	}
	// Validate password policy
	if c.MinPasswordLength < 12 {
		return nil, fmt.Errorf("HORMOZ_MIN_PASSWORD_LENGTH must be at least 12")
	}
	if c.MinPasswordLength > 128 {
		return nil, fmt.Errorf("HORMOZ_MIN_PASSWORD_LENGTH must not exceed 128")
	}
	if c.MaxSessionsPerUser < 1 {
		return nil, fmt.Errorf("HORMOZ_MAX_SESSIONS_PER_USER must be at least 1")
	}
	if c.MaxSessionsPerUser > 100 {
		return nil, fmt.Errorf("HORMOZ_MAX_SESSIONS_PER_USER must not exceed 100")
	}
	// Validate Argon2 parameters (floors and ceilings enforced to prevent overflow)
	if c.ArgonMemory < 16384 || c.ArgonMemory > 1048576 {
		return nil, fmt.Errorf("HORMOZ_ARGON_MEMORY must be between 16384 and 1048576 KB")
	}
	if c.ArgonIterations < 1 || c.ArgonIterations > 100 {
		return nil, fmt.Errorf("HORMOZ_ARGON_ITERATIONS must be between 1 and 100")
	}
	if c.ArgonParallelism < 1 || c.ArgonParallelism > 255 {
		return nil, fmt.Errorf("HORMOZ_ARGON_PARALLELISM must be between 1 and 255")
	}
	return c, nil
}

// hasHighEntropy does a basic check for secret entropy.
func hasHighEntropy(s string) bool {
	if len(s) < 32 {
		return false
	}
	// Count unique characters
	unique := make(map[rune]bool)
	for _, r := range s {
		unique[r] = true
	}
	// Require at least 20 unique characters for 32-char string
	return len(unique) >= 20
}

// validateKeyringSalt accepts standard and raw (unpadded) base64 and requires
// at least 16 bytes of decoded salt.
func validateKeyringSalt(v string) error {
	if v == "" {
		return fmt.Errorf("HORMOZ_KEYRING_SALT is required (generate one with: openssl rand -base64 16)")
	}
	decoded, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(v)
		if err != nil {
			return fmt.Errorf("HORMOZ_KEYRING_SALT must be base64: %w", err)
		}
	}
	if len(decoded) < 16 {
		return fmt.Errorf("HORMOZ_KEYRING_SALT must decode to at least 16 bytes, got %d", len(decoded))
	}
	return nil
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envFloat(k string, def float64) float64 {
	if v := os.Getenv(k); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

func envBool(k string, def bool) bool {
	if v := os.Getenv(k); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envList(k, def string) []string {
	v := env(k, def)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// envJSON reads a value of the environment that holds a JSON object.
func envJSON(name string, fallback map[string]any) map[string]any {
	raw := env(name, "")
	if raw == "" {
		return fallback
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return fallback
	}
	return out
}
