package store

import (
	"database/sql"
	"encoding/json"
	"time"
)

// User is an API consumer.
type User struct {
	ID           int        `json:"id"`
	Username     string     `json:"username"`
	Email        string     `json:"email"`
	RoleID       int        `json:"role_id"`
	Role         string     `json:"role"`
	Status       string     `json:"status"`
	MFAEnabled   bool       `json:"mfa_enabled"`
	FailedLogins int        `json:"failed_logins"`
	LockedUntil  *time.Time `json:"locked_until,omitempty"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// Domain is a managed DNS name.
type Domain struct {
	ID               int        `json:"id"`
	Name             string     `json:"name"`
	Status           string     `json:"status"`
	Verification     string     `json:"verification"`
	VerifiedAt       *time.Time `json:"verified_at,omitempty"`
	DNSProvider      string     `json:"dns_provider,omitempty"`
	AutoRenew        bool       `json:"auto_renew"`
	RenewBeforeDays  int        `json:"renew_before_days"`
	Notes            string     `json:"notes"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	CertificateCount int        `json:"certificate_count"`

	// dnsProviderNull is the NULL-safe scan target for dns_provider.
	dnsProviderNull sql.NullString
}

// ACMEAccount is a registered ACME account.
type ACMEAccount struct {
	ID         int        `json:"id"`
	Email      string     `json:"email"`
	AccountURL string     `json:"account_url"`
	CAID       string     `json:"ca_id"`
	Status     string     `json:"status"`
	OwnerID    *int       `json:"owner_id,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// Certificate is an issued leaf certificate.
type Certificate struct {
	ID                  int        `json:"id"`
	SerialNumber        string     `json:"serial_number"`
	SerialHex           string     `json:"serial_hex"`
	CommonName          string     `json:"common_name"`
	SANs                []string   `json:"sans"`
	CertificatePEM      string     `json:"certificate_pem,omitempty"`
	// SignedPEM is the certificate that the platform signed again with the
	// online Intermediate CA. It is the one that is served. The original
	// keeps its own place, because the CA only accepts that one for a
	// revocation.
	SignedPEM           string     `json:"-"`
	ChainPEM            string     `json:"chain_pem,omitempty"`
	Issuer              string     `json:"issuer"`
	Subject             string     `json:"subject"`
	NotBefore           time.Time  `json:"not_before"`
	NotAfter            time.Time  `json:"not_after"`
	KeyAlgorithm        string     `json:"key_algorithm"`
	SignatureAlgorithm  string     `json:"signature_algorithm"`
	FingerprintSHA256   string     `json:"fingerprint_sha256"`
	Source              string     `json:"source"`
	Status              string     `json:"status"`
	DomainID            *int       `json:"domain_id,omitempty"`
	ACMEAccountID       *int       `json:"acme_account_id,omitempty"`
	ACMEOrderID         *int       `json:"acme_order_id,omitempty"`
	AutoRenew           bool       `json:"auto_renew"`
	RenewalDeadline     *time.Time `json:"renewal_deadline,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	RevocationReason    string     `json:"revocation_reason,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
	ExpiresInDays       int        `json:"expires_in_days"`
}

// Revocation records a certificate revocation.
type Revocation struct {
	ID            int       `json:"id"`
	CertificateID int       `json:"certificate_id"`
	SerialNumber  string    `json:"serial_number"`
	Reason        int       `json:"reason"`
	ReasonText    string    `json:"reason_text"`
	RevokedAt     time.Time `json:"revoked_at"`
	RevokedBy     *int      `json:"revoked_by,omitempty"`
	Source        string    `json:"source"`
}

// AuditEvent is an immutable audit record.
type AuditEvent struct {
	ID          int64          `json:"id"`
	ActorID     *int           `json:"actor_id,omitempty"`
	ActorLabel  string         `json:"actor_label"`
	Action      string         `json:"action"`
	Resource    string         `json:"resource"`
	ResourceID  string         `json:"resource_id"`
	Status      string         `json:"status"`
	IPAddress   string         `json:"ip_address"`
	UserAgent   string         `json:"user_agent"`
	Details     map[string]any `json:"details"`
	CreatedAt   time.Time      `json:"created_at"`
}

// SystemSetting is a key/value configuration entry.
type SystemSetting struct {
	Key       string          `json:"key"`
	Value     json.RawMessage `json:"value"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// Stats aggregates dashboard counters.
type Stats struct {
	TotalCertificates   int `json:"total_certificates"`
	ActiveCertificates  int `json:"active_certificates"`
	ExpiringSoon        int `json:"expiring_soon"`
	ExpiredCertificates int `json:"expired_certificates"`
	RevokedCertificates int `json:"revoked_certificates"`
	TotalDomains        int `json:"total_domains"`
	ActiveDomains       int `json:"active_domains"`
	ACMEAccounts        int `json:"acme_accounts"`
	Users               int `json:"users"`
	Revocations30d      int `json:"revocations_30d"`
}
