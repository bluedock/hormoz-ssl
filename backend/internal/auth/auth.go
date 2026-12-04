package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 4
	argonMemory  = 256 * 1024
	argonThreads = 1
	argonKeyLen  = 32
)

// argonParamsFromEnv returns the Argon2id parameters, honoring environment
// overrides when set. Used by password hashing and key derivation.
func argonParamsFromEnv() (time uint32, memory uint32, threads uint8, keyLen uint32) {
	time = argonTime
	memory = argonMemory
	threads = argonThreads
	keyLen = argonKeyLen
	// Invalid environment overrides must not silently weaken the hashing
	// parameters. Each value is validated against a safe range; out-of-range
	// values fall back to the secure defaults.
	if v := os.Getenv("HORMOZ_ARGON2_TIME"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil && n >= 3 && n <= 100 {
			time = uint32(n)
		}
	}
	if v := os.Getenv("HORMOZ_ARGON2_MEMORY"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil && n >= 64 && n <= 1024*1024 {
			memory = uint32(n * 1024) // MB to KB
		}
	}
	if v := os.Getenv("HORMOZ_ARGON2_THREADS"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 8); err == nil && n >= 1 && n <= 255 {
			threads = uint8(n)
		}
	}
	if v := os.Getenv("HORMOZ_ARGON2_KEYLEN"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil && n >= 16 && n <= 128 {
			keyLen = uint32(n)
		}
	}
	return
}

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrAccountLocked      = errors.New("account temporarily locked")
	ErrWeakPassword       = errors.New("password does not meet policy requirements")
)

// PasswordPolicy defines the password requirements.
type PasswordPolicy struct {
	MinLength     int
	RequireUpper  bool
	RequireLower  bool
	RequireNumber bool
	RequireSymbol bool
}

// DefaultPasswordPolicy returns a secure default policy.
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLength:     14,
		RequireUpper:  true,
		RequireLower:  true,
		RequireNumber: true,
		RequireSymbol: true,
	}
}

// ValidatePassword checks a password against the policy.
func (p PasswordPolicy) ValidatePassword(password string) error {
	if len(password) < p.MinLength {
		return fmt.Errorf("password must be at least %d characters", p.MinLength)
	}
	if len(password) > 128 {
		return fmt.Errorf("password must not exceed 128 characters")
	}
	var hasUpper, hasLower, hasNumber, hasSymbol bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsNumber(r):
			hasNumber = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSymbol = true
		}
	}
	if p.RequireUpper && !hasUpper {
		return errors.New("password must contain at least one uppercase letter")
	}
	if p.RequireLower && !hasLower {
		return errors.New("password must contain at least one lowercase letter")
	}
	if p.RequireNumber && !hasNumber {
		return errors.New("password must contain at least one number")
	}
	if p.RequireSymbol && !hasSymbol {
		return errors.New("password must contain at least one symbol")
	}
	// Check for common patterns
	if hasCommonPattern(password) {
		return errors.New("password contains common patterns, choose a more unique password")
	}
	return nil
}

// hasCommonPattern checks for common weak password patterns.
func hasCommonPattern(password string) bool {
	lower := strings.ToLower(password)
	patterns := []string{
		"123456", "password", "admin", "qwerty", "abc123",
		"letmein", "welcome", "monkey", "dragon", "master",
		"hormoz", "ssl", "cert", "ca", "root",
	}
	for _, p := range patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	// Check for repeated characters (aaa, 111, etc.)
	for i := 2; i < len(password); i++ {
		if password[i] == password[i-1] && password[i] == password[i-2] {
			return true
		}
	}
	// Check for sequential characters (abc, 123, etc.)
	sequential := regexp.MustCompile(`(?:abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz|012|123|234|345|456|567|678|789)`)
	if sequential.MatchString(lower) {
		return true
	}
	return false
}

// HashPassword produces an Argon2id PHC string.
// HashPassword produces an Argon2id PHC string after validating against policy.
func HashPassword(password string, policy PasswordPolicy) (string, error) {
	if err := policy.ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	time, memory, threads, keyLen := argonParamsFromEnv()
	key := argon2.IDKey([]byte(password), salt, time, memory, threads, keyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		memory, time, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// HashPasswordDefault uses the default policy for backward compatibility.
func HashPasswordDefault(password string) (string, error) {
	return HashPassword(password, DefaultPasswordPolicy())
}

// VerifyPassword checks a password against a PHC hash in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, fmt.Errorf("malformed password hash")
	}
	var mem, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false, fmt.Errorf("malformed password parameters")
	}
	if mem == 0 || t == 0 || p == 0 || mem > 1024*1024 || t > 100 || p > 255 {
		return false, fmt.Errorf("invalid password parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("malformed salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("malformed hash")
	}
	got := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// GenerateAPIKey returns (plaintext, phcString, prefix). Only the phcString is stored.
// The plaintext is shown to the user exactly once.
func GenerateAPIKey() (plain, phcString, prefix string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	plain = "hsk_" + base64.RawURLEncoding.EncodeToString(buf)
	salt := make([]byte, 16)
	if _, err = rand.Read(salt); err != nil {
		return "", "", "", err
	}
	key := argon2.IDKey([]byte(plain), salt, 3, 64*1024, 1, 32)
	phcString = fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
	return plain, phcString, plain[:12], nil
}

// HashAPIKey returns the SHA-256 hash of a presented key.
// Deprecated: use VerifyAPIKey with Argon2id PHC strings instead.
// Kept for backward compatibility during migration.
func HashAPIKey(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// VerifyAPIKey checks a presented API key against an Argon2id PHC string
// stored in the database. Uses constant-time comparison.
func VerifyAPIKey(plain, phcString string) (bool, error) {
	parts := strings.Split(phcString, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, fmt.Errorf("malformed API key hash")
	}
	var mem, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false, fmt.Errorf("malformed API key hash parameters")
	}
	if mem == 0 || t == 0 || p == 0 || mem > 1024*1024 || t > 100 || p > 255 {
		return false, fmt.Errorf("invalid API key hash parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("malformed API key hash salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("malformed API key hash")
	}
	got := argon2.IDKey([]byte(plain), salt, t, mem, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// TokenIssuer mints and validates session JWTs.
type TokenIssuer struct {
	secret   []byte
	previous []byte
	ttl      time.Duration
}

func NewTokenIssuer(secret string, ttl time.Duration) *TokenIssuer {
	return NewTokenIssuerWithPrevious(secret, "", ttl)
}

// NewTokenIssuerWithPrevious accepts tokens signed with the retired secret
// during a rotation window. New tokens are always signed with the current
// secret; callers drop the previous secret once the window has passed.
func NewTokenIssuerWithPrevious(secret, previous string, ttl time.Duration) *TokenIssuer {
	t := &TokenIssuer{secret: []byte(secret), ttl: ttl}
	if previous != "" && previous != secret {
		t.previous = []byte(previous)
	}
	return t
}

func (t *TokenIssuer) Issue(userID int, username, role string) (string, string, time.Time, error) {
	sessionID, _ := RandomToken(16)
	exp := time.Now().Add(t.ttl)
	claims := jwt.MapClaims{
		"sub":  fmt.Sprintf("%d", userID),
		"uid":  userID,
		"usr":  username,
		"role": role,
		"sid":  sessionID,
		"iat":  time.Now().Unix(),
		"exp":  exp.Unix(),
		"iss":  "hormoz-ssl",
		"aud":  "hormoz-ssl-api",
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, err := tok.SignedString(t.secret)
	return s, sessionID, exp, err
}

func (t *TokenIssuer) Parse(tokenStr string) (*Claims, error) {
	claims, err := parseToken(tokenStr, t.secret)
	if err == nil || len(t.previous) == 0 {
		return claims, err
	}
	// A token from before the rotation is still valid until it expires.
	// It is never re-signed, so it dies naturally at the end of the window.
	oldClaims, oldErr := parseToken(tokenStr, t.previous)
	if oldErr != nil {
		return nil, err
	}
	return oldClaims, nil
}

func parseToken(tokenStr string, secret []byte) (*Claims, error) {
	claims := &Claims{}
	tok, err := jwt.ParseWithClaims(tokenStr, claims, func(tok *jwt.Token) (any, error) {
		if _, ok := tok.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %v", tok.Header["alg"])
		}
		return secret, nil
	}, jwt.WithAudience("hormoz-ssl-api"), jwt.WithIssuer("hormoz-ssl"), jwt.WithValidMethods([]string{"HS256"}))
	if err != nil {
		return nil, err
	}
	if !tok.Valid {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}

// Claims is the JWT payload used by the API.
type Claims struct {
	UserID    int    `json:"uid"`
	Username  string `json:"usr"`
	Role      string `json:"role"`
	SessionID string `json:"sid,omitempty"`
	jwt.RegisteredClaims
}

// RandomToken returns a URL-safe random string (used for session ids and ACME nonces).
func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
