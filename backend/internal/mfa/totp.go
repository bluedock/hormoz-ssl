// Package mfa implements time-based one-time passwords (RFC 6238) with a
// SHA-1 HMAC, which is what the common authenticator apps expect.
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Period is the time step in seconds.
const Period = 30

// Digits is the length of the generated code.
const Digits = 6

// Skew is the number of periods before and after the current one that are
// accepted, which tolerates a little clock drift.
const Skew = 1

// Secret is a base32 encoded TOTP secret.
type Secret string

// GenerateSecret returns a new 160-bit TOTP secret.
func GenerateSecret() (Secret, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	return Secret(enc.EncodeToString(buf)), nil
}

// Code returns the TOTP code for the given secret at the given time.
func Code(secret Secret, at time.Time) (string, error) {
	key, err := decode(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(at.Unix()) / Period
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	mod := value % 1000000
	return fmt.Sprintf("%0*d", Digits, mod), nil
}

// Verify checks a code against the secret, accepting the neighbouring time
// steps. It returns nil when the code is valid.
func Verify(secret Secret, code string, at time.Time) error {
	_, err := VerifyStep(secret, code, at)
	return err
}

// VerifyStep checks a code against the secret and returns the time step of
// the code. The step tells whether the code was already used, so a code
// cannot be replayed inside the window of the neighbouring steps.
func VerifyStep(secret Secret, code string, at time.Time) (int64, error) {
	code = strings.TrimSpace(code)
	if len(code) != Digits {
		return 0, fmt.Errorf("the code must have %d digits", Digits)
	}
	for delta := -Skew; delta <= Skew; delta++ {
		expected, err := Code(secret, at.Add(time.Duration(delta)*Period*time.Second))
		if err != nil {
			return 0, err
		}
		if hmac.Equal([]byte(expected), []byte(code)) {
			return (at.Unix() + int64(delta)*Period) / Period, nil
		}
	}
	return 0, fmt.Errorf("the code is not valid")
}

// ProvisioningURI builds the otpauth:// URI that the authenticator apps scan.
func ProvisioningURI(secret Secret, account, issuer string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", string(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(Period))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func decode(secret Secret) ([]byte, error) {
	s := strings.ToUpper(strings.TrimSpace(string(secret)))
	s = strings.TrimRight(s, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("malformed TOTP secret")
	}
	if len(key) < 16 {
		return nil, fmt.Errorf("the TOTP secret is too short")
	}
	return key, nil
}
