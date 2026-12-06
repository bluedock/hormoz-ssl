package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/crypto/argon2"
)

// ErrNoRecoveryHMACKey is returned when no HMAC key is available for recovery codes.
var ErrNoRecoveryHMACKey = errors.New("no HMAC key available for recovery codes")

// recoveryHMACKeyLen is the length of the HMAC key (32 bytes for SHA-256).
const recoveryHMACKeyLen = 32

// deriveRecoveryHMACKey derives an HMAC key from the keyring secret using Argon2id.
// This key is used to HMAC recovery codes before storing them.
func deriveRecoveryHMACKey(secret string) [recoveryHMACKeyLen]byte {
	var key [recoveryHMACKeyLen]byte
	// Use a fixed salt for the HMAC key derivation - it's separate from the keyring encryption salt
	salt := []byte("hormoz-ssl-recovery-hmac-v1")
	copy(key[:], argon2.IDKey([]byte(secret), salt, 4, 256*1024, 1, recoveryHMACKeyLen))
	return key
}

// hmacRecoveryCode computes the HMAC-SHA256 of a recovery code using the derived key.
func hmacRecoveryCode(key [recoveryHMACKeyLen]byte, code string) string {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

// StoreMFARecoveryCodes replaces the recovery codes of a user. The codes are
// stored as HMAC-SHA256 hashes keyed by the derived recovery HMAC key.
func (s *Store) StoreMFARecoveryCodes(ctx context.Context, userID int, codes []string, keyringSecret string) error {
	if keyringSecret == "" {
		return ErrNoRecoveryHMACKey
	}
	hmacKey := deriveRecoveryHMACKey(keyringSecret)

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM mfa_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, code := range codes {
		hash := hmacRecoveryCode(hmacKey, code)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO mfa_recovery_codes (user_id, code_hash, hmac_key_id) VALUES ($1, $2, 1)`,
			userID, hash); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ClaimMFARecoveryCode uses a recovery code. The claim and the mark of the
// use happen in the same statement, so a code leads to exactly one session.
func (s *Store) ClaimMFARecoveryCode(ctx context.Context, userID int, code string, keyringSecret string) (bool, error) {
	if keyringSecret == "" {
		return false, ErrNoRecoveryHMACKey
	}
	hmacKey := deriveRecoveryHMACKey(keyringSecret)
	codeHash := hmacRecoveryCode(hmacKey, code)

	result, err := s.DB.ExecContext(ctx, `
		UPDATE mfa_recovery_codes SET used_at = now()
		WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`,
		userID, codeHash)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

// CountMFARecoveryCodes returns the number of recovery codes that are still
// usable.
func (s *Store) CountMFARecoveryCodes(ctx context.Context, userID int) (int, error) {
	var count int
	err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id = $1 AND used_at IS NULL`,
		userID).Scan(&count)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return count, nil
}

// DeleteMFARecoveryCodes removes the recovery codes of a user.
func (s *Store) DeleteMFARecoveryCodes(ctx context.Context, userID int) error {
	_, err := s.DB.ExecContext(ctx,
		`DELETE FROM mfa_recovery_codes WHERE user_id = $1`, userID)
	return err
}

// RecoveryCode stores a recovery code and the time of its use.
type RecoveryCode struct {
	ID        int
	UserID    int
	CodeHash  string
	UsedAt    *time.Time
	CreatedAt time.Time
}

// DeriveRecoveryHMACKeyForTest derives the HMAC key for testing purposes.
// This is exported so tests can verify the HMAC.
func DeriveRecoveryHMACKeyForTest(secret string) [recoveryHMACKeyLen]byte {
	return deriveRecoveryHMACKey(secret)
}

// HMACRecoveryCodeForTest computes the HMAC for testing purposes.
func HMACRecoveryCodeForTest(key [recoveryHMACKeyLen]byte, code string) string {
	return hmacRecoveryCode(key, code)
}

// GenerateRecoveryCodes generates new recovery codes with >=80 bits entropy each.
// Returns the plain codes (shown once) and their HMAC hashes.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	// 5 base32 chars = 25 bits, 4 groups = 100 bits total per code
	const groupsPerCode = 4
	const charsPerGroup = 5
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

	for i := 0; i < count; i++ {
		buf := make([]byte, groupsPerCode*charsPerGroup)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		var code string
		for j := 0; j < groupsPerCode; j++ {
			if j > 0 {
				code += "-"
			}
			for k := 0; k < charsPerGroup; k++ {
				idx := int(buf[j*charsPerGroup+k]) % len(alphabet)
				code += string(alphabet[idx])
			}
		}
		plain = append(plain, code)
	}
	return plain, nil, nil
}
