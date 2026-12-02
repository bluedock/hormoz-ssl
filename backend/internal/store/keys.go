package store

import (
	"context"
	"database/sql"
	"time"
)

// IssuedKey is the encrypted private key of an issued certificate. It is used
// only for renewal and for revocation with the certificate key (RFC 8555
// section 7.6). The plaintext key never leaves the API process and is never
// returned by any endpoint.
type IssuedKey struct {
	ID            int
	CertificateID int
	Algorithm     string
	EncryptedKey  []byte
	Nonce         []byte
	CreatedAt     time.Time
}

// SaveIssuedKey stores the encrypted private key of a certificate.
func (s *Store) SaveIssuedKey(ctx context.Context, certificateID int, algorithm string, encrypted, nonce []byte) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO issued_keys (certificate_id, algorithm, encrypted_key, nonce)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (certificate_id) DO UPDATE SET
			algorithm = EXCLUDED.algorithm,
			encrypted_key = EXCLUDED.encrypted_key,
			nonce = EXCLUDED.nonce`,
		certificateID, algorithm, encrypted, nonce)
	return err
}

// GetIssuedKey returns the encrypted private key of a certificate.
func (s *Store) GetIssuedKey(ctx context.Context, certificateID int) (*IssuedKey, error) {
	var k IssuedKey
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, certificate_id, algorithm, encrypted_key, nonce, created_at
		FROM issued_keys WHERE certificate_id = $1`, certificateID).
		Scan(&k.ID, &k.CertificateID, &k.Algorithm, &k.EncryptedKey, &k.Nonce, &k.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// DeleteIssuedKey removes the stored key of a certificate.
func (s *Store) DeleteIssuedKey(ctx context.Context, certificateID int) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM issued_keys WHERE certificate_id = $1`, certificateID)
	return err
}
