package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// SetPendingTOTP stores a TOTP secret that has not been confirmed yet.
// It must not change mfa_enabled: starting an enrolment may never turn off
// an already-enabled second factor.
func (s *Store) SetPendingTOTP(ctx context.Context, userID int, sealed string) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE users SET pending_totp_secret = $1, updated_at = now() WHERE id = $2`,
		sealed, userID)
	return err
}

// GetPendingTOTP returns the unconfirmed TOTP secret.
func (s *Store) GetPendingTOTP(ctx context.Context, userID int) (string, error) {
	var sealed sql.NullString
	err := s.DB.QueryRowContext(ctx,
		`SELECT pending_totp_secret FROM users WHERE id = $1`, userID).Scan(&sealed)
	if err == sql.ErrNoRows {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return sealed.String, nil
}

// GetTOTP returns the confirmed TOTP secret of a user.
func (s *Store) GetTOTP(ctx context.Context, userID int) (string, error) {
	var sealed sql.NullString
	err := s.DB.QueryRowContext(ctx,
		`SELECT totp_secret FROM users WHERE id = $1 AND mfa_enabled = true`, userID).Scan(&sealed)
	if err == sql.ErrNoRows {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return sealed.String, nil
}

// EnableTOTP confirms the enrolment and turns the second factor on.
func (s *Store) EnableTOTP(ctx context.Context, userID int, sealed string) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE users SET totp_secret = $1, pending_totp_secret = NULL, mfa_enabled = true, updated_at = now() WHERE id = $2`,
		sealed, userID)
	return err
}

// DisableTOTP turns the second factor off and removes the secret.
func (s *Store) DisableTOTP(ctx context.Context, userID int) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE users SET totp_secret = NULL, pending_totp_secret = NULL, mfa_enabled = false, updated_at = now() WHERE id = $1`,
		userID)
	return err
}

// RevokedSerial is a revoked certificate for the CRL.
type RevokedSerial struct {
	SerialNumber string
	RevokedAt    time.Time
	Reason       int
}

// ListRevokedSerials returns every revoked certificate.
func (s *Store) ListRevokedSerials(ctx context.Context) ([]RevokedSerial, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT serial_number, revoked_at, reason FROM revocations ORDER BY revoked_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RevokedSerial{}
	for rows.Next() {
		var r RevokedSerial
		var at sql.NullTime
		if err := rows.Scan(&r.SerialNumber, &at, &r.Reason); err != nil {
			return nil, err
		}
		if at.Valid {
			r.RevokedAt = at.Time
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetCertificateBySerial loads a certificate by its hexadecimal serial.
func (s *Store) GetCertificateBySerial(ctx context.Context, serial string) (*Certificate, error) {
	var c Certificate
	var sansRaw []byte
	// The serial arrives in different widths: the database holds it without
	// the leading zero, while a client may send the full width. Both forms
	// have to find the same certificate.
	trimmed := strings.TrimLeft(strings.ToLower(strings.TrimPrefix(serial, "0x")), "0")
	if trimmed == "" {
		trimmed = "0"
	}
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, serial_number, serial_hex, common_name, CAST(sans AS TEXT), issuer, subject,
		       not_before, not_after, key_algorithm, signature_algorithm, fingerprint_sha256,
		       source, domain_id, acme_account_id, status, auto_renew, renewal_deadline,
		       revoked_at, created_at, updated_at
		FROM certificates
		WHERE LOWER(serial_hex) = $1 OR LOWER(serial_number) = $1
		   OR LOWER(LTRIM(serial_hex, '0')) = $2
		   OR LOWER(LTRIM(serial_number, '0')) = $2
		LIMIT 1`, strings.ToLower(strings.TrimPrefix(serial, "0x")), trimmed).
		Scan(&c.ID, &c.SerialNumber, &c.SerialHex, &c.CommonName, &sansRaw, &c.Issuer, &c.Subject,
			&c.NotBefore, &c.NotAfter, &c.KeyAlgorithm, &c.SignatureAlgorithm, &c.FingerprintSHA256,
			&c.Source, &c.DomainID, &c.ACMEAccountID, &c.Status, &c.AutoRenew, &c.RenewalDeadline,
			&c.RevokedAt, &c.CreatedAt, &c.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(sansRaw, &c.SANs)

	// The revocation reason lives in the revocations table.
	var reason sql.NullString
	if err := s.DB.QueryRowContext(ctx,
		`SELECT reason_text FROM revocations WHERE certificate_id = $1 ORDER BY revoked_at DESC LIMIT 1`,
		c.ID).Scan(&reason); err == nil {
		c.RevocationReason = reason.String
	}
	return &c, nil
}

// MarkExpiredCertificates moves the certificates whose validity has ended
// from active to expired.
//
// Without this the database keeps the status of a certificate that is no
// longer usable, which makes the inventory wrong and hides the fact that a
// renewal did not happen.
//
// The certificates that are inside the renewal window but have not expired
// yet are left alone, because the renewal engine still handles them.
func (s *Store) MarkExpiredCertificates(ctx context.Context) (int64, error) {
	result, err := s.DB.ExecContext(ctx, `
		UPDATE certificates
		SET status = 'expired', updated_at = now()
		WHERE status = 'active' AND not_after <= now()`)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
