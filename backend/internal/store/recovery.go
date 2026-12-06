package store

import (
	"context"
	"database/sql"
	"time"
)

// StoreMFARecoveryCodes replaces the recovery codes of a user. The codes are
// stored as a hash, so a copy of the database does not give the codes away.
func (s *Store) StoreMFARecoveryCodes(ctx context.Context, userID int, hashes []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM mfa_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, hash := range hashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1, $2)`,
			userID, hash); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ClaimMFARecoveryCode uses a recovery code. The claim and the mark of the
// use happen in the same statement, so a code leads to exactly one session.
func (s *Store) ClaimMFARecoveryCode(ctx context.Context, userID int, codeHash string) (bool, error) {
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
