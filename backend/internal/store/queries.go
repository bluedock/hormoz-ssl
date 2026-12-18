package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ---- users / roles ----

// RolePermissions returns the permission list for a role.
func (s *Store) RolePermissions(ctx context.Context, roleName string) ([]string, error) {
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `SELECT CAST(permissions AS TEXT) FROM roles WHERE name = $1`, roleName).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var perms []string
	if err := json.Unmarshal(raw, &perms); err != nil {
		return nil, err
	}
	return perms, nil
}

// GetUserByUsername loads a user plus role name.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, string, error) {
	var u User
	var role string
	var hash string
	err := s.DB.QueryRowContext(ctx, `
		SELECT u.id, u.username, COALESCE(u.email,''), u.role_id, u.status, u.mfa_enabled,
		       u.failed_logins, u.locked_until, u.last_login_at, u.created_at, r.name, u.password_hash
		FROM users u JOIN roles r ON r.id = u.role_id
		WHERE u.username = $1`, username).
		Scan(&u.ID, &u.Username, &u.Email, &u.RoleID, &u.Status, &u.MFAEnabled,
			&u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &role, &hash)
	if err == sql.ErrNoRows {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	u.Role = role
	return &u, hash, nil
}

// GetUserByID loads a user.
func (s *Store) GetUserByID(ctx context.Context, id int) (*User, error) {
	var u User
	err := s.DB.QueryRowContext(ctx, `
		SELECT u.id, u.username, COALESCE(u.email,''), u.role_id, u.status, u.mfa_enabled,
		       u.failed_logins, u.locked_until, u.last_login_at, u.created_at, r.name
		FROM users u JOIN roles r ON r.id = u.role_id
		WHERE u.id = $1`, id).
		Scan(&u.ID, &u.Username, &u.Email, &u.RoleID, &u.Status, &u.MFAEnabled,
			&u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &u.Role)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return &u, err
}

// GetUserByIDWithHash loads a user by ID together with the password hash.
// Used by self-service endpoints that re-authenticate the caller.
func (s *Store) GetUserByIDWithHash(ctx context.Context, id int) (*User, string, error) {
	var u User
	var role, hash string
	err := s.DB.QueryRowContext(ctx, `
		SELECT u.id, u.username, COALESCE(u.email,''), u.role_id, u.status, u.mfa_enabled,
		       u.failed_logins, u.locked_until, u.last_login_at, u.created_at, r.name, u.password_hash
		FROM users u JOIN roles r ON r.id = u.role_id
		WHERE u.id = $1`, id).
		Scan(&u.ID, &u.Username, &u.Email, &u.RoleID, &u.Status, &u.MFAEnabled,
			&u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &role, &hash)
	if err == sql.ErrNoRows {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	u.Role = role
	return &u, hash, nil
}

// ListUsers returns all users ordered by id.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT u.id, u.username, COALESCE(u.email,''), u.role_id, u.status, u.mfa_enabled,
		       u.failed_logins, u.locked_until, u.last_login_at, u.created_at, r.name
		FROM users u JOIN roles r ON r.id = u.role_id ORDER BY u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.RoleID, &u.Status, &u.MFAEnabled,
			&u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &u.Role); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateUser inserts a user.
func (s *Store) CreateUser(ctx context.Context, username, email, hash string, roleName string) (*User, error) {
	var u User
	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO users (username, email, password_hash, role_id)
		SELECT $1, $2, $3, r.id FROM roles r WHERE r.name = $4
		RETURNING id, username, COALESCE(email,''), role_id, status, created_at`,
		username, NullString(email), hash, roleName).
		Scan(&u.ID, &u.Username, &u.Email, &u.RoleID, &u.Status, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	u.Role = roleName
	return &u, nil
}

// UpdateUser applies the mutable user fields.
func (s *Store) UpdateUser(ctx context.Context, id int, email, status, roleName string, passwordHash string) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE users SET
			email = COALESCE(NULLIF($1,''), email),
			status = COALESCE(NULLIF($2,''), status),
			role_id = COALESCE((SELECT id FROM roles WHERE name = $3), role_id),
			password_hash = COALESCE(NULLIF($4,''), password_hash),
			updated_at = now()
		WHERE id = $5`, email, status, roleName, passwordHash, id)
	return err
}

// DeleteUser removes a user.
func (s *Store) DeleteUser(ctx context.Context, id int) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id)
	return err
}

// RecordLoginFailure increments the failure counter and locks the account when needed.
func (s *Store) RecordLoginFailure(ctx context.Context, id int, maxTries int, window time.Duration) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE users SET failed_logins = failed_logins + 1,
			locked_until = CASE WHEN failed_logins + 1 >= $1 THEN $2 ELSE locked_until END,
			updated_at = now()
		WHERE id = $3`, maxTries, time.Now().UTC().Add(window), id)
	return err
}

// RecordLoginSuccess resets the counters.
func (s *Store) RecordLoginSuccess(ctx context.Context, id int) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = now(), updated_at = now()
		WHERE id = $1`, id)
	return err
}

// RevokeAllUserSessions revokes all active sessions for a user.
func (s *Store) RevokeAllUserSessions(ctx context.Context, userID int) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}

// RevokeSession revokes a single session by its ID.
func (s *Store) RevokeSession(ctx context.Context, sessionID string) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, sessionID)
	return err
}

// IsSessionValid checks if a session ID is valid and not revoked.
func (s *Store) IsSessionValid(ctx context.Context, sessionID string) (bool, error) {
	var exists bool
	err := s.DB.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM sessions 
			WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()
		)`, sessionID).Scan(&exists)
	return exists, err
}

// CountActiveSessions returns the number of active sessions for a user.
func (s *Store) CountActiveSessions(ctx context.Context, userID int) (int, error) {
	var count int
	err := s.DB.QueryRowContext(ctx, `
		SELECT count(*) FROM sessions 
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()`, userID).Scan(&count)
	return count, err
}

// RevokeOldestSession revokes the oldest active session for a user.
func (s *Store) RevokeOldestSession(ctx context.Context, userID int) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE id = (
			SELECT id FROM sessions
			WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
			ORDER BY created_at ASC LIMIT 1
		)`, userID)
	return err
}

// CreateSession creates a new session record.
func (s *Store) CreateSession(ctx context.Context, sessionID string, userID int, ip, ua string, expiresAt time.Time) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, ip_address, user_agent, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, sessionID, userID, ip, ua, expiresAt)
	return err
}

// ---- api keys ----

// APIKeyCandidate is a candidate API key match returned by prefix lookup.
// The caller must verify the presented key against PHCString using
// auth.VerifyAPIKey before accepting it.
type APIKeyCandidate struct {
	ID        int
	UserID    int
	Role      string
	Scopes    []string
	PHCString string
}

// StoreAPIKey persists an API key's Argon2id PHC string.
func (s *Store) StoreAPIKey(ctx context.Context, userID int, name, phcString, prefix string, scopes []string, expires *time.Time) error {
	sc, _ := json.Marshal(scopes)
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO api_keys (user_id, name, key_hash, prefix, scopes, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, userID, name, phcString, prefix, sc, expires)
	return err
}

// LookupAPIKeyByPrefix returns all non-revoked, non-expired API keys
// with the given prefix. The caller verifies each candidate's PHCString
// against the presented key using auth.VerifyAPIKey.
func (s *Store) LookupAPIKeyByPrefix(ctx context.Context, prefix string) ([]APIKeyCandidate, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT k.id, k.user_id, r.name, CAST(k.scopes AS TEXT), k.key_hash
		FROM api_keys k JOIN users u ON u.id = k.user_id JOIN roles r ON r.id = u.role_id
		WHERE k.prefix = $1 AND k.revoked_at IS NULL
		  AND (k.expires_at IS NULL OR k.expires_at > now())
		  AND u.status = 'active'
		  AND (u.locked_until IS NULL OR u.locked_until <= now())`, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIKeyCandidate{}
	for rows.Next() {
		var c APIKeyCandidate
		var scopesRaw []byte
		if err := rows.Scan(&c.ID, &c.UserID, &c.Role, &scopesRaw, &c.PHCString); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(scopesRaw, &c.Scopes); err != nil {
			c.Scopes = nil
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListAPIKeys returns the keys of a user (never the secret).
func (s *Store) ListAPIKeys(ctx context.Context, userID int) ([]map[string]any, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, name, prefix, CAST(scopes AS TEXT), last_used_at, expires_at, revoked_at, created_at
		FROM api_keys WHERE user_id = $1 ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int
		var name, prefix, scopesRaw string
		var lastUsed, expires, revoked, created sql.NullTime
		if err := rows.Scan(&id, &name, &prefix, &scopesRaw, &lastUsed, &expires, &revoked, &created); err != nil {
			return nil, err
		}
		var scopes []string
		_ = json.Unmarshal([]byte(scopesRaw), &scopes)
		out = append(out, map[string]any{
			"id": id, "name": name, "prefix": prefix, "scopes": scopes,
			"last_used_at": lastUsed, "expires_at": expires, "revoked_at": revoked, "created_at": created,
		})
	}
	return out, rows.Err()
}

// RevokeAPIKey marks a key as revoked.
func (s *Store) RevokeAPIKey(ctx context.Context, id, userID int) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND user_id = $2`, id, userID)
	return err
}

// TouchAPIKey records usage.
func (s *Store) TouchAPIKey(ctx context.Context, id int) {
	_, _ = s.DB.ExecContext(ctx, `UPDATE api_keys SET last_used_at = now() WHERE id = $1`, id)
}

// ---- password reset tokens ----

// PasswordResetToken represents a stored password reset token.
type PasswordResetToken struct {
	UserID    int
	ExpiresAt time.Time
	UsedAt    *time.Time
}

// StorePasswordResetToken stores a hashed password reset token for a user.
func (s *Store) StorePasswordResetToken(ctx context.Context, userID int, tokenHash string, expiresAt time.Time) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
		VALUES ($1, $2, $3)`, userID, tokenHash, expiresAt)
	return err
}

// GetPasswordResetToken retrieves a password reset token by its hash.
func (s *Store) GetPasswordResetToken(ctx context.Context, tokenHash string) (*PasswordResetToken, error) {
	var t PasswordResetToken
	var usedAt *time.Time
	err := s.DB.QueryRowContext(ctx, `
		SELECT user_id, expires_at, used_at
		FROM password_reset_tokens
		WHERE token_hash = $1`, tokenHash).
		Scan(&t.UserID, &t.ExpiresAt, &usedAt)
	if err != nil {
		return nil, err
	}
	t.UsedAt = usedAt
	return &t, nil
}

// ClaimPasswordResetToken atomically marks an unused, unexpired token as
// used and returns its user ID. Only one caller can win the claim.
func (s *Store) ClaimPasswordResetToken(ctx context.Context, tokenHash string) (int, error) {
	var userID int
	err := s.DB.QueryRowContext(ctx, `
		UPDATE password_reset_tokens SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		RETURNING user_id`, tokenHash).Scan(&userID)
	return userID, err
}

// ConsumePasswordResetToken marks a token as used.
func (s *Store) ConsumePasswordResetToken(ctx context.Context, tokenHash string) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE password_reset_tokens SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL`, tokenHash)
	return err
}

// ResetUserPassword updates a user's password hash and revokes all sessions
// within a single transaction to ensure atomicity.
func (s *Store) ResetUserPassword(ctx context.Context, userID int, newHash string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	_, err = tx.ExecContext(ctx, `
		UPDATE users SET password_hash = $1, updated_at = now()
		WHERE id = $2`, newHash, userID)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	if err != nil {
		return err
	}

	return tx.Commit()
}

// CleanupExpiredPasswordResetTokens deletes expired and used tokens.
func (s *Store) CleanupExpiredPasswordResetTokens(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `
		DELETE FROM password_reset_tokens
		WHERE used_at IS NOT NULL OR expires_at < now()`)
	return err
}

// ---- MFA challenge tokens ----

// MFAChallenge represents a stored MFA challenge token.
type MFAChallenge struct {
	UserID            int
	ExpiresAt         time.Time
	UsedAt            *time.Time
	FailedAttempts    int
	MaxFailedAttempts int
	LastFailedAt      *time.Time
	LastUsedStep      *int64
}

// StoreMFAChallenge stores a hashed MFA challenge token for a user.
func (s *Store) StoreMFAChallenge(ctx context.Context, userID int, tokenHash string, expiresAt time.Time) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO mfa_challenges (user_id, token_hash, expires_at, max_failed_attempts)
		VALUES ($1, $2, $3, 5)`, userID, tokenHash, expiresAt)
	return err
}

// GetMFAChallenge retrieves an MFA challenge token by its hash.
func (s *Store) GetMFAChallenge(ctx context.Context, tokenHash string) (*MFAChallenge, error) {
	var t MFAChallenge
	var usedAt, lastFailedAt *time.Time
	var lastUsedStep *int64
	err := s.DB.QueryRowContext(ctx, `
		SELECT user_id, expires_at, used_at, failed_attempts, max_failed_attempts, last_failed_at, last_used_step
		FROM mfa_challenges
		WHERE token_hash = $1`, tokenHash).
		Scan(&t.UserID, &t.ExpiresAt, &usedAt, &t.FailedAttempts, &t.MaxFailedAttempts, &lastFailedAt, &lastUsedStep)
	if err != nil {
		return nil, err
	}
	t.UsedAt = usedAt
	t.LastFailedAt = lastFailedAt
	t.LastUsedStep = lastUsedStep
	return &t, nil
}

// RecordMFAFailure increments the failure counter for a challenge.
// Returns the user ID, whether the challenge is now invalidated (max attempts reached),
// and an error. The challenge is NOT marked as used here; that happens after
// verification fails (see InvalidateMFAChallengeIfMaxed) or on success (ClaimMFAChallengeForSession).
// If the challenge is not found (already used, expired, or maxed out), returns (0, false, nil)
// instead of an error, since this is a valid state for the caller to handle.
func (s *Store) RecordMFAFailure(ctx context.Context, tokenHash string) (int, bool, error) {
	var userID int
	var failedAttempts, maxFailedAttempts int
	err := s.DB.QueryRowContext(ctx, `
		UPDATE mfa_challenges
		SET failed_attempts = failed_attempts + 1,
		    last_failed_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		  AND failed_attempts < max_failed_attempts
		RETURNING user_id, failed_attempts, max_failed_attempts`,
		tokenHash).Scan(&userID, &failedAttempts, &maxFailedAttempts)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Challenge not found (used, expired, or max attempts reached).
			// This is a valid state, not an error.
			return 0, false, nil
		}
		return 0, false, err
	}
	return userID, failedAttempts >= maxFailedAttempts, nil
}

// InvalidateMFAChallengeIfMaxed marks the challenge as used if max failed attempts reached.
// Called after a wrong code verification.
func (s *Store) InvalidateMFAChallengeIfMaxed(ctx context.Context, tokenHash string) (bool, error) {
	result, err := s.DB.ExecContext(ctx, `
		UPDATE mfa_challenges
		SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL
		  AND failed_attempts >= max_failed_attempts`, tokenHash)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

// ClaimTOTPStep stores the time step of the code that was used and refuses
// the call when the step is not newer than the last one. The check and the
// write happen in the same statement, so two requests that carry the same
// code cannot both pass.
func (s *Store) ClaimTOTPStep(ctx context.Context, userID int, step int64) (bool, error) {
	result, err := s.DB.ExecContext(ctx, `
		UPDATE users
		SET totp_last_step = $1, updated_at = now()
		WHERE id = $2 AND totp_last_step < $1`, step, userID)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

// GetTOTPLastStep returns the time step of the last code that was used.
func (s *Store) GetTOTPLastStep(ctx context.Context, userID int) (int64, error) {
	var step int64
	err := s.DB.QueryRowContext(ctx,
		`SELECT totp_last_step FROM users WHERE id = $1`, userID).Scan(&step)
	if err == sql.ErrNoRows {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return step, nil
}

// ClaimMFAChallengeForSession claims the challenge of the second factor and
// creates the session in the same transaction. Only one caller can win the
// claim, so a code leads to exactly one session.
// Re-checks lock status inside the transaction.
func (s *Store) ClaimMFAChallengeForSession(ctx context.Context, tokenHash, sessionID string, userID int, ip, ua string, expiresAt time.Time) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var claimed int
	err = tx.QueryRowContext(ctx, `
		UPDATE mfa_challenges SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		  AND failed_attempts < max_failed_attempts
		RETURNING user_id`, tokenHash).Scan(&claimed)
	if err != nil {
		return err
	}
	if claimed != userID {
		return ErrNotFound
	}
	// Re-check user status and lock inside the transaction
	var status string
	var lockedUntil *time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT status, locked_until FROM users WHERE id = $1`, userID).Scan(&status, &lockedUntil)
	if err != nil {
		return err
	}
	if status != "active" {
		return ErrNotFound
	}
	if lockedUntil != nil && lockedUntil.After(time.Now()) {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, ip_address, user_agent, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, sessionID, userID, ip, ua, expiresAt.UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

// CleanupExpiredMFAChallenges deletes expired and used tokens.
func (s *Store) CleanupExpiredMFAChallenges(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `
		DELETE FROM mfa_challenges
		WHERE used_at IS NOT NULL OR expires_at < now()`)
	return err
}

// ClaimMFAChallengeOnly atomically marks an unused, unexpired challenge as used
// and returns its user ID. Only one concurrent caller can win the claim.
// This is a simpler version without session creation, used for tests and enrollment flows.
func (s *Store) ClaimMFAChallengeOnly(ctx context.Context, tokenHash string) (int, error) {
	var userID int
	err := s.DB.QueryRowContext(ctx, `
		UPDATE mfa_challenges SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		  AND failed_attempts < max_failed_attempts
		RETURNING user_id`, tokenHash).Scan(&userID)
	return userID, err
}

// ---- MFA enrollment tokens ----

// MFAEnrollmentToken represents a stored MFA enrollment token.
type MFAEnrollmentToken struct {
	UserID            int
	ExpiresAt         time.Time
	UsedAt            *time.Time
	FailedAttempts    int
	MaxFailedAttempts int
	LastFailedAt      *time.Time
}

// StoreMFAEnrollmentToken stores a hashed MFA enrollment token for a user.
func (s *Store) StoreMFAEnrollmentToken(ctx context.Context, userID int, tokenHash string, expiresAt time.Time) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO mfa_enrollment_tokens (user_id, token_hash, expires_at, max_failed_attempts)
		VALUES ($1, $2, $3, 5)`, userID, tokenHash, expiresAt)
	return err
}

// ClaimMFAEnrollmentToken atomically claims an unused, unexpired enrollment token.
func (s *Store) ClaimMFAEnrollmentToken(ctx context.Context, tokenHash string) (int, error) {
	var userID int
	err := s.DB.QueryRowContext(ctx, `
		UPDATE mfa_enrollment_tokens SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		  AND failed_attempts < max_failed_attempts
		RETURNING user_id`, tokenHash).Scan(&userID)
	return userID, err
}

// ClaimMFAEnrollmentAndEnable atomically claims the enrollment token and enables MFA.
func (s *Store) ClaimMFAEnrollmentAndEnable(ctx context.Context, tokenHash, sealed string) (int, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var userID int
	err = tx.QueryRowContext(ctx, `
		UPDATE mfa_enrollment_tokens SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		  AND failed_attempts < max_failed_attempts
		RETURNING user_id`, tokenHash).Scan(&userID)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET totp_secret = $1, pending_totp_secret = NULL,
			mfa_enabled = true, updated_at = now() WHERE id = $2`, sealed, userID); err != nil {
		return 0, err
	}
	return userID, tx.Commit()
}

// ValidateMFAEnrollmentToken checks if an enrollment token is valid (unused and unexpired)
// without consuming it. Returns the user ID if valid.
func (s *Store) ValidateMFAEnrollmentToken(ctx context.Context, tokenHash string) (int, error) {
	var userID int
	err := s.DB.QueryRowContext(ctx, `
		SELECT user_id FROM mfa_enrollment_tokens
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		  AND failed_attempts < max_failed_attempts`, tokenHash).Scan(&userID)
	return userID, err
}

// RecordMFAEnrollmentFailure increments the failure counter for an enrollment token
// and invalidates it if max attempts exceeded. Returns the user ID and whether
// the token was invalidated.
func (s *Store) RecordMFAEnrollmentFailure(ctx context.Context, tokenHash string) (int, bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var userID int
	var failedAttempts, maxFailedAttempts int
	err = tx.QueryRowContext(ctx, `
		UPDATE mfa_enrollment_tokens
		SET failed_attempts = failed_attempts + 1,
		    last_failed_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		  AND failed_attempts < max_failed_attempts
		RETURNING user_id, failed_attempts, max_failed_attempts`,
		tokenHash).Scan(&userID, &failedAttempts, &maxFailedAttempts)
	if err != nil {
		return 0, false, err
	}
	invalidate := failedAttempts >= maxFailedAttempts
	if invalidate {
		if _, err := tx.ExecContext(ctx, `
			UPDATE mfa_enrollment_tokens SET used_at = now()
			WHERE token_hash = $1`, tokenHash); err != nil {
			return 0, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return userID, invalidate, nil
}

// CleanupExpiredMFAEnrollmentTokens deletes expired and used tokens.
func (s *Store) CleanupExpiredMFAEnrollmentTokens(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `
		DELETE FROM mfa_enrollment_tokens
		WHERE used_at IS NOT NULL OR expires_at < now()`)
	return err
}

// ---- domains ----

// CreateDomain inserts a domain.
func (s *Store) CreateDomain(ctx context.Context, name, verification, provider string, autoRenew bool, renewBefore int, notes string) (*Domain, error) {
	var d Domain
	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO domains (name, verification, dns_provider, auto_renew, renew_before_days, notes)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING id, name, status, verification, dns_provider, auto_renew, renew_before_days, notes, created_at, updated_at`,
		name, verification, NullString(provider), autoRenew, renewBefore, notes).
		Scan(&d.ID, &d.Name, &d.Status, &d.Verification, &d.dnsProviderNull, &d.AutoRenew,
			&d.RenewBeforeDays, &d.Notes, &d.CreatedAt, &d.UpdatedAt)
	d.DNSProvider = d.dnsProviderNull.String
	return &d, err
}

// GetDomain loads a domain by name.
func (s *Store) GetDomain(ctx context.Context, name string) (*Domain, error) {
	var d Domain
	err := s.DB.QueryRowContext(ctx, `
		SELECT d.id, d.name, d.status, d.verification, d.dns_provider, d.auto_renew,
		       d.renew_before_days, d.notes, d.created_at, d.updated_at,
		       (SELECT count(*) FROM certificates c WHERE c.domain_id = d.id)
		FROM domains d WHERE d.name = $1`, name).
		Scan(&d.ID, &d.Name, &d.Status, &d.Verification, &d.dnsProviderNull, &d.AutoRenew,
			&d.RenewBeforeDays, &d.Notes, &d.CreatedAt, &d.UpdatedAt, &d.CertificateCount)
	d.DNSProvider = d.dnsProviderNull.String
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return &d, err
}

// ListDomains returns all domains.
func (s *Store) ListDomains(ctx context.Context) ([]Domain, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT d.id, d.name, d.status, d.verification, d.dns_provider, d.auto_renew,
		       d.renew_before_days, d.notes, d.created_at, d.updated_at,
		       (SELECT count(*) FROM certificates c WHERE c.domain_id = d.id)
		FROM domains d ORDER BY d.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Domain{}
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.ID, &d.Name, &d.Status, &d.Verification, &d.dnsProviderNull, &d.AutoRenew,
			&d.RenewBeforeDays, &d.Notes, &d.CreatedAt, &d.UpdatedAt, &d.CertificateCount); err != nil {
			return nil, err
		}
		d.DNSProvider = d.dnsProviderNull.String
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateDomain changes the mutable domain fields.
func (s *Store) UpdateDomain(ctx context.Context, id int, status, verification, provider string, autoRenew *bool, renewBefore *int, notes string) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE domains SET
			status = COALESCE(NULLIF($1,''), status),
			verification = COALESCE(NULLIF($2,''), verification),
			dns_provider = COALESCE(NULLIF($3,''), dns_provider),
			auto_renew = COALESCE($4, auto_renew),
			renew_before_days = COALESCE($5, renew_before_days),
			notes = CASE WHEN $6 = '' THEN notes ELSE $6 END,
			verified_at = CASE WHEN $2 IN ('http01','dns01','tls-alpn01','manual') AND verified_at IS NULL THEN now() ELSE verified_at END,
			updated_at = now()
		WHERE id = $7`, status, verification, provider, autoRenew, renewBefore, notes, id)
	return err
}

// UpdateDomainNotes writes back notes whose credential has been sealed on
// read. No other domain field is touched.
func (s *Store) UpdateDomainNotes(ctx context.Context, id int, notes string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE domains SET notes=$1, updated_at=now() WHERE id=$2`, notes, id)
	return err
}

// DeleteDomain removes a domain.
func (s *Store) DeleteDomain(ctx context.Context, id int) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM domains WHERE id = $1`, id)
	return err
}

// ---- acme accounts ----

// CreateACMEAccount stores an ACME account.
func (s *Store) CreateACMEAccount(ctx context.Context, email, accountURL, caID string, jwk map[string]any, ownerID *int) (*ACMEAccount, error) {
	j, _ := json.Marshal(jwk)
	var a ACMEAccount
	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO acme_accounts (email, account_url, ca_id, jwk, owner_id)
		VALUES ($1,$2,$3,$4,$5)
		RETURNING id, email, account_url, ca_id, status, created_at`,
		email, accountURL, caID, j, ownerID).
		Scan(&a.ID, &a.Email, &a.AccountURL, &a.CAID, &a.Status, &a.CreatedAt)
	return &a, err
}

// GetACMEAccount loads an account with its JWK.
func (s *Store) GetACMEAccount(ctx context.Context, id int) (*ACMEAccount, map[string]any, error) {
	var a ACMEAccount
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, email, account_url, ca_id, CAST(jwk AS TEXT), status, owner_id, created_at, last_used_at
		FROM acme_accounts WHERE id = $1`, id).
		Scan(&a.ID, &a.Email, &a.AccountURL, &a.CAID, &raw, &a.Status, &a.OwnerID, &a.CreatedAt, &a.LastUsedAt)
	if err == sql.ErrNoRows {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	jwk := map[string]any{}
	_ = json.Unmarshal(raw, &jwk)
	return &a, jwk, nil
}

// ListACMEAccounts returns all accounts.
func (s *Store) ListACMEAccounts(ctx context.Context) ([]ACMEAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, email, account_url, ca_id, status, owner_id, created_at, last_used_at
		FROM acme_accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ACMEAccount{}
	for rows.Next() {
		var a ACMEAccount
		if err := rows.Scan(&a.ID, &a.Email, &a.AccountURL, &a.CAID, &a.Status, &a.OwnerID, &a.CreatedAt, &a.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateACMEAccountStatus changes the account status.
func (s *Store) UpdateACMEAccountStatus(ctx context.Context, id int, status string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE acme_accounts SET status = $1 WHERE id = $2`, status, id)
	return err
}

// TouchACMEAccount records usage.
func (s *Store) TouchACMEAccount(ctx context.Context, id int) {
	_, _ = s.DB.ExecContext(ctx, `UPDATE acme_accounts SET last_used_at = now() WHERE id = $1`, id)
}

// ---- certificates ----

// SaveCertificate inserts or updates an issued certificate.
func (s *Store) SaveCertificate(ctx context.Context, c *Certificate) (*Certificate, error) {
	sans, _ := json.Marshal(c.SANs)
	var out Certificate
	var sansRaw []byte
	var revocationReason sql.NullString
	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO certificates (serial_number, serial_hex, common_name, sans, certificate_pem, chain_pem,
		    issuer, subject, not_before, not_after, key_algorithm, signature_algorithm, fingerprint_sha256,
		    source, domain_id, acme_account_id, acme_order_id, status, auto_renew, signed_pem)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
		ON CONFLICT (serial_number) DO UPDATE SET
		    certificate_pem = EXCLUDED.certificate_pem, chain_pem = EXCLUDED.chain_pem,
		    signed_pem = EXCLUDED.signed_pem,
		    status = EXCLUDED.status, updated_at = now()
		RETURNING id, serial_number, serial_hex, common_name, CAST(sans AS TEXT), certificate_pem, chain_pem,
		    issuer, subject, not_before, not_after, key_algorithm, signature_algorithm,
		    fingerprint_sha256, source, domain_id, acme_account_id, acme_order_id, status,
		    auto_renew, renewal_deadline, revoked_at, revocation_reason, created_at, updated_at,
		    signed_pem`,
		c.SerialNumber, c.SerialHex, c.CommonName, sans, c.CertificatePEM, c.ChainPEM,
		c.Issuer, c.Subject, c.NotBefore, c.NotAfter, c.KeyAlgorithm, c.SignatureAlgorithm,
		c.FingerprintSHA256, c.Source, c.DomainID, c.ACMEAccountID, c.ACMEOrderID, c.Status, c.AutoRenew,
		c.SignedPEM).
		Scan(&out.ID, &out.SerialNumber, &out.SerialHex, &out.CommonName, &sansRaw, &out.CertificatePEM,
			&out.ChainPEM, &out.Issuer, &out.Subject, &out.NotBefore, &out.NotAfter, &out.KeyAlgorithm,
			&out.SignatureAlgorithm, &out.FingerprintSHA256, &out.Source, &out.DomainID,
			&out.ACMEAccountID, &out.ACMEOrderID, &out.Status, &out.AutoRenew, &out.RenewalDeadline,
			&out.RevokedAt, &revocationReason, &out.CreatedAt, &out.UpdatedAt, &out.SignedPEM)
	if err != nil {
		return nil, err
	}
	out.RevocationReason = revocationReason.String
	_ = json.Unmarshal(sansRaw, &out.SANs)
	out.ExpiresInDays = int(time.Until(out.NotAfter).Hours() / 24)
	// The certificate that the platform signed again with the online
	// Intermediate CA is the one that is served. It carries the basic
	// constraints and the key usage a server certificate needs.
	if out.SignedPEM != "" {
		out.CertificatePEM = out.SignedPEM
	}
	return &out, nil
}

// GetCertificate loads a certificate by id.
func (s *Store) GetCertificate(ctx context.Context, id int) (*Certificate, error) {
	var c Certificate
	var sansRaw []byte
	var revocationReason sql.NullString
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, serial_number, serial_hex, common_name, CAST(sans AS TEXT), certificate_pem, chain_pem,
		       issuer, subject, not_before, not_after, key_algorithm, signature_algorithm,
		       fingerprint_sha256, source, domain_id, acme_account_id, acme_order_id, status,
		       auto_renew, renewal_deadline, revoked_at, revocation_reason, created_at, updated_at
		FROM certificates WHERE id = $1`, id).
		Scan(&c.ID, &c.SerialNumber, &c.SerialHex, &c.CommonName, &sansRaw, &c.CertificatePEM, &c.ChainPEM,
			&c.Issuer, &c.Subject, &c.NotBefore, &c.NotAfter, &c.KeyAlgorithm, &c.SignatureAlgorithm,
			&c.FingerprintSHA256, &c.Source, &c.DomainID, &c.ACMEAccountID, &c.ACMEOrderID, &c.Status,
			&c.AutoRenew, &c.RenewalDeadline, &c.RevokedAt, &revocationReason, &c.CreatedAt, &c.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.RevocationReason = revocationReason.String
	_ = json.Unmarshal(sansRaw, &c.SANs)
	c.ExpiresInDays = int(time.Until(c.NotAfter).Hours() / 24)
	return &c, nil
}

// ListCertificates returns certificates matching the filters.
func (s *Store) ListCertificates(ctx context.Context, status, domain, search string, limit, offset int) ([]Certificate, int, error) {
	where := []string{}
	args := []any{}
	if status != "" {
		where = append(where, fmt.Sprintf("c.status = $%d", len(args)+1))
		args = append(args, status)
	}
	if domain != "" {
		where = append(where, fmt.Sprintf("(c.common_name = $%d OR CAST(c.sans AS TEXT) LIKE $%d)", len(args)+1, len(args)+2))
		args = append(args, domain, "%"+domain+"%")
	}
	if search != "" {
		where = append(where, fmt.Sprintf("(lower(c.common_name) LIKE lower($%d) OR lower(CAST(c.sans AS TEXT)) LIKE lower($%d))", len(args)+1, len(args)+2))
		args = append(args, "%"+search+"%", "%"+search+"%")
	}
	q := `SELECT c.id, c.serial_number, c.serial_hex, c.common_name, CAST(c.sans AS TEXT), c.issuer, c.subject,
	             c.not_before, c.not_after, c.key_algorithm, c.signature_algorithm, c.fingerprint_sha256,
	             c.source, c.domain_id, c.acme_account_id, c.status, c.auto_renew, c.renewal_deadline,
	             c.revoked_at, c.revocation_reason, c.created_at, c.updated_at
	      FROM certificates c`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	countQ := `SELECT count(*) FROM certificates c`
	if len(where) > 0 {
		countQ += " WHERE " + strings.Join(where, " AND ")
	}
	if err := s.DB.QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// limit and offset are clamped integers, so they are inlined to keep the
	// statement free of trailing positional parameters.
	if limit < 1 {
		limit = 1
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	q += fmt.Sprintf(" ORDER BY c.id DESC LIMIT %d OFFSET %d", limit, offset)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Certificate{}
	for rows.Next() {
		var c Certificate
		var sansRaw []byte
		var revocationReason sql.NullString
		if err := rows.Scan(&c.ID, &c.SerialNumber, &c.SerialHex, &c.CommonName, &sansRaw, &c.Issuer,
			&c.Subject, &c.NotBefore, &c.NotAfter, &c.KeyAlgorithm, &c.SignatureAlgorithm,
			&c.FingerprintSHA256, &c.Source, &c.DomainID, &c.ACMEAccountID, &c.Status, &c.AutoRenew,
			&c.RenewalDeadline, &c.RevokedAt, &revocationReason, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, 0, err
		}
		c.RevocationReason = revocationReason.String
		_ = json.Unmarshal(sansRaw, &c.SANs)
		c.ExpiresInDays = int(time.Until(c.NotAfter).Hours() / 24)
		out = append(out, c)
	}
	return out, total, rows.Err()
}

// RevokeCertificate marks a certificate revoked and records the revocation.
func (s *Store) RevokeCertificate(ctx context.Context, id, userID int, reason int, reasonText, source string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var serial string
	if err := tx.QueryRowContext(ctx, `SELECT serial_number FROM certificates WHERE id = $1`+s.rowLock(), id).Scan(&serial); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE certificates SET status = 'revoked', revoked_at = now(), revocation_reason = $1, updated_at = now()
		WHERE id = $2`, reasonText, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO revocations (certificate_id, serial_number, reason, reason_text, revoked_by, source)
		VALUES ($1,$2,$3,$4,$5,$6)`, id, serial, reason, reasonText, NullInt(userID), source); err != nil {
		return err
	}
	return tx.Commit()
}

// NullInt converts -1 to SQL NULL.
func NullInt(i int) any {
	if i <= 0 {
		return nil
	}
	return i
}

// ---- acme orders / authorizations / challenges ----

// SaveOrder stores an ACME order.
func (s *Store) SaveOrder(ctx context.Context, orderURL string, accountID *int, status string, identifiers []string) (*ACMEOrder, error) {
	ids, _ := json.Marshal(identifiers)
	var o ACMEOrder
	var orderIDsRaw []byte
	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO acme_orders (order_url, account_id, status, identifiers)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (order_url) DO UPDATE SET status = EXCLUDED.status, identifiers = EXCLUDED.identifiers
		RETURNING id, order_url, account_id, status, CAST(identifiers AS TEXT), created_at`,
		orderURL, accountID, status, ids).
		Scan(&o.ID, &o.OrderURL, &o.AccountID, &o.Status, &orderIDsRaw, &o.CreatedAt)
	_ = json.Unmarshal(orderIDsRaw, &o.Identifiers)
	return &o, err
}

// ListOrders returns recent ACME orders.
func (s *Store) ListOrders(ctx context.Context, limit int) ([]ACMEOrder, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, order_url, account_id, status, CAST(identifiers AS TEXT), created_at
		FROM acme_orders ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ACMEOrder{}
	for rows.Next() {
		var o ACMEOrder
		var ids []byte
		if err := rows.Scan(&o.ID, &o.OrderURL, &o.AccountID, &o.Status, &ids, &o.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(ids, &o.Identifiers)
		out = append(out, o)
	}
	return out, rows.Err()
}

// SaveChallenge stores an ACME challenge.
func (s *Store) SaveChallenge(ctx context.Context, challengeURL string, authzID *int, ctype, status, token, keyAuth string) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO acme_challenges (challenge_url, authz_id, type, status, token, key_authorization)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (challenge_url) DO UPDATE SET status = EXCLUDED.status, token = EXCLUDED.token,
		    key_authorization = EXCLUDED.key_authorization`,
		challengeURL, authzID, ctype, status, NullString(token), NullString(keyAuth))
	return err
}

// ListChallenges returns the challenges of an order.
func (s *Store) ListChallenges(ctx context.Context, orderID int) ([]ACMEChallenge, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT ch.id, ch.challenge_url, ch.type, ch.status, COALESCE(ch.token, ''), ch.validated_at
		FROM acme_challenges ch
		JOIN acme_authorizations a ON a.id = ch.authz_id
		JOIN acme_orders o ON o.id = a.order_id
		WHERE o.id = $1 ORDER BY ch.id`, orderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ACMEChallenge{}
	for rows.Next() {
		var c ACMEChallenge
		if err := rows.Scan(&c.ID, &c.ChallengeURL, &c.Type, &c.Status, &c.Token, &c.ValidatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- settings ----

// GetSetting reads a system setting.
func (s *Store) GetSetting(ctx context.Context, key string) (json.RawMessage, error) {
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `SELECT CAST(value AS TEXT) FROM system_config WHERE key = $1`, key).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return raw, err
}

// SetSetting writes a system setting.
func (s *Store) SetSetting(ctx context.Context, key string, value any, userID *int) error {
	j, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `
		INSERT INTO system_config (key, value, updated_by) VALUES ($1,$2,$3)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by`,
		key, j, userID)
	return err
}

// ListSettings returns all settings.
func (s *Store) ListSettings(ctx context.Context) ([]SystemSetting, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key, CAST(value AS TEXT), updated_at FROM system_config ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SystemSetting{}
	for rows.Next() {
		var s SystemSetting
		var raw []byte
		if err := rows.Scan(&s.Key, &raw, &s.UpdatedAt); err != nil {
			return nil, err
		}
		s.Value = raw
		out = append(out, s)
	}
	return out, rows.Err()
}

// ---- stats ----

// Stats aggregates dashboard counters.
func (s *Store) Stats(ctx context.Context, soonDays int) (*Stats, error) {
	var st Stats
	now := time.Now().UTC()
	err := s.DB.QueryRowContext(ctx, `
		SELECT
		  (SELECT count(*) FROM certificates),
		  (SELECT count(*) FROM certificates WHERE status = 'active' AND not_after > now()),
		  (SELECT count(*) FROM certificates WHERE status = 'active' AND not_after > now() AND not_after < $1),
		  (SELECT count(*) FROM certificates WHERE status = 'expired' OR (status = 'active' AND not_after <= now())),
		  (SELECT count(*) FROM certificates WHERE status = 'revoked'),
		  (SELECT count(*) FROM domains),
		  (SELECT count(*) FROM domains WHERE status = 'active'),
		  (SELECT count(*) FROM acme_accounts),
		  (SELECT count(*) FROM users),
		  (SELECT count(*) FROM revocations WHERE revoked_at > $2)`,
		now.AddDate(0, 0, soonDays), now.AddDate(0, 0, -30)).
		Scan(&st.TotalCertificates, &st.ActiveCertificates, &st.ExpiringSoon, &st.ExpiredCertificates,
			&st.RevokedCertificates, &st.TotalDomains, &st.ActiveDomains, &st.ACMEAccounts,
			&st.Users, &st.Revocations30d)
	if err != nil {
		return nil, err
	}
	return &st, nil
}

// DueForRenewal returns certificates whose renewal window has opened.
func (s *Store) DueForRenewal(ctx context.Context) ([]Certificate, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, serial_number, common_name, CAST(sans AS TEXT), issuer, subject, not_before, not_after,
		       certificate_pem, chain_pem, domain_id, acme_account_id, status, auto_renew
		FROM certificates
		WHERE auto_renew = true AND status = 'active'
		  AND not_after < $1
		ORDER BY not_after ASC`, time.Now().UTC().AddDate(0, 0, 30))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Certificate{}
	for rows.Next() {
		var c Certificate
		var sansRaw []byte
		if err := rows.Scan(&c.ID, &c.SerialNumber, &c.CommonName, &sansRaw, &c.Issuer, &c.Subject,
			&c.NotBefore, &c.NotAfter, &c.CertificatePEM, &c.ChainPEM, &c.DomainID,
			&c.ACMEAccountID, &c.Status, &c.AutoRenew); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(sansRaw, &c.SANs)
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetOriginalCertificatePEM loads the certificate that the CA issued,
// without the substitution that the store applies when it serves a
// certificate. The CA only accepts this one for a revocation, because it
// compares the raw bytes.
func (s *Store) GetOriginalCertificatePEM(ctx context.Context, id int64) (string, error) {
	var pemText string
	err := s.DB.QueryRowContext(ctx,
		`SELECT certificate_pem FROM certificates WHERE id = $1`, id).Scan(&pemText)
	if err != nil {
		return "", err
	}
	return pemText, nil
}

// GetDomainByID loads a domain by its identifier.
func (s *Store) GetDomainByID(ctx context.Context, id int) (*Domain, error) {
	var d Domain
	var dnsProvider sql.NullString
	err := s.DB.QueryRowContext(ctx, `
		SELECT d.id, d.name, d.status, d.verification, d.dns_provider, d.auto_renew,
		       d.renew_before_days, d.notes, d.created_at, d.updated_at,
		       (SELECT count(*) FROM certificates c WHERE c.domain_id = d.id)
		FROM domains d WHERE d.id = $1`, id).
		Scan(&d.ID, &d.Name, &d.Status, &d.Verification, &dnsProvider, &d.AutoRenew,
			&d.RenewBeforeDays, &d.Notes, &d.CreatedAt, &d.UpdatedAt, &d.CertificateCount)
	if err != nil {
		return nil, err
	}
	d.DNSProvider = dnsProvider.String
	return &d, nil
}

// AuthorizationIDByURL returns the identifier of an authorization, found
// by its address.
func (s *Store) AuthorizationIDByURL(ctx context.Context, url string) (int, error) {
	var id int
	err := s.DB.QueryRowContext(ctx,
		`SELECT id FROM acme_authorizations WHERE authz_url = $1`, url).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}
