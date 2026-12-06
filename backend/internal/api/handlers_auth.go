package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "username and password are required")
		return
	}

	// First, check if user exists (for lockout check). We do this before
	// password verification to avoid timing differences, but we still
	// run a dummy verification for unknown users to prevent enumeration.
	user, hash, err := s.store.GetUserByUsername(r.Context(), req.Username)
	userExists := err == nil
	if !userExists {
		// Run dummy verification with same Argon2 cost to prevent timing attacks
		auth.DummyVerify(req.Password)
	}

	// If user exists, check lockout BEFORE password verification
	if userExists {
		if user.LockedUntil != nil && user.LockedUntil.After(time.Now()) {
			s.auditEvent(r, nil, "auth.login", "user", "", "denied", map[string]any{"reason": "locked", "username": req.Username})
			s.notifySecurityEvent(r, "auth.lockout", "a login was attempted against a locked account")
			writeError(w, http.StatusTooManyRequests, "account_locked", "account is temporarily locked")
			return
		}
		if user.Status != "active" {
			s.auditEvent(r, nil, "auth.login", "user", "", "denied", map[string]any{"reason": "status", "username": req.Username})
			writeError(w, http.StatusForbidden, "account_disabled", "account is not active")
			return
		}
	}

	// Verify password (dummy or real)
	ok, err := auth.VerifyPassword(req.Password, hash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "password verification failed")
		return
	}
	if !ok {
		if userExists {
			_ = s.store.RecordLoginFailure(r.Context(), user.ID, s.cfg.MaxLoginTries, s.cfg.LockoutWindow)
			s.auditEvent(r, nil, "auth.login", "user", "", "failure", map[string]any{"reason": "bad_password", "username": req.Username})
		}
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}

	// Password correct - clear any remaining lockout
	if userExists && (user.LockedUntil != nil || user.FailedLogins > 0) {
		_ = s.store.RecordLoginSuccess(r.Context(), user.ID)
	}
	// When the account has a second factor, the password check only proves
	// the first step. A short-lived challenge is issued and the session token
	// is only handed out after a valid one-time code.
	if user.MFAEnabled {
		challenge := s.issueMFAChallenge(r, user.ID)
		if challenge == "" {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not start the second factor")
			return
		}
		s.auditEvent(r, nil, "auth.login", "user", "", "pending_mfa", map[string]any{"mfa_required": true})
		writeJSON(w, http.StatusOK, map[string]any{
			"mfa_required": true,
			"challenge":    challenge,
			"message":      "a one-time code is required to finish the sign in",
		})
		return
	}

	// MFA enforcement: if global policy requires MFA and user hasn't enrolled,
	// require enrollment before granting a session.
	if s.cfg.MFARequired && !user.MFAEnabled {
		// Issue a short-lived enrollment token that only allows MFA enrollment.
		enrollmentToken := s.issueMFAEnrollmentToken(r, user.ID)
		if enrollmentToken == "" {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not start MFA enrollment")
			return
		}
		s.auditEvent(r, nil, "auth.login", "user", "", "pending_mfa_enrollment", map[string]any{"mfa_enrollment_required": true})
		writeJSON(w, http.StatusOK, map[string]any{
			"mfa_enrollment_required": true,
			"enrollment_token":        enrollmentToken,
			"message":                 "MFA enrollment is required before signing in",
		})
		return
	}

	_ = s.store.RecordLoginSuccess(r.Context(), user.ID)

	// Enforce max sessions per user - fail if DB error to avoid bypassing the limit
	if s.cfg.MaxSessionsPerUser > 0 {
		count, err := s.store.CountActiveSessions(r.Context(), user.ID)
		if err != nil {
			s.auditEvent(r, &Principal{UserID: user.ID, Username: user.Username}, "auth.login", "user", "", "failure", map[string]any{"reason": "session_count_failed"})
			writeError(w, http.StatusInternalServerError, "internal_error", "could not verify session limit")
			return
		} else if count >= s.cfg.MaxSessionsPerUser {
			// Revoke oldest session - fail if revocation fails
			if err := s.store.RevokeOldestSession(r.Context(), user.ID); err != nil {
				s.auditEvent(r, &Principal{UserID: user.ID, Username: user.Username}, "auth.login", "user", "", "failure", map[string]any{"reason": "revoke_oldest_failed"})
				writeError(w, http.StatusInternalServerError, "internal_error", "could not enforce session limit")
				return
			}
			s.auditEvent(r, &Principal{UserID: user.ID, Username: user.Username}, "auth.session_limit", "session", "", "success", map[string]any{"reason": "revoked_oldest", "max_sessions": s.cfg.MaxSessionsPerUser})
		}
	}

	perms, err := s.store.RolePermissions(r.Context(), user.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load permissions")
		return
	}
	tok, sessionID, exp, err := s.tokens.Issue(user.ID, user.Username, user.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not issue token")
		return
	}

	// Revoke all existing sessions for this user (session fixation protection:
	// the newly authenticated session is the only valid one).
	if err := s.store.RevokeAllUserSessions(r.Context(), user.ID); err != nil {
		s.auditEvent(r, &Principal{UserID: user.ID, Username: user.Username}, "auth.login", "user", "", "failure", map[string]any{"reason": "revoke_failed"})
		writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke existing sessions")
		return
	}

	// Create session record - login must not succeed if session cannot be persisted
	if err := s.store.CreateSession(r.Context(), sessionID, user.ID, clientIP(r), r.UserAgent(), exp); err != nil {
		s.auditEvent(r, &Principal{UserID: user.ID, Username: user.Username}, "auth.login", "user", "", "failure", map[string]any{"reason": "session_create_failed"})
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create session")
		return
	}

	s.auditEvent(r, &Principal{UserID: user.ID, Username: user.Username}, "auth.login", "user", "", "success", nil)
	setSessionCookie(w, tok, exp, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, sessionResponse(tok, exp, user.ID, user.Username, user.Email, user.Role, perms, browserClient(r)))
}

// sessionResponse builds the answer of a successful sign in.
//
// The dashboard authenticates with the HttpOnly cookie, so the token is not
// put in the body of the answer for a browser: a script that runs inside the
// dashboard could not read it. Command line clients do not send the header
// of the dashboard, and they keep receiving the token in the body.
func sessionResponse(tok string, exp time.Time, id int, username, email, role string, perms []string, browser bool) map[string]any {
	out := map[string]any{
		"expires_at": exp,
		"user": map[string]any{
			"id": id, "username": username, "email": email,
			"role": role, "permissions": perms,
		},
	}
	if !browser {
		out["access_token"] = tok
		out["token_type"] = "Bearer"
	}
	return out
}

// browserClient reports whether the caller is the dashboard. The dashboard
// marks every request with X-Requested-With and authenticates with the
// HttpOnly cookie.
func browserClient(r *http.Request) bool {
	return r.Header.Get("X-Requested-With") == "XMLHttpRequest"
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	p := s.principal(r)
	// API keys are not sessions; there is nothing to revoke for them.
	if p != nil && !p.APIKey && p.SessionID != "" {
		if err := s.store.RevokeSession(r.Context(), p.SessionID); err != nil {
			slog.Warn("failed to revoke session on logout", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke the session")
			return
		}
	}
	s.auditEvent(r, p, "auth.logout", "session", "", "success", nil)
	clearSessionCookie(w, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := s.principal(r)
	u, err := s.store.GetUserByID(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	perms, _ := s.store.RolePermissions(r.Context(), u.Role)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "username": u.Username, "email": u.Email, "role": u.Role,
		"permissions": perms, "status": u.Status, "last_login_at": u.LastLoginAt,
		"api_key": p.APIKey,
	})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	p := s.principal(r)
	u, hash, err := s.store.GetUserByUsername(r.Context(), p.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load user")
		return
	}
	ok, _ := auth.VerifyPassword(req.CurrentPassword, hash)
	if !ok {
		s.auditEvent(r, p, "user.password_change", "user", "", "failure", nil)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "current password is incorrect")
		return
	}
	// Build policy from config
	policy := auth.PasswordPolicy{
		MinLength:     s.cfg.MinPasswordLength,
		RequireUpper:  s.cfg.RequireUppercase,
		RequireLower:  s.cfg.RequireLowercase,
		RequireNumber: s.cfg.RequireNumbers,
		RequireSymbol: s.cfg.RequireSymbols,
	}
	newHash, err := auth.HashPassword(req.NewPassword, policy)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := s.store.UpdateUser(r.Context(), u.ID, "", "", "", newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not update password")
		return
	}
	// Invalidate all sessions for this user (security: password change = revoke sessions)
	if err := s.store.RevokeAllUserSessions(r.Context(), u.ID); err != nil {
		s.auditEvent(r, p, "user.password_change", "user", "", "failure", map[string]any{"reason": "revoke_failed"})
		writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke sessions after password change")
		return
	}
	s.auditEvent(r, p, "user.password_change", "user", "", "success", map[string]any{"sessions_revoked": true})
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "message": "password changed, all sessions revoked"})
}

// passwordResetRequest is the body of the password reset request endpoint.
type passwordResetRequest struct {
	Username string `json:"username"`
}

// handlePasswordResetRequest starts a password reset flow.
// It generates a single-use, time-limited token and stores its hash.
// The token must never be returned to the caller: this endpoint is
// unauthenticated, so returning it lets anyone take over any account,
// including admin. A local-only development flag can expose it for
// testing; in production the token must be delivered out of band.
func (s *Server) handlePasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var req passwordResetRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "username is required")
		return
	}

	// Uniform response to avoid user enumeration: always succeed.
	user, _, err := s.store.GetUserByUsername(r.Context(), req.Username)
	if err != nil {
		// User not found: return success anyway to avoid enumeration.
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "message": "if the user exists, a reset token has been generated"})
		return
	}

	// Generate a high-entropy token.
	token, err := auth.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not generate reset token")
		return
	}
	tokenHash := auth.HashAPIKey(token) // SHA-256 is acceptable for reset tokens (high entropy, single-use, short-lived)

	expiresAt := time.Now().Add(1 * time.Hour)
	if err := s.store.StorePasswordResetToken(r.Context(), user.ID, tokenHash, expiresAt); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store reset token")
		return
	}

	s.auditEvent(r, nil, "auth.password_reset_request", "user", fmt.Sprint(user.ID), "success", nil)

	// Deliver the token via email if SMTP is configured.
	// If email delivery fails, we log the error but do not expose the token.
	if s.notifier != nil && user.Email != "" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := s.notifier.PasswordResetEmail(ctx, user.Email, token, expiresAt.UTC().Format(time.RFC3339)); err != nil {
				slog.Error("failed to send password reset email", "user_id", user.ID, "error", err)
			}
		}()
	} else if user.Email == "" {
		slog.Warn("password reset requested but user has no email", "user_id", user.ID)
	}

	// The token is deliberately absent from the response. Without an
	// out-of-band channel the flow fails closed rather than leaking a
	// working reset credential to an anonymous caller.
	resp := map[string]any{
		"status":  "ok",
		"message": "if the user exists, a reset token has been generated",
	}
	if s.cfg.DevResetToken {
		slog.Warn("HORMOZ_DEV_RESET_TOKEN is enabled: password reset tokens are exposed in API responses; never enable this in production")
		resp["reset_token"] = token
		resp["expires_at"] = expiresAt
	}
	writeJSON(w, http.StatusOK, resp)
}

// passwordResetConfirm is the body of the password reset confirm endpoint.
type passwordResetConfirm struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// handlePasswordResetConfirm completes a password reset flow.
// It validates the single-use token, validates the new password, updates the password hash,
// and revokes all sessions for the user atomically.
func (s *Server) handlePasswordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var req passwordResetConfirm
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.Token == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "token and password are required")
		return
	}

	tokenHash := auth.HashAPIKey(req.Token)

	// First, validate the token exists and is valid without consuming it yet.
	// We need the user ID to check account status and later to reset the password.
	// We'll use a transaction to ensure atomicity of token consumption,
	// password validation, hash update, and session revocation.

	// First, check if the token is valid and get the user ID
	var userID int
	err := s.store.DB.QueryRowContext(r.Context(), `
		SELECT user_id FROM password_reset_tokens
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()`, tokenHash).Scan(&userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_token", "the reset token is invalid, expired or already used")
		return
	}

	u, err := s.store.GetUserByID(r.Context(), userID)
	if err != nil || u.Status != "active" {
		writeError(w, http.StatusUnauthorized, "invalid_token", "the reset token is invalid or the account is not active")
		return
	}

	// Build policy from config and validate password BEFORE consuming the token.
	policy := auth.PasswordPolicy{
		MinLength:     s.cfg.MinPasswordLength,
		RequireUpper:  s.cfg.RequireUppercase,
		RequireLower:  s.cfg.RequireLowercase,
		RequireNumber: s.cfg.RequireNumbers,
		RequireSymbol: s.cfg.RequireSymbols,
	}
	newHash, err := auth.HashPassword(req.Password, policy)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}

	// Now perform the reset atomically: consume token, update password, revoke sessions.
	// We do this in a transaction to ensure atomicity.
	tx, err := s.store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not start transaction")
		return
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	// Consume the token atomically within the transaction
	_, err = tx.ExecContext(r.Context(), `
		UPDATE password_reset_tokens SET used_at = now()
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()`, tokenHash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not consume reset token")
		return
	}

	// Update password hash
	_, err = tx.ExecContext(r.Context(), `
		UPDATE users SET password_hash = $1, updated_at = now()
		WHERE id = $2`, newHash, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not reset password")
		return
	}

	// Revoke all sessions
	_, err = tx.ExecContext(r.Context(), `
		UPDATE sessions SET revoked_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke sessions after password reset")
		return
	}

	if err = tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not commit password reset")
		return
	}

	s.auditEvent(r, nil, "auth.password_reset_confirm", "user", fmt.Sprint(userID), "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "message": "password reset, all sessions revoked"})
}
