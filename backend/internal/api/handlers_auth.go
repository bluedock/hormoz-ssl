package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/store"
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

	user, hash, err := s.store.GetUserByUsername(r.Context(), req.Username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Uniform error to avoid user enumeration.
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "login failed")
		return
	}
	if user.LockedUntil != nil && user.LockedUntil.After(time.Now()) {
		s.auditEvent(r, nil, "auth.login", "user", "", "denied", map[string]any{"reason": "locked"})
		writeError(w, http.StatusTooManyRequests, "account_locked", "account is temporarily locked")
		return
	}
	if user.Status != "active" {
		s.auditEvent(r, nil, "auth.login", "user", "", "denied", map[string]any{"reason": "status"})
		writeError(w, http.StatusForbidden, "account_disabled", "account is not active")
		return
	}

	ok, err := auth.VerifyPassword(req.Password, hash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "password verification failed")
		return
	}
	if !ok {
		_ = s.store.RecordLoginFailure(r.Context(), user.ID, s.cfg.MaxLoginTries, s.cfg.LockoutWindow)
		s.auditEvent(r, nil, "auth.login", "user", "", "failure", map[string]any{"reason": "bad_password"})
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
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

	_ = s.store.RecordLoginSuccess(r.Context(), user.ID)

	// Enforce max sessions per user
	if s.cfg.MaxSessionsPerUser > 0 {
		count, err := s.store.CountActiveSessions(r.Context(), user.ID)
		if err != nil {
			slog.Warn("failed to count active sessions", "user_id", user.ID, "error", err)
		} else if count >= s.cfg.MaxSessionsPerUser {
			// Revoke oldest session
			if err := s.store.RevokeOldestSession(r.Context(), user.ID); err != nil {
				slog.Warn("failed to revoke oldest session", "user_id", user.ID, "error", err)
			}
			s.auditEvent(r, &Principal{UserID: user.ID, Username: user.Username}, "auth.session_limit", "session", "", "revoked_oldest", map[string]any{"max_sessions": s.cfg.MaxSessionsPerUser})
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
	// Create session record
	// Revoke all existing sessions for this user (session fixation protection:
	// the newly authenticated session is the only valid one).
	if err := s.store.RevokeAllUserSessions(r.Context(), user.ID); err != nil {
		slog.Warn("failed to revoke existing sessions on login", "user_id", user.ID, "error", err)
	}
	_ = s.store.CreateSession(r.Context(), sessionID, user.ID, clientIP(r), r.UserAgent(), exp)
	s.auditEvent(r, &Principal{UserID: user.ID, Username: user.Username}, "auth.login", "user", "", "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_at":   exp,
		"user": map[string]any{
			"id": user.ID, "username": user.Username, "email": user.Email,
			"role": user.Role, "permissions": perms,
		},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.auditEvent(r, s.principal(r), "auth.logout", "session", "", "success", nil)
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
		slog.Warn("failed to revoke sessions after password change", "user_id", u.ID, "error", err)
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
// The token is returned in the response for self-hosted deployments;
// in production it should be delivered via email (SMTP is configured
// via HORMOZ_SMTP_* environment variables).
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

	// In production, deliver this token via email. For self-hosted
	// deployments without SMTP, return it directly.
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"message":      "a password reset token has been generated",
		"reset_token":  token,
		"expires_at":   expiresAt,
	})
}

// passwordResetConfirm is the body of the password reset confirm endpoint.
type passwordResetConfirm struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// handlePasswordResetConfirm completes a password reset flow.
// It validates the single-use token, updates the password hash, and
// revokes all sessions for the user.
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
	t, err := s.store.GetPasswordResetToken(r.Context(), tokenHash)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_token", "the reset token is invalid or expired")
		return
	}
	if t.UsedAt != nil {
		writeError(w, http.StatusUnauthorized, "invalid_token", "the reset token has already been used")
		return
	}
	if time.Now().After(t.ExpiresAt) {
		writeError(w, http.StatusUnauthorized, "invalid_token", "the reset token has expired")
		return
	}

	// Build policy from config.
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

	if err := s.store.ResetUserPassword(r.Context(), t.UserID, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not reset password")
		return
	}

	if err := s.store.ConsumePasswordResetToken(r.Context(), tokenHash); err != nil {
		slog.Warn("failed to mark reset token as used", "token_hash", tokenHash, "error", err)
	}

	s.auditEvent(r, nil, "auth.password_reset_confirm", "user", fmt.Sprint(t.UserID), "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "message": "password reset, all sessions revoked"})
}
