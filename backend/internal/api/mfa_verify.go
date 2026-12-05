package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/mfa"
	"github.com/hormoz-ssl/backend/internal/store"
)

// authRandomToken returns a URL-safe random string.
func authRandomToken(n int) (string, error) {
	return auth.RandomToken(n)
}

// handleMFAVerify completes a login that needs a second factor.
//
// The first step returns {"mfa_required": true, "challenge": "<token>"}. The
// client sends that token together with the one-time code to this endpoint
// and receives the session token.
func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.Challenge == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the challenge and the code are required")
		return
	}

	tokenHash := auth.HashAPIKey(req.Challenge)
	userID, err := s.store.ClaimMFAChallenge(r.Context(), tokenHash)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_challenge", "the challenge is unknown, expired or already used")
		return
	}

	secret, err := s.totpForUser(r, userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "mfa_not_enabled", "the second factor is not enabled")
		return
	}
	if err := mfa.Verify(mfa.Secret(secret), req.Code, time.Now()); err != nil {
		s.auditEvent(r, nil, "auth.mfa", "user", "", "failure", nil)
		// A wrong code must not consume the challenge: the user may simply
		// have mistyped it. Release the claim so another attempt is possible.
		if rbErr := s.store.ReleaseMFAChallenge(r.Context(), tokenHash); rbErr != nil {
			slog.Warn("failed to release MFA challenge after invalid code", "error", rbErr)
		}
		writeError(w, http.StatusUnauthorized, "invalid_code", "the code is not valid")
		return
	}

	u, err := s.store.GetUserByID(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the user")
		return
	}
	// The password step checked status; re-check it here because an admin
	// may have disabled or locked the account in between.
	if u.Status != "active" || (u.LockedUntil != nil && u.LockedUntil.After(time.Now())) {
		writeError(w, http.StatusForbidden, "account_disabled", "the account is not active")
		return
	}
	if !u.MFAEnabled {
		writeError(w, http.StatusUnauthorized, "mfa_not_enabled", "the second factor is not enabled")
		return
	}

	// Session fixation protection: a successful MFA login invalidates
	// existing sessions just like a password login does.
	if err := s.store.RevokeAllUserSessions(r.Context(), u.ID); err != nil {
		s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "", "failed", map[string]any{"reason": "revoke_failed", "mfa": true})
		writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke existing sessions")
		return
	}
	perms, err := s.store.RolePermissions(r.Context(), u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the permissions")
		return
	}
	_ = s.store.RecordLoginSuccess(r.Context(), u.ID)

	// Enforce max sessions per user - fail if DB error to avoid bypassing the limit
	if s.cfg.MaxSessionsPerUser > 0 {
		count, err := s.store.CountActiveSessions(r.Context(), u.ID)
		if err != nil {
			s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "", "failed", map[string]any{"reason": "session_count_failed", "mfa": true})
			writeError(w, http.StatusInternalServerError, "internal_error", "could not verify session limit")
			return
		} else if count >= s.cfg.MaxSessionsPerUser {
			// Revoke oldest session - fail if revocation fails
			if err := s.store.RevokeOldestSession(r.Context(), u.ID); err != nil {
				s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "", "failed", map[string]any{"reason": "revoke_oldest_failed", "mfa": true})
				writeError(w, http.StatusInternalServerError, "internal_error", "could not enforce session limit")
				return
			}
			s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.session_limit", "session", "", "revoked_oldest", map[string]any{"max_sessions": s.cfg.MaxSessionsPerUser})
		}
	}

	tok, sessionID, exp, err := s.tokens.Issue(u.ID, u.Username, u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not issue the token")
		return
	}
	// Create session record - MFA login must not succeed if session cannot be persisted
	if err := s.store.CreateSession(r.Context(), sessionID, u.ID, clientIP(r), r.UserAgent(), exp); err != nil {
		s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "", "failed", map[string]any{"reason": "session_create_failed", "mfa": true})
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create session")
		return
	}
	s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "", "success",
		map[string]any{"mfa": true})
	setSessionCookie(w, tok, exp, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, sessionResponse(tok, exp, u.ID, u.Username, u.Email, u.Role, perms, browserClient(r)))
}

// issueMFAChallenge creates a short-lived challenge for the second step.
// The challenge is stored in the database so it survives restarts and works
// across multiple instances.
func (s *Server) issueMFAChallenge(r *http.Request, userID int) string {
	token, err := authRandomToken(24)
	if err != nil {
		return ""
	}
	tokenHash := auth.HashAPIKey(token)
	expiresAt := time.Now().Add(5 * time.Minute)
	if err := s.store.StoreMFAChallenge(r.Context(), userID, tokenHash, expiresAt); err != nil {
		slog.Warn("failed to store MFA challenge", "user_id", userID, "error", err)
		return ""
	}
	return token
}

var _ = store.ErrNotFound
