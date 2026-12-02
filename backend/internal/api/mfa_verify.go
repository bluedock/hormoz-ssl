package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/mfa"
	"github.com/hormoz-ssl/backend/internal/store"
)

// pendingMFATokens holds the short-lived tokens that are issued after a
// successful password check when the account has a second factor.
//
// The token is bound to the user and expires quickly: it only authorises the
// second step of the login.
type pendingMFAToken struct {
	UserID    int
	ExpiresAt time.Time
}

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

	pending, ok := s.mfaPending[req.Challenge]
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_challenge", "the challenge is unknown or expired")
		return
	}
	if time.Now().After(pending.ExpiresAt) {
		delete(s.mfaPending, req.Challenge)
		writeError(w, http.StatusUnauthorized, "invalid_challenge", "the challenge has expired")
		return
	}

	secret, err := s.totpForUser(r, pending.UserID)
	if err != nil {
		delete(s.mfaPending, req.Challenge)
		writeError(w, http.StatusUnauthorized, "mfa_not_enabled", "the second factor is not enabled")
		return
	}
	if err := mfa.Verify(mfa.Secret(secret), req.Code, time.Now()); err != nil {
		s.auditEvent(r, nil, "auth.mfa", "user", "", "failure", nil)
		writeError(w, http.StatusUnauthorized, "invalid_code", "the code is not valid")
		return
	}

	// The challenge is single use.
	delete(s.mfaPending, req.Challenge)

	u, err := s.store.GetUserByID(r.Context(), pending.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the user")
		return
	}
	perms, err := s.store.RolePermissions(r.Context(), u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the permissions")
		return
	}
	_ = s.store.RecordLoginSuccess(r.Context(), u.ID)

	// Enforce max sessions per user
	if s.cfg.MaxSessionsPerUser > 0 {
		count, err := s.store.CountActiveSessions(r.Context(), u.ID)
		if err != nil {
			slog.Warn("failed to count active sessions", "user_id", u.ID, "error", err)
		} else if count >= s.cfg.MaxSessionsPerUser {
			// Revoke oldest session
			if err := s.store.RevokeOldestSession(r.Context(), u.ID); err != nil {
				slog.Warn("failed to revoke oldest session", "user_id", u.ID, "error", err)
			}
			s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.session_limit", "session", "", "revoked_oldest", map[string]any{"max_sessions": s.cfg.MaxSessionsPerUser})
		}
	}

	tok, sessionID, exp, err := s.tokens.Issue(u.ID, u.Username, u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not issue the token")
		return
	}
	// Create session record
	_ = s.store.CreateSession(r.Context(), sessionID, u.ID, clientIP(r), r.UserAgent(), exp)
	s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "", "success",
		map[string]any{"mfa": true})
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_at":   exp,
		"user": map[string]any{
			"id": u.ID, "username": u.Username, "email": u.Email,
			"role": u.Role, "permissions": perms,
		},
	})
}

// issueMFAChallenge creates a short-lived challenge for the second step.
func (s *Server) issueMFAChallenge(userID int) string {
	token, err := authRandomToken(24)
	if err != nil {
		return ""
	}
	s.mfaMu.Lock()
	defer s.mfaMu.Unlock()
	// Keep the map small: drop the expired entries on every insertion.
	now := time.Now()
	for k, v := range s.mfaPending {
		if now.After(v.ExpiresAt) {
			delete(s.mfaPending, k)
		}
	}
	s.mfaPending[token] = pendingMFAToken{UserID: userID, ExpiresAt: now.Add(5 * time.Minute)}
	return token
}

// mfaUser returns the user behind a pending challenge.
func (s *Server) mfaUser(challenge string) (int, bool) {
	s.mfaMu.Lock()
	defer s.mfaMu.Unlock()
	p, ok := s.mfaPending[challenge]
	if !ok || time.Now().After(p.ExpiresAt) {
		return 0, false
	}
	return p.UserID, true
}

var _ = store.ErrNotFound
