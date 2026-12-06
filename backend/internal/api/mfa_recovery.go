package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
)

// recoveryCodeCount is the number of recovery codes that are handed out when
// the second factor is enabled.
const recoveryCodeCount = 10

// generateRecoveryCodes returns the plain codes and their hashes. The plain
// codes are shown to the user once, only the hashes are stored.
func generateRecoveryCodes() (plain []string, hashes []string, err error) {
	for i := 0; i < recoveryCodeCount; i++ {
		buf := make([]byte, 5)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		code := hex.EncodeToString(buf)
		plain = append(plain, code)
		hashes = append(hashes, auth.HashAPIKey(code))
	}
	return plain, hashes, nil
}

// handleMFARecovery completes a login with a recovery code. The code is the
// way in when the phone of the user is gone.
func (s *Server) handleMFARecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.Challenge == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the challenge and the recovery code are required")
		return
	}

	tokenHash := auth.HashAPIKey(req.Challenge)
	challenge, err := s.store.GetMFAChallenge(r.Context(), tokenHash)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_challenge", "the challenge is unknown, expired or already used")
		return
	}

	u, err := s.store.GetUserByID(r.Context(), challenge.UserID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_challenge", "the challenge is unknown, expired or already used")
		return
	}
	if u.Status != "active" {
		s.auditEvent(r, nil, "auth.login", "user", "", "denied", map[string]any{"reason": "status"})
		writeError(w, http.StatusForbidden, "account_disabled", "the account is not active")
		return
	}
	if u.LockedUntil != nil && u.LockedUntil.After(time.Now()) {
		s.auditEvent(r, nil, "auth.login", "user", "", "denied", map[string]any{"reason": "locked"})
		writeError(w, http.StatusForbidden, "account_locked", "the account is locked")
		return
	}

	code := strings.TrimSpace(req.Code)
	claimed, err := s.store.ClaimMFARecoveryCode(r.Context(), u.ID, auth.HashAPIKey(code))
	if err != nil {
		slog.Warn("failed to claim the recovery code", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not check the recovery code")
		return
	}
	if !claimed {
		s.auditEvent(r, nil, "auth.mfa_recovery", "user", "", "failure", nil)
		if failErr := s.store.RecordLoginFailure(r.Context(), u.ID,
			s.cfg.MaxLoginTries, s.cfg.LockoutWindow); failErr != nil {
			slog.Warn("failed to record the login failure", "error", failErr)
		}
		writeError(w, http.StatusUnauthorized, "invalid_recovery_code", "the recovery code is not valid")
		return
	}

	perms, err := s.store.RolePermissions(r.Context(), u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the permissions")
		return
	}
	_ = s.store.RecordLoginSuccess(r.Context(), u.ID)

	tok, sessionID, exp, err := s.tokens.Issue(u.ID, u.Username, u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not issue the token")
		return
	}
	if err := s.store.ClaimMFAChallengeForSession(r.Context(), tokenHash, sessionID, u.ID,
		clientIP(r), r.UserAgent(), exp); err != nil {
		s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "",
			"failure", map[string]any{"reason": "challenge_claimed", "mfa": true})
		writeError(w, http.StatusUnauthorized, "invalid_challenge", "the challenge is unknown, expired or already used")
		return
	}
	s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "",
		"success", map[string]any{"mfa": true, "recovery": true})
	setSessionCookie(w, tok, exp, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, sessionResponse(tok, exp, u.ID, u.Username, u.Email, u.Role, perms, browserClient(r)))
}

// handleMFAReset turns the second factor of a user off. An administrator
// uses it when the phone of the user is gone and no recovery code is left.
func (s *Server) handleMFAReset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user id")
		return
	}
	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "the user does not exist")
		return
	}
	if err := s.store.DisableTOTP(ctx, u.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not turn the second factor off")
		return
	}
	if err := s.store.DeleteMFARecoveryCodes(ctx, u.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not remove the recovery codes")
		return
	}
	if err := s.store.RevokeAllUserSessions(ctx, u.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke the sessions")
		return
	}
	s.auditEvent(r, s.principal(r), "user.mfa_reset", "user", fmt.Sprint(u.ID), "success",
		map[string]any{"username": u.Username})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "reset",
		"mfa_enabled": false,
		"message":     "the second factor was turned off and the sessions were revoked",
	})
}

// issueRecoveryCodes hands out a new set of recovery codes for a user and
// stores their hashes.
func (s *Server) issueRecoveryCodes(ctx context.Context, userID int) ([]string, error) {
	plain, hashes, err := generateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := s.store.StoreMFARecoveryCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return plain, nil
}

// recoveryCodeCountForUser returns the number of recovery codes that are
// still usable.
func (s *Server) recoveryCodeCountForUser(ctx context.Context, userID int) int {
	count, err := s.store.CountMFARecoveryCodes(ctx, userID)
	if err != nil {
		slog.Warn("failed to count the recovery codes", "error", err)
		return 0
	}
	return count
}
