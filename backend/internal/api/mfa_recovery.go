package api

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/mfa"
)

// recoveryCodeCount is the number of recovery codes that are handed out when
// the second factor is enabled.
const recoveryCodeCount = 10

// generateRecoveryCodes returns the plain codes (groups of 5 base32 chars, 4 groups = 100 bits)
// and their HMAC-SHA256 hashes keyed by the keyring secret.
func (s *Server) generateRecoveryCodes() (plain []string, err error) {
	const groupsPerCode = 4
	const charsPerGroup = 5
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

	for i := 0; i < recoveryCodeCount; i++ {
		buf := make([]byte, groupsPerCode*charsPerGroup)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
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
	return plain, nil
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

	// Spend one attempt atomically BEFORE verifying the recovery code.
	// This closes the parallel-guess race.
	_, invalidate, failErr := s.store.RecordMFAFailure(r.Context(), tokenHash)
	if failErr != nil {
		slog.Warn("failed to record the MFA failure", "error", failErr)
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
	claimed, err := s.store.ClaimMFARecoveryCode(r.Context(), u.ID, code, s.cfg.KeyringSecret)
	if err != nil {
		slog.Warn("failed to claim the recovery code", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not check the recovery code")
		return
	}
	if !claimed {
		s.auditEvent(r, nil, "auth.mfa_recovery", "user", "", "failure", nil)
		// If max attempts reached, invalidate the challenge now.
		if invalidate {
			if invalidated, invErr := s.store.InvalidateMFAChallengeIfMaxed(r.Context(), tokenHash); invErr != nil {
				slog.Warn("failed to invalidate the MFA challenge", "error", invErr)
			} else if invalidated {
				s.auditEvent(r, nil, "auth.mfa", "user", "", "failure", map[string]any{"reason": "max_failed_attempts", "challenge_invalidated": true})
			}
		}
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

// handleMFARecoveryCodesRegenerate generates a new set of recovery codes for
// the authenticated user, invalidating the old ones. Requires password + current TOTP.
func (s *Server) handleMFARecoveryCodesRegenerate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.Password == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "password and current TOTP code are required")
		return
	}

	p := s.principal(r)
	u, hash, err := s.store.GetUserByIDWithHash(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the user")
		return
	}
	if !u.MFAEnabled {
		writeError(w, http.StatusBadRequest, "mfa_not_enabled", "the second factor is not enabled")
		return
	}

	ok, _ := auth.VerifyPassword(req.Password, hash)
	if !ok {
		s.auditEvent(r, p, "user.mfa_recovery_regenerate", "user", "", "failure", map[string]any{"reason": "bad_password"})
		_ = s.store.RecordLoginFailure(r.Context(), u.ID, s.cfg.MaxLoginTries, s.cfg.LockoutWindow)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "the password is incorrect")
		return
	}

	secret, err := s.totpForUser(r, u.ID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "mfa_not_enabled", "the second factor is not enabled")
		return
	}
	if err := mfa.Verify(mfa.Secret(secret), req.Code, time.Now()); err != nil {
		s.auditEvent(r, p, "user.mfa_recovery_regenerate", "user", "", "failure", map[string]any{"reason": "bad_code"})
		_ = s.store.RecordLoginFailure(r.Context(), u.ID, s.cfg.MaxLoginTries, s.cfg.LockoutWindow)
		writeError(w, http.StatusUnauthorized, "invalid_code", "the code is not valid")
		return
	}

	codes, err := s.generateRecoveryCodes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not generate recovery codes")
		return
	}
	if err := s.store.StoreMFARecoveryCodes(r.Context(), u.ID, codes, s.cfg.KeyringSecret); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store the recovery codes")
		return
	}

	s.auditEvent(r, p, "user.mfa_recovery_regenerate", "user", "", "success", map[string]any{"codes_generated": len(codes)})
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes": codes,
		"message":        "Old recovery codes have been invalidated. Save these new codes now; they are not shown again.",
	})
}

// issueRecoveryCodes hands out a new set of recovery codes for a user and
// stores their HMAC hashes.
func (s *Server) issueRecoveryCodes(ctx context.Context, userID int) ([]string, error) {
	plain, err := s.generateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := s.store.StoreMFARecoveryCodes(ctx, userID, plain, s.cfg.KeyringSecret); err != nil {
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
