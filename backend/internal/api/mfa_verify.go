package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/mfa"
)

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

	// First check if the challenge exists and is valid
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
	// The password step checked the state of the account, but the account
	// may have been disabled or locked in between. A locked account must
	// not be able to finish the login with the second factor.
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
	if !u.MFAEnabled {
		writeError(w, http.StatusUnauthorized, "mfa_not_enabled", "the second factor is not enabled")
		return
	}

	secret, err := s.totpForUser(r, challenge.UserID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "mfa_not_enabled", "the second factor is not enabled")
		return
	}

	// Spend one attempt atomically BEFORE verifying the code.
	// This closes the parallel-guess race.
	_, invalidate, failErr := s.store.RecordMFAFailure(r.Context(), tokenHash)
	if failErr != nil {
		slog.Warn("failed to record the MFA failure", "error", failErr)
	}

	// The code is checked against the secret of the user. A wrong code
	// counts as an attempt of the challenge and kills it when the limit is
	// reached.
	step, err := mfa.VerifyStep(mfa.Secret(secret), req.Code, time.Now())
	if err != nil {
		s.auditEvent(r, nil, "auth.mfa", "user", "", "failure", nil)

		// If max attempts reached, invalidate the challenge now.
		if invalidate {
			if invalidated, invErr := s.store.InvalidateMFAChallengeIfMaxed(r.Context(), tokenHash); invErr != nil {
				slog.Warn("failed to invalidate the MFA challenge", "error", invErr)
			} else if invalidated {
				s.auditEvent(r, nil, "auth.mfa", "user", "", "failure", map[string]any{"reason": "max_failed_attempts", "challenge_invalidated": true})
			}
		}

		// A wrong code is a failed attempt of the login, so the account
		// is locked when the limit is reached. Without this the second
		// factor could be guessed without a limit.
		if failErr := s.store.RecordLoginFailure(r.Context(), challenge.UserID,
			s.cfg.MaxLoginTries, s.cfg.LockoutWindow); failErr != nil {
			slog.Warn("failed to record the login failure", "error", failErr)
		}

		writeError(w, http.StatusUnauthorized, "invalid_code", "the code is not valid")
		return
	}

	perms, err := s.store.RolePermissions(r.Context(), u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the permissions")
		return
	}
	// The time step of the code is stored on the user, so a code that was
	// already used cannot be used again, not even with a new challenge.
	claimed, err := s.store.ClaimTOTPStep(r.Context(), u.ID, step)
	if err != nil {
		slog.Warn("failed to record the MFA step", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not record the second factor")
		return
	}
	if !claimed {
		s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.mfa", "user", "", "failure", map[string]any{"reason": "code_replayed"})
		writeError(w, http.StatusUnauthorized, "invalid_code", "the code has already been used")
		return
	}

	_ = s.store.RecordLoginSuccess(r.Context(), u.ID)

	tok, sessionID, exp, err := s.tokens.Issue(u.ID, u.Username, u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not issue the token")
		return
	}
	// The challenge is claimed and the session is written in one
	// transaction. A code that is sent twice therefore leads to one
	// session only.
	if err := s.store.ClaimMFAChallengeForSession(r.Context(), tokenHash, sessionID, u.ID, clientIP(r), r.UserAgent(), exp); err != nil {
		s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "", "failure", map[string]any{"reason": "challenge_claimed", "mfa": true})
		writeError(w, http.StatusUnauthorized, "invalid_challenge", "the challenge is unknown, expired or already used")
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
	token, err := auth.RandomToken(24)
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

// issueMFAEnrollmentToken creates a short-lived enrollment token for MFA enrollment.
// The token is stored in the database so it survives restarts and works across instances.
func (s *Server) issueMFAEnrollmentToken(r *http.Request, userID int) string {
	token, err := auth.RandomToken(32)
	if err != nil {
		return ""
	}
	tokenHash := auth.HashAPIKey(token)
	expiresAt := time.Now().Add(10 * time.Minute)
	if err := s.store.StoreMFAEnrollmentToken(r.Context(), userID, tokenHash, expiresAt); err != nil {
		slog.Warn("failed to store MFA enrollment token", "user_id", userID, "error", err)
		return ""
	}
	return token
}

// handleMFAEnrollWithToken allows MFA enrollment using an enrollment token (no session required).
// This is used when MFA is required by policy but the user hasn't enrolled yet.
func (s *Server) handleMFAEnrollWithToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollmentToken string `json:"enrollment_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.EnrollmentToken == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "enrollment token is required")
		return
	}

	tokenHash := auth.HashAPIKey(req.EnrollmentToken)
	userID, err := s.store.ValidateMFAEnrollmentToken(r.Context(), tokenHash)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_enrollment_token", "the enrollment token is invalid, expired or already used")
		return
	}

	// The enrollment token is valid, proceed with MFA enrollment
	secret, err := mfa.GenerateSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not generate a TOTP secret")
		return
	}
	sealed, err := s.keyring.SealAndWrap([]byte(secret))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not protect the TOTP secret")
		return
	}
	if err := s.store.SetPendingTOTP(r.Context(), userID, sealed); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store the TOTP secret")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":  string(secret),
		"uri":     mfa.ProvisioningURI(secret, "", "Hormoz SSL"),
		"issuer":  "Hormoz SSL",
		"account": "",
		"digits":  mfa.Digits,
		"period":  mfa.Period,
	})
}

// handleMFAConfirmWithToken confirms MFA enrollment using an enrollment token.
// The enrollment token is only consumed AFTER successful TOTP verification.
func (s *Server) handleMFAConfirmWithToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollmentToken string `json:"enrollment_token"`
		Code            string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.EnrollmentToken == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "enrollment token and code are required")
		return
	}

	tokenHash := auth.HashAPIKey(req.EnrollmentToken)

	// First validate the token without consuming it
	userID, err := s.store.ValidateMFAEnrollmentToken(r.Context(), tokenHash)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_enrollment_token", "the enrollment token is invalid, expired or already used")
		return
	}

	sealed, err := s.store.GetPendingTOTP(r.Context(), userID)
	if err != nil || sealed == "" {
		writeError(w, http.StatusBadRequest, "no_pending_enrolment", "start the enrolment before confirming it")
		return
	}
	plain, err := s.keyring.OpenAndUnwrap(sealed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the TOTP secret")
		return
	}
	if err := mfa.Verify(mfa.Secret(plain), req.Code, time.Now()); err != nil {
		s.auditEvent(r, nil, "auth.mfa_confirm", "user", "", "failure", nil)

		// Record the failure for the enrollment token
		_, invalidate, failErr := s.store.RecordMFAEnrollmentFailure(r.Context(), tokenHash)
		if failErr != nil {
			slog.Warn("failed to record MFA enrollment failure", "error", failErr)
		} else if invalidate {
			s.auditEvent(r, nil, "auth.mfa_confirm", "user", "", "failure", map[string]any{"reason": "max_failed_attempts", "token_invalidated": true})
		}

		writeError(w, http.StatusUnauthorized, "invalid_code", "the code is not valid")
		return
	}

	// Only consume the enrollment token AFTER successful TOTP verification
	userID, err = s.store.ClaimMFAEnrollmentToken(r.Context(), tokenHash)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_enrollment_token", "the enrollment token is invalid, expired or already used")
		return
	}
	if err := s.store.EnableTOTP(r.Context(), userID, sealed); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not enable the second factor")
		return
	}
	s.auditEvent(r, nil, "auth.mfa_enable", "user", "", "success", nil)

	// The recovery codes are the way in when the phone of the user is
	// gone. They are shown once, only their hash is stored.
	codes, err := s.issueRecoveryCodes(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store the recovery codes")
		return
	}

	// Now issue a proper session since MFA is enrolled
	u, err := s.store.GetUserByID(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the user")
		return
	}
	perms, err := s.store.RolePermissions(r.Context(), u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load permissions")
		return
	}
	tok, sessionID, exp, err := s.tokens.Issue(u.ID, u.Username, u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not issue token")
		return
	}
	if err := s.store.CreateSession(r.Context(), sessionID, u.ID, clientIP(r), r.UserAgent(), exp); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create session")
		return
	}
	s.auditEvent(r, &Principal{UserID: u.ID, Username: u.Username}, "auth.login", "user", "", "success", map[string]any{"mfa": true})
	setSessionCookie(w, tok, exp, s.cfg.CookieSecure)
	answer := sessionResponse(tok, exp, u.ID, u.Username, u.Email, u.Role, perms, browserClient(r))
	answer["mfa_enabled"] = true
	answer["recovery_codes"] = codes
	writeJSON(w, http.StatusOK, answer)
}
