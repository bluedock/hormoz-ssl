package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/mfa"
	"github.com/hormoz-ssl/backend/internal/store"
)

// handleMFAEnroll starts the enrolment of a time-based one-time password.
//
// The secret is returned once, together with the otpauth:// URI that the
// authenticator app scans. It is only stored when the user confirms it with
// a valid code.
func (s *Server) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	p := s.principal(r)
	// Enrolling must never be possible with a stolen session alone, so the
	// password is always required. When the second factor is already
	// enabled, a valid code of it is required as well.
	u, hash, err := s.store.GetUserByIDWithHash(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the user")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "reauth_required", "the password is required to enroll MFA")
		return
	}
	ok, _ := auth.VerifyPassword(req.Password, hash)
	if !ok {
		s.auditEvent(r, p, "user.mfa_enroll", "user", "", "failure", map[string]any{"reason": "bad_password"})
		_ = s.store.RecordLoginFailure(r.Context(), p.UserID, s.cfg.MaxLoginTries, s.cfg.LockoutWindow)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "the password is incorrect")
		return
	}
	if u.MFAEnabled {
		if req.Code == "" {
			writeError(w, http.StatusBadRequest, "reauth_required", "password and current code are required to re-enroll MFA")
			return
		}
		secret, err := s.totpForUser(r, p.UserID)
		if err != nil || mfa.Verify(mfa.Secret(secret), req.Code, time.Now()) != nil {
			writeError(w, http.StatusUnauthorized, "invalid_code", "the code is not valid")
			return
		}
	}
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
	// The secret is kept in the pending column until it is confirmed.
	if err := s.store.SetPendingTOTP(r.Context(), p.UserID, sealed); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store the TOTP secret")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":  string(secret),
		"uri":     mfa.ProvisioningURI(secret, p.Username, "Hormoz SSL"),
		"issuer":  "Hormoz SSL",
		"account": p.Username,
		"digits":  mfa.Digits,
		"period":  mfa.Period,
	})
}

// handleMFAConfirm confirms the enrolment with the first valid code.
func (s *Server) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	p := s.principal(r)
	sealed, err := s.store.GetPendingTOTP(r.Context(), p.UserID)
	if err != nil || sealed == "" {
		writeError(w, http.StatusBadRequest, "no_pending_enrolment",
			"start the enrolment before confirming it")
		return
	}
	plain, err := s.keyring.OpenAndUnwrap(sealed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the TOTP secret")
		return
	}
	if err := mfa.Verify(mfa.Secret(plain), req.Code, time.Now()); err != nil {
		s.auditEvent(r, p, "user.mfa_confirm", "user", "", "failure", nil)
		writeError(w, http.StatusUnauthorized, "invalid_code", "the code is not valid")
		return
	}
	if err := s.store.EnableTOTP(r.Context(), p.UserID, sealed); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not enable the second factor")
		return
	}
	// The recovery codes are the way in when the phone of the user is
	// gone. They are shown once, only their hash is stored.
	codes, err := s.issueRecoveryCodes(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store the recovery codes")
		return
	}
	s.auditEvent(r, p, "user.mfa_enable", "user", "", "success", map[string]any{"recovery_codes": len(codes)})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "enabled",
		"mfa_enabled":    true,
		"recovery_codes": codes,
	})
}

// handleMFADisable turns the second factor off after a password check.
func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	p := s.principal(r)
	u, hash, err := s.store.GetUserByUsername(r.Context(), p.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load the user")
		return
	}
	// Prevent disabling MFA when global policy requires it.
	if s.cfg.MFARequired {
		writeError(w, http.StatusForbidden, "mfa_required", "MFA cannot be disabled when global policy requires it")
		return
	}
	ok, _ := auth.VerifyPassword(req.Password, hash)
	if !ok {
		_ = s.store.RecordLoginFailure(r.Context(), u.ID, s.cfg.MaxLoginTries, s.cfg.LockoutWindow)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "the password is incorrect")
		return
	}
	secret, err := s.store.GetTOTP(r.Context(), u.ID)
	if err != nil || secret == "" {
		writeError(w, http.StatusBadRequest, "mfa_not_enabled", "the second factor is not enabled")
		return
	}
	plain, err := s.keyring.OpenAndUnwrap(secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the TOTP secret")
		return
	}
	if err := mfa.Verify(mfa.Secret(plain), req.Code, time.Now()); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_code", "the code is not valid")
		return
	}
	if err := s.store.DisableTOTP(r.Context(), u.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not disable the second factor")
		return
	}
	// Revoke all sessions when MFA is disabled (security: MFA change = revoke sessions)
	if err := s.store.RevokeAllUserSessions(r.Context(), u.ID); err != nil {
		s.auditEvent(r, p, "user.mfa_disable", "user", "", "failure", map[string]any{"reason": "revoke_failed"})
		writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke sessions after MFA disable")
		return
	}
	s.auditEvent(r, p, "user.mfa_disable", "user", "", "success", map[string]any{"sessions_revoked": true})
	writeJSON(w, http.StatusOK, map[string]any{"status": "disabled", "mfa_enabled": false, "message": "MFA disabled, all sessions revoked"})
}

// handleMFASetup builds a one-time setup URL for the authenticator app.
func (s *Server) handleMFASetup(w http.ResponseWriter, r *http.Request) {
	p := s.principal(r)
	u, err := s.store.GetUserByID(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mfa_enabled":         u.MFAEnabled,
		"issuer":              "Hormoz SSL",
		"account":             u.Username,
		"recovery_codes_left": s.recoveryCodeCountForUser(r.Context(), u.ID),
	})
}

// mfaRequired reports whether the login flow must ask for a code.
func (s *Server) mfaRequired(r *http.Request, userID int) bool {
	u, err := s.store.GetUserByID(r.Context(), userID)
	if err != nil {
		return false
	}
	return u.MFAEnabled
}

// totpForUser returns the decrypted TOTP secret of a user.
func (s *Server) totpForUser(r *http.Request, userID int) (string, error) {
	sealed, err := s.store.GetTOTP(r.Context(), userID)
	if err != nil || sealed == "" {
		return "", store.ErrNotFound
	}
	plain, err := s.keyring.OpenAndUnwrap(sealed)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// intFromString is a small helper for the query parameters.
func intFromString(v string, def int) int {
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}
