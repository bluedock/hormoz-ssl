package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hormoz-ssl/backend/internal/store"
)

// recoveryLogin sends a recovery code for a challenge and returns the answer.
func recoveryLogin(t *testing.T, s *Server, challenge, code string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"challenge": challenge, "code": code})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/recovery", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleMFARecovery(rec, req)
	return rec
}

// TestRecoveryCodeSignsIn checks that a recovery code replaces the code of
// the authenticator app.
func TestRecoveryCodeSignsIn(t *testing.T) {
	s, st := mfaTestServer(t)
	mfaUser(t, s, st, "kim")

	codes, err := s.issueRecoveryCodes(t.Context(), userID(t, s, "kim"))
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) == 0 {
		t.Fatal("no recovery code was handed out")
	}

	token := mfaChallenge(t, s, "kim")
	rec := recoveryLogin(t, s, token, codes[0])
	if rec.Code != http.StatusOK {
		t.Fatalf("the recovery code must sign in, got status %d: %s", rec.Code, rec.Body.String())
	}
	count, err := st.CountActiveSessions(t.Context(), userID(t, s, "kim"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected one session, got %d", count)
	}
}

// TestRecoveryCodeIsSingleUse checks that a recovery code cannot be used
// twice.
func TestRecoveryCodeIsSingleUse(t *testing.T) {
	s, st := mfaTestServer(t)
	mfaUser(t, s, st, "liam")

	codes, err := s.issueRecoveryCodes(t.Context(), userID(t, s, "liam"))
	if err != nil {
		t.Fatal(err)
	}
	first := mfaChallenge(t, s, "liam")
	if rec := recoveryLogin(t, s, first, codes[0]); rec.Code != http.StatusOK {
		t.Fatalf("the first use must succeed, got status %d", rec.Code)
	}
	second := mfaChallenge(t, s, "liam")
	if rec := recoveryLogin(t, s, second, codes[0]); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a recovery code may not be used twice, got status %d", rec.Code)
	}
	count, err := st.CountActiveSessions(t.Context(), userID(t, s, "liam"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected one session, got %d", count)
	}
}

// TestWrongRecoveryCodeIsRefused checks that a code that was never handed
// out does not sign in.
func TestWrongRecoveryCodeIsRefused(t *testing.T) {
	s, st := mfaTestServer(t)
	mfaUser(t, s, st, "mia")

	token := mfaChallenge(t, s, "mia")
	rec := recoveryLogin(t, s, token, "deadbeef00")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong recovery code must be refused, got status %d", rec.Code)
	}
	count, err := st.CountActiveSessions(t.Context(), userID(t, s, "mia"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected no session, got %d", count)
	}
}

// TestRecoveryCodesAreStoredAsHashes checks that the database holds no
// plain code and that codes are stored as HMAC-SHA256.
func TestRecoveryCodesAreStoredAsHashes(t *testing.T) {
	s, st := mfaTestServer(t)
	mfaUser(t, s, st, "noah")

	codes, err := s.issueRecoveryCodes(t.Context(), userID(t, s, "noah"))
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	err = st.DB.QueryRowContext(t.Context(),
		`SELECT code_hash FROM mfa_recovery_codes WHERE user_id = $1`, userID(t, s, "noah")).Scan(&stored)
	if err != nil {
		t.Fatal(err)
	}
	if stored == codes[0] {
		t.Fatal("the recovery code is stored in plain text")
	}
	// Verify it's an HMAC-SHA256 hash (64 hex chars = 32 bytes)
	if len(stored) != 64 {
		t.Fatalf("stored hash has wrong length %d, expected 64", len(stored))
	}
	// Verify we can compute the same HMAC
	hmacKey := store.DeriveRecoveryHMACKeyForTest(s.cfg.KeyringSecret)
	expectedHash := store.HMACRecoveryCodeForTest(hmacKey, codes[0])
	if stored != expectedHash {
		t.Fatalf("stored hash does not match expected HMAC: got %s, want %s", stored, expectedHash)
	}
}

// TestMFAResetTurnsTheSecondFactorOff checks that an administrator can reset
// the second factor of a user.
func TestMFAResetTurnsTheSecondFactorOff(t *testing.T) {
	s, st := mfaTestServer(t)
	mfaUser(t, s, st, "olivia")

	codes, err := s.issueRecoveryCodes(t.Context(), userID(t, s, "olivia"))
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/1/mfa/reset", nil)
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	s.handleMFAReset(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("the reset must succeed, got status %d: %s", rec.Code, rec.Body.String())
	}

	u, err := st.GetUserByID(t.Context(), userID(t, s, "olivia"))
	if err != nil {
		t.Fatal(err)
	}
	if u.MFAEnabled {
		t.Fatal("the second factor must be off after the reset")
	}
	left, err := st.CountMFARecoveryCodes(t.Context(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("the recovery codes must be gone, got %d", left)
	}
	// The code of the reset user does not work any more.
	token := mfaChallenge(t, s, "olivia")
	if rec := recoveryLogin(t, s, token, codes[0]); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a recovery code of a reset user must be refused, got status %d", rec.Code)
	}
}
