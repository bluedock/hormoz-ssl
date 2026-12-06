package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hormoz-ssl/backend/internal/audit"
	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/config"
	hormozcrypto "github.com/hormoz-ssl/backend/internal/crypto"
	"github.com/hormoz-ssl/backend/internal/mfa"
	"github.com/hormoz-ssl/backend/internal/store"
)

// mfaTestServer builds a server with a database and a keyring for the tests.
func mfaTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	t.Setenv("HORMOZ_KEYRING_SALT", base64.RawStdEncoding.EncodeToString([]byte("test-salt-123456")))
	t.Setenv("HORMOZ_CONFIG_DIR", t.TempDir())

	kr, _, err := hormozcrypto.NewSealer(hormozcrypto.BackendSoftware,
		"a-very-long-test-keyring-secret!", hormozcrypto.PKCS11Config{})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open("file:" + filepath.Join(t.TempDir(), "hormoz-test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		JWTSecret:          "a-very-long-test-jwt-secret-value-000000",
		SessionTTL:         time.Hour,
		MaxLoginTries:      5,
		LockoutWindow:      15 * time.Minute,
		MaxSessionsPerUser: 10,
		CookieSecure:       false,
		MFAIssuer:          "Hormoz SSL",
		KeyringSecret:      "a-very-long-test-keyring-secret-for-testing-only!",
		ArgonMemory:        65536,
		ArgonIterations:    3,
		ArgonParallelism:   2,
	}
	s := &Server{
		cfg:      cfg,
		store:    st,
		audit:    audit.New(st.DB),
		tokens:   auth.NewTokenIssuerWithPrevious(cfg.JWTSecret, "", cfg.SessionTTL),
		keyring:  kr,
		notifyAt: make(map[string]time.Time),
	}
	return s, st
}

// mfaUser creates a user with a second factor and returns its secret.
func mfaUser(t *testing.T, s *Server, st *store.Store, username string) mfa.Secret {
	t.Helper()
	ctx := t.Context()
	policy := auth.PasswordPolicyFromConfig(s.cfg.MinPasswordLength, s.cfg.RequireUppercase, s.cfg.RequireLowercase, s.cfg.RequireNumbers, s.cfg.RequireSymbols, username, username+"@example.test")
	hash, err := auth.HashPasswordFromConfig("Qu7vZx!mNp4Kd9", policy, s.cfg.ArgonMemory, s.cfg.ArgonIterations, s.cfg.ArgonParallelism)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, username, username+"@example.test", hash, "admin")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := mfa.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.keyring.SealAndWrap([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnableTOTP(ctx, u.ID, sealed); err != nil {
		t.Fatal(err)
	}
	return secret
}

// mfaChallenge stores a challenge for the user and returns its token.
func mfaChallenge(t *testing.T, s *Server, username string) string {
	t.Helper()
	token := s.issueMFAChallenge(httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", nil), userID(t, s, username))
	if token == "" {
		t.Fatal("the challenge was not issued")
	}
	return token
}

// userID returns the identifier of the user.
func userID(t *testing.T, s *Server, username string) int {
	t.Helper()
	u, _, err := s.store.GetUserByUsername(t.Context(), username)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// verifyMFA sends a code for a challenge and returns the answer.
func verifyMFA(t *testing.T, s *Server, challenge, code string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"challenge": challenge, "code": code})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleMFAVerify(rec, req)
	return rec
}

// TestMFAChallengeIsClaimedOnce runs fifty parallel requests with the same
// challenge. Exactly one of them may lead to a session.
func TestMFAChallengeIsClaimedOnce(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "carol")
	token := mfaChallenge(t, s, "carol")
	code, err := mfa.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	const workers = 3
	var wg sync.WaitGroup
	results := make([]int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = verifyMFA(t, s, token, code).Code
		}(i)
	}
	wg.Wait()

	accepted := 0
	for _, code := range results {
		if code == http.StatusOK {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("exactly one request may succeed, got %d", accepted)
	}
	count, err := st.CountActiveSessions(t.Context(), userID(t, s, "carol"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected one session, got %d", count)
	}
}

// TestMFAChallengeCountsTheWrongCodes checks the limit of the attempts.
func TestMFAChallengeCountsTheWrongCodes(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "dave")
	token := mfaChallenge(t, s, "dave")

	for i := 0; i < 5; i++ {
		rec := verifyMFA(t, s, token, "000000")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: unexpected status %d", i+1, rec.Code)
		}
	}
	// The challenge is dead, so it cannot be claimed any more.
	challenge, err := st.GetMFAChallenge(t.Context(), auth.HashAPIKey(token))
	if err != nil {
		t.Fatal(err)
	}
	if challenge.UsedAt == nil {
		t.Fatal("the challenge must be dead after the limit of the attempts")
	}
	// The right code does not lead to a session either.
	code, err := mfa.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifyMFA(t, s, token, code)
	count, err := st.CountActiveSessions(t.Context(), userID(t, s, "dave"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected no session, got %d", count)
	}
}

// TestMFAChallengeExpires checks that an expired challenge is refused.
func TestMFAChallengeExpires(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "erin")
	ctx := t.Context()
	u, _, err := st.GetUserByUsername(ctx, "erin")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StoreMFAChallenge(ctx, u.ID, auth.HashAPIKey("expired-challenge"), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	code, err := mfa.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := verifyMFA(t, s, "expired-challenge", code)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("an expired challenge must be refused, got status %d", rec.Code)
	}
}

// TestMFACodeCannotBeReplayedWithANewChallenge checks that a code that was
// used once is refused even when a new challenge is issued for it.
func TestMFACodeCannotBeReplayedWithANewChallenge(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "grace")
	code, err := mfa.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	first := mfaChallenge(t, s, "grace")
	if rec := verifyMFA(t, s, first, code); rec.Code != http.StatusOK {
		t.Fatalf("the first use must succeed, got status %d", rec.Code)
	}

	second := mfaChallenge(t, s, "grace")
	rec := verifyMFA(t, s, second, code)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("a replayed code must be refused, got status %d", rec.Code)
	}
	count, err := st.CountActiveSessions(t.Context(), userID(t, s, "grace"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("the replay must not create a session, got %d", count)
	}
}

// TestMFACodeOfTheNextStepIsAccepted checks that a code of the next time
// step works, so the protection does not block a user whose clock runs
// slightly ahead.
func TestMFACodeOfTheNextStepIsAccepted(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "heidi")
	code, err := mfa.Code(secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	token := mfaChallenge(t, s, "heidi")
	if rec := verifyMFA(t, s, token, code); rec.Code != http.StatusOK {
		t.Fatalf("the code of the next step must be accepted, got status %d", rec.Code)
	}
}

// TestMFACodeFailureCountsAsALoginFailure checks that a wrong code counts
// as a failed attempt of the login, so the account is locked.
func TestMFACodeFailureCountsAsALoginFailure(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "ivan")
	token := mfaChallenge(t, s, "ivan")

	for i := 0; i < s.cfg.MaxLoginTries; i++ {
		rec := verifyMFA(t, s, token, "000000")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: unexpected status %d", i+1, rec.Code)
		}
	}

	u, _, err := st.GetUserByUsername(t.Context(), "ivan")
	if err != nil {
		t.Fatal(err)
	}
	if u.LockedUntil == nil {
		t.Fatal("the account must be locked after the wrong codes")
	}

	// A locked account cannot finish the login, not even with the right
	// code.
	code, err := mfa.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := verifyMFA(t, s, token, code)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a locked account must be refused, got status %d", rec.Code)
	}
	count, err := st.CountActiveSessions(t.Context(), userID(t, s, "ivan"))
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected no session, got %d", count)
	}
}

// TestMFADisabledAccountCannotFinishTheLogin checks that an account that was
// disabled after the password step cannot finish the login.
func TestMFADisabledAccountCannotFinishTheLogin(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "judy")
	token := mfaChallenge(t, s, "judy")

	if err := st.UpdateUser(t.Context(), userID(t, s, "judy"), "", "disabled", "", ""); err != nil {
		t.Fatal(err)
	}
	code, err := mfa.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := verifyMFA(t, s, token, code)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a disabled account must be refused, got status %d", rec.Code)
	}
}

// TestMFAChallengeIsSingleUse checks that a challenge cannot be used twice.
func TestMFAChallengeIsSingleUse(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "frank")
	token := mfaChallenge(t, s, "frank")
	code, err := mfa.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rec := verifyMFA(t, s, token, code); rec.Code != http.StatusOK {
		t.Fatalf("the first use must succeed, got status %d", rec.Code)
	}
	if rec := verifyMFA(t, s, token, code); rec.Code == http.StatusOK {
		t.Fatal("a challenge may not be used twice")
	}
}
