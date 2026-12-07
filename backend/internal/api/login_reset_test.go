package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/mfa"
)

func postJSON(t *testing.T, h http.HandlerFunc, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestLoginUnknownUserReturnsUnauthorized(t *testing.T) {
	s, _ := mfaTestServer(t)
	rec := postJSON(t, s.handleLogin, "/api/v1/auth/login", loginRequest{
		Username: "does-not-exist", Password: "Qu7vZx!mNp4Kd9",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user must return 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestValidTOTPCodeDoesNotIncrementFailures(t *testing.T) {
	s, st := mfaTestServer(t)
	secret := mfaUser(t, s, st, "valid-code")
	token := mfaChallenge(t, s, "valid-code")
	code, err := mfa.Code(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := verifyMFA(t, s, token, code)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid code must succeed, got %d: %s", rec.Code, rec.Body.String())
	}
	c, err := st.GetMFAChallenge(t.Context(), auth.HashAPIKey(token))
	if err != nil {
		t.Fatal(err)
	}
	if c.FailedAttempts != 0 {
		t.Fatalf("a valid code increased the failure counter to %d", c.FailedAttempts)
	}
}

func TestPasswordResetTokenIsSingleUseUnderConcurrency(t *testing.T) {
	s, st := mfaTestServer(t)
	st.CreateUser(t.Context(), "reset-user", "reset@example.test", "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$c2FsdA", "viewer")
	token, err := auth.RandomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	hash := auth.HashAPIKey(token)
	if err := st.StorePasswordResetToken(t.Context(), 1, hash, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	s.cfg.ArgonMemory = 16384
	const workers = 2
	var wg sync.WaitGroup
	codes := make([]int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = postJSON(t, s.handlePasswordResetConfirm, "/api/v1/auth/password/reset/confirm",
				passwordResetConfirm{Token: token, Password: "Qu7vZx!mNp4Kd9"}).Code
		}(i)
	}
	wg.Wait()

	ok := 0
	for _, c := range codes {
		if c == http.StatusOK {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("exactly one reset must succeed, got %d; codes=%v", ok, codes)
	}
}
