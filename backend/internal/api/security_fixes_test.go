package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
)

func TestRateLimiterFirstRequestBurstOne(t *testing.T) {
	rl := newRateLimiter(1, 1)
	if !rl.allow("10.0.0.1", "/api/v1/auth/login") {
		t.Fatal("first request with burst=1 was rejected")
	}
	if rl.allow("10.0.0.1", "/api/v1/auth/login") {
		t.Fatal("second immediate request with burst=1 should be rejected")
	}
}

func TestCRLDisabledReturns503WithoutPanic(t *testing.T) {
	s, _ := mfaTestServer(t)
	s.crlServer = nil

	for _, handler := range []http.HandlerFunc{s.handleCRL, s.handleCRLPem} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/crl", nil)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", rec.Code)
		}
	}
}

func TestCreateAPIKeyRejectsMalformedExpires(t *testing.T) {
	s, st := mfaTestServer(t)
	u, _, err := st.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		// Create a user if none exists
		hash, _ := auth.HashPassword("StrongPass!12345", auth.DefaultPasswordPolicy(), auth.DefaultArgon2Params())
		u, err = st.CreateUser(context.Background(), "admin", "admin@example.com", hash, "admin")
		if err != nil {
			t.Fatal(err)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys",
		strings.NewReader(`{"name":"bad-exp","scopes":["certificates.read"],"expires_at":"not-a-date"}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(req.Context(), ctxPrincipal, &Principal{
		UserID:   u.ID,
		Username: u.Username,
		Role:     "admin",
		Scopes:   []string{"*"},
	}))
	rec := httptest.NewRecorder()
	s.handleCreateAPIKey(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed expires_at, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestLookupAPIKeyExcludesLockedUser(t *testing.T) {
	_, st := mfaTestServer(t)
	hash, _ := auth.HashPassword("StrongPass!12345", auth.DefaultPasswordPolicy(), auth.DefaultArgon2Params())
	u, err := st.CreateUser(context.Background(), "lockeduser", "locked@example.com", hash, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StoreAPIKey(context.Background(), u.ID, "k1", "$argon2id$v=19$m=16,t=1,p=1$c2FsdA$aGFzaA", "hz_testpref", []string{"certificates.read"}, nil); err != nil {
		t.Fatal(err)
	}

	cands, err := st.LookupAPIKeyByPrefix(context.Background(), "hz_testpref")
	if err != nil || len(cands) != 1 {
		t.Fatalf("expected 1 candidate before lock, got %d, err=%v", len(cands), err)
	}

	until := time.Now().UTC().Add(time.Hour)
	if _, err := st.DB.ExecContext(context.Background(), `UPDATE users SET locked_until = $1 WHERE id = $2`, until, u.ID); err != nil {
		t.Fatal(err)
	}

	cands, err = st.LookupAPIKeyByPrefix(context.Background(), "hz_testpref")
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("expected 0 candidates for locked user, got %d", len(cands))
	}
}
