package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hormoz-ssl/backend/internal/config"
	hormozcrypto "github.com/hormoz-ssl/backend/internal/crypto"
)

func TestSealDNSNotesEncryptsTheCredential(t *testing.T) {
	t.Setenv("HORMOZ_KEYRING_SALT", base64.RawStdEncoding.EncodeToString([]byte("test-salt-123456")))
	t.Setenv("HORMOZ_CONFIG_DIR", t.TempDir())
	kr, _, err := hormozcrypto.NewSealer(hormozcrypto.BackendSoftware,
		"a-very-long-test-keyring-secret!", hormozcrypto.PKCS11Config{})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{keyring: kr}

	const token = "a-dns-provider-token-that-is-secret"
	notes := `{"provider":"cloudflare","token":"` + token + `","zone":"example.com"}`
	sealedNotes, err := s.sealDNSNotes(notes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealedNotes, token) {
		t.Fatal("the plaintext credential survived in the domain notes")
	}

	var settings struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(sealedNotes), &settings); err != nil {
		t.Fatal(err)
	}
	opened, err := openKey(kr, settings.Token)
	if err != nil {
		t.Fatalf("the sealed credential cannot be opened: %v", err)
	}
	if string(opened) != token {
		t.Fatalf("the credential changed: got %q", opened)
	}

	// Re-saving must not replace a good seal with a user-supplied value.
	again, err := s.sealDNSNotes(sealedNotes)
	if err != nil {
		t.Fatal(err)
	}
	if again != sealedNotes {
		t.Fatal("an already sealed credential was changed")
	}

	// Notes that are not DNS settings are kept verbatim.
	const manual = "create a TXT record with the value from the dashboard"
	if out, err := s.sealDNSNotes(manual); err != nil || out != manual {
		t.Fatalf("free-form notes changed: %q, %v", out, err)
	}
}

func TestRateLimiterUsesAPerAPIKeyBucket(t *testing.T) {
	rl := newRateLimiter(1000, 10000)
	for i := 0; i < 200; i++ {
		if !rl.allow("apikey:first", "/api/v1/overview", true) {
			t.Fatalf("request %d was limited before the API key burst was exhausted", i+1)
		}
	}
	if rl.allow("apikey:first", "/api/v1/overview", true) {
		t.Fatal("a request past the per-API-key burst was allowed")
	}
	if !rl.allow("apikey:second", "/api/v1/overview", true) {
		t.Fatal("a different API key must have its own bucket")
	}
	if !rl.allow("apikey:first", "/api/v1/overview", false) {
		t.Fatal("an IP request must not consume an API key bucket")
	}
}

func TestRequestIDMiddlewarePropagatesAndValidates(t *testing.T) {
	s := &Server{}
	var seen string
	h := s.requestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = requestIDFrom(r)
		w.WriteHeader(http.StatusOK)
	}))

	for _, tc := range []struct {
		inbound string
		want    string
	}{
		{inbound: "client-supplied.1", want: "client-supplied.1"},
		{inbound: "bad\nid", want: ""},
		{inbound: "", want: ""},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		if tc.inbound != "" {
			req.Header.Set("X-Request-ID", tc.inbound)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if seen == "" {
			t.Fatal("no request ID reached the handler")
		}
		if !validRequestID(seen) {
			t.Fatalf("generated request ID is not an opaque token: %q", seen)
		}
		if tc.want != "" && seen != tc.want {
			t.Fatalf("inbound request ID was not propagated: got %q want %q", seen, tc.want)
		}
		if got := rec.Header().Get("X-Request-ID"); got != seen {
			t.Fatalf("response header %q does not match the log ID %q", got, seen)
		}
	}
}

func TestMetricsAccessIsRestricted(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	for _, tc := range []struct {
		remote string
		want   bool
	}{
		{remote: "203.0.113.5:1234", want: false},
		{remote: "10.1.2.3:1234", want: true},
		{remote: "127.0.0.1:1234", want: true},
	} {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = tc.remote
		if got := s.metricsAllowed(req); got != tc.want {
			t.Errorf("remote %s: allowed=%v want %v", tc.remote, got, tc.want)
		}
	}

	s.cfg.MetricsToken = "a-very-long-metrics-token"
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "10.1.2.3:1234"
	if s.metricsAllowed(req) {
		t.Fatal("a configured metrics token was not required")
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.MetricsToken)
	if !s.metricsAllowed(req) {
		t.Fatal("the correct metrics token was rejected")
	}
	req.Header.Set("Authorization", "Bearer wrong")
	if s.metricsAllowed(req) {
		t.Fatal("a wrong metrics token was accepted")
	}
}
