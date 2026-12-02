package ca

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// buildBinding makes the binding of an account the way a client of the
// standard protocol does it.
func buildBinding(t *testing.T, kid, secret, url string, accountJWK map[string]any) EABRequest {
	t.Helper()

	protected := map[string]any{"alg": "HS256", "kid": kid, "url": url}
	protectedRaw, _ := json.Marshal(protected)
	protectedB64 := b64u(protectedRaw)

	payloadRaw, _ := json.Marshal(accountJWK)
	payloadB64 := b64u(payloadRaw)

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(protectedB64 + "." + payloadB64))

	return EABRequest{
		Protected: protectedB64,
		Payload:   payloadB64,
		Signature: b64u(mac.Sum(nil)),
	}
}

func TestVerifyEAB(t *testing.T) {
	key := EABKey{ID: "eab-test", HMAC: "the-secret"}
	url := "https://ca.hormoz-ssl.local:9443/acme/acme-eab/new-account"
	jwk := map[string]any{"crv": "P-256", "kty": "EC", "x": "abc", "y": "def"}

	t.Run("a good binding passes", func(t *testing.T) {
		req := buildBinding(t, key.ID, key.HMAC, url, jwk)
		if err := VerifyEAB(key, req, url); err != nil {
			t.Fatalf("the binding was refused: %v", err)
		}
	})

	t.Run("a wrong secret fails", func(t *testing.T) {
		req := buildBinding(t, key.ID, "another-secret", url, jwk)
		if err := VerifyEAB(key, req, url); err == nil {
			t.Fatal("the binding with a wrong secret was accepted")
		}
	})

	t.Run("another key fails", func(t *testing.T) {
		req := buildBinding(t, "eab-other", key.HMAC, url, jwk)
		if err := VerifyEAB(key, req, url); err == nil {
			t.Fatal("the binding of another key was accepted")
		}
	})

	t.Run("another address fails", func(t *testing.T) {
		req := buildBinding(t, key.ID, key.HMAC, "https://other.example/new-account", jwk)
		if err := VerifyEAB(key, req, url); err == nil {
			t.Fatal("the binding of another address was accepted")
		}
	})

	t.Run("a nonce fails", func(t *testing.T) {
		protected := map[string]any{"alg": "HS256", "kid": key.ID, "url": url, "nonce": "abc"}
		protectedRaw, _ := json.Marshal(protected)
		protectedB64 := b64u(protectedRaw)
		payloadRaw, _ := json.Marshal(jwk)
		payloadB64 := b64u(payloadRaw)
		mac := hmac.New(sha256.New, []byte(key.HMAC))
		mac.Write([]byte(protectedB64 + "." + payloadB64))
		req := EABRequest{Protected: protectedB64, Payload: payloadB64, Signature: b64u(mac.Sum(nil))}
		if err := VerifyEAB(key, req, url); err == nil {
			t.Fatal("the binding with a nonce was accepted")
		}
	})

	t.Run("another algorithm fails", func(t *testing.T) {
		protected := map[string]any{"alg": "RS256", "kid": key.ID, "url": url}
		protectedRaw, _ := json.Marshal(protected)
		protectedB64 := b64u(protectedRaw)
		payloadRaw, _ := json.Marshal(jwk)
		payloadB64 := b64u(payloadRaw)
		mac := hmac.New(sha256.New, []byte(key.HMAC))
		mac.Write([]byte(protectedB64 + "." + payloadB64))
		req := EABRequest{Protected: protectedB64, Payload: payloadB64, Signature: b64u(mac.Sum(nil))}
		if err := VerifyEAB(key, req, url); err == nil {
			t.Fatal("the binding with another algorithm was accepted")
		}
	})
}

func TestEABAccountKeyOf(t *testing.T) {
	jwk := map[string]any{"crv": "P-256", "kty": "EC", "x": "abc", "y": "def"}
	raw, _ := json.Marshal(jwk)
	key, err := EABAccountKeyOf(b64u(raw))
	if err != nil {
		t.Fatalf("the payload was refused: %v", err)
	}
	if key.Curve != "P-256" || key.X != "abc" || key.Y != "def" {
		t.Fatalf("the key of the account came back wrong: %+v", key)
	}
}
