package auth

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWTIssuedSessionIsVisibleInParsedClaims(t *testing.T) {
	issuer := NewTokenIssuer("a-very-long-test-secret-that-is-over-32-bytes", time.Hour)
	tok, sessionID, _, err := issuer.Issue(1, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	// This is the field authenticate() must check. A regression here makes
	// all session revocation machinery dead code again.
	if claims.SessionID != sessionID {
		t.Fatalf("session ID mismatch: claims.SessionID=%q want %q", claims.SessionID, sessionID)
	}
	if claims.ID != "" {
		t.Fatalf("unexpected jti claim %q; the issuer uses sid", claims.ID)
	}
}

func TestJWTRotationAcceptsOldTokensOnlyDuringTheWindow(t *testing.T) {
	oldSecret := "a-very-long-test-secret-that-is-over-32-bytes"
	newSecret := "another-very-long-test-secret-over-32-bytes!!!"
	oldIssuer := NewTokenIssuer(oldSecret, time.Hour)
	tok, _, _, err := oldIssuer.Issue(7, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}

	rotating := NewTokenIssuerWithPrevious(newSecret, oldSecret, time.Hour)
	if _, err := rotating.Parse(tok); err != nil {
		t.Fatalf("a token from before the rotation was rejected: %v", err)
	}

	// New tokens always use the current secret, so dropping the previous
	// secret kills the old ones without touching the new ones.
	newToken, _, _, err := rotating.Issue(7, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	settled := NewTokenIssuer(newSecret, time.Hour)
	if _, err := settled.Parse(newToken); err != nil {
		t.Fatalf("a token minted after the rotation was rejected: %v", err)
	}
	if _, err := settled.Parse(tok); err == nil {
		t.Fatal("a token signed with the retired key was accepted after the window")
	}
}

func TestJWTRejectsWrongAudienceAndMethod(t *testing.T) {
	secret := []byte("a-very-long-test-secret-that-is-over-32-bytes")
	issuer := NewTokenIssuer(string(secret), time.Hour)

	badAud := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "1", "sid": "x", "aud": "wrong", "iss": "hormoz-ssl",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	s, err := badAud.SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Parse(s); err == nil {
		t.Fatal("token with wrong audience was accepted")
	}

	none := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{"sid": "x"})
	s2, err := none.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Parse(s2); err == nil {
		t.Fatal("unsigned token was accepted")
	}
}

func TestArgon2VerifyRejectsTamperedParameters(t *testing.T) {
	// A zero time or thread count in a stored hash must not panic.
	for _, phc := range []string{
		"$argon2id$v=19$m=0,t=0,p=0$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=0$c2FsdA$aGFzaA",
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("VerifyPassword panicked on malformed PHC %q: %v", phc, r)
				}
			}()
			_, _ = VerifyPassword("password", phc)
		}()
	}
}
