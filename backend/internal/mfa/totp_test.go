package mfa

import (
	"testing"
	"time"
)

func TestVerifyUsesDeclaredSkew(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)

	// The code two steps in the past must be rejected: Skew is 1 and the
	// implementation used to hard-code a +-2 window.
	past, err := Code(secret, now.Add(-2*Period*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(secret, past, now); err == nil {
		t.Fatal("a code two steps in the past was accepted; acceptance window is too wide")
	}

	future, err := Code(secret, now.Add(2*Period*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(secret, future, now); err == nil {
		t.Fatal("a code two steps in the future was accepted; acceptance window is too wide")
	}
}

func TestVerifyAcceptsOneStepSkew(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	for _, delta := range []int{-1, 0, 1} {
		code, err := Code(secret, now.Add(time.Duration(delta)*Period*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(secret, code, now); err != nil {
			t.Fatalf("code at step %d was rejected: %v", delta, err)
		}
	}
}

func TestGenerateSecretIsRandom(t *testing.T) {
	a, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two generated secrets are identical")
	}
}
