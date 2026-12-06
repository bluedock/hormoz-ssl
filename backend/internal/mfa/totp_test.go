package mfa

import (
	"testing"
	"time"
)

// TestVerifyStepReturnsTheStepOfTheCode checks that the step of the code
// belongs to the time window that produced it.
func TestVerifyStepReturnsTheStepOfTheCode(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_700_000_000, 0)
	code, err := Code(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	step, err := VerifyStep(secret, code, at)
	if err != nil {
		t.Fatalf("the code must be valid: %v", err)
	}
	if want := at.Unix() / Period; step != want {
		t.Fatalf("unexpected step %d, expected %d", step, want)
	}
}

// TestVerifyStepAcceptsTheNeighbouringSteps checks that a small drift of the
// clock does not lock the user out.
func TestVerifyStepAcceptsTheNeighbouringSteps(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_700_000_000, 0)
	code, err := Code(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, delta := range []time.Duration{-Period * time.Second, Period * time.Second} {
		step, err := VerifyStep(secret, code, at.Add(delta))
		if err != nil {
			t.Fatalf("the code must be valid at the offset %s: %v", delta, err)
		}
		if step < at.Unix()/Period-Skew || step > at.Unix()/Period+Skew {
			t.Fatalf("the step %d is outside of the window", step)
		}
	}
}

// TestVerifyStepRejectsAWrongCode checks that a wrong code has no step.
func TestVerifyStepRejectsAWrongCode(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyStep(secret, "000000", time.Now()); err == nil {
		t.Fatal("a wrong code must be refused")
	}
}
