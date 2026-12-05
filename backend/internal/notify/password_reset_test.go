package notify

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestPasswordResetEmail verifies that the password reset email is built correctly.
func TestPasswordResetEmail(t *testing.T) {
	msg := buildPasswordResetMessage("user@example.com", "test-reset-token-123", "2026-12-31T23:59:59Z")

	if len(msg.To) != 1 || msg.To[0] != "user@example.com" {
		t.Errorf("unexpected recipient: %v", msg.To)
	}

	if msg.Subject != "Hormoz SSL - Password Reset" {
		t.Errorf("unexpected subject: %s", msg.Subject)
	}

	if !strings.Contains(msg.Body, "test-reset-token-123") {
		t.Errorf("email body does not contain token")
	}

	if !strings.Contains(msg.Body, "2026-12-31T23:59:59Z") {
		t.Errorf("email body does not contain expiry")
	}

	if !strings.Contains(msg.Body, "Hormoz SSL Certificate Authority") {
		t.Errorf("email body does not contain signature")
	}
}

// TestBuildPasswordResetMessage tests the message building function
func TestBuildPasswordResetMessage(t *testing.T) {
	msg := buildPasswordResetMessage("user@example.com", "test-token-123", "2026-12-31T23:59:59Z")

	if msg.Subject != "Hormoz SSL - Password Reset" {
		t.Errorf("unexpected subject: %s", msg.Subject)
	}

	if len(msg.To) != 1 || msg.To[0] != "user@example.com" {
		t.Errorf("unexpected recipient: %v", msg.To)
	}

	checks := []string{
		"test-token-123",
		"2026-12-31T23:59:59Z",
		"If you did not request this, please ignore this email",
		"Hormoz SSL Certificate Authority",
	}

	for _, check := range checks {
		if !strings.Contains(msg.Body, check) {
			t.Errorf("email body missing: %s", check)
		}
	}
}

// TestPasswordResetEmailWithConfig verifies email config handling
func TestPasswordResetEmailWithConfig(t *testing.T) {
	tests := []struct {
		name        string
		cfg         Config
		expectError bool
	}{
		{
			name: "valid config with StartTLS",
			cfg: Config{
				Host:     "smtp.example.com",
				Port:     "587",
				Username: "user",
				Password: "pass",
				From:     "test@example.com",
				StartTLS: true,
				Timeout:  10 * time.Second,
			},
			expectError: true, // Will fail to connect, but that's expected
		},
		{
			name: "no mail server configured",
			cfg: Config{
				Host: "",
				From: "test@example.com",
			},
			expectError: true,
		},
		{
			name: "configured but no host",
			cfg: Config{
				Host: "",
				From: "test@example.com",
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Sender{cfg: tt.cfg}

			ctx := context.Background()
			token := "test-reset-token-123"
			expiresAt := "2026-12-31T23:59:59Z"

			err := s.PasswordResetEmail(ctx, "user@example.com", token, expiresAt)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error but got nil")
				}
			}
		})
	}
}
