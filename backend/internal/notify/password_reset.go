package notify

import (
	"context"
	"fmt"
)

// PasswordResetEmail sends a password reset token to the user's email.
func (s *Sender) PasswordResetEmail(ctx context.Context, to, token string, expiresAt string) error {
	msg := buildPasswordResetMessage(to, token, expiresAt)
	return s.Send(ctx, msg)
}

// buildPasswordResetMessage creates the email message for password reset
// Exported for testing
func buildPasswordResetMessage(to, token, expiresAt string) Message {
	return Message{
		To:      []string{to},
		Subject: "Hormoz SSL - Password Reset",
		Body: fmt.Sprintf(`A password reset has been requested for your Hormoz SSL account.

Your reset token: %s

This token expires at: %s

If you did not request this, please ignore this email.

--
Hormoz SSL Certificate Authority
`, token, expiresAt),
	}
}
