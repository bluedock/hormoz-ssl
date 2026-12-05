package notify

import (
	"context"
	"net/smtp"
	"strings"
	"testing"
)

// TestPasswordResetEmail verifies that the password reset email is built correctly.
func TestPasswordResetEmail(t *testing.T) {
	var sentMsg *Message
	s := &Sender{
		send: func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
			// Parse the message to extract subject and body
			msgStr := string(msg)
			subject := ""
			body := ""
			lines := strings.Split(msgStr, "\r\n")
			inBody := false
			for _, line := range lines {
				if !inBody {
					if strings.HasPrefix(line, "Subject: ") {
						subject = strings.TrimPrefix(line, "Subject: ")
					}
					if line == "" {
						inBody = true
					}
				} else {
					if body != "" {
						body += "\r\n"
					}
					body += line
				}
			}
			sentMsg = &Message{
				To:      to,
				Subject: subject,
				Body:    body,
			}
			return nil
		},
		cfg: Config{Host: "smtp.example.com", From: "test@example.com"},
	}

	ctx := context.Background()
	token := "test-reset-token-123"
	expiresAt := "2026-12-31T23:59:59Z"

	err := s.PasswordResetEmail(ctx, "user@example.com", token, expiresAt)
	if err != nil {
		t.Fatalf("PasswordResetEmail failed: %v", err)
	}

	if sentMsg == nil {
		t.Fatal("no message was sent")
	}

	if len(sentMsg.To) != 1 || sentMsg.To[0] != "user@example.com" {
		t.Errorf("unexpected recipient: %v", sentMsg.To)
	}

	if sentMsg.Subject != "Hormoz SSL - Password Reset" {
		t.Errorf("unexpected subject: %s", sentMsg.Subject)
	}

	if !strings.Contains(sentMsg.Body, token) {
		t.Errorf("email body does not contain token")
	}

	if !strings.Contains(sentMsg.Body, expiresAt) {
		t.Errorf("email body does not contain expiry")
	}
}
