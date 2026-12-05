// Package notify sends the messages of the platform to the people who
// need to know.
//
// The authority warns the owner of a certificate before it ends, and
// reports the failures of the renewal. A certificate that ends without a
// warning is a service that goes down without anybody noticing, so the
// warning is the difference between a problem that is known and a
// problem that a customer finds out about.
//
// The transport is an SMTP server that the operator configures. When no
// server is configured, the messages are written to the log of the
// service, so the operator still sees them.
package notify

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Config is the configuration of the sender.
type Config struct {
	// Host is the address of the SMTP server.
	Host string
	// Port is the port of the SMTP server.
	Port string
	// Username and Password are the credentials of the server.
	Username string
	Password string
	// From is the address that the messages come from.
	From string
	// TLS asks for a secure connection to the server.
	TLS bool
	// StartTLS asks the server for a secure connection after the greeting.
	StartTLS bool
	// Timeout is the time that the sender waits for the server.
	Timeout time.Duration
}

// Configured tells whether the sender has a server to talk to.
func (c Config) Configured() bool {
	return c.Host != "" && c.From != ""
}

// Address is the address of the server, with the port.
func (c Config) Address() string {
	port := c.Port
	if port == "" {
		port = "587"
	}
	return net.JoinHostPort(c.Host, port)
}

// Sender sends the messages of the platform.
type Sender struct {
	cfg Config
	// send is the function that talks to the server. The test replaces it.
	send func(addr string, a smtp.Auth, from string, to []string, msg []byte) error
}

// New builds a sender.
func New(cfg Config) *Sender {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	return &Sender{cfg: cfg, send: smtp.SendMail}
}

// Message is one message of the platform.
type Message struct {
	// To is the list of the addresses that the message goes to.
	To []string
	// Subject is the title of the message.
	Subject string
	// Body is the text of the message.
	Body string
}

// Send sends a message.
//
// When the operator has not configured a server, the message goes to the
// log of the service, so nothing is lost. The message body is never logged
// to avoid leaking sensitive information such as password reset tokens.
func (s *Sender) Send(ctx context.Context, msg Message) error {
	if len(msg.To) == 0 {
		return fmt.Errorf("the message has no address")
	}

	if !s.cfg.Configured() {
		slog.Info("the message of the platform, no server of mail is configured",
			"to", strings.Join(msg.To, ","), "subject", msg.Subject)
		return nil
	}

	body := s.build(msg)
	var auth smtp.Auth
	if s.cfg.Username != "" {
		auth = smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
	}

	err := s.send(s.cfg.Address(), auth, s.cfg.From, msg.To, body)
	if err != nil {
		slog.Error("could not send the message", "error", err, "subject", msg.Subject)
		return fmt.Errorf("could not send the message: %w", err)
	}
	slog.Info("the message of the platform was sent", "to", strings.Join(msg.To, ","), "subject", msg.Subject)
	return nil
}

// build builds the message that goes over the wire.
func (s *Sender) build(msg Message) []byte {
	var b strings.Builder
	b.WriteString("From: " + s.cfg.From + "\r\n")
	b.WriteString("To: " + strings.Join(msg.To, ", ") + "\r\n")
	b.WriteString("Subject: " + msg.Subject + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(msg.Body, "\n", "\r\n"))
	return []byte(b.String())
}

// ExpiryWarning is the warning that a certificate ends soon.
type ExpiryWarning struct {
	// CommonName is the name of the certificate.
	CommonName string
	// DaysLeft is the number of the days that are left.
	DaysLeft int
	// NotAfter is the date that the certificate ends.
	NotAfter time.Time
	// Renewed tells whether the renewal worked.
	Renewed bool
}

// Subject is the title of the warning.
func (w ExpiryWarning) Subject() string {
	if w.Renewed {
		return fmt.Sprintf("the certificate of %s was renewed", w.CommonName)
	}
	return fmt.Sprintf("the certificate of %s ends in %d days", w.CommonName, w.DaysLeft)
}

// Body is the text of the warning.
func (w ExpiryWarning) Body() string {
	var b strings.Builder
	if w.Renewed {
		b.WriteString("The certificate of " + w.CommonName + " was renewed.\n")
		b.WriteString("It is valid until " + w.NotAfter.UTC().Format(time.RFC3339) + ".\n")
		return b.String()
	}
	b.WriteString("The certificate of " + w.CommonName + " ends on " +
		w.NotAfter.UTC().Format(time.RFC3339) + ".\n")
	b.WriteString("That is in " + fmt.Sprint(w.DaysLeft) + " days.\n")
	b.WriteString("The renewal did not work, so the service that uses it will fail.\n")
	b.WriteString("Check the authority and the challenge of the name.\n")
	return b.String()
}

// TLSConfig builds the configuration of the secure connection to the
// server of mail.
func (c Config) TLSConfig() *tls.Config {
	return &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
}
