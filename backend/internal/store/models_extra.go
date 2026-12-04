package store

import "time"

// ACMEOrder is a stored ACME order.
type ACMEOrder struct {
	ID          int       `json:"id"`
	OrderURL    string    `json:"order_url"`
	AccountID   *int      `json:"account_id,omitempty"`
	Status      string    `json:"status"`
	Identifiers []string  `json:"identifiers"`
	CreatedAt   time.Time `json:"created_at"`
}

// ACMEAuthorization is a stored ACME authorization.
type ACMEAuthorization struct {
	ID         int        `json:"id"`
	AuthzURL   string     `json:"authz_url"`
	OrderID    *int       `json:"order_id,omitempty"`
	Identifier string     `json:"identifier"`
	Status     string     `json:"status"`
	Wildcard   bool       `json:"wildcard"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// ACMEChallenge is a stored ACME challenge.
type ACMEChallenge struct {
	ID           int        `json:"id"`
	ChallengeURL string     `json:"challenge_url"`
	AuthzID      *int       `json:"authz_id,omitempty"`
	Type         string     `json:"type"`
	Status       string     `json:"status"`
	Token        string     `json:"token,omitempty"`
	ValidatedAt  *time.Time `json:"validated_at,omitempty"`
}
