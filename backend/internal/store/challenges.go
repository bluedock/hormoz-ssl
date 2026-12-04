package store

import (
	"context"
	"database/sql"
	"time"
)

// ChallengeRecord is a stored ACME challenge.
type ChallengeRecord struct {
	ID               int
	ChallengeURL     string
	AuthzID          *int
	Type             string
	Status           string
	Token            string
	KeyAuthorization string
	ValidatedAt      *time.Time
	CreatedAt        time.Time
	// Domain is the name that the challenge belongs to. The record of the
	// DNS goes under it.
	Domain string
}

// LookupChallengeByToken returns the challenge for a token. It is used by the
// HTTP-01 responder that serves /.well-known/acme-challenge/<token>.
func (s *Store) LookupChallengeByToken(ctx context.Context, token string) (*ChallengeRecord, error) {
	if token == "" {
		return nil, ErrNotFound
	}
	var c ChallengeRecord
	err := s.DB.QueryRowContext(ctx, `
		SELECT ch.id, ch.challenge_url, ch.authz_id, ch.type, ch.status, COALESCE(ch.token,''),
		       COALESCE(ch.key_authorization,''), ch.validated_at, ch.created_at,
		       COALESCE(a.identifier,'')
		FROM acme_challenges ch
		LEFT JOIN acme_authorizations a ON a.id = ch.authz_id
		WHERE ch.token = $1
		ORDER BY ch.id DESC LIMIT 1`, token).
		Scan(&c.ID, &c.ChallengeURL, &c.AuthzID, &c.Type, &c.Status, &c.Token,
			&c.KeyAuthorization, &c.ValidatedAt, &c.CreatedAt, &c.Domain)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListPendingDNSChallenges returns the dns-01 challenges that wait for a
// record in the zone of the DNS.
func (s *Store) ListPendingDNSChallenges(ctx context.Context) ([]ChallengeRecord, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT ch.id, ch.challenge_url, ch.authz_id, ch.type, ch.status, COALESCE(ch.token,''),
		       COALESCE(ch.key_authorization,''), ch.validated_at, ch.created_at,
		       COALESCE(a.identifier,'')
		FROM acme_challenges ch
		LEFT JOIN acme_authorizations a ON a.id = ch.authz_id
		WHERE ch.type = 'dns-01' AND ch.status = 'pending'
		ORDER BY ch.id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ChallengeRecord{}
	for rows.Next() {
		var c ChallengeRecord
		if err := rows.Scan(&c.ID, &c.ChallengeURL, &c.AuthzID, &c.Type, &c.Status, &c.Token,
			&c.KeyAuthorization, &c.ValidatedAt, &c.CreatedAt, &c.Domain); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
