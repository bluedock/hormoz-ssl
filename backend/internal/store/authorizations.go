package store

import (
	"context"
	"database/sql"
	"time"
)

// SaveAuthorization records an ACME authorization for an order.
func (s *Store) SaveAuthorization(ctx context.Context, authzURL string, orderID *int, identifier string, status string, wildcard bool, expires *time.Time) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO acme_authorizations (authz_url, order_id, identifier, status, wildcard, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (authz_url) DO UPDATE SET status = EXCLUDED.status, expires_at = EXCLUDED.expires_at`,
		authzURL, orderID, identifier, status, wildcard, expires)
	return err
}

// MarkAuthorizationValid flips an authorization to the valid state.
func (s *Store) MarkAuthorizationValid(ctx context.Context, authzURL string) error {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE acme_authorizations SET status = 'valid' WHERE authz_url = $1`, authzURL)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AuthorizationStatus returns the stored status of an authorization.
func (s *Store) AuthorizationStatus(ctx context.Context, authzURL string) (string, error) {
	var status string
	err := s.DB.QueryRowContext(ctx,
		`SELECT status FROM acme_authorizations WHERE authz_url = $1`, authzURL).Scan(&status)
	if err == sql.ErrNoRows {
		return "", ErrNotFound
	}
	return status, err
}
