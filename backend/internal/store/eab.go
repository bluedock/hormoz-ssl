package store

import (
	"context"
	"database/sql"
	"time"
)

// EABKey is an external account binding of the ACME protocol.
//
// The binding links an account to a key that the operator gave to the
// customer. The customer proves the key with a signature over the
// account, and the platform checks it against the key it holds.
//
// The secret of the key is sealed with the keyring of the platform, so
// it never sits in the database in the clear.
type EABKey struct {
	ID          int64      `json:"id"`
	KID         string     `json:"kid"`
	Name        string     `json:"name"`
	Secret      string     `json:"-"`
	Provisioner string     `json:"provisioner"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	BoundAt     *time.Time `json:"bound_at"`
}

// CreateEABKey stores a new binding.
//
// The secret is already sealed by the caller, because the keyring of the
// platform belongs to the API and not to the store.
func (s *Store) CreateEABKey(ctx context.Context, k *EABKey, userID *int) error {
	return s.DB.QueryRowContext(ctx, `
		INSERT INTO eab_keys (kid, name, encrypted_secret, provisioner, created_by)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at`,
		k.KID, k.Name, k.Secret, k.Provisioner, userID).Scan(&k.ID, &k.CreatedAt)
}

// ListEABKeys returns the bindings of the platform.
//
// The secret never comes out of the store. It is only read through
// EABKeyByKID, which the check of a signature needs.
func (s *Store) ListEABKeys(ctx context.Context) ([]EABKey, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, kid, name, provisioner, created_at, revoked_at, bound_at
		FROM eab_keys ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []EABKey{}
	for rows.Next() {
		var k EABKey
		var revoked, bound sql.NullTime
		if err := rows.Scan(&k.ID, &k.KID, &k.Name, &k.Provisioner, &k.CreatedAt, &revoked, &bound); err != nil {
			return nil, err
		}
		if revoked.Valid {
			k.RevokedAt = &revoked.Time
		}
		if bound.Valid {
			k.BoundAt = &bound.Time
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// EABKeyByKID returns the binding of the named key, with its secret.
//
// The key is the identifier that the customer sends in the header of the
// signature, so the lookup is the first step of the check.
func (s *Store) EABKeyByKID(ctx context.Context, kid string) (*EABKey, error) {
	var k EABKey
	var revoked, bound sql.NullTime
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, kid, name, encrypted_secret, provisioner, created_at, revoked_at, bound_at
		FROM eab_keys WHERE kid = $1`, kid).
		Scan(&k.ID, &k.KID, &k.Name, &k.Secret, &k.Provisioner, &k.CreatedAt, &revoked, &bound)
	if err != nil {
		return nil, err
	}
	if revoked.Valid {
		k.RevokedAt = &revoked.Time
	}
	if bound.Valid {
		k.BoundAt = &bound.Time
	}
	return &k, nil
}

// RevokeEABKey marks a binding as revoked.
//
// A revoked binding never passes the check of a signature again.
func (s *Store) RevokeEABKey(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE eab_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	return err
}

// ClaimEABKey atomically claims an unused, unrevoked binding. Only one
// concurrent account registration can win the claim.
func (s *Store) ClaimEABKey(ctx context.Context, kid string) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `
		UPDATE eab_keys SET bound_at = now()
		WHERE kid = $1 AND bound_at IS NULL AND revoked_at IS NULL`, kid)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseEABKey gives a claimed binding back when registration fails.
func (s *Store) ReleaseEABKey(ctx context.Context, kid string) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE eab_keys SET bound_at = NULL WHERE kid = $1`, kid)
	return err
}

// BindEABKey marks a binding as used by an account.
//
// A binding belongs to one account. The second account that tries to
// use it is refused.
func (s *Store) BindEABKey(ctx context.Context, kid string) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE eab_keys SET bound_at = now() WHERE kid = $1 AND bound_at IS NULL`, kid)
	return err
}
