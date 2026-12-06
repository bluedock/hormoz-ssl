package store

import (
	"context"
	"testing"
)

// TestMigrationsAreApplied guards the path of the embedded migrations. A
// wrong directory makes the runner skip every file, and the schema of the
// database stays empty.
func TestMigrationsAreApplied(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	for _, table := range []string{
		"users", "roles", "sessions", "api_keys", "password_reset_tokens",
		"mfa_challenges", "mfa_enrollment_tokens", "domains", "certificates",
		"revocations", "acme_accounts", "acme_orders", "acme_authorizations",
		"acme_challenges", "eab_keys", "issued_keys", "audit_events",
		"system_config",
	} {
		var name string
		err := s.DB.QueryRowContext(ctx,
			`SELECT name FROM sqlite_master WHERE type = 'table' AND name = $1`, table).Scan(&name)
		if err == nil {
			continue
		}
		var pgName string
		err = s.DB.QueryRowContext(ctx,
			`SELECT table_name FROM information_schema.tables WHERE table_name = $1`, table).Scan(&pgName)
		if err != nil {
			t.Fatalf("the table %s does not exist: %v", table, err)
		}
	}
}
