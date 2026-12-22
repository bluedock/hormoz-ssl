package store

import (
	"context"
	"path"
	"sort"
	"strings"
	"testing"
	"time"
)

// applyOriginalMigrations applies the migrations up to the version before the
// hardening, as a database that was created before them holds them.
func applyOriginalMigrations(t *testing.T, s *Store, before string) {
	t.Helper()
	ctx := context.Background()
	entries, err := s.migrationFS.ReadDir(s.migrationDir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") && e.Name() < before {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatal("no migration was found")
	}
	if _, err := s.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		body, err := s.migrationFS.ReadFile(path.Join(s.migrationDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.ExecContext(ctx, s.migrationSQL(string(body))); err != nil {
			t.Fatalf("migration %s: %v", name, err)
		}
		if _, err := s.DB.ExecContext(ctx,
			`INSERT INTO schema_migrations(version) VALUES (`+s.placeholder()+`)`, name); err != nil {
			t.Fatalf("record migration %s: %v", name, err)
		}
	}
}

// schemaTables are the tables of the schema.
var schemaTables = []string{
	"audit_events", "sessions", "api_keys", "password_reset_tokens",
	"mfa_challenges", "mfa_enrollment_tokens", "mfa_recovery_codes", "mfa_recovery_hmac_keys",
	"revocations", "certificates",
	"acme_challenges", "acme_authorizations", "acme_orders", "acme_accounts",
	"issued_keys", "eab_keys", "domains", "system_config", "users", "roles",
	"schema_migrations",
}

// dropSchema empties the database, so a test can build the schema from
// scratch. PostgreSQL drops the whole schema in one CASCADE statement:
// tables reference each other (issued_keys -> certificates), so dropping in
// list order fails halfway and leaves a schema Migrate() will not rebuild.
func dropSchema(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	if s.driver != sqliteDriver {
		if _, err := s.DB.ExecContext(ctx, "DROP SCHEMA public CASCADE"); err != nil {
			t.Fatalf("drop schema: %v", err)
		}
		if _, err := s.DB.ExecContext(ctx, "CREATE SCHEMA public"); err != nil {
			t.Fatalf("create schema: %v", err)
		}
		return
	}
	for _, table := range schemaTables {
		if _, err := s.DB.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
}

// TestUpgradeFromOriginalMigrations upgrades a database that was created
// before the hardening and runs the login of the second factor.
func TestUpgradeFromOriginalMigrations(t *testing.T) {
	for name, dsn := range testDrivers(t) {
		t.Run(name, func(t *testing.T) {
			s, err := Open(dsn)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			ctx := context.Background()

			// A database with the original migrations only.
			dropSchema(t, s)
			applyOriginalMigrations(t, s, "0009")

			// The columns of the hardening do not exist yet.
			if columnExists(t, s, "mfa_challenges", "failed_attempts") {
				t.Fatal("the column failed_attempts must not exist before the upgrade")
			}

			// The upgrade applies the new migration.
			if err := s.Migrate(); err != nil {
				t.Fatalf("migrate: %v", err)
			}

			for _, column := range []struct{ table, name string }{
				{"mfa_challenges", "failed_attempts"},
				{"mfa_challenges", "max_failed_attempts"},
				{"mfa_challenges", "last_failed_at"},
				{"mfa_challenges", "last_used_step"},
				{"mfa_enrollment_tokens", "failed_attempts"},
				{"mfa_enrollment_tokens", "max_failed_attempts"},
				{"mfa_enrollment_tokens", "last_failed_at"},
				{"users", "totp_last_step"},
			} {
				if !columnExists(t, s, column.table, column.name) {
					t.Fatalf("the column %s.%s is missing after the upgrade", column.table, column.name)
				}
			}

			// The login of the second factor works on the upgraded database.
			u, err := s.CreateUser(ctx, "upgraded", "upgraded@example.test", "hash", "operator")
			if err != nil {
				t.Fatalf("create user: %v", err)
			}
			if err := s.StoreMFAChallenge(ctx, u.ID, "hash-upgrade", time.Now().UTC().Add(time.Minute)); err != nil {
				t.Fatalf("store challenge: %v", err)
			}
			claimed, err := s.ClaimMFAChallengeOnly(ctx, "hash-upgrade")
			if err != nil {
				t.Fatalf("claim challenge: %v", err)
			}
			if claimed != u.ID {
				t.Fatalf("unexpected user id %d", claimed)
			}
		})
	}
}

// columnExists reports whether the column is part of the table.
func columnExists(t *testing.T, s *Store, table, column string) bool {
	t.Helper()
	ctx := context.Background()
	var name string
	err := s.DB.QueryRowContext(ctx,
		`SELECT column_name FROM information_schema.columns
		 WHERE table_name = $1 AND column_name = $2`, table, column).Scan(&name)
	if err == nil {
		return true
	}
	var pragma string
	err = s.DB.QueryRowContext(ctx,
		`SELECT name FROM pragma_table_info($1) WHERE name = $2`, table, column).Scan(&pragma)
	return err == nil
}
