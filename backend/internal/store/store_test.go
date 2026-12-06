package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testDrivers returns the databases under test. SQLite always runs, so the
// development database is covered by every run of the suite. PostgreSQL is
// added when the environment names one, which the pipeline does.
func testDrivers(t *testing.T) map[string]string {
	t.Helper()
	drivers := map[string]string{
		"sqlite": "file:" + filepath.Join(t.TempDir(), "hormoz-test.db"),
	}
	if dsn := os.Getenv("HORMOZ_TEST_DATABASE_URL"); dsn != "" {
		drivers["postgres"] = dsn
	}
	return drivers
}

// newTestStore opens a store, applies the migrations and empties the tables.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(testDrivers(t)["sqlite"])
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	resetTables(t, s)
	return s
}

// resetTables empties the tables so the tests do not depend on each other.
func resetTables(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	for _, table := range []string{
		"audit_events", "sessions", "api_keys", "password_reset_tokens",
		"mfa_challenges", "mfa_enrollment_tokens", "mfa_recovery_codes",
		"revocations", "certificates",
		"acme_challenges", "acme_authorizations", "acme_orders", "acme_accounts",
		"issued_keys", "eab_keys", "domains", "system_config", "users",
	} {
		if _, err := s.DB.ExecContext(ctx, "DELETE FROM "+table); err != nil {
			t.Fatalf("clean %s: %v", table, err)
		}
	}
}

// eachDriver runs the body against every driver of the suite.
func eachDriver(t *testing.T, body func(t *testing.T, s *Store)) {
	t.Helper()
	for name, dsn := range testDrivers(t) {
		t.Run(name, func(t *testing.T) {
			s, err := Open(dsn)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			if err := s.Migrate(); err != nil {
				t.Fatalf("migrate: %v", err)
			}
			resetTables(t, s)
			body(t, s)
		})
	}
}

func TestMigrationsAndRoles(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		perms, err := s.RolePermissions(ctx, "admin")
		if err != nil {
			t.Fatalf("role permissions: %v", err)
		}
		if len(perms) == 0 {
			t.Fatal("the admin role has no permissions")
		}
		if _, err := s.RolePermissions(ctx, "does-not-exist"); err == nil {
			t.Fatal("an unknown role must not return permissions")
		}
	})
}

func TestUserLifecycle(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		u, err := s.CreateUser(ctx, "alice", "alice@example.test", "hash", "operator")
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		got, hash, err := s.GetUserByUsername(ctx, "alice")
		if err != nil {
			t.Fatalf("get user: %v", err)
		}
		if got.ID != u.ID || got.Role != "operator" {
			t.Fatalf("unexpected user %+v", got)
		}
		if hash != "hash" {
			t.Fatalf("unexpected password hash %q", hash)
		}

		if err := s.UpdateUser(ctx, u.ID, "alice2@example.test", "active", "admin", ""); err != nil {
			t.Fatalf("update user: %v", err)
		}
		got, _, err = s.GetUserByUsername(ctx, "alice")
		if err != nil {
			t.Fatalf("get user after update: %v", err)
		}
		if got.Email != "alice2@example.test" || got.Role != "admin" {
			t.Fatalf("the update did not apply: %+v", got)
		}

		// An empty field must not overwrite the stored value.
		if err := s.UpdateUser(ctx, u.ID, "", "", "", ""); err != nil {
			t.Fatalf("update user with empty fields: %v", err)
		}
		got, _, err = s.GetUserByUsername(ctx, "alice")
		if err != nil {
			t.Fatal(err)
		}
		if got.Email != "alice2@example.test" || got.Role != "admin" {
			t.Fatalf("an empty field overwrote a value: %+v", got)
		}

		if _, err := s.CreateUser(ctx, "alice", "other@example.test", "hash", "operator"); err == nil {
			t.Fatal("a duplicate username must fail")
		} else if !IsDuplicateKey(err) {
			t.Fatalf("the duplicate error is not recognised: %v", err)
		}
	})
}

func TestLoginFailureLocksTheAccount(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		u, err := s.CreateUser(ctx, "bob", "bob@example.test", "hash", "operator")
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if err := s.RecordLoginFailure(ctx, u.ID, 3, 15*time.Minute); err != nil {
				t.Fatalf("record failure: %v", err)
			}
		}
		got, _, err := s.GetUserByUsername(ctx, "bob")
		if err != nil {
			t.Fatal(err)
		}
		if got.LockedUntil == nil {
			t.Fatal("the account must be locked after the configured number of tries")
		}
		if err := s.RecordLoginSuccess(ctx, u.ID); err != nil {
			t.Fatalf("record success: %v", err)
		}
		got, _, err = s.GetUserByUsername(ctx, "bob")
		if err != nil {
			t.Fatal(err)
		}
		if got.LockedUntil != nil || got.FailedLogins != 0 {
			t.Fatalf("the success did not clear the lock: %+v", got)
		}
	})
}

func TestSessionLifecycle(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		u, err := s.CreateUser(ctx, "carol", "carol@example.test", "hash", "operator")
		if err != nil {
			t.Fatal(err)
		}
		expires := time.Now().UTC().Add(time.Hour)
		for _, id := range []string{"s1", "s2", "s3"} {
			if err := s.CreateSession(ctx, id, u.ID, "127.0.0.1", "test", expires); err != nil {
				t.Fatalf("create session %s: %v", id, err)
			}
		}
		count, err := s.CountActiveSessions(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if count != 3 {
			t.Fatalf("expected 3 active sessions, got %d", count)
		}
		if err := s.RevokeOldestSession(ctx, u.ID); err != nil {
			t.Fatalf("revoke oldest: %v", err)
		}
		valid, err := s.IsSessionValid(ctx, "s1")
		if err != nil {
			t.Fatal(err)
		}
		if valid {
			t.Fatal("the oldest session must be revoked")
		}
		valid, err = s.IsSessionValid(ctx, "s2")
		if err != nil {
			t.Fatal(err)
		}
		if !valid {
			t.Fatal("the other sessions must stay valid")
		}
		if err := s.RevokeAllUserSessions(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		count, err = s.CountActiveSessions(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("expected no active session, got %d", count)
		}
	})
}

func TestSettingsRoundTrip(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		if err := s.SetSetting(ctx, "renewal.enabled", true, nil); err != nil {
			t.Fatalf("set setting: %v", err)
		}
		value, err := s.GetSetting(ctx, "renewal.enabled")
		if err != nil {
			t.Fatalf("get setting: %v", err)
		}
		if string(value) != "true" {
			t.Fatalf("unexpected setting value %q", value)
		}
		list, err := s.ListSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			t.Fatalf("expected one setting, got %d", len(list))
		}
	})
}

func TestAPIKeyLifecycle(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		u, err := s.CreateUser(ctx, "dave", "dave@example.test", "hash", "operator")
		if err != nil {
			t.Fatal(err)
		}
		expires := time.Now().UTC().Add(24 * time.Hour)
		if err := s.StoreAPIKey(ctx, u.ID, "laptop", "phc", "hsk_abc", []string{"certificates.read"}, &expires); err != nil {
			t.Fatalf("store api key: %v", err)
		}
		candidates, err := s.LookupAPIKeyByPrefix(ctx, "hsk_abc")
		if err != nil {
			t.Fatalf("lookup api key: %v", err)
		}
		if len(candidates) != 1 {
			t.Fatalf("expected one candidate, got %d", len(candidates))
		}
		if len(candidates[0].Scopes) != 1 || candidates[0].Scopes[0] != "certificates.read" {
			t.Fatalf("unexpected scopes %v", candidates[0].Scopes)
		}
		if candidates[0].Role != "operator" {
			t.Fatalf("unexpected role %q", candidates[0].Role)
		}
		keys, err := s.ListAPIKeys(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 1 {
			t.Fatalf("expected one key, got %d", len(keys))
		}
		if err := s.RevokeAPIKey(ctx, candidates[0].ID, u.ID); err != nil {
			t.Fatal(err)
		}
		candidates, err = s.LookupAPIKeyByPrefix(ctx, "hsk_abc")
		if err != nil {
			t.Fatal(err)
		}
		if len(candidates) != 0 {
			t.Fatalf("a revoked key must not be found, got %d", len(candidates))
		}
	})
}

func TestDomainLifecycle(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		d, err := s.CreateDomain(ctx, "example.test", "dns01", "cloudflare", true, 30, "notes")
		if err != nil {
			t.Fatalf("create domain: %v", err)
		}
		got, err := s.GetDomain(ctx, "example.test")
		if err != nil {
			t.Fatalf("get domain: %v", err)
		}
		if got.ID != d.ID || got.DNSProvider != "cloudflare" {
			t.Fatalf("unexpected domain %+v", got)
		}
		byID, err := s.GetDomainByID(ctx, d.ID)
		if err != nil {
			t.Fatalf("get domain by id: %v", err)
		}
		if byID.Name != "example.test" {
			t.Fatalf("unexpected domain %+v", byID)
		}
		autoRenew := false
		renewBefore := 10
		if err := s.UpdateDomain(ctx, d.ID, "active", "dns01", "cloudflare", &autoRenew, &renewBefore, "changed"); err != nil {
			t.Fatalf("update domain: %v", err)
		}
		got, err = s.GetDomain(ctx, "example.test")
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != "active" || got.AutoRenew || got.RenewBeforeDays != 10 || got.Notes != "changed" {
			t.Fatalf("the update did not apply: %+v", got)
		}
		list, err := s.ListDomains(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			t.Fatalf("expected one domain, got %d", len(list))
		}
	})
}

func TestMFAChallengeIsSingleUse(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		u, err := s.CreateUser(ctx, "erin", "erin@example.test", "hash", "operator")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StoreMFAChallenge(ctx, u.ID, "hash1", time.Now().UTC().Add(time.Minute)); err != nil {
			t.Fatalf("store challenge: %v", err)
		}
		claimed, err := s.ClaimMFAChallengeOnly(ctx, "hash1")
		if err != nil {
			t.Fatalf("claim challenge: %v", err)
		}
		if claimed != u.ID {
			t.Fatalf("unexpected user id %d", claimed)
		}
		if _, err := s.ClaimMFAChallengeOnly(ctx, "hash1"); err == nil {
			t.Fatal("a used challenge must not be claimed twice")
		}
	})
}

func TestExpiredChallengeIsNotClaimable(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		u, err := s.CreateUser(ctx, "grace", "grace@example.test", "hash", "operator")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StoreMFAChallenge(ctx, u.ID, "hash3", time.Now().UTC().Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimMFAChallengeOnly(ctx, "hash3"); err == nil {
			t.Fatal("an expired challenge must not be claimed")
		}
	})
}
