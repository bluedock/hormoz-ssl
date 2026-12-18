package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

//go:embed all:migrations
var migrationFS embed.FS

//go:embed all:migrations_sqlite
var migrationSQLiteFS embed.FS

// Store wraps the database connection pool.
type Store struct {
	DB           *DB
	driver       string
	migrationFS  embed.FS
	migrationDir string
}

// Open connects to the database (PostgreSQL or SQLite) and waits for it to become ready.
func Open(dsn string) (*Store, error) {
	driver := "postgres"
	if strings.HasPrefix(dsn, "file:") || strings.HasPrefix(dsn, "sqlite:") {
		driver = sqliteDriver
		// Ensure SQLite DSN has proper settings
		if !strings.Contains(dsn, "_foreign_keys=on") {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn = dsn + sep + "_foreign_keys=on"
		}
		if !strings.Contains(dsn, "_journal_mode=WAL") {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn = dsn + sep + "_journal_mode=WAL"
		}
		if !strings.Contains(dsn, "_busy_timeout=") {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn = dsn + sep + "_busy_timeout=30000"
		}
	}

	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}

	// Configure connection pool based on driver
	if driver == sqliteDriver {
		// SQLite: one connection, so a write never races another one.
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	} else {
		// PostgreSQL: connection pool
		db.SetMaxOpenConns(20)
		db.SetMaxIdleConns(5)
	}
	db.SetConnMaxLifetime(3 * time.Hour)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var lastErr error
	for i := 0; i < 60; i++ {
		if lastErr = db.PingContext(ctx); lastErr == nil {
			store := &Store{DB: &DB{DB: db, sqlite: driver == sqliteDriver}, driver: driver}
			if driver == sqliteDriver {
				store.migrationFS = migrationSQLiteFS
				store.migrationDir = "migrations_sqlite"
			} else {
				store.migrationFS = migrationFS
				store.migrationDir = "migrations"
			}
			return store, nil
		}
		select {
		case <-ctx.Done():
			_ = db.Close()
			return nil, fmt.Errorf("database unreachable: %w", lastErr)
		case <-time.After(time.Second):
		}
	}
	_ = db.Close()
	return nil, fmt.Errorf("database unreachable: %w", lastErr)
}

// Close releases the pool.
func (s *Store) Close() error { return s.DB.Close() }

// Migrate applies the embedded SQL migrations exactly once, in lexical order.
func (s *Store) Migrate() error {
	ctx := context.Background()

	// schema_migrations table: TEXT for applied_at on both drivers
	// (TIMESTAMPTZ is PostgreSQL-only, TEXT works everywhere)
	_, err := s.DB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`)
	if err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	applied := map[string]bool{}
	rows, err := s.DB.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rowsErr := rows.Err()
			rows.Close()
			if rowsErr != nil {
				return rowsErr
			}
			return err
		}
		applied[v] = true
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return rowsErr
	}

	entries, err := s.migrationFS.ReadDir(s.migrationDir)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	placeholder := s.placeholder()
	for _, name := range names {
		if applied[name] {
			continue
		}
		body, err := s.migrationFS.ReadFile(path.Join(s.migrationDir, name))
		if err != nil {
			return err
		}
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.migrationSQL(string(body))); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version) VALUES (`+placeholder+`)`, name); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// placeholder returns the parameter marker of the driver.
func (s *Store) placeholder() string {
	if s.driver == sqliteDriver {
		return "?"
	}
	return "$1"
}

// migrationSQL adapts a migration to the dialect of the driver. SQLite only
// accepts a constant or CURRENT_TIMESTAMP as the default of a column, so a
// default that calls now() is wrapped in parentheses. SQLite only delivers a
// time.Time when the column is declared as a timestamp, so the columns that
// hold a point in time are declared as such.
func (s *Store) migrationSQL(body string) string {
	if s.driver != sqliteDriver {
		return body
	}
	body = strings.ReplaceAll(body, "DEFAULT now()", "DEFAULT (now())")
	body = strings.ReplaceAll(body, "TIMESTAMPTZ", "TIMESTAMP")
	return timestampColumn.ReplaceAllString(body, "$1 TIMESTAMP")
}

// timestampColumn matches the declaration of a column that holds a point in
// time.
var timestampColumn = regexp.MustCompile(`(?i)\b(` + strings.Join(timestampColumns, "|") + `)\s+TEXT\b`)

// timestampColumns are the columns of the schema that hold a point in time.
var timestampColumns = []string{
	"applied_at", "bound_at", "created_at", "expires_at", "last_failed_at",
	"last_login_at", "last_used_at", "locked_until", "not_after", "not_before",
	"renewal_deadline", "revoked_at", "updated_at", "used_at", "validated_at",
	"verified_at",
}

// rowLock locks a row for the rest of the transaction. SQLite serialises the
// writes itself and does not know the clause.
func (s *Store) rowLock() string {
	if s.driver == sqliteDriver {
		return ""
	}
	return " FOR UPDATE"
}

// NullString converts "" to SQL NULL.
func NullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
