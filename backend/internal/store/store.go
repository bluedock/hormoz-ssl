package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"
	_ "github.com/mattn/go-sqlite3"
)

//go:embed all:migrations
var migrationFS embed.FS

//go:embed all:migrations_sqlite
var migrationSQLiteFS embed.FS

// Store wraps the database connection pool.
type Store struct {
	DB          *sql.DB
	driver      string
	migrationFS embed.FS
}

// Open connects to the database (PostgreSQL or SQLite) and waits for it to become ready.
func Open(dsn string) (*Store, error) {
	driver := "postgres"
	if strings.HasPrefix(dsn, "file:") || strings.HasPrefix(dsn, "sqlite:") {
		driver = "sqlite3"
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
	}

	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}

	// Configure connection pool based on driver
	if driver == "sqlite3" {
		// SQLite: single connection for writes, but allow multiple readers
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
			store := &Store{DB: db, driver: driver}
			if driver == "sqlite3" {
				store.migrationFS = migrationSQLiteFS
			} else {
				store.migrationFS = migrationFS
			}
			return store, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("database unreachable: %w", lastErr)
		case <-time.After(time.Second):
		}
	}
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
			rows.Close()
			return err
		}
		applied[v] = true
	}
	rows.Close()

	entries, err := s.migrationFS.ReadDir(".")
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

	migrationDir := "."
	placeholder := "?"
	if s.driver != "sqlite3" {
		placeholder = "$1"
	}
	for _, name := range names {
		if applied[name] {
			continue
		}
		body, err := s.migrationFS.ReadFile(filepath.Join(migrationDir, name))
		if err != nil {
			return err
		}
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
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

// NullString converts "" to SQL NULL.
func NullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// JSONArray marshals a slice for JSONB columns.
func JSONArray(v any) any {
	return pq.Array(v)
}
