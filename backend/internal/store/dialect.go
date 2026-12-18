package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/lib/pq"
	"github.com/mattn/go-sqlite3"
)

// sqliteDriver is the name of the SQLite driver of the platform. It
// registers the now() function that PostgreSQL provides natively.
const sqliteDriver = "sqlite3-hormoz"

// The first format that the driver parses and writes. Spelled out here so
// the code also compiles with CGO_ENABLED=0, where the driver is only a
// stub and does not export its timestamp formats.
const sqliteTimestampFormat = "2006-01-02 15:04:05.999999999-07:00"

func init() {
	sql.Register(sqliteDriver, &sqlite3.SQLiteDriver{
		ConnectHook: func(conn *sqlite3.SQLiteConn) error {
			return conn.RegisterFunc("now", func() string {
				return time.Now().UTC().Format(sqliteTimestampFormat)
			}, true)
		},
	})
}

// DB is the database handle of the store. It normalises the timestamps of
// the arguments, because the SQLite driver keeps them as text and compares
// them lexicographically.
type DB struct {
	*sql.DB
	sqlite bool
}

// ExecContext runs a statement with normalised arguments.
func (d *DB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return d.DB.ExecContext(ctx, query, d.args(args)...)
}

// QueryContext runs a query with normalised arguments.
func (d *DB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return d.DB.QueryContext(ctx, query, d.args(args)...)
}

// QueryRowContext runs a single-row query with normalised arguments.
func (d *DB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return d.DB.QueryRowContext(ctx, query, d.args(args)...)
}

// args converts every timestamp to UTC. The SQLite driver writes a
// timestamp with its offset, so a local time would not sort against the
// value of now(), which is always UTC.
func (d *DB) args(args []any) []any {
	if !d.sqlite {
		return args
	}
	out := make([]any, len(args))
	for i, a := range args {
		if t, ok := a.(time.Time); ok {
			out[i] = t.UTC()
			continue
		}
		out[i] = a
	}
	return out
}

// IsDuplicateKey reports whether the error is a unique constraint violation.
func IsDuplicateKey(err error) bool {
	if err == nil {
		return false
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return pqErr.Code == "23505"
	}
	if isSQLiteDuplicateKey(err) {
		return true
	}
	return false
}
