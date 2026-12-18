//go:build !cgo

package store

import "strings"

// isSQLiteDuplicateKey is a best-effort fallback for CGO_ENABLED=0 builds,
// where the driver is a stub and does not export its typed error. Those
// builds cannot open a SQLite database, but the API still needs to compile
// for the release binaries that use PostgreSQL.
func isSQLiteDuplicateKey(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "primary key")
}
