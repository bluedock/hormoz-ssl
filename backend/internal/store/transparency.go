package store

import (
	"context"
	"database/sql"
	"time"
)

// TransparencyEntry is one entry of the transparency log of the
// authority.
type TransparencyEntry struct {
	ID           int64     `json:"id"`
	Serial       string    `json:"serial"`
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	LeafHash     string    `json:"leaf_hash"`
	PreviousHash string    `json:"previous_hash"`
	EntryHash    string    `json:"entry_hash"`
	Timestamp    time.Time `json:"timestamp"`
}

// AppendTransparencyEntry writes an entry into the log.
func (s *Store) AppendTransparencyEntry(ctx context.Context, e *TransparencyEntry) error {
	return s.DB.QueryRowContext(ctx, `
		INSERT INTO transparency_entries
		    (serial_number, subject, issuer, not_before, not_after, leaf_hash, previous_hash, entry_hash, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING id`,
		e.Serial, e.Subject, e.Issuer, e.NotBefore, e.NotAfter,
		e.LeafHash, e.PreviousHash, e.EntryHash, e.Timestamp).Scan(&e.ID)
}

// ListTransparencyEntries returns the entries of the log, the oldest
// first.
func (s *Store) ListTransparencyEntries(ctx context.Context, limit int) ([]TransparencyEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, serial_number, subject, issuer, not_before, not_after,
		       leaf_hash, previous_hash, entry_hash, created_at
		FROM transparency_entries ORDER BY id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []TransparencyEntry{}
	for rows.Next() {
		var e TransparencyEntry
		if err := rows.Scan(&e.ID, &e.Serial, &e.Subject, &e.Issuer, &e.NotBefore, &e.NotAfter,
			&e.LeafHash, &e.PreviousHash, &e.EntryHash, &e.Timestamp); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetTransparencyEntry returns the entry of a certificate.
func (s *Store) GetTransparencyEntry(ctx context.Context, serial string) (*TransparencyEntry, error) {
	var e TransparencyEntry
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, serial_number, subject, issuer, not_before, not_after,
		       leaf_hash, previous_hash, entry_hash, created_at
		FROM transparency_entries WHERE serial_number = $1`, serial).
		Scan(&e.ID, &e.Serial, &e.Subject, &e.Issuer, &e.NotBefore, &e.NotAfter,
			&e.LeafHash, &e.PreviousHash, &e.EntryHash, &e.Timestamp)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// LatestTransparencyEntry returns the most recent entry in the transparency log, or nil if empty.
func (s *Store) LatestTransparencyEntry(ctx context.Context) (*TransparencyEntry, error) {
	var e TransparencyEntry
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, serial_number, subject, issuer, not_before, not_after,
		       leaf_hash, previous_hash, entry_hash, created_at
		FROM transparency_entries ORDER BY id DESC LIMIT 1`).
		Scan(&e.ID, &e.Serial, &e.Subject, &e.Issuer, &e.NotBefore, &e.NotAfter,
			&e.LeafHash, &e.PreviousHash, &e.EntryHash, &e.Timestamp)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}
