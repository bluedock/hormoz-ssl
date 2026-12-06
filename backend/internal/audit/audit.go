package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/store"
)

// DB is the part of the database handle that the recorder uses.
type DB interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Recorder writes audit events to the database. Audit failures are logged but never
// abort the business operation that produced them.
type Recorder struct {
	db DB
}

// New builds a Recorder.
func New(db DB) *Recorder { return &Recorder{db: db} }

// Event describes one auditable action.
type Event struct {
	ActorID    *int
	ActorLabel string
	Action     string
	Resource   string
	ResourceID string
	Status     string
	IPAddress  string
	UserAgent  string
	Details    map[string]any
}

// validStatuses are the values that the column of the status accepts. The
// database refuses every other value with a constraint, and the event would
// be lost without a notice.
var validStatuses = map[string]bool{
	"success": true,
	"failure": true,
	"denied":  true,
}

// Record persists the event.
func (r *Recorder) Record(ctx context.Context, e Event) {
	if e.Status == "" {
		e.Status = "success"
	}
	if !validStatuses[e.Status] {
		slog.Warn("audit event has an unknown status", "action", e.Action, "status", e.Status)
		e.Status = "failure"
	}
	if e.ActorLabel == "" {
		e.ActorLabel = "system"
	}
	details, _ := json.Marshal(e.Details)
	if details == nil {
		details = []byte("{}")
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO audit_events (actor_id, actor_label, action, resource, resource_id, status, ip_address, user_agent, details)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		e.ActorID, e.ActorLabel, e.Action, e.Resource, e.ResourceID, e.Status,
		e.IPAddress, e.UserAgent, details)
	if err != nil {
		slog.Error("audit write failed", "action", e.Action, "error", err)
	}
}

// List returns recent events (most recent first).
func (r *Recorder) List(ctx context.Context, limit, offset int, action, resource string) ([]store.AuditEvent, error) {
	// limit and offset are integers that the API layer already clamps to a
	// safe range, so they are inlined as literals. This keeps the statement
	// free of positional parameters, which is what lib/pq needs for the
	// optional filters.
	if limit < 1 {
		limit = 1
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	q := `SELECT id, actor_id, actor_label, action, resource, resource_id, status, ip_address, user_agent, details, created_at
	      FROM audit_events`
	args := []any{}
	clauses := []string{}
	if action != "" {
		clauses = append(clauses, "action = $1")
		args = append(args, action)
	}
	if resource != "" {
		idx := len(args) + 1
		clauses = append(clauses, fmt.Sprintf("resource = $%d", idx))
		args = append(args, resource)
	}
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT %d OFFSET %d", limit, offset)

	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.AuditEvent{}
	for rows.Next() {
		var e store.AuditEvent
		var det []byte
		if err := rows.Scan(&e.ID, &e.ActorID, &e.ActorLabel, &e.Action, &e.Resource,
			&e.ResourceID, &e.Status, &e.IPAddress, &e.UserAgent, &det, &e.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(det, &e.Details)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Purge trims audit rows older than the retention window.
func (r *Recorder) Purge(ctx context.Context, olderThan time.Duration) (int64, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM audit_events WHERE created_at < $1`,
		time.Now().Add(-olderThan))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
