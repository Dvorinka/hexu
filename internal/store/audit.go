package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AuditEvent is one tenant-scoped audit record joined with its actor.
type AuditEvent struct {
	ID         uuid.UUID       `json:"id"`
	OrgID      *uuid.UUID      `json:"org_id"`
	UserID     *uuid.UUID      `json:"user_id"`
	ActorEmail string          `json:"actor_email"`
	ActorName  string          `json:"actor_name"`
	Action     string          `json:"action"`
	Subject    string          `json:"subject"`
	Metadata   json.RawMessage `json:"metadata"`
	CreatedAt  time.Time       `json:"created_at"`
}

// AuditFilter configures AuditEvents queries.
type AuditFilter struct {
	Action  string
	UserID  *uuid.UUID
	Subject string
	Query   string
	Since   *time.Time
	Until   *time.Time
	Limit   int
	Offset  int
}

// AuditEvents returns a bounded page of audit events for an org.
func (s *Store) AuditEvents(ctx context.Context, orgID uuid.UUID, f AuditFilter) ([]AuditEvent, int, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args := []any{orgID}
	where := "a.org_id=$1"
	add := func(cond string, v any) {
		args = append(args, v)
		where += fmt.Sprintf(" AND %s=$%d", cond, len(args))
	}
	if a := strings.TrimSpace(f.Action); a != "" {
		add("a.action", a)
	}
	if f.UserID != nil {
		add("a.user_id", *f.UserID)
	}
	if sub := strings.TrimSpace(f.Subject); sub != "" {
		add("a.subject", sub)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		where += fmt.Sprintf(" AND (lower(a.action) LIKE $%d OR lower(a.subject) LIKE $%d OR lower(coalesce(u.email,'')) LIKE $%d OR lower(coalesce(u.name,'')) LIKE $%d)", pos, pos, pos, pos)
	}
	if f.Since != nil {
		args = append(args, f.Since.UTC())
		where += fmt.Sprintf(" AND a.created_at >= $%d", len(args))
	}
	if f.Until != nil {
		args = append(args, f.Until.UTC())
		where += fmt.Sprintf(" AND a.created_at <= $%d", len(args))
	}
	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_events a LEFT JOIN users u ON u.id=a.user_id WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT a.id, a.org_id, a.user_id, COALESCE(u.email,''), COALESCE(u.name,''),
			a.action, a.subject, a.metadata, a.created_at
		FROM audit_events a LEFT JOIN users u ON u.id=a.user_id
		WHERE `+where+`
		ORDER BY a.created_at DESC, a.id DESC
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.OrgID, &e.UserID, &e.ActorEmail, &e.ActorName, &e.Action, &e.Subject, &e.Metadata, &e.CreatedAt); err != nil {
			return nil, 0, err
		}
		if len(e.Metadata) == 0 {
			e.Metadata = json.RawMessage(`{}`)
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}
