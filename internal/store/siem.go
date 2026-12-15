package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SIEMSink is one audit-streaming destination. Secret ciphertext is never
// JSON-exposed; HasSecret indicates presence only.
type SIEMSink struct {
	ID              uuid.UUID       `json:"id"`
	OrgID           uuid.UUID       `json:"org_id"`
	Name            string          `json:"name"`
	Mode            string          `json:"mode"`
	Endpoint        string          `json:"endpoint"`
	SecretCT        []byte          `json:"-"`
	SecretNonce     []byte          `json:"-"`
	HasSecret       bool            `json:"has_secret"`
	HeadersJSON     json.RawMessage `json:"headers"`
	Enabled         bool            `json:"enabled"`
	CursorCreatedAt *time.Time      `json:"cursor_created_at,omitempty"`
	CursorEventID   *uuid.UUID      `json:"cursor_event_id,omitempty"`
	LastDeliveredAt *time.Time      `json:"last_delivered_at,omitempty"`
	LastError       string          `json:"last_error"`
	DeliveredCount  int64           `json:"delivered_count"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

const siemSinkCols = `id, org_id, name, mode, endpoint, secret_ciphertext, secret_nonce, headers_json, enabled, cursor_created_at, cursor_event_id, last_delivered_at, last_error, delivered_count, created_at, updated_at`

func scanSIEMSink(row interface{ Scan(...any) error }) (SIEMSink, error) {
	var s SIEMSink
	err := row.Scan(&s.ID, &s.OrgID, &s.Name, &s.Mode, &s.Endpoint, &s.SecretCT, &s.SecretNonce, &s.HeadersJSON, &s.Enabled, &s.CursorCreatedAt, &s.CursorEventID, &s.LastDeliveredAt, &s.LastError, &s.DeliveredCount, &s.CreatedAt, &s.UpdatedAt)
	s.HasSecret = len(s.SecretCT) > 0
	if len(s.HeadersJSON) == 0 {
		s.HeadersJSON = json.RawMessage(`{}`)
	}
	return s, err
}

func (s *Store) CreateSIEMSink(ctx context.Context, sink SIEMSink) (SIEMSink, error) {
	if sink.SecretCT == nil {
		sink.SecretCT = []byte{}
	}
	if sink.SecretNonce == nil {
		sink.SecretNonce = []byte{}
	}
	if len(sink.HeadersJSON) == 0 {
		sink.HeadersJSON = json.RawMessage(`{}`)
	}
	out, err := scanSIEMSink(s.pool.QueryRow(ctx, `
		INSERT INTO siem_sinks (org_id, name, mode, endpoint, secret_ciphertext, secret_nonce, headers_json, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING `+siemSinkCols,
		sink.OrgID, sink.Name, sink.Mode, sink.Endpoint, sink.SecretCT, sink.SecretNonce, string(sink.HeadersJSON), sink.Enabled))
	if err != nil {
		return SIEMSink{}, err
	}
	return out, nil
}

// ListEnabledSIEMSinks returns enabled sinks across all orgs for the
// scheduled flush. Bounded by limit for tick-time safety.
func (s *Store) ListEnabledSIEMSinks(ctx context.Context, limit int) ([]SIEMSink, error) {
	if limit < 1 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+siemSinkCols+` FROM siem_sinks WHERE enabled ORDER BY created_at ASC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SIEMSink
	for rows.Next() {
		sink, err := scanSIEMSink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sink)
	}
	return out, rows.Err()
}

func (s *Store) ListSIEMSinks(ctx context.Context, orgID uuid.UUID) ([]SIEMSink, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+siemSinkCols+` FROM siem_sinks WHERE org_id=$1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SIEMSink{}
	for rows.Next() {
		sink, err := scanSIEMSink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sink)
	}
	return out, rows.Err()
}

func (s *Store) SIEMSinkByID(ctx context.Context, orgID, id uuid.UUID) (SIEMSink, error) {
	sink, err := scanSIEMSink(s.pool.QueryRow(ctx, `SELECT `+siemSinkCols+` FROM siem_sinks WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return SIEMSink{}, ErrNotFound
	}
	return sink, err
}

func (s *Store) DeleteSIEMSink(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM siem_sinks WHERE org_id=$1 AND id=$2`, orgID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// AuditEventsAfterCursor returns up to limit audit events strictly after the
// (created_at, id) cursor, ordered deterministically ascending.
func (s *Store) AuditEventsAfterCursor(ctx context.Context, orgID uuid.UUID, cursorCreatedAt *time.Time, cursorEventID *uuid.UUID, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var rows pgx.Rows
	var err error
	args := []any{orgID}
	where := "a.org_id=$1"
	if cursorCreatedAt != nil && cursorEventID != nil {
		args = append(args, cursorCreatedAt.UTC(), *cursorEventID)
		where += fmt.Sprintf(" AND (a.created_at, a.id) > ($%d::timestamptz, $%d::uuid)", len(args)-1, len(args))
	} else if cursorCreatedAt != nil {
		args = append(args, cursorCreatedAt.UTC())
		where += fmt.Sprintf(" AND a.created_at > $%d", len(args))
	}
	args = append(args, limit)
	rows, err = s.pool.Query(ctx, `
		SELECT a.id, a.org_id, a.user_id, COALESCE(u.email,''), COALESCE(u.name,''),
			a.action, a.subject, a.metadata, a.created_at
		FROM audit_events a LEFT JOIN users u ON u.id=a.user_id
		WHERE `+where+`
		ORDER BY a.created_at ASC, a.id ASC
		LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.OrgID, &e.UserID, &e.ActorEmail, &e.ActorName, &e.Action, &e.Subject, &e.Metadata, &e.CreatedAt); err != nil {
			return nil, err
		}
		if len(e.Metadata) == 0 {
			e.Metadata = json.RawMessage(`{}`)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AdvanceSIEMCursor records successful delivery of events up to last.
func (s *Store) AdvanceSIEMCursor(ctx context.Context, orgID, sinkID uuid.UUID, last AuditEvent, delivered int) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE siem_sinks SET cursor_created_at=$3, cursor_event_id=$4,
			last_delivered_at=now(), last_error='', delivered_count=delivered_count+$5, updated_at=now()
		WHERE org_id=$1 AND id=$2`,
		orgID, sinkID, last.CreatedAt.UTC(), last.ID, delivered)
	return err
}

// RecordSIEMError records a delivery failure without advancing the cursor.
func (s *Store) RecordSIEMError(ctx context.Context, orgID, sinkID uuid.UUID, msg string) error {
	if len(msg) > 500 {
		msg = strings.TrimSpace(msg[:500])
	}
	_, err := s.pool.Exec(ctx, `UPDATE siem_sinks SET last_error=$3, updated_at=now() WHERE org_id=$1 AND id=$2`, orgID, sinkID, msg)
	return err
}
