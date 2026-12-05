package store

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// ScanSchedule is operator-owned recurring scan policy. It contains no scan
// evidence; immutable attempts remain scan_requests/scan_runs rows.
type ScanSchedule struct {
	ID                uuid.UUID  `json:"id"`
	OrgID             uuid.UUID  `json:"org_id"`
	ProjectID         uuid.UUID  `json:"project_id"`
	ScanType          string     `json:"scan_type"`
	Enabled           bool       `json:"enabled"`
	ScanOnPush        bool       `json:"scan_on_push"`
	IntervalSeconds   int        `json:"interval_seconds"`
	NextRunAt         time.Time  `json:"next_run_at"`
	LastEnqueuedAt    *time.Time `json:"last_enqueued_at"`
	LastScanRequestID *uuid.UUID `json:"last_scan_request_id"`
	LastError         string     `json:"last_error"`
	CreatedBy         *uuid.UUID `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

const scanScheduleCols = `id, org_id, project_id, scan_type, enabled, interval_seconds,
	scan_on_push, next_run_at, last_enqueued_at, last_scan_request_id, last_error, created_by, created_at, updated_at`

func scanSchedule(row interface{ Scan(...any) error }) (ScanSchedule, error) {
	var s ScanSchedule
	err := row.Scan(&s.ID, &s.OrgID, &s.ProjectID, &s.ScanType, &s.Enabled, &s.IntervalSeconds,
		&s.ScanOnPush, &s.NextRunAt, &s.LastEnqueuedAt, &s.LastScanRequestID, &s.LastError, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

// UpsertScanSchedule creates or replaces one project's policy for a scan type.
func (s *Store) UpsertScanSchedule(ctx context.Context, schedule ScanSchedule) (ScanSchedule, error) {
	return scanSchedule(s.pool.QueryRow(ctx, `
		INSERT INTO scan_schedules (org_id, project_id, scan_type, enabled, interval_seconds, scan_on_push, next_run_at, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (project_id, scan_type) DO UPDATE SET
			enabled=EXCLUDED.enabled, interval_seconds=EXCLUDED.interval_seconds,
			scan_on_push=EXCLUDED.scan_on_push, next_run_at=EXCLUDED.next_run_at, last_error='', updated_at=now()
		RETURNING `+scanScheduleCols,
		schedule.OrgID, schedule.ProjectID, schedule.ScanType, schedule.Enabled,
		schedule.IntervalSeconds, schedule.ScanOnPush, schedule.NextRunAt, schedule.CreatedBy))
}

func (s *Store) ScanSchedulesForProject(ctx context.Context, orgID, projectID uuid.UUID) ([]ScanSchedule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+scanScheduleCols+` FROM scan_schedules WHERE org_id=$1 AND project_id=$2 ORDER BY scan_type`, orgID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanSchedule{}
	for rows.Next() {
		schedule, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, schedule)
	}
	return out, rows.Err()
}

// DueScanSchedules returns a bounded due set. The current control plane runs
// one scheduler loop; request idempotency keys remain the duplicate barrier if
// multiple control-plane replicas are introduced before leader election.
func (s *Store) DueScanSchedules(ctx context.Context, now time.Time, limit int) ([]ScanSchedule, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `SELECT `+scanScheduleCols+` FROM scan_schedules WHERE enabled AND next_run_at <= $1 ORDER BY next_run_at LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanSchedule{}
	for rows.Next() {
		schedule, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, schedule)
	}
	return out, rows.Err()
}

// AdvanceScanSchedule records the outcome of one due evaluation and moves the
// schedule forward without rewriting prior scan evidence.
func (s *Store) AdvanceScanSchedule(ctx context.Context, id uuid.UUID, nextRunAt time.Time, scanRequestID *uuid.UUID, lastError string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE scan_schedules SET
			next_run_at=$2,
			last_enqueued_at=CASE WHEN $3::uuid IS NULL THEN last_enqueued_at ELSE now() END,
			last_scan_request_id=COALESCE($3::uuid, last_scan_request_id),
			last_error=$4,
			updated_at=now()
		WHERE id=$1`, id, nextRunAt, scanRequestID, lastError)
	return err
}
