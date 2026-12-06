package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

// UpdateSchedule is operator-owned recurring update policy. It contains no
// worker execution evidence; immutable attempts remain update_requests/update_runs.
type UpdateSchedule struct {
	ID                  uuid.UUID       `json:"id"`
	OrgID               uuid.UUID       `json:"org_id"`
	ProjectID           uuid.UUID       `json:"project_id"`
	Enabled             bool            `json:"enabled"`
	IntervalSeconds     int             `json:"interval_seconds"`
	EngineVersion       string          `json:"engine_version"`
	Policy              json.RawMessage `json:"policy"`
	Grouping            string          `json:"grouping"`
	NextRunAt           time.Time       `json:"next_run_at"`
	LastEnqueuedAt      *time.Time      `json:"last_enqueued_at"`
	LastUpdateRequestID *uuid.UUID      `json:"last_update_request_id"`
	LastError           string          `json:"last_error"`
	CreatedBy           *uuid.UUID      `json:"created_by"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

const updateScheduleCols = `id, org_id, project_id, enabled, interval_seconds, engine_version,
	policy, grouping, next_run_at, last_enqueued_at, last_update_request_id, last_error, created_by, created_at, updated_at`

func scanUpdateSchedule(row interface{ Scan(...any) error }) (UpdateSchedule, error) {
	var s UpdateSchedule
	err := row.Scan(&s.ID, &s.OrgID, &s.ProjectID, &s.Enabled, &s.IntervalSeconds, &s.EngineVersion,
		&s.Policy, &s.Grouping, &s.NextRunAt, &s.LastEnqueuedAt, &s.LastUpdateRequestID, &s.LastError, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

// UpsertUpdateSchedule creates or replaces the single update plan policy for a project.
func (s *Store) UpsertUpdateSchedule(ctx context.Context, schedule UpdateSchedule) (UpdateSchedule, error) {
	grouping, err := updatecontract.NormalizeGroupingPolicy(schedule.Grouping)
	if err != nil {
		return UpdateSchedule{}, err
	}
	policy := string(schedule.Policy)
	if strings.TrimSpace(policy) == "" {
		policy = `{}`
	}
	return scanUpdateSchedule(s.pool.QueryRow(ctx, `
		INSERT INTO update_schedules (org_id, project_id, enabled, interval_seconds, engine_version, policy, grouping, next_run_at, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (project_id) DO UPDATE SET
			enabled=EXCLUDED.enabled, interval_seconds=EXCLUDED.interval_seconds,
			engine_version=EXCLUDED.engine_version, policy=EXCLUDED.policy, grouping=EXCLUDED.grouping,
			next_run_at=EXCLUDED.next_run_at, last_error='', updated_at=now()
		RETURNING `+updateScheduleCols,
		schedule.OrgID, schedule.ProjectID, schedule.Enabled, schedule.IntervalSeconds,
		schedule.EngineVersion, policy, string(grouping), schedule.NextRunAt, schedule.CreatedBy))
}

// UpdateScheduleForProject loads the project's update policy, or ErrNotFound.
func (s *Store) UpdateScheduleForProject(ctx context.Context, orgID, projectID uuid.UUID) (UpdateSchedule, error) {
	schedule, err := scanUpdateSchedule(s.pool.QueryRow(ctx, `SELECT `+updateScheduleCols+` FROM update_schedules WHERE org_id=$1 AND project_id=$2`, orgID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateSchedule{}, ErrNotFound
	}
	return schedule, err
}

// DueUpdateSchedules returns a bounded due set for the single control-plane scheduler loop.
func (s *Store) DueUpdateSchedules(ctx context.Context, now time.Time, limit int) ([]UpdateSchedule, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `
		SELECT u.id, u.org_id, u.project_id, u.enabled, u.interval_seconds, u.engine_version,
			u.policy, u.grouping, u.next_run_at, u.last_enqueued_at, u.last_update_request_id, u.last_error, u.created_by, u.created_at, u.updated_at
		FROM update_schedules u
		JOIN projects p ON p.id = u.project_id
		WHERE u.enabled AND u.next_run_at <= $1 AND p.status = 'active' AND NOT p.archived
		ORDER BY u.next_run_at LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UpdateSchedule{}
	for rows.Next() {
		schedule, err := scanUpdateSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, schedule)
	}
	return out, rows.Err()
}

// AdvanceUpdateSchedule records one due evaluation and moves it forward without
// rewriting immutable request/run evidence.
func (s *Store) AdvanceUpdateSchedule(ctx context.Context, id uuid.UUID, nextRunAt time.Time, updateRequestID *uuid.UUID, lastError string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE update_schedules SET
			next_run_at=$2,
			last_enqueued_at=CASE WHEN $3::uuid IS NULL THEN last_enqueued_at ELSE now() END,
			last_update_request_id=COALESCE($3::uuid, last_update_request_id),
			last_error=$4,
			updated_at=now()
		WHERE id=$1`, id, nextRunAt, updateRequestID, lastError)
	return err
}
