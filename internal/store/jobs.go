package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Job is one unit of background work.
type Job struct {
	ID             uuid.UUID       `json:"id"`
	OrgID          uuid.UUID       `json:"org_id"`
	ProjectID      *uuid.UUID      `json:"project_id"`
	Type           string          `json:"type"`
	Status         string          `json:"status"`
	Priority       int             `json:"priority"`
	Payload        json.RawMessage `json:"payload"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"max_attempts"`
	RunAt          time.Time       `json:"run_at"`
	StartedAt      *time.Time      `json:"started_at"`
	CompletedAt    *time.Time      `json:"completed_at"`
	LeaseOwner     string          `json:"lease_owner"`
	LeaseExpiresAt *time.Time      `json:"lease_expires_at"`
	Error          string          `json:"error"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

const jobCols = `id, org_id, project_id, type, status, priority, payload, attempts,
	max_attempts, run_at, started_at, completed_at, lease_owner, lease_expires_at, error, created_at, updated_at`

func scanJob(row interface{ Scan(...any) error }) (Job, error) {
	var j Job
	err := row.Scan(&j.ID, &j.OrgID, &j.ProjectID, &j.Type, &j.Status, &j.Priority,
		&j.Payload, &j.Attempts, &j.MaxAttempts, &j.RunAt, &j.StartedAt,
		&j.CompletedAt, &j.LeaseOwner, &j.LeaseExpiresAt, &j.Error, &j.CreatedAt, &j.UpdatedAt)
	return j, err
}

// EnqueueJob inserts a job.
func (s *Store) EnqueueJob(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, jobType string, payload json.RawMessage, priority int) (Job, error) {
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	if priority == 0 {
		priority = 100
	}
	return scanJob(s.pool.QueryRow(ctx, `
		INSERT INTO jobs (org_id, project_id, type, payload, priority)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+jobCols,
		orgID, projectID, jobType, string(payload), priority))
}

// Jobs lists recent org jobs.
func (s *Store) Jobs(ctx context.Context, orgID uuid.UUID, limit int) ([]Job, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+jobCols+` FROM jobs WHERE org_id=$1 ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// HasActiveProjectJob reports whether an active queued or running job of jobType exists for projectID.
func (s *Store) HasActiveProjectJob(ctx context.Context, orgID, projectID uuid.UUID, jobType string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM jobs
			WHERE org_id=$1 AND project_id=$2 AND type=$3 AND status IN ('queued','running')
		)`, orgID, projectID, jobType).Scan(&exists)
	return exists, err
}

// JobByID loads one org-scoped job.
func (s *Store) JobByID(ctx context.Context, orgID, id uuid.UUID) (Job, error) {
	j, err := scanJob(s.pool.QueryRow(ctx, `SELECT `+jobCols+` FROM jobs WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	return j, err
}

// ClaimJob atomically claims one runnable queued job with a default lease.
func (s *Store) ClaimJob(ctx context.Context) (Job, error) {
	return s.ClaimJobWithLease(ctx, "control-plane", 2*time.Minute)
}

// ClaimJobWithLease atomically claims one queued job and leases it to ownerID.
func (s *Store) ClaimJobWithLease(ctx context.Context, ownerID string, leaseTTL time.Duration) (Job, error) {
	if ownerID == "" {
		ownerID = "control-plane"
	}
	if leaseTTL <= 0 {
		leaseTTL = 2 * time.Minute
	}
	ttlMS := leaseTTL.Milliseconds()
	if ttlMS < 1000 {
		ttlMS = 1000
	}
	j, err := scanJob(s.pool.QueryRow(ctx, `
		UPDATE jobs SET
			status='running',
			started_at=now(),
			attempts=attempts+1,
			lease_owner=$1,
			lease_expires_at=now() + ($2 * interval '1 millisecond'),
			updated_at=now()
		WHERE id = (
			SELECT id FROM jobs
			WHERE status='queued' AND run_at <= now() AND attempts < max_attempts
			ORDER BY priority, run_at, created_at
			FOR UPDATE SKIP LOCKED LIMIT 1
		) RETURNING `+jobCols, ownerID, ttlMS))
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	return j, err
}

// HeartbeatJob renews the lease for an actively executing internal job.
func (s *Store) HeartbeatJob(ctx context.Context, id uuid.UUID, ownerID string, leaseTTL time.Duration) (bool, error) {
	if leaseTTL <= 0 {
		leaseTTL = 2 * time.Minute
	}
	ttlMS := leaseTTL.Milliseconds()
	if ttlMS < 1000 {
		ttlMS = 1000
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs SET lease_expires_at=now() + ($3 * interval '1 millisecond'), updated_at=now()
		WHERE id=$1 AND status='running' AND lease_owner=$2`,
		id, ownerID, ttlMS)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ExpireJobLeases reclaims orphaned running internal jobs whose control-plane
// instance lease expired (for example after a replica crash).
func (s *Store) ExpireJobLeases(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs SET
			status = CASE WHEN attempts < max_attempts THEN 'queued' ELSE 'failed' END,
			run_at = CASE WHEN attempts < max_attempts THEN now() ELSE run_at END,
			started_at = CASE WHEN attempts < max_attempts THEN NULL ELSE started_at END,
			completed_at = CASE WHEN attempts < max_attempts THEN NULL ELSE now() END,
			error = CASE WHEN attempts < max_attempts THEN 'previous control-plane worker lease expired' ELSE 'job lease expired' END,
			lease_owner = '',
			lease_expires_at = NULL,
			updated_at = now()
		WHERE status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// FinishJob marks a job successful.
func (s *Store) FinishJob(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE jobs SET status='succeeded', completed_at=now(), error='', lease_owner='', lease_expires_at=NULL, updated_at=now() WHERE id=$1`, id)
	return err
}

// CancelJob marks impossible work cancelled without treating it as an operational failure.
func (s *Store) CancelJob(ctx context.Context, id uuid.UUID, reason string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE jobs SET status='cancelled', completed_at=now(), error=$2, lease_owner='', lease_expires_at=NULL, updated_at=now() WHERE id=$1`, id, reason)
	return err
}

// FailJob retries or terminally fails a job.
func (s *Store) FailJob(ctx context.Context, id uuid.UUID, jobErr string, retry bool, retryDelay time.Duration) error {
	if retry {
		_, err := s.pool.Exec(ctx, `
			UPDATE jobs SET status='queued', run_at=now()+$2, started_at=NULL, error=$3, lease_owner='', lease_expires_at=NULL, updated_at=now() WHERE id=$1`,
			id, retryDelay, jobErr)
		return err
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE jobs SET status='failed', completed_at=now(), error=$2, lease_owner='', lease_expires_at=NULL, updated_at=now() WHERE id=$1`, id, jobErr)
	return err
}
