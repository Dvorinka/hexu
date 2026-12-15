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

// JobNotifyChannel is the PostgreSQL LISTEN/NOTIFY channel runners wake on
// when a runnable job is enqueued.
const JobNotifyChannel = "hexu_jobs"

// notifyJobs best-effort wakes idle runners. A failed notify only delays
// pickup until the listeners' fallback poll, never loses the job.
func (s *Store) notifyJobs(ctx context.Context) {
	_, _ = s.pool.Exec(ctx, `SELECT pg_notify($1, '')`, JobNotifyChannel)
}

// EnqueueJob inserts a job and wakes idle runners.
func (s *Store) EnqueueJob(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, jobType string, payload json.RawMessage, priority int) (Job, error) {
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	if priority == 0 {
		priority = 100
	}
	job, err := scanJob(s.pool.QueryRow(ctx, `
		INSERT INTO jobs (org_id, project_id, type, payload, priority)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+jobCols,
		orgID, projectID, jobType, string(payload), priority))
	if err != nil {
		return Job{}, err
	}
	s.notifyJobs(ctx)
	return job, nil
}

// JobsFilter configures server-side filtering and pagination over background jobs.
type JobsFilter struct {
	Status string
	Type   string
	Query  string
	Limit  int
	Offset int
}

// JobsSummary aggregates lifecycle counts and available job types across the org queue.
type JobsSummary struct {
	Total     int      `json:"total"`
	Active    int      `json:"active"`
	Queued    int      `json:"queued"`
	Running   int      `json:"running"`
	Succeeded int      `json:"succeeded"`
	Failed    int      `json:"failed"`
	Cancelled int      `json:"cancelled"`
	Types     []string `json:"types"`
}

// Jobs lists recent org jobs.
func (s *Store) Jobs(ctx context.Context, orgID uuid.UUID, limit int) ([]Job, error) {
	rows, _, _, err := s.JobsFiltered(ctx, orgID, JobsFilter{Limit: limit})
	return rows, err
}

// JobsFiltered lists filtered org jobs alongside full-queue summary facets and pagination.
func (s *Store) JobsFiltered(ctx context.Context, orgID uuid.UUID, filter JobsFilter) ([]Job, JobsSummary, int, error) {
	status := strings.ToLower(strings.TrimSpace(filter.Status))
	switch status {
	case "", "all", "active", "queued", "running", "succeeded", "failed", "cancelled":
	default:
		return nil, JobsSummary{}, 0, fmt.Errorf("unsupported job status %q", filter.Status)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	args := []any{orgID}
	where := "org_id=$1"
	if jobType := strings.TrimSpace(filter.Type); jobType != "" {
		args = append(args, jobType)
		where += fmt.Sprintf(" AND type=$%d", len(args))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		where += fmt.Sprintf(" AND (lower(type) LIKE $%d OR id::text LIKE $%d OR lower(error) LIKE $%d)", pos, pos, pos)
	}

	scopedCTE := `WITH scoped AS (SELECT ` + jobCols + ` FROM jobs WHERE ` + where + `)`
	summary := JobsSummary{Types: []string{}}
	if err := s.pool.QueryRow(ctx, scopedCTE+`
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE status IN ('queued','running'))::int,
			COUNT(*) FILTER (WHERE status='queued')::int,
			COUNT(*) FILTER (WHERE status='running')::int,
			COUNT(*) FILTER (WHERE status='succeeded')::int,
			COUNT(*) FILTER (WHERE status='failed')::int,
			COUNT(*) FILTER (WHERE status='cancelled')::int
		FROM scoped`, args...).Scan(
		&summary.Total, &summary.Active, &summary.Queued, &summary.Running,
		&summary.Succeeded, &summary.Failed, &summary.Cancelled); err != nil {
		return nil, JobsSummary{}, 0, err
	}

	typeRows, err := s.pool.Query(ctx, `SELECT DISTINCT type FROM jobs WHERE org_id=$1 ORDER BY type ASC`, orgID)
	if err != nil {
		return nil, JobsSummary{}, 0, err
	}
	for typeRows.Next() {
		var jt string
		if err := typeRows.Scan(&jt); err != nil {
			typeRows.Close()
			return nil, JobsSummary{}, 0, err
		}
		if jt != "" {
			summary.Types = append(summary.Types, jt)
		}
	}
	if err := typeRows.Err(); err != nil {
		typeRows.Close()
		return nil, JobsSummary{}, 0, err
	}
	typeRows.Close()

	statusCond := "1=1"
	var total int
	switch status {
	case "", "all":
		total = summary.Total
	case "active":
		statusCond = "status IN ('queued','running')"
		total = summary.Active
	case "queued":
		statusCond = "status='queued'"
		total = summary.Queued
	case "running":
		statusCond = "status='running'"
		total = summary.Running
	case "succeeded":
		statusCond = "status='succeeded'"
		total = summary.Succeeded
	case "failed":
		statusCond = "status='failed'"
		total = summary.Failed
	case "cancelled":
		statusCond = "status='cancelled'"
		total = summary.Cancelled
	}

	queryArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, scopedCTE+`
		SELECT `+jobCols+`
		FROM scoped
		WHERE `+statusCond+`
		ORDER BY created_at DESC, id DESC
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, JobsSummary{}, 0, err
	}
	defer rows.Close()
	out := []Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, JobsSummary{}, 0, err
		}
		out = append(out, j)
	}
	return out, summary, total, rows.Err()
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

// HasActiveOrgJob reports whether an active queued or running job of jobType exists for orgID.
func (s *Store) HasActiveOrgJob(ctx context.Context, orgID uuid.UUID, jobType string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM jobs
			WHERE org_id=$1 AND type=$2 AND status IN ('queued','running')
		)`, orgID, jobType).Scan(&exists)
	return exists, err
}

// HasActiveConnectionSyncJob reports whether an active plain (non-targeted)
// connection.sync job exists for connectionID in orgID.
func (s *Store) HasActiveConnectionSyncJob(ctx context.Context, orgID, connectionID uuid.UUID) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM jobs
			WHERE org_id=$1
				AND type='connection.sync'
				AND status IN ('queued','running')
				AND payload->>'connection_id'=$2
				AND (payload->'inventory_target') IS NULL
		)`, orgID, connectionID.String()).Scan(&exists)
	return exists, err
}

var fastTurnoverJobTypes = []string{
	"github.webhook.process",
	"provider.webhook.process",
	"project.inventory",
	"project.dependency.parse",
	"project.quick_scan",
	"automation.reconcile",
	"connection.sync",
	"maintenance.cleanup",
}

const (
	defaultPruneBatchLimit = 2000
	defaultPruneMaxBatches = 5
)

func pruneInBatches(batchLimit int, step func(limit int) (int64, error)) (int64, error) {
	if batchLimit <= 0 || batchLimit > 10000 {
		batchLimit = defaultPruneBatchLimit
	}
	var total int64
	for range defaultPruneMaxBatches {
		n, err := step(batchLimit)
		total += n
		if err != nil {
			return total, err
		}
		if n < int64(batchLimit) {
			break
		}
	}
	return total, nil
}

// PruneCompletedJobs deletes terminal jobs older than their respective cutoffs
// in bounded batches. Active queued and running jobs are never deleted.
func (s *Store) PruneCompletedJobs(ctx context.Context, orgID *uuid.UUID, fastCutoff, standardCutoff, failedCutoff time.Time, batchLimit int) (int64, error) {
	return pruneInBatches(batchLimit, func(limit int) (int64, error) {
		tag, err := s.pool.Exec(ctx, `
			DELETE FROM jobs
			WHERE ctid IN (
				SELECT ctid FROM jobs
				WHERE ($1::uuid IS NULL OR org_id=$1::uuid)
					AND status NOT IN ('queued','running')
					AND (
						(status='succeeded' AND type = ANY($2::text[]) AND COALESCE(completed_at, updated_at) < $3::timestamptz)
						OR (status IN ('succeeded','cancelled') AND COALESCE(completed_at, updated_at) < $4::timestamptz)
						OR (status='failed' AND COALESCE(completed_at, updated_at) < $5::timestamptz)
					)
				LIMIT $6
			)`, orgID, fastTurnoverJobTypes, fastCutoff.UTC(), standardCutoff.UTC(), failedCutoff.UTC(), limit)
		if err != nil {
			return 0, err
		}
		return tag.RowsAffected(), nil
	})
}

// OrgsWithCompletedQueueWork returns distinct organization IDs holding terminal
// jobs, webhook deliveries, or resolved GitHub automation items.
func (s *Store) OrgsWithCompletedQueueWork(ctx context.Context, limit int) ([]uuid.UUID, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT org_id FROM (
			SELECT DISTINCT org_id FROM jobs WHERE status NOT IN ('queued','running')
			UNION
			SELECT DISTINCT org_id FROM webhook_deliveries WHERE org_id IS NOT NULL AND status IN ('ignored','processed','failed')
			UNION
			SELECT DISTINCT org_id FROM github_automation_items WHERE status IN ('merged','closed')
		) AS candidates
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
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

// finishFenced runs set on the job only while the caller still holds its
// lease: status running, lease_owner and attempts exactly as claimed. A
// stale executor whose lease was re-claimed gets ErrConflict and writes
// nothing.
func (s *Store) finishFenced(ctx context.Context, id uuid.UUID, owner string, attempts int, set string, args ...any) error {
	args = append([]any{id, owner, attempts}, args...)
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs SET `+set+`, updated_at=now()
		WHERE id=$1 AND status='running' AND lease_owner=$2 AND attempts=$3`, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}

// FinishJob marks a claimed job successful. owner and attempts must match the
// claim; a lost lease returns ErrConflict.
func (s *Store) FinishJob(ctx context.Context, id uuid.UUID, owner string, attempts int) error {
	return s.finishFenced(ctx, id, owner, attempts,
		`status='succeeded', completed_at=now(), error='', lease_owner='', lease_expires_at=NULL`)
}

// CancelJob marks impossible work cancelled without treating it as an operational failure.
// owner and attempts must match the claim; a lost lease returns ErrConflict.
func (s *Store) CancelJob(ctx context.Context, id uuid.UUID, owner string, attempts int, reason string) error {
	return s.finishFenced(ctx, id, owner, attempts,
		`status='cancelled', completed_at=now(), error=$4, lease_owner='', lease_expires_at=NULL`, reason)
}

// FailJob retries or terminally fails a claimed job. owner and attempts must
// match the claim; a lost lease returns ErrConflict.
func (s *Store) FailJob(ctx context.Context, id uuid.UUID, owner string, attempts int, jobErr string, retry bool, retryDelay time.Duration) error {
	if retry {
		return s.finishFenced(ctx, id, owner, attempts,
			`status='queued', run_at=now()+$4, started_at=NULL, error=$5, lease_owner='', lease_expires_at=NULL`, retryDelay, jobErr)
	}
	return s.finishFenced(ctx, id, owner, attempts,
		`status='failed', completed_at=now(), error=$4, lease_owner='', lease_expires_at=NULL`, jobErr)
}
