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
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/scancontract"
)

// ScanWorker is a registered isolated scan worker. Only the token hash is stored.
type ScanWorker struct {
	ID             uuid.UUID       `json:"id"`
	OrgID          uuid.UUID       `json:"org_id"`
	Name           string          `json:"name"`
	Status         string          `json:"status"`
	TokenHash      string          `json:"-"`
	TokenPrefix    string          `json:"token_prefix"`
	Capabilities   json.RawMessage `json:"capabilities"`
	Pool           string          `json:"pool"`
	Region         string          `json:"region"`
	MaxConcurrency int             `json:"max_concurrency"`
	TrustTier      string          `json:"trust_tier"`
	LastSeenAt     *time.Time      `json:"last_seen_at"`
	RegisteredBy   *uuid.UUID      `json:"registered_by"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

const scanWorkerCols = `id, org_id, name, status, token_hash, token_prefix, capabilities, pool, region, max_concurrency, trust_tier, last_seen_at, registered_by, created_at, updated_at`

func scanWorker(row interface{ Scan(...any) error }) (ScanWorker, error) {
	var w ScanWorker
	err := row.Scan(&w.ID, &w.OrgID, &w.Name, &w.Status, &w.TokenHash, &w.TokenPrefix,
		&w.Capabilities, &w.Pool, &w.Region, &w.MaxConcurrency, &w.TrustTier, &w.LastSeenAt, &w.RegisteredBy, &w.CreatedAt, &w.UpdatedAt)
	return w, err
}

// CreateScanWorker registers a worker using an already-hashed opaque token.
func (s *Store) CreateScanWorker(ctx context.Context, w ScanWorker) (ScanWorker, error) {
	pool := strings.TrimSpace(w.Pool)
	if pool == "" {
		pool = "default"
	}
	maxConc := w.MaxConcurrency
	if maxConc <= 0 {
		maxConc = 1
	}
	worker, err := scanWorker(s.pool.QueryRow(ctx, `
		INSERT INTO scan_workers (org_id, name, token_hash, token_prefix, capabilities, pool, region, max_concurrency, registered_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+scanWorkerCols,
		w.OrgID, w.Name, w.TokenHash, w.TokenPrefix, string(w.Capabilities), pool, strings.TrimSpace(w.Region), maxConc, w.RegisteredBy))
	if isUniqueViolation(err) {
		return ScanWorker{}, ErrExists
	}
	return worker, err
}

func (s *Store) ScanWorkerByToken(ctx context.Context, hash string) (ScanWorker, error) {
	w, err := scanWorker(s.pool.QueryRow(ctx, `SELECT `+scanWorkerCols+` FROM scan_workers WHERE token_hash=$1`, hash))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanWorker{}, ErrNotFound
	}
	if err == nil && w.Status != "disabled" {
		_, _ = s.pool.Exec(ctx, `
			UPDATE scan_workers SET
				last_seen_at=now(),
				status=CASE WHEN status='draining' THEN 'draining' ELSE 'online' END,
				updated_at=now()
			WHERE id=$1`, w.ID)
	}
	return w, err
}

func (s *Store) ScanWorkers(ctx context.Context, orgID uuid.UUID) ([]ScanWorker, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+scanWorkerCols+` FROM scan_workers WHERE org_id=$1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanWorker{}
	for rows.Next() {
		w, err := scanWorker(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) SetScanWorkerStatus(ctx context.Context, orgID, id uuid.UUID, status string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE scan_workers SET status=$3, updated_at=now() WHERE org_id=$1 AND id=$2`, orgID, id, status)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) ScanWorkerByID(ctx context.Context, orgID, id uuid.UUID) (ScanWorker, error) {
	w, err := scanWorker(s.pool.QueryRow(ctx, `SELECT `+scanWorkerCols+` FROM scan_workers WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanWorker{}, ErrNotFound
	}
	return w, err
}

// ScanRequest is persisted scan intent. Mutable target, engine, and isolation
// JSON are validated against hexu.scan.v1 before insertion.
type ScanRequest struct {
	ID                 uuid.UUID       `json:"id"`
	OrgID              uuid.UUID       `json:"org_id"`
	ProjectID          uuid.UUID       `json:"project_id"`
	ScanType           string          `json:"scan_type"`
	Status             string          `json:"status"`
	Target             json.RawMessage `json:"target"`
	Engine             json.RawMessage `json:"engine"`
	Isolation          json.RawMessage `json:"isolation"`
	WorkerPool         string          `json:"worker_pool"`
	InputDigest        string          `json:"input_digest"`
	IdempotencyKey     string          `json:"idempotency_key"`
	Priority           int             `json:"priority"`
	TimeoutSeconds     int             `json:"timeout_seconds"`
	MaxAttempts        int             `json:"max_attempts"`
	NextAttemptAt      time.Time       `json:"next_attempt_at"`
	CancellationReason string          `json:"cancellation_reason"`
	RequestedBy        *uuid.UUID      `json:"requested_by"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const scanRequestCols = `id, org_id, project_id, scan_type, status, target, engine, isolation,
	worker_pool, input_digest, idempotency_key, priority, timeout_seconds, max_attempts, next_attempt_at,
	cancellation_reason, requested_by, created_at, updated_at`

func scanRequest(row interface{ Scan(...any) error }) (ScanRequest, error) {
	var r ScanRequest
	err := row.Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.ScanType, &r.Status, &r.Target,
		&r.Engine, &r.Isolation, &r.WorkerPool, &r.InputDigest, &r.IdempotencyKey, &r.Priority,
		&r.TimeoutSeconds, &r.MaxAttempts, &r.NextAttemptAt, &r.CancellationReason, &r.RequestedBy, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ScanArtifact is an immutable object reference. Bytes remain outside PostgreSQL.
type ScanArtifact struct {
	ID            uuid.UUID  `json:"id"`
	OrgID         uuid.UUID  `json:"org_id"`
	ScanRequestID uuid.UUID  `json:"scan_request_id"`
	ScanRunID     *uuid.UUID `json:"scan_run_id"`
	Kind          string     `json:"kind"`
	Storage       string     `json:"storage"`
	Key           string     `json:"key"`
	SHA256        string     `json:"sha256"`
	SizeBytes     int64      `json:"size_bytes"`
	MediaType     string     `json:"media_type"`
	Schema        string     `json:"schema"`
	CreatedAt     time.Time  `json:"created_at"`
}

const scanArtifactCols = `id, org_id, scan_request_id, scan_run_id, kind, storage, key, sha256,
	size_bytes, media_type, schema, created_at`

func scanArtifact(row interface{ Scan(...any) error }) (ScanArtifact, error) {
	var a ScanArtifact
	err := row.Scan(&a.ID, &a.OrgID, &a.ScanRequestID, &a.ScanRunID, &a.Kind, &a.Storage,
		&a.Key, &a.SHA256, &a.SizeBytes, &a.MediaType, &a.Schema, &a.CreatedAt)
	return a, err
}

func insertScanArtifact(ctx context.Context, q interface {
	Exec(context.Context, string, ...any) (pgxCommandTag, error)
}, a ScanArtifact) error {
	_, err := q.Exec(ctx, `
		INSERT INTO scan_artifacts (org_id, scan_request_id, scan_run_id, kind, storage, key, sha256, size_bytes, media_type, schema)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT DO NOTHING`,
		a.OrgID, a.ScanRequestID, a.ScanRunID, a.Kind, a.Storage, a.Key, a.SHA256, a.SizeBytes, a.MediaType, a.Schema)
	return err
}

// pgxCommandTag is the small part of pgconn.CommandTag used here; it keeps the
// helper usable by both pools and transactions without importing pgconn twice.
type pgxCommandTag = pgconn.CommandTag

// CreateScanRequest persists scan intent and immutable input references atomically.
func (s *Store) CreateScanRequest(ctx context.Context, r ScanRequest, artifacts []ScanArtifact) (ScanRequest, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ScanRequest{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	workerPool := strings.TrimSpace(r.WorkerPool)
	if workerPool == "" {
		workerPool = "default"
	}
	stored, err := scanRequest(tx.QueryRow(ctx, `
		INSERT INTO scan_requests (id, org_id, project_id, scan_type, target, engine, isolation,
			worker_pool, input_digest, idempotency_key, priority, timeout_seconds, max_attempts, requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING `+scanRequestCols,
		r.ID, r.OrgID, r.ProjectID, r.ScanType, string(r.Target), string(r.Engine), string(r.Isolation),
		workerPool, r.InputDigest, r.IdempotencyKey, r.Priority, r.TimeoutSeconds, r.MaxAttempts, r.RequestedBy))
	if err != nil {
		if isUniqueViolation(err) {
			return ScanRequest{}, ErrExists
		}
		return ScanRequest{}, err
	}
	for _, artifact := range artifacts {
		artifact.OrgID = stored.OrgID
		artifact.ScanRequestID = stored.ID
		if err := insertScanArtifact(ctx, tx, artifact); err != nil {
			return ScanRequest{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ScanRequest{}, err
	}
	return stored, nil
}

// ScanRequestsFilter configures server-side filtering and pagination across scan requests.
type ScanRequestsFilter struct {
	ProjectID *uuid.UUID
	Status    string
	ScanType  string
	Query     string
	Limit     int
	Offset    int
}

// ScanRequestsSummary aggregates lifecycle status counts across scoped scan requests.
type ScanRequestsSummary struct {
	Total      int `json:"total"`
	Active     int `json:"active"`
	Queued     int `json:"queued"`
	Running    int `json:"running"`
	Cancelling int `json:"cancelling"`
	Succeeded  int `json:"succeeded"`
	Failed     int `json:"failed"`
	Cancelled  int `json:"cancelled"`
}

func scanRequestSelectCols(alias string) string {
	p := alias + "."
	return p + `id, ` + p + `org_id, ` + p + `project_id, ` + p + `scan_type, ` + p + `status, ` + p + `target, ` + p + `engine, ` + p + `isolation,
	` + p + `worker_pool, ` + p + `input_digest, ` + p + `idempotency_key, ` + p + `priority, ` + p + `timeout_seconds, ` + p + `max_attempts, ` + p + `next_attempt_at,
	` + p + `cancellation_reason, ` + p + `requested_by, ` + p + `created_at, ` + p + `updated_at`
}

func (s *Store) ScanRequests(ctx context.Context, orgID uuid.UUID, limit int) ([]ScanRequest, error) {
	rows, _, _, err := s.ScanRequestsFiltered(ctx, orgID, ScanRequestsFilter{Limit: limit})
	return rows, err
}

// ScanRequestsFiltered lists visible scan requests with server-side filtering,
// lifecycle summary facets, and offset pagination.
func (s *Store) ScanRequestsFiltered(ctx context.Context, orgID uuid.UUID, filter ScanRequestsFilter) ([]ScanRequest, ScanRequestsSummary, int, error) {
	status := strings.ToLower(strings.TrimSpace(filter.Status))
	switch status {
	case "", "all", "active", "queued", "running", "cancelling", "succeeded", "failed", "cancelled":
	default:
		return nil, ScanRequestsSummary{}, 0, fmt.Errorf("unsupported scan status %q", filter.Status)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	where := "sr.org_id=$1"
	args := []any{orgID}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "sr.project_id", where, args)
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		where += fmt.Sprintf(" AND sr.project_id=$%d", len(args))
	}
	if scanType := strings.TrimSpace(filter.ScanType); scanType != "" {
		args = append(args, scanType)
		where += fmt.Sprintf(" AND sr.scan_type=$%d", len(args))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		where += fmt.Sprintf(` AND (lower(p.repo_full_name) LIKE $%d OR sr.id::text LIKE $%d OR lower(COALESCE(sr.target->>'reference', '')) LIKE $%d)`, pos, pos, pos)
	}

	scopedCTE := `
		WITH scoped AS (
			SELECT ` + scanRequestSelectCols("sr") + `
			FROM scan_requests sr
			JOIN projects p ON p.id = sr.project_id
			WHERE ` + where + `
		)`

	var summary ScanRequestsSummary
	if err := s.pool.QueryRow(ctx, scopedCTE+`
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE status IN ('queued','running','cancelling'))::int,
			COUNT(*) FILTER (WHERE status='queued')::int,
			COUNT(*) FILTER (WHERE status='running')::int,
			COUNT(*) FILTER (WHERE status='cancelling')::int,
			COUNT(*) FILTER (WHERE status='succeeded')::int,
			COUNT(*) FILTER (WHERE status='failed')::int,
			COUNT(*) FILTER (WHERE status='cancelled')::int
		FROM scoped`, args...).Scan(
		&summary.Total, &summary.Active, &summary.Queued, &summary.Running,
		&summary.Cancelling, &summary.Succeeded, &summary.Failed, &summary.Cancelled); err != nil {
		return nil, ScanRequestsSummary{}, 0, err
	}

	statusCond := "1=1"
	var total int
	switch status {
	case "", "all":
		total = summary.Total
	case "active":
		statusCond = "status IN ('queued','running','cancelling')"
		total = summary.Active
	case "queued":
		statusCond = "status='queued'"
		total = summary.Queued
	case "running":
		statusCond = "status='running'"
		total = summary.Running
	case "cancelling":
		statusCond = "status='cancelling'"
		total = summary.Cancelling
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
		SELECT `+scanRequestCols+`
		FROM scoped
		WHERE `+statusCond+`
		ORDER BY created_at DESC, id DESC
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, ScanRequestsSummary{}, 0, err
	}
	defer rows.Close()
	out := []ScanRequest{}
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, ScanRequestsSummary{}, 0, err
		}
		out = append(out, r)
	}
	return out, summary, total, rows.Err()
}

// ScanRequestForSnapshotExists reports whether any scan intent already targets
// one immutable repository snapshot. Manual, scheduled, and push-triggered
// requests all count: rescanning identical input adds no evidence.
func (s *Store) ScanRequestForSnapshotExists(ctx context.Context, orgID, projectID, snapshotID uuid.UUID, scanType string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM scan_requests
			WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 AND target->>'snapshot_id'=$4
		)`, orgID, projectID, scanType, snapshotID.String()).Scan(&exists)
	return exists, err
}

func (s *Store) ScanRequestByID(ctx context.Context, orgID, id uuid.UUID) (ScanRequest, error) {
	r, err := scanRequest(s.pool.QueryRow(ctx, `SELECT `+scanRequestCols+` FROM scan_requests WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanRequest{}, ErrNotFound
	}
	return r, err
}

func (s *Store) ScanArtifacts(ctx context.Context, orgID, requestID uuid.UUID) ([]ScanArtifact, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+scanArtifactCols+` FROM scan_artifacts WHERE org_id=$1 AND scan_request_id=$2 ORDER BY created_at`, orgID, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanArtifact{}
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CancelScanRequest cancels queued work immediately or marks running work for
// cooperative worker cancellation. Lease expiry remains the hard bound.
func (s *Store) CancelScanRequest(ctx context.Context, orgID, id uuid.UUID, reason string) (ScanRequest, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ScanRequest{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	r, err := scanRequest(tx.QueryRow(ctx, `
		UPDATE scan_requests SET
			status = CASE WHEN status='queued' THEN 'cancelled' ELSE 'cancelling' END,
			cancellation_reason = $3, updated_at=now()
		WHERE org_id=$1 AND id=$2 AND status IN ('queued','running')
		RETURNING `+scanRequestCols, orgID, id, reason))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanRequest{}, ErrConflict
	}
	if err != nil {
		return ScanRequest{}, err
	}
	if r.Status == "cancelled" {
		if err := failTerminalVerificationPlans(ctx, tx); err != nil {
			return ScanRequest{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ScanRequest{}, err
	}
	return r, nil
}

// ScanRun is one leased worker attempt.
type ScanRun struct {
	ID                 uuid.UUID       `json:"id"`
	OrgID              uuid.UUID       `json:"org_id"`
	ScanRequestID      uuid.UUID       `json:"scan_request_id"`
	ProjectID          uuid.UUID       `json:"project_id"`
	WorkerID           *uuid.UUID      `json:"worker_id"`
	Attempt            int             `json:"attempt"`
	Status             string          `json:"status"`
	InputDigest        string          `json:"input_digest"`
	LeaseID            uuid.UUID       `json:"lease_id"`
	LeaseExpiresAt     time.Time       `json:"lease_expires_at"`
	HeartbeatAt        *time.Time      `json:"heartbeat_at"`
	WorkEnvelope       json.RawMessage `json:"work_envelope"`
	ResultEnvelope     json.RawMessage `json:"result_envelope"`
	CancellationReason string          `json:"cancellation_reason"`
	StartedAt          time.Time       `json:"started_at"`
	FinishedAt         *time.Time      `json:"finished_at"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const scanRunCols = `id, org_id, scan_request_id, project_id, worker_id, attempt, status,
	input_digest, lease_id, lease_expires_at, heartbeat_at, work_envelope, result_envelope,
	cancellation_reason, started_at, finished_at, created_at, updated_at`

func scanRun(row interface{ Scan(...any) error }) (ScanRun, error) {
	var r ScanRun
	err := row.Scan(&r.ID, &r.OrgID, &r.ScanRequestID, &r.ProjectID, &r.WorkerID,
		&r.Attempt, &r.Status, &r.InputDigest, &r.LeaseID, &r.LeaseExpiresAt,
		&r.HeartbeatAt, &r.WorkEnvelope, &r.ResultEnvelope, &r.CancellationReason,
		&r.StartedAt, &r.FinishedAt, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// expireScanLeases terminally fails orphaned running attempts. The result
// envelope remains null because no worker evidence exists.
func expireScanLeases(ctx context.Context, q interface {
	Exec(context.Context, string, ...any) (pgxCommandTag, error)
}) error {
	_, err := q.Exec(ctx, `
		WITH expired AS (
			UPDATE scan_runs r SET
				status = CASE WHEN q.cancellation_reason <> '' THEN 'cancelled' ELSE 'failed' END,
				cancellation_reason = CASE WHEN q.cancellation_reason <> '' THEN q.cancellation_reason ELSE 'lease expired' END,
				finished_at=now(), updated_at=now()
			FROM scan_requests q
			WHERE q.id = r.scan_request_id AND r.status='running' AND r.lease_expires_at <= now()
			RETURNING r.scan_request_id, q.cancellation_reason AS request_reason
		)
		, retry AS (
			SELECT e.scan_request_id, e.request_reason, count(r.id) AS attempts
			FROM expired e JOIN scan_runs r ON r.scan_request_id=e.scan_request_id
			GROUP BY e.scan_request_id, e.request_reason
		)
		UPDATE scan_requests q SET
			status = CASE
				WHEN retry.request_reason <> '' THEN 'cancelled'
				WHEN retry.attempts < q.max_attempts THEN 'queued'
				ELSE 'failed' END,
			next_attempt_at = CASE
				WHEN retry.request_reason <> '' OR retry.attempts >= q.max_attempts THEN q.next_attempt_at
				ELSE now() + least(300, 30 * power(2, greatest(retry.attempts - 1, 0))) * interval '1 second' END,
			updated_at=now()
		FROM retry WHERE q.id=retry.scan_request_id AND q.status IN ('running','cancelling')`)
	if err != nil {
		return err
	}
	return failTerminalVerificationPlans(ctx, q)
}

// ExpireScanLeases terminally reconciles running attempts whose leases passed.
// It is safe to call repeatedly and belongs to the trusted control plane only.
func (s *Store) ExpireScanLeases(ctx context.Context) error {
	return expireScanLeases(ctx, s.pool)
}

// ClaimScanRun atomically turns the oldest highest-priority queued request into
// a leased attempt and seals the exact immutable work envelope returned to a worker.
func (s *Store) ClaimScanRun(ctx context.Context, worker ScanWorker) (ScanRun, scancontract.WorkEnvelope, error) {
	if err := s.ExpireScanLeases(ctx); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var workerStatus, workerPool string
	var workerMaxConc int
	if err := tx.QueryRow(ctx, `
		SELECT status, pool, max_concurrency
		FROM scan_workers
		WHERE id=$1 AND org_id=$2
		FOR UPDATE`, worker.ID, worker.OrgID).Scan(&workerStatus, &workerPool, &workerMaxConc); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ScanRun{}, scancontract.WorkEnvelope{}, ErrNotFound
		}
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	if workerStatus != "online" && workerStatus != "offline" {
		return ScanRun{}, scancontract.WorkEnvelope{}, ErrNotFound
	}
	var activeCount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM scan_runs WHERE worker_id=$1 AND status='running'`, worker.ID).Scan(&activeCount); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	if activeCount >= workerMaxConc {
		return ScanRun{}, scancontract.WorkEnvelope{}, ErrNotFound
	}

	req, err := scanRequest(tx.QueryRow(ctx, `
		SELECT `+scanRequestCols+` FROM scan_requests
		WHERE org_id=$1
			AND status='queued'
			AND next_attempt_at <= now()
			AND worker_pool=$2
			AND (SELECT capabilities->'scan_types' ? scan_requests.scan_type FROM scan_workers WHERE id=$3)
		ORDER BY priority ASC,
			(SELECT count(*) FROM scan_runs sr WHERE sr.project_id = scan_requests.project_id AND sr.status = 'running') ASC,
			created_at ASC
		FOR UPDATE OF scan_requests SKIP LOCKED LIMIT 1`, worker.OrgID, workerPool, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanRun{}, scancontract.WorkEnvelope{}, ErrNotFound
	}
	if err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	var attempt int
	if err := tx.QueryRow(ctx, `SELECT count(*) + 1 FROM scan_runs WHERE scan_request_id=$1`, req.ID).Scan(&attempt); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	artifactRows, err := tx.Query(ctx, `SELECT `+scanArtifactCols+` FROM scan_artifacts WHERE scan_request_id=$1 AND scan_run_id IS NULL ORDER BY created_at`, req.ID)
	if err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	inputs := []scancontract.ArtifactRef{}
	for artifactRows.Next() {
		a, err := scanArtifact(artifactRows)
		if err != nil {
			artifactRows.Close()
			return ScanRun{}, scancontract.WorkEnvelope{}, err
		}
		inputs = append(inputs, scancontract.ArtifactRef{Kind: scancontract.ArtifactKind(a.Kind), Storage: a.Storage, Key: a.Key, SHA256: a.SHA256, SizeBytes: a.SizeBytes, MediaType: a.MediaType, Schema: a.Schema})
	}
	artifactRows.Close()
	var target scancontract.ScanTarget
	var engine scancontract.EngineSpec
	var isolation scancontract.IsolationPolicy
	if err := json.Unmarshal(req.Target, &target); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	if err := json.Unmarshal(req.Engine, &engine); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	if err := json.Unmarshal(req.Isolation, &isolation); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	// Legacy queued scan requests created before CPU/disk bounds were required
	// inherit safe defaults at claim time without altering input_digest.
	if isolation.MaxCPUMillicores == 0 {
		isolation.MaxCPUMillicores = 1000
	}
	if isolation.MaxDiskMiB == 0 {
		isolation.MaxDiskMiB = 256
	}
	runID := uuid.New()
	lease := scancontract.Lease{ID: uuid.New(), ExpiresAt: time.Now().UTC().Add(time.Duration(req.TimeoutSeconds) * time.Second), HeartbeatIntervalSeconds: 15}
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: req.ID, ScanRunID: runID, OrgID: req.OrgID,
		ProjectID: req.ProjectID, IdempotencyKey: req.IdempotencyKey, ScanType: scancontract.ScanType(req.ScanType),
		Engine: engine, Target: target, InputArtifacts: inputs, Isolation: isolation,
		TimeoutSeconds: req.TimeoutSeconds, Lease: lease, Priority: req.Priority, Attempt: attempt,
	}
	if err := work.SealInputDigest(); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	if work.InputDigest != req.InputDigest {
		return ScanRun{}, scancontract.WorkEnvelope{}, fmt.Errorf("stored input digest does not match scan input")
	}
	if err := work.Validate(); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	envelopeJSON, err := json.Marshal(work)
	if err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	run, err := scanRun(tx.QueryRow(ctx, `
		INSERT INTO scan_runs (id, org_id, scan_request_id, project_id, worker_id, attempt,
			input_digest, lease_id, lease_expires_at, work_envelope)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+scanRunCols,
		runID, req.OrgID, req.ID, req.ProjectID, worker.ID, attempt, req.InputDigest,
		lease.ID, lease.ExpiresAt, string(envelopeJSON)))
	if err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE scan_requests SET status='running', updated_at=now() WHERE id=$1`, req.ID); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE scan_workers SET status='online', last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ScanRun{}, scancontract.WorkEnvelope{}, err
	}
	return run, work, nil
}

// ActiveScanRunForWorker returns a run only while it is actively leased to this
// worker. It deliberately does not renew the lease.
func (s *Store) ActiveScanRunForWorker(ctx context.Context, worker ScanWorker, runID uuid.UUID) (ScanRun, error) {
	if err := s.ExpireScanLeases(ctx); err != nil {
		return ScanRun{}, err
	}
	run, err := scanRun(s.pool.QueryRow(ctx, `
		SELECT `+scanRunCols+` FROM scan_runs
		WHERE id=$1 AND worker_id=$2 AND org_id=$3 AND status='running' AND lease_expires_at > now()`,
		runID, worker.ID, worker.OrgID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanRun{}, ErrConflict
	}
	return run, err
}

// ScanRunState is the worker-visible heartbeat state.
type ScanRunState struct {
	Run                ScanRun `json:"run"`
	RequestStatus      string  `json:"request_status"`
	CancellationReason string  `json:"cancellation_reason"`
}

func (s *Store) HeartbeatScanRun(ctx context.Context, worker ScanWorker, runID uuid.UUID) (ScanRunState, error) {
	if err := s.ExpireScanLeases(ctx); err != nil {
		return ScanRunState{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ScanRunState{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	run, err := scanRun(tx.QueryRow(ctx, `
		UPDATE scan_runs SET heartbeat_at=now(), lease_expires_at=now()+((SELECT timeout_seconds FROM scan_requests WHERE id=scan_runs.scan_request_id) * interval '1 second'), updated_at=now()
		WHERE id=$1 AND worker_id=$2 AND status='running' RETURNING `+scanRunCols,
		runID, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanRunState{}, ErrConflict
	}
	if err != nil {
		return ScanRunState{}, err
	}
	var status, reason string
	if err := tx.QueryRow(ctx, `SELECT status, cancellation_reason FROM scan_requests WHERE id=$1`, run.ScanRequestID).Scan(&status, &reason); err != nil {
		return ScanRunState{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE scan_workers SET status=CASE WHEN status='draining' THEN 'draining' ELSE 'online' END, last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return ScanRunState{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ScanRunState{}, err
	}
	return ScanRunState{Run: run, RequestStatus: status, CancellationReason: reason}, nil
}

func retryableScanResult(result scancontract.ResultEnvelope) bool {
	if result.Status != scancontract.ResultFailed || result.CancellationReason != "" || len(result.Errors) == 0 {
		return false
	}
	for _, scanErr := range result.Errors {
		if !scanErr.Retryable {
			return false
		}
	}
	return true
}

func scanRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := 30 * time.Second
	for i := 1; i < attempt; i++ {
		delay *= 2
		if delay >= 5*time.Minute {
			return 5 * time.Minute
		}
	}
	return delay
}

// CompleteScanRun validates and persists a terminal result plus output artifact
// references in one transaction. Scanner output bytes remain outside PostgreSQL.
// CompleteScanRun records the terminal result. When evidence is non-nil it is
// persisted in the same transaction; the caller must have verified it against
// the digest-verified normalized-output artifact.
func (s *Store) CompleteScanRun(ctx context.Context, worker ScanWorker, result scancontract.ResultEnvelope, evidence *ScanEvidenceInput) error {
	if err := s.ExpireScanLeases(ctx); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	run, err := scanRun(tx.QueryRow(ctx, `SELECT `+scanRunCols+` FROM scan_runs WHERE id=$1 AND worker_id=$2 FOR UPDATE`, result.ScanRunID, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if run.Status != "running" {
		return ErrConflict
	}
	if run.ScanRequestID != result.ScanRequestID || run.OrgID != result.OrgID || run.InputDigest != result.InputDigest {
		return fmt.Errorf("result does not match leased scan run")
	}
	if time.Now().After(run.LeaseExpiresAt) {
		return ErrConflict
	}
	if result.Status == scancontract.ResultSucceeded && evidence == nil {
		return fmt.Errorf("successful scan result requires persisted normalized evidence")
	}
	var maxAttempts int
	if err := tx.QueryRow(ctx, `SELECT max_attempts FROM scan_requests WHERE id=$1`, run.ScanRequestID).Scan(&maxAttempts); err != nil {
		return err
	}
	var work scancontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		return err
	}
	if result.Engine.Name != work.Engine.Name || result.Engine.ConfigSHA256 != work.Engine.ConfigSHA256 || result.Engine.Version != work.Engine.Version {
		return fmt.Errorf("result engine evidence does not match leased work")
	}
	runPrefix := artifacts.RunKeyPrefix(run.OrgID, run.ID)
	for _, artifact := range []*scancontract.ArtifactRef{result.RawOutput, result.NormalizedOutput, result.Log} {
		if artifact != nil && (!strings.HasPrefix(artifact.Key, runPrefix) || len(artifact.Key) == len(runPrefix)) {
			return fmt.Errorf("result artifact key does not belong to the leased scan run")
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	status := string(result.Status)
	if _, err := tx.Exec(ctx, `
		UPDATE scan_runs SET status=$3, result_envelope=$4, cancellation_reason=$5, finished_at=$6, updated_at=now()
		WHERE id=$1 AND worker_id=$2 AND status='running'`,
		run.ID, worker.ID, status, string(encoded), result.CancellationReason, result.FinishedAt); err != nil {
		return err
	}
	for _, artifact := range []*scancontract.ArtifactRef{result.RawOutput, result.NormalizedOutput, result.Log} {
		if artifact == nil {
			continue
		}
		runRef := run.ID
		if err := insertScanArtifact(ctx, tx, ScanArtifact{
			OrgID: run.OrgID, ScanRequestID: run.ScanRequestID, ScanRunID: &runRef,
			Kind: string(artifact.Kind), Storage: artifact.Storage, Key: artifact.Key, SHA256: artifact.SHA256,
			SizeBytes: artifact.SizeBytes, MediaType: artifact.MediaType, Schema: artifact.Schema,
		}); err != nil {
			return err
		}
	}
	if evidence != nil {
		if err := insertScanEvidence(ctx, tx, run, result.FinishedAt, *evidence); err != nil {
			return err
		}
	}
	requestStatus := status
	nextAttemptAt := time.Time{}
	if retryableScanResult(result) && run.Attempt < maxAttempts {
		requestStatus = "queued"
		nextAttemptAt = time.Now().UTC().Add(scanRetryDelay(run.Attempt))
	}
	if nextAttemptAt.IsZero() {
		if _, err := tx.Exec(ctx, `UPDATE scan_requests SET status=$2, updated_at=now() WHERE id=$1`, run.ScanRequestID, requestStatus); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `UPDATE scan_requests SET status=$2, next_attempt_at=$3, updated_at=now() WHERE id=$1`, run.ScanRequestID, requestStatus, nextAttemptAt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE scan_workers SET status=CASE WHEN status='draining' THEN 'draining' ELSE 'online' END, last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return err
	}
	if nextAttemptAt.IsZero() {
		if err := reconcileRemediationVerificationTx(ctx, tx, run, result.Status, result.FinishedAt, evidence); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ActiveScanRequestForProject returns a queued, running, or cancelling request
// of the given scan type, if any.
func (s *Store) ActiveScanRequestForProject(ctx context.Context, orgID, projectID uuid.UUID, scanType string) (ScanRequest, error) {
	r, err := scanRequest(s.pool.QueryRow(ctx, `SELECT `+scanRequestCols+` FROM scan_requests
		WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 AND status IN ('queued','running','cancelling')
		ORDER BY created_at DESC LIMIT 1`, orgID, projectID, scanType))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanRequest{}, ErrNotFound
	}
	return r, err
}

// ScanRunView is the operator-facing, secret-free projection of a run attempt.
// It deliberately omits the lease id and work/result envelopes.
type ScanRunView struct {
	ID                 uuid.UUID                 `json:"id"`
	Attempt            int                       `json:"attempt"`
	Status             string                    `json:"status"`
	WorkerID           *uuid.UUID                `json:"worker_id"`
	StartedAt          time.Time                 `json:"started_at"`
	FinishedAt         *time.Time                `json:"finished_at"`
	CancellationReason string                    `json:"cancellation_reason"`
	Errors             []scancontract.ScanError  `json:"errors"`
	Summary            *scancontract.ScanSummary `json:"summary"`
}

// ScanRunsForRequest lists every attempt of a request, oldest first.
func (s *Store) ScanRunsForRequest(ctx context.Context, orgID, requestID uuid.UUID) ([]ScanRunView, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+scanRunCols+` FROM scan_runs WHERE org_id=$1 AND scan_request_id=$2 ORDER BY attempt`, orgID, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanRunView{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		view := ScanRunView{ID: r.ID, Attempt: r.Attempt, Status: r.Status, WorkerID: r.WorkerID, StartedAt: r.StartedAt,
			FinishedAt: r.FinishedAt, CancellationReason: r.CancellationReason, Errors: []scancontract.ScanError{}}
		if len(r.ResultEnvelope) > 0 && string(r.ResultEnvelope) != "null" {
			var result scancontract.ResultEnvelope
			if err := json.Unmarshal(r.ResultEnvelope, &result); err == nil {
				view.Summary = &result.Summary
				if result.Errors != nil {
					view.Errors = result.Errors
				}
			}
		}
		out = append(out, view)
	}
	return out, rows.Err()
}
