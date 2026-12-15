package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

// UpdateWorker is a registered external update worker (for example isolated Renovate).
type UpdateWorker struct {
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

const updateWorkerCols = `id, org_id, name, status, token_hash, token_prefix, capabilities, pool, region, max_concurrency, trust_tier, last_seen_at, registered_by, created_at, updated_at`

func scanUpdateWorker(row interface{ Scan(...any) error }) (UpdateWorker, error) {
	var w UpdateWorker
	err := row.Scan(&w.ID, &w.OrgID, &w.Name, &w.Status, &w.TokenHash, &w.TokenPrefix,
		&w.Capabilities, &w.Pool, &w.Region, &w.MaxConcurrency, &w.TrustTier, &w.LastSeenAt, &w.RegisteredBy, &w.CreatedAt, &w.UpdatedAt)
	return w, err
}

// CreateUpdateWorker stores a hashed-token external update worker record.
func (s *Store) CreateUpdateWorker(ctx context.Context, w UpdateWorker) (UpdateWorker, error) {
	pool := strings.TrimSpace(w.Pool)
	if pool == "" {
		pool = "default"
	}
	maxConc := w.MaxConcurrency
	if maxConc <= 0 {
		maxConc = 1
	}
	worker, err := scanUpdateWorker(s.pool.QueryRow(ctx, `
		INSERT INTO update_workers (org_id, name, token_hash, token_prefix, capabilities, pool, region, max_concurrency, registered_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+updateWorkerCols,
		w.OrgID, w.Name, w.TokenHash, w.TokenPrefix, string(w.Capabilities), pool, strings.TrimSpace(w.Region), maxConc, w.RegisteredBy))
	if isUniqueViolation(err) {
		return UpdateWorker{}, ErrExists
	}
	return worker, err
}

// UpdateWorkerByToken authenticates an external update worker by SHA-256 token hash.
func (s *Store) UpdateWorkerByToken(ctx context.Context, hash string) (UpdateWorker, error) {
	w, err := scanUpdateWorker(s.pool.QueryRow(ctx, `SELECT `+updateWorkerCols+` FROM update_workers WHERE token_hash=$1`, hash))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateWorker{}, ErrNotFound
	}
	if err == nil && w.Status != "disabled" {
		_, _ = s.pool.Exec(ctx, `UPDATE update_workers SET last_seen_at=now(), status='online', updated_at=now() WHERE id=$1`, w.ID)
	}
	return w, err
}

// UpdateWorkers lists registered external update workers for one organization.
func (s *Store) UpdateWorkers(ctx context.Context, orgID uuid.UUID) ([]UpdateWorker, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+updateWorkerCols+` FROM update_workers WHERE org_id=$1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UpdateWorker{}
	for rows.Next() {
		w, err := scanUpdateWorker(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// SetUpdateWorkerStatus updates an external update worker lifecycle state.
func (s *Store) SetUpdateWorkerStatus(ctx context.Context, orgID, id uuid.UUID, status string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE update_workers SET status=$3, updated_at=now() WHERE org_id=$1 AND id=$2`, orgID, id, status)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// UpdateRequest tracks the two-phase dry-run plan -> approval -> PR apply workflow.
type UpdateRequest struct {
	ID                  uuid.UUID                    `json:"id"`
	OrgID               uuid.UUID                    `json:"org_id"`
	ProjectID           uuid.UUID                    `json:"project_id"`
	SnapshotID          *uuid.UUID                   `json:"snapshot_id"`
	CommitSHA           string                       `json:"commit_sha"`
	Phase               string                       `json:"phase"`
	Status              string                       `json:"status"`
	Engine              json.RawMessage              `json:"engine"`
	Policy              json.RawMessage              `json:"policy"`
	Isolation           json.RawMessage              `json:"isolation"`
	InputDigest         string                       `json:"input_digest"`
	IdempotencyKey      string                       `json:"idempotency_key"`
	PlanDigest          string                       `json:"plan_digest"`
	PlanPayload         json.RawMessage              `json:"plan_payload"`
	ApprovedPlanDigest  string                       `json:"approved_plan_digest"`
	ApprovedBy          *uuid.UUID                   `json:"approved_by"`
	ApprovedAt          *time.Time                   `json:"approved_at"`
	DecisionNote        string                       `json:"decision_note"`
	PRNumber            *int                         `json:"pr_number"`
	PRURL               string                       `json:"pr_url"`
	PRBranch            string                       `json:"pr_branch"`
	PRHeadSHA           string                       `json:"pr_head_sha"`
	CancellationReason  string                       `json:"cancellation_reason"`
	Grouping            string                       `json:"grouping"`
	UpdateScheduleID    *uuid.UUID                   `json:"update_schedule_id"`
	TargetPaths         []string                     `json:"target_paths"`
	Incremental         bool                         `json:"incremental"`
	PortfolioCampaignID *uuid.UUID                   `json:"portfolio_campaign_id"`
	RequestedBy         *uuid.UUID                   `json:"requested_by"`
	EngineName          string                       `json:"engine_name"`
	TargetPatches       []updatecontract.TargetPatch `json:"target_patches"`
	PlanDiff            string                       `json:"plan_diff"`
	CreatedAt           time.Time                    `json:"created_at"`
	UpdatedAt           time.Time                    `json:"updated_at"`
}

const updateRequestCols = `id, org_id, project_id, snapshot_id, commit_sha, phase, status,
	engine, policy, isolation, input_digest, idempotency_key, plan_digest, plan_payload,
	approved_plan_digest, approved_by, approved_at, decision_note, pr_number, pr_url, pr_branch,
	pr_head_sha, cancellation_reason, grouping, update_schedule_id, target_paths, incremental,
	portfolio_campaign_id, requested_by, engine_name, target_patches, plan_diff, created_at, updated_at`

func scanUpdateRequest(row interface{ Scan(...any) error }) (UpdateRequest, error) {
	var r UpdateRequest
	var patchesRaw []byte
	err := row.Scan(
		&r.ID, &r.OrgID, &r.ProjectID, &r.SnapshotID, &r.CommitSHA, &r.Phase, &r.Status,
		&r.Engine, &r.Policy, &r.Isolation, &r.InputDigest, &r.IdempotencyKey, &r.PlanDigest, &r.PlanPayload,
		&r.ApprovedPlanDigest, &r.ApprovedBy, &r.ApprovedAt, &r.DecisionNote, &r.PRNumber, &r.PRURL, &r.PRBranch,
		&r.PRHeadSHA, &r.CancellationReason, &r.Grouping, &r.UpdateScheduleID, &r.TargetPaths, &r.Incremental,
		&r.PortfolioCampaignID, &r.RequestedBy, &r.EngineName, &patchesRaw, &r.PlanDiff,
		&r.CreatedAt, &r.UpdatedAt,
	)
	if len(r.PlanPayload) == 0 {
		r.PlanPayload = nil
	}
	if r.TargetPaths == nil {
		r.TargetPaths = []string{}
	}
	r.TargetPatches = []updatecontract.TargetPatch{}
	if len(patchesRaw) > 0 && string(patchesRaw) != "null" {
		var patches []updatecontract.TargetPatch
		if jsonErr := json.Unmarshal(patchesRaw, &patches); jsonErr == nil && patches != nil {
			r.TargetPatches = patches
		}
	}
	if strings.TrimSpace(r.EngineName) == "" {
		r.EngineName = updatecontract.EngineRenovate
		if len(r.Engine) > 0 {
			var eng updatecontract.EngineSpec
			if jsonErr := json.Unmarshal(r.Engine, &eng); jsonErr == nil && eng.Name != "" {
				r.EngineName = eng.Name
			}
		}
	}
	return r, err
}

// CreateUpdatePlanRequest inserts a queued plan-phase request.
func (s *Store) CreateUpdatePlanRequest(ctx context.Context, r UpdateRequest) (UpdateRequest, error) {
	policy := string(r.Policy)
	if strings.TrimSpace(policy) == "" {
		policy = `{}`
	}
	grouping, err := updatecontract.NormalizeGroupingPolicy(r.Grouping)
	if err != nil {
		return UpdateRequest{}, err
	}
	targetPaths, err := updatecontract.NormalizeTargetPaths(r.TargetPaths)
	if err != nil {
		return UpdateRequest{}, err
	}
	if targetPaths == nil {
		targetPaths = []string{}
	}
	patches, err := updatecontract.NormalizeTargetPatches(r.TargetPatches)
	if err != nil {
		return UpdateRequest{}, err
	}
	if patches == nil {
		patches = []updatecontract.TargetPatch{}
	}
	patchesJSON, err := json.Marshal(patches)
	if err != nil {
		return UpdateRequest{}, err
	}
	engineName := strings.TrimSpace(r.EngineName)
	if engineName == "" && len(r.Engine) > 0 {
		var eng updatecontract.EngineSpec
		if jsonErr := json.Unmarshal(r.Engine, &eng); jsonErr == nil {
			engineName = eng.Name
		}
	}
	if engineName != updatecontract.EngineRenovate && engineName != updatecontract.EngineLockfileRegen {
		return UpdateRequest{}, fmt.Errorf("unsupported update engine %q", engineName)
	}
	stored, err := scanUpdateRequest(s.pool.QueryRow(ctx, `
		INSERT INTO update_requests (id, org_id, project_id, snapshot_id, commit_sha, phase, status,
			engine, policy, isolation, input_digest, idempotency_key, grouping, update_schedule_id,
			target_paths, incremental, portfolio_campaign_id, requested_by, engine_name, target_patches)
		VALUES ($1,$2,$3,$4,$5,'plan','queued',$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		RETURNING `+updateRequestCols,
		r.ID, r.OrgID, r.ProjectID, r.SnapshotID, r.CommitSHA,
		string(r.Engine), policy, string(r.Isolation), r.InputDigest, r.IdempotencyKey,
		string(grouping), r.UpdateScheduleID, targetPaths, r.Incremental, r.PortfolioCampaignID, r.RequestedBy, engineName, string(patchesJSON)))
	if isUniqueViolation(err) {
		return UpdateRequest{}, ErrExists
	}
	return stored, err
}

var validUpdateStatuses = map[string]bool{
	"": true, "queued": true, "running": true, "proposed": true, "approved": true,
	"rejected": true, "pr_opened": true, "failed": true, "cancelled": true,
}

// UpdateRequests lists org-scoped update requests with optional project and status filters.
func (s *Store) UpdateRequests(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, limit int) ([]UpdateRequest, error) {
	if !validUpdateStatuses[status] {
		return nil, fmt.Errorf("unsupported update status %q", status)
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	args := []any{orgID}
	where := "org_id=$1"
	if projectID != nil {
		args = append(args, *projectID)
		where += fmt.Sprintf(" AND project_id=$%d", len(args))
	}
	if status != "" {
		args = append(args, status)
		where += fmt.Sprintf(" AND status=$%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "update_requests.project_id", where, args)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, `
		SELECT `+updateRequestCols+`
		FROM update_requests
		WHERE `+where+`
		ORDER BY created_at DESC
		LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UpdateRequest{}
	for rows.Next() {
		r, err := scanUpdateRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateRequestByID loads one org-scoped update request.
func (s *Store) UpdateRequestByID(ctx context.Context, orgID, id uuid.UUID) (UpdateRequest, error) {
	r, err := scanUpdateRequest(s.pool.QueryRow(ctx, `SELECT `+updateRequestCols+` FROM update_requests WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRequest{}, ErrNotFound
	}
	return r, err
}

// ActiveUpdateRequestForProject returns one non-terminal update control-plane row
// for a project. Proposed and approved requests intentionally block additional
// scheduled dry-runs so policy automation cannot accumulate unchecked work.
func (s *Store) ActiveUpdateRequestForProject(ctx context.Context, orgID, projectID uuid.UUID) (UpdateRequest, error) {
	r, err := scanUpdateRequest(s.pool.QueryRow(ctx, `
		SELECT `+updateRequestCols+` FROM update_requests
		WHERE org_id=$1 AND project_id=$2 AND status IN ('queued','running','proposed','approved')
		ORDER BY created_at ASC LIMIT 1`, orgID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRequest{}, ErrNotFound
	}
	return r, err
}

// InFlightUpdateRequestForProject returns an update request actively queued, running,
// or approved for PR apply, without blocking on historical proposed dry-runs so portfolio
// incremental sweeps can accurately classify unchanged vs changed monorepo snapshots.
func (s *Store) InFlightUpdateRequestForProject(ctx context.Context, orgID, projectID uuid.UUID) (UpdateRequest, error) {
	r, err := scanUpdateRequest(s.pool.QueryRow(ctx, `
		SELECT `+updateRequestCols+` FROM update_requests
		WHERE org_id=$1 AND project_id=$2 AND status IN ('queued','running','approved')
		ORDER BY created_at ASC LIMIT 1`, orgID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRequest{}, ErrNotFound
	}
	return r, err
}

// UpdateRun represents one worker lease attempt for an update phase.
type UpdateRun struct {
	ID                 uuid.UUID       `json:"id"`
	OrgID              uuid.UUID       `json:"org_id"`
	UpdateRequestID    uuid.UUID       `json:"update_request_id"`
	ProjectID          uuid.UUID       `json:"project_id"`
	WorkerID           uuid.UUID       `json:"worker_id"`
	Phase              string          `json:"phase"`
	Attempt            int             `json:"attempt"`
	Status             string          `json:"status"`
	InputDigest        string          `json:"input_digest"`
	ApprovedPlanDigest string          `json:"approved_plan_digest"`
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

const updateRunCols = `id, org_id, update_request_id, project_id, worker_id, phase, attempt, status,
	input_digest, approved_plan_digest, lease_id, lease_expires_at, heartbeat_at, work_envelope,
	result_envelope, cancellation_reason, started_at, finished_at, created_at, updated_at`

func scanUpdateRun(row interface{ Scan(...any) error }) (UpdateRun, error) {
	var r UpdateRun
	err := row.Scan(
		&r.ID, &r.OrgID, &r.UpdateRequestID, &r.ProjectID, &r.WorkerID, &r.Phase, &r.Attempt, &r.Status,
		&r.InputDigest, &r.ApprovedPlanDigest, &r.LeaseID, &r.LeaseExpiresAt, &r.HeartbeatAt, &r.WorkEnvelope,
		&r.ResultEnvelope, &r.CancellationReason, &r.StartedAt, &r.FinishedAt, &r.CreatedAt, &r.UpdatedAt,
	)
	return r, err
}

// UpdateRunView is the secret-free operator projection of one update worker attempt.
type UpdateRunView struct {
	ID                 uuid.UUID                    `json:"id"`
	Phase              string                       `json:"phase"`
	Attempt            int                          `json:"attempt"`
	Status             string                       `json:"status"`
	WorkerID           uuid.UUID                    `json:"worker_id"`
	StartedAt          time.Time                    `json:"started_at"`
	FinishedAt         *time.Time                   `json:"finished_at"`
	CancellationReason string                       `json:"cancellation_reason"`
	Errors             []updatecontract.UpdateError `json:"errors"`
}

// UpdateRunsForRequest returns secret-free attempt history ordered oldest-first.
func (s *Store) UpdateRunsForRequest(ctx context.Context, orgID, requestID uuid.UUID) ([]UpdateRunView, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+updateRunCols+` FROM update_runs WHERE org_id=$1 AND update_request_id=$2 ORDER BY created_at ASC, attempt ASC`, orgID, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UpdateRunView{}
	for rows.Next() {
		r, err := scanUpdateRun(rows)
		if err != nil {
			return nil, err
		}
		view := UpdateRunView{
			ID:                 r.ID,
			Phase:              r.Phase,
			Attempt:            r.Attempt,
			Status:             r.Status,
			WorkerID:           r.WorkerID,
			StartedAt:          r.StartedAt,
			FinishedAt:         r.FinishedAt,
			CancellationReason: r.CancellationReason,
			Errors:             []updatecontract.UpdateError{},
		}
		if len(r.ResultEnvelope) > 0 && string(r.ResultEnvelope) != "null" {
			var res updatecontract.ResultEnvelope
			if json.Unmarshal(r.ResultEnvelope, &res) == nil && res.Errors != nil {
				view.Errors = res.Errors
			}
		}
		out = append(out, view)
	}
	return out, rows.Err()
}

// ExpireUpdateLeases reconciles running update attempts whose lease deadline passed.
func (s *Store) ExpireUpdateLeases(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		WITH expired AS (
			UPDATE update_runs r SET
				status = CASE WHEN q.cancellation_reason <> '' THEN 'cancelled' ELSE 'failed' END,
				cancellation_reason = CASE WHEN q.cancellation_reason <> '' THEN q.cancellation_reason ELSE 'lease expired' END,
				finished_at = now(), updated_at = now()
			FROM update_requests q
			WHERE q.id = r.update_request_id AND r.status = 'running' AND r.lease_expires_at <= now()
			RETURNING r.update_request_id, q.cancellation_reason AS request_reason
		)
		UPDATE update_requests q SET
			status = CASE WHEN e.request_reason <> '' THEN 'cancelled' ELSE 'failed' END,
			updated_at = now()
		FROM expired e
		WHERE q.id = e.update_request_id AND q.status = 'running'`)
	return err
}

// ClaimUpdateRun atomically leases one queued plan or explicitly approved apply request.
func (s *Store) ClaimUpdateRun(ctx context.Context, worker UpdateWorker) (UpdateRun, updatecontract.WorkEnvelope, error) {
	if err := s.ExpireUpdateLeases(ctx); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := scanUpdateRequest(tx.QueryRow(ctx, `
		SELECT `+updateRequestCols+` FROM update_requests
		WHERE org_id=$1
			AND (
				(phase = 'plan' AND status = 'queued')
				OR (phase = 'apply' AND status = 'approved' AND approved_plan_digest <> '' AND approved_plan_digest = plan_digest)
			)
			AND (SELECT capabilities->'phases' ? update_requests.phase FROM update_workers WHERE id=$2)
		ORDER BY created_at ASC
		FOR UPDATE SKIP LOCKED
		LIMIT 1`, worker.OrgID, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, ErrNotFound
	}
	if err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}

	var attempt int
	if err := tx.QueryRow(ctx, `SELECT count(*) + 1 FROM update_runs WHERE update_request_id=$1 AND phase=$2`, req.ID, req.Phase).Scan(&attempt); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	var engine updatecontract.EngineSpec
	var isolation updatecontract.IsolationPolicy
	if err := json.Unmarshal(req.Engine, &engine); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	if err := json.Unmarshal(req.Isolation, &isolation); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}

	runID := uuid.New()
	lease := updatecontract.Lease{
		ID:                       uuid.New(),
		ExpiresAt:                time.Now().UTC().Add(5 * time.Minute),
		HeartbeatIntervalSeconds: 15,
	}
	policy := req.Policy
	if len(policy) == 0 || string(policy) == "null" {
		policy = json.RawMessage(`{}`)
	}
	work := updatecontract.WorkEnvelope{
		Contract:           updatecontract.Version,
		UpdateRequestID:    req.ID,
		UpdateRunID:        runID,
		OrgID:              req.OrgID,
		ProjectID:          req.ProjectID,
		Phase:              updatecontract.Phase(req.Phase),
		IdempotencyKey:     req.IdempotencyKey,
		SnapshotID:         req.SnapshotID,
		CommitSHA:          req.CommitSHA,
		Engine:             engine,
		ApprovedPlanDigest: req.ApprovedPlanDigest,
		Isolation:          isolation,
		TimeoutSeconds:     300,
		Lease:              lease,
		Attempt:            attempt,
		Policy:             policy,
		Grouping:           updatecontract.GroupingPolicy(req.Grouping),
		TargetPaths:        req.TargetPaths,
		TargetPatches:      req.TargetPatches,
	}
	if err := work.SealInputDigest(); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	if work.InputDigest != req.InputDigest {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, fmt.Errorf("stored input digest does not match update input")
	}
	if err := work.Validate(); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	envelopeJSON, err := json.Marshal(work)
	if err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	run, err := scanUpdateRun(tx.QueryRow(ctx, `
		INSERT INTO update_runs (id, org_id, update_request_id, project_id, worker_id, phase, attempt,
			input_digest, approved_plan_digest, lease_id, lease_expires_at, work_envelope)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING `+updateRunCols,
		runID, req.OrgID, req.ID, req.ProjectID, worker.ID, req.Phase, attempt,
		req.InputDigest, req.ApprovedPlanDigest, lease.ID, lease.ExpiresAt, string(envelopeJSON)))
	if err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE update_requests SET status='running', updated_at=now() WHERE id=$1`, req.ID); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE update_workers SET status='online', last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return UpdateRun{}, updatecontract.WorkEnvelope{}, err
	}
	return run, work, nil
}

// ActiveUpdateRunForWorker verifies that an update run is actively leased to
// the calling worker and has not expired.
func (s *Store) ActiveUpdateRunForWorker(ctx context.Context, worker UpdateWorker, runID uuid.UUID) (UpdateRun, error) {
	if err := s.ExpireUpdateLeases(ctx); err != nil {
		return UpdateRun{}, err
	}
	run, err := scanUpdateRun(s.pool.QueryRow(ctx, `
		SELECT `+updateRunCols+` FROM update_runs
		WHERE id=$1 AND worker_id=$2 AND org_id=$3 AND status='running' AND lease_expires_at > now()`,
		runID, worker.ID, worker.OrgID))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRun{}, ErrConflict
	}
	return run, err
}

// UpdateRunState holds active lease renewal and cooperative cancellation status.
type UpdateRunState struct {
	Run                UpdateRun `json:"run"`
	Cancel             bool      `json:"cancel"`
	CancellationReason string    `json:"cancellation_reason"`
}

// HeartbeatUpdateRun extends an active lease unless expired or unknown.
func (s *Store) HeartbeatUpdateRun(ctx context.Context, worker UpdateWorker, runID uuid.UUID) (UpdateRunState, error) {
	if err := s.ExpireUpdateLeases(ctx); err != nil {
		return UpdateRunState{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return UpdateRunState{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	run, err := scanUpdateRun(tx.QueryRow(ctx, `
		UPDATE update_runs SET heartbeat_at=now(), lease_expires_at=now() + interval '5 minutes', updated_at=now()
		WHERE id=$1 AND worker_id=$2 AND status='running' RETURNING `+updateRunCols,
		runID, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRunState{}, ErrConflict
	}
	if err != nil {
		return UpdateRunState{}, err
	}
	var status, reason string
	if err := tx.QueryRow(ctx, `SELECT status, cancellation_reason FROM update_requests WHERE id=$1`, run.UpdateRequestID).Scan(&status, &reason); err != nil {
		return UpdateRunState{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE update_workers SET status='online', last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return UpdateRunState{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return UpdateRunState{}, err
	}
	return UpdateRunState{
		Run:                run,
		Cancel:             status == "cancelled" || strings.TrimSpace(reason) != "",
		CancellationReason: reason,
	}, nil
}

// CompleteUpdateRun records terminal plan or apply outcomes fail-closed.
func (s *Store) CompleteUpdateRun(ctx context.Context, worker UpdateWorker, result updatecontract.ResultEnvelope) error {
	if err := s.ExpireUpdateLeases(ctx); err != nil {
		return err
	}
	if err := result.Validate(); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	run, err := scanUpdateRun(tx.QueryRow(ctx, `SELECT `+updateRunCols+` FROM update_runs WHERE id=$1 AND worker_id=$2 FOR UPDATE`, result.UpdateRunID, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if run.Status != "running" {
		return ErrConflict
	}
	if run.UpdateRequestID != result.UpdateRequestID || run.OrgID != result.OrgID || run.Phase != string(result.Phase) || run.InputDigest != result.InputDigest {
		return fmt.Errorf("result does not match leased update run")
	}
	if time.Now().After(run.LeaseExpiresAt) {
		return ErrConflict
	}
	var work updatecontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		return err
	}
	if result.Engine != work.Engine {
		return fmt.Errorf("result engine evidence does not match leased work")
	}
	if result.Status == updatecontract.ResultSucceeded && result.Phase == updatecontract.PhasePlan && result.Plan != nil {
		if err := updatecontract.ValidatePlanGrouping(work.Grouping, *result.Plan); err != nil {
			return fmt.Errorf("plan grouping does not match policy: %w", err)
		}
		if err := updatecontract.ValidatePlanTargetPaths(work.TargetPaths, *result.Plan); err != nil {
			return fmt.Errorf("plan candidate paths outside target_paths: %w", err)
		}
	}
	if result.Status == updatecontract.ResultSucceeded && result.Phase == updatecontract.PhaseApply {
		if run.ApprovedPlanDigest == "" || result.PlanDigest != run.ApprovedPlanDigest {
			return fmt.Errorf("apply result plan_digest does not match approved_plan_digest")
		}
	}

	encodedResult, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE update_runs SET status=$3, result_envelope=$4, cancellation_reason=$5, finished_at=$6, updated_at=now()
		WHERE id=$1 AND worker_id=$2 AND status='running'`,
		run.ID, worker.ID, string(result.Status), string(encodedResult), result.CancellationReason, result.FinishedAt); err != nil {
		return err
	}

	switch result.Status {
	case updatecontract.ResultSucceeded:
		if result.Phase == updatecontract.PhasePlan {
			planJSON, err := json.Marshal(result.Plan)
			if err != nil {
				return err
			}
			planDiff := result.PlanDiff
			if result.Plan != nil && result.Plan.PlanDiff != "" {
				planDiff = result.Plan.PlanDiff
			}
			planDiff = updatecontract.TruncatePlanDiff(planDiff)
			if _, err := tx.Exec(ctx, `
				UPDATE update_requests SET status='proposed', plan_digest=$2, plan_payload=$3, plan_diff=$4, updated_at=now()
				WHERE id=$1`, run.UpdateRequestID, result.PlanDigest, string(planJSON), planDiff); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `
				UPDATE update_requests SET status='pr_opened', pr_number=$2, pr_url=$3, pr_branch=$4, pr_head_sha=$5, updated_at=now()
				WHERE id=$1`,
				run.UpdateRequestID, result.PullRequest.Number, result.PullRequest.URL, result.PullRequest.Branch, result.PullRequest.HeadSHA); err != nil {
				return err
			}
		}
	case updatecontract.ResultFailed:
		if _, err := tx.Exec(ctx, `UPDATE update_requests SET status='failed', updated_at=now() WHERE id=$1`, run.UpdateRequestID); err != nil {
			return err
		}
	case updatecontract.ResultCancelled:
		if _, err := tx.Exec(ctx, `
			UPDATE update_requests SET status='cancelled', cancellation_reason=COALESCE(NULLIF($2,''), cancellation_reason), updated_at=now()
			WHERE id=$1`, run.UpdateRequestID, result.CancellationReason); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE update_workers SET status='online', last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func upgradeIsolationForApply(planIsolationJSON []byte) (updatecontract.IsolationPolicy, error) {
	var iso updatecontract.IsolationPolicy
	if err := json.Unmarshal(planIsolationJSON, &iso); err != nil {
		return iso, err
	}
	iso.CredentialMode = "brokered-pr-write"
	iso.AutomergeForbidden = true
	iso.HooksDisabled = true
	if iso.NetworkPolicy != "controlled-egress" {
		iso.NetworkPolicy = "controlled-egress"
	}
	for _, host := range []string{"api.github.com", "github.com"} {
		if !slices.Contains(iso.AllowedEgress, host) {
			iso.AllowedEgress = append(iso.AllowedEgress, host)
		}
	}
	if err := iso.Validate(updatecontract.PhaseApply); err != nil {
		return iso, err
	}
	return iso, nil
}

// ApproveUpdateRequest atomically promotes one proposed plan matching expectedPlanDigest
// to apply/approved, enabling an isolated apply worker to claim with brokered-pr-write.
func (s *Store) ApproveUpdateRequest(ctx context.Context, orgID, requestID, actorID uuid.UUID, expectedPlanDigest, note string) (UpdateRequest, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return UpdateRequest{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := scanUpdateRequest(tx.QueryRow(ctx, `SELECT `+updateRequestCols+` FROM update_requests WHERE org_id=$1 AND id=$2 FOR UPDATE`, orgID, requestID))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRequest{}, ErrNotFound
	}
	if err != nil {
		return UpdateRequest{}, err
	}
	if req.Phase != string(updatecontract.PhasePlan) || req.Status != string(updatecontract.StatusProposed) || req.PlanDigest == "" || req.PlanDigest != expectedPlanDigest {
		return UpdateRequest{}, ErrConflict
	}

	var engine updatecontract.EngineSpec
	if err := json.Unmarshal(req.Engine, &engine); err != nil {
		return UpdateRequest{}, err
	}
	applyIsolation, err := upgradeIsolationForApply(req.Isolation)
	if err != nil {
		return UpdateRequest{}, err
	}
	applyIsoJSON, err := json.Marshal(applyIsolation)
	if err != nil {
		return UpdateRequest{}, err
	}
	newDigest, err := updatecontract.WorkEnvelope{
		Contract:      updatecontract.Version,
		OrgID:         req.OrgID,
		ProjectID:     req.ProjectID,
		SnapshotID:    req.SnapshotID,
		CommitSHA:     req.CommitSHA,
		Engine:        engine,
		Isolation:     applyIsolation,
		Grouping:      updatecontract.GroupingPolicy(req.Grouping),
		TargetPaths:   req.TargetPaths,
		TargetPatches: req.TargetPatches,
	}.ComputeInputDigest()
	if err != nil {
		return UpdateRequest{}, err
	}

	updated, err := scanUpdateRequest(tx.QueryRow(ctx, `
		UPDATE update_requests SET
			phase='apply',
			status='approved',
			approved_plan_digest=$3,
			approved_by=$4,
			approved_at=now(),
			decision_note=$5,
			isolation=$6,
			input_digest=$7,
			updated_at=now()
		WHERE org_id=$1 AND id=$2 AND phase='plan' AND status='proposed' AND plan_digest=$3
		RETURNING `+updateRequestCols,
		orgID, requestID, expectedPlanDigest, actorID, note, string(applyIsoJSON), newDigest))
	if errors.Is(err, pgx.ErrNoRows) {
		return UpdateRequest{}, ErrConflict
	}
	if err != nil {
		return UpdateRequest{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return UpdateRequest{}, err
	}
	return updated, nil
}

// RejectUpdateRequest marks a proposed update request as rejected.
func (s *Store) RejectUpdateRequest(ctx context.Context, orgID, requestID, actorID uuid.UUID, note string) (UpdateRequest, error) {
	r, err := scanUpdateRequest(s.pool.QueryRow(ctx, `
		UPDATE update_requests SET status='rejected', approved_by=$3, approved_at=now(), decision_note=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2 AND status='proposed'
		RETURNING `+updateRequestCols, orgID, requestID, actorID, note))
	if errors.Is(err, pgx.ErrNoRows) {
		if _, checkErr := s.UpdateRequestByID(ctx, orgID, requestID); errors.Is(checkErr, ErrNotFound) {
			return UpdateRequest{}, ErrNotFound
		}
		return UpdateRequest{}, ErrConflict
	}
	return r, err
}

// CancelUpdateRequest cancels non-terminal work immediately or signals running leases.
func (s *Store) CancelUpdateRequest(ctx context.Context, orgID, requestID uuid.UUID, reason string) (UpdateRequest, error) {
	r, err := scanUpdateRequest(s.pool.QueryRow(ctx, `
		UPDATE update_requests SET
			status = CASE WHEN status='running' THEN 'running' ELSE 'cancelled' END,
			cancellation_reason = $3,
			updated_at = now()
		WHERE org_id=$1 AND id=$2 AND status IN ('queued','running','proposed','approved')
		RETURNING `+updateRequestCols, orgID, requestID, reason))
	if errors.Is(err, pgx.ErrNoRows) {
		if _, checkErr := s.UpdateRequestByID(ctx, orgID, requestID); errors.Is(checkErr, ErrNotFound) {
			return UpdateRequest{}, ErrNotFound
		}
		return UpdateRequest{}, ErrConflict
	}
	return r, err
}
