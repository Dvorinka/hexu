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

	"github.com/dvorinka/hexu/internal/agentcontract"
)

// AgentWorker is a registered external isolated remediation agent worker.
type AgentWorker struct {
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

const agentWorkerCols = `id, org_id, name, status, token_hash, token_prefix, capabilities, pool, region, max_concurrency, trust_tier, last_seen_at, registered_by, created_at, updated_at`

func scanAgentWorker(row interface{ Scan(...any) error }) (AgentWorker, error) {
	var w AgentWorker
	err := row.Scan(&w.ID, &w.OrgID, &w.Name, &w.Status, &w.TokenHash, &w.TokenPrefix,
		&w.Capabilities, &w.Pool, &w.Region, &w.MaxConcurrency, &w.TrustTier, &w.LastSeenAt, &w.RegisteredBy, &w.CreatedAt, &w.UpdatedAt)
	return w, err
}

// CreateAgentWorker stores a hashed-token external remediation agent worker record.
func (s *Store) CreateAgentWorker(ctx context.Context, w AgentWorker) (AgentWorker, error) {
	pool := strings.TrimSpace(w.Pool)
	if pool == "" {
		pool = "default"
	}
	maxConc := w.MaxConcurrency
	if maxConc <= 0 {
		maxConc = 1
	}
	worker, err := scanAgentWorker(s.pool.QueryRow(ctx, `
		INSERT INTO agent_workers (org_id, name, token_hash, token_prefix, capabilities, pool, region, max_concurrency, registered_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+agentWorkerCols,
		w.OrgID, w.Name, w.TokenHash, w.TokenPrefix, string(w.Capabilities), pool, strings.TrimSpace(w.Region), maxConc, w.RegisteredBy))
	if isUniqueViolation(err) {
		return AgentWorker{}, ErrExists
	}
	return worker, err
}

// AgentWorkerByToken authenticates an external agent worker by SHA-256 token hash.
func (s *Store) AgentWorkerByToken(ctx context.Context, hash string) (AgentWorker, error) {
	w, err := scanAgentWorker(s.pool.QueryRow(ctx, `SELECT `+agentWorkerCols+` FROM agent_workers WHERE token_hash=$1`, hash))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentWorker{}, ErrNotFound
	}
	if err == nil && w.Status != "disabled" {
		_, _ = s.pool.Exec(ctx, `UPDATE agent_workers SET last_seen_at=now(), status='online', updated_at=now() WHERE id=$1`, w.ID)
	}
	return w, err
}

// AgentWorkers lists registered external agent workers for an organization.
func (s *Store) AgentWorkers(ctx context.Context, orgID uuid.UUID) ([]AgentWorker, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+agentWorkerCols+` FROM agent_workers WHERE org_id=$1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentWorker{}
	for rows.Next() {
		w, err := scanAgentWorker(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// SetAgentWorkerStatus transitions an agent worker status.
func (s *Store) SetAgentWorkerStatus(ctx context.Context, orgID, id uuid.UUID, status string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE agent_workers SET status=$3, updated_at=now() WHERE org_id=$1 AND id=$2`, orgID, id, status)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// AgentTask tracks the two-phase propose -> human approval -> apply PR workflow.
type AgentTask struct {
	ID                     uuid.UUID       `json:"id"`
	OrgID                  uuid.UUID       `json:"org_id"`
	ProjectID              uuid.UUID       `json:"project_id"`
	RemediationPlanID      *uuid.UUID      `json:"remediation_plan_id"`
	SnapshotID             *uuid.UUID      `json:"snapshot_id"`
	CommitSHA              string          `json:"commit_sha"`
	Provider               string          `json:"provider"`
	Phase                  string          `json:"phase"`
	Status                 string          `json:"status"`
	Title                  string          `json:"title"`
	Objective              string          `json:"objective"`
	TargetPaths            json.RawMessage `json:"target_paths"`
	Policy                 json.RawMessage `json:"policy"`
	Isolation              json.RawMessage `json:"isolation"`
	InputDigest            string          `json:"input_digest"`
	IdempotencyKey         string          `json:"idempotency_key"`
	ProposalDigest         string          `json:"proposal_digest"`
	ProposalPayload        json.RawMessage `json:"proposal_payload"`
	ApprovedProposalDigest string          `json:"approved_proposal_digest"`
	ApprovedBy             *uuid.UUID      `json:"approved_by"`
	ApprovedAt             *time.Time      `json:"approved_at"`
	DecisionNote           string          `json:"decision_note"`
	PRNumber               *int            `json:"pr_number"`
	PRURL                  string          `json:"pr_url"`
	PRBranch               string          `json:"pr_branch"`
	PRHeadSHA              string          `json:"pr_head_sha"`
	CancellationReason     string          `json:"cancellation_reason"`
	RequestedBy            *uuid.UUID      `json:"requested_by"`
	CreatedAt              time.Time       `json:"created_at"`
	UpdatedAt              time.Time       `json:"updated_at"`
}

const agentTaskCols = `id, org_id, project_id, remediation_plan_id, snapshot_id, commit_sha, provider, phase, status,
	title, objective, target_paths, policy, isolation, input_digest, idempotency_key,
	proposal_digest, proposal_payload, approved_proposal_digest, approved_by, approved_at, decision_note,
	pr_number, pr_url, pr_branch, pr_head_sha, cancellation_reason, requested_by, created_at, updated_at`

func scanAgentTask(row interface{ Scan(...any) error }) (AgentTask, error) {
	var t AgentTask
	err := row.Scan(
		&t.ID, &t.OrgID, &t.ProjectID, &t.RemediationPlanID, &t.SnapshotID, &t.CommitSHA, &t.Provider, &t.Phase, &t.Status,
		&t.Title, &t.Objective, &t.TargetPaths, &t.Policy, &t.Isolation, &t.InputDigest, &t.IdempotencyKey,
		&t.ProposalDigest, &t.ProposalPayload, &t.ApprovedProposalDigest, &t.ApprovedBy, &t.ApprovedAt, &t.DecisionNote,
		&t.PRNumber, &t.PRURL, &t.PRBranch, &t.PRHeadSHA, &t.CancellationReason, &t.RequestedBy, &t.CreatedAt, &t.UpdatedAt,
	)
	if len(t.ProposalPayload) == 0 {
		t.ProposalPayload = nil
	}
	return t, err
}

// CreateAgentTask enqueues an immutable propose-phase remediation agent task.
func (s *Store) CreateAgentTask(ctx context.Context, task AgentTask) (AgentTask, error) {
	targetPaths := string(task.TargetPaths)
	if strings.TrimSpace(targetPaths) == "" {
		targetPaths = `[]`
	}
	policy := string(task.Policy)
	if strings.TrimSpace(policy) == "" {
		policy = `{}`
	}
	stored, err := scanAgentTask(s.pool.QueryRow(ctx, `
		INSERT INTO agent_tasks (org_id, project_id, remediation_plan_id, snapshot_id, commit_sha, provider,
			phase, status, title, objective, target_paths, policy, isolation, input_digest, idempotency_key, requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,'propose','queued',$7,$8,$9,$10,$11,$12,$13,$14)
		RETURNING `+agentTaskCols,
		task.OrgID, task.ProjectID, task.RemediationPlanID, task.SnapshotID, task.CommitSHA, task.Provider,
		task.Title, task.Objective, targetPaths, policy, string(task.Isolation), task.InputDigest, task.IdempotencyKey, task.RequestedBy))
	if isUniqueViolation(err) {
		return AgentTask{}, ErrExists
	}
	return stored, err
}

// AgentTaskByID loads a single remediation agent task inside one organization.
func (s *Store) AgentTaskByID(ctx context.Context, orgID, id uuid.UUID) (AgentTask, error) {
	t, err := scanAgentTask(s.pool.QueryRow(ctx, `SELECT `+agentTaskCols+` FROM agent_tasks WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentTask{}, ErrNotFound
	}
	return t, err
}

// AgentTasks lists org-scoped remediation agent tasks subject to repository ACL visibility.
func (s *Store) AgentTasks(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, limit int) ([]AgentTask, error) {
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
	where, args = appendProjectVisibilityFilter(ctx, "$1", "agent_tasks.project_id", where, args)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, `SELECT `+agentTaskCols+` FROM agent_tasks WHERE `+where+` ORDER BY created_at DESC LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentTask{}
	for rows.Next() {
		t, err := scanAgentTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AgentRun captures one leased execution attempt of an AgentTask.
type AgentRun struct {
	ID                     uuid.UUID       `json:"id"`
	OrgID                  uuid.UUID       `json:"org_id"`
	AgentTaskID            uuid.UUID       `json:"agent_task_id"`
	ProjectID              uuid.UUID       `json:"project_id"`
	WorkerID               uuid.UUID       `json:"worker_id"`
	Phase                  string          `json:"phase"`
	Attempt                int             `json:"attempt"`
	Status                 string          `json:"status"`
	InputDigest            string          `json:"input_digest"`
	ApprovedProposalDigest string          `json:"approved_proposal_digest"`
	LeaseID                uuid.UUID       `json:"lease_id"`
	LeaseExpiresAt         time.Time       `json:"lease_expires_at"`
	HeartbeatAt            *time.Time      `json:"heartbeat_at"`
	WorkEnvelope           json.RawMessage `json:"work_envelope"`
	ResultEnvelope         json.RawMessage `json:"result_envelope"`
	CancellationReason     string          `json:"cancellation_reason"`
	StartedAt              time.Time       `json:"started_at"`
	FinishedAt             *time.Time      `json:"finished_at"`
	CreatedAt              time.Time       `json:"created_at"`
	UpdatedAt              time.Time       `json:"updated_at"`
}

const agentRunCols = `id, org_id, agent_task_id, project_id, worker_id, phase, attempt, status,
	input_digest, approved_proposal_digest, lease_id, lease_expires_at, heartbeat_at,
	work_envelope, result_envelope, cancellation_reason, started_at, finished_at, created_at, updated_at`

func scanAgentRun(row interface{ Scan(...any) error }) (AgentRun, error) {
	var r AgentRun
	err := row.Scan(
		&r.ID, &r.OrgID, &r.AgentTaskID, &r.ProjectID, &r.WorkerID, &r.Phase, &r.Attempt, &r.Status,
		&r.InputDigest, &r.ApprovedProposalDigest, &r.LeaseID, &r.LeaseExpiresAt, &r.HeartbeatAt,
		&r.WorkEnvelope, &r.ResultEnvelope, &r.CancellationReason, &r.StartedAt, &r.FinishedAt, &r.CreatedAt, &r.UpdatedAt,
	)
	if len(r.ResultEnvelope) == 0 {
		r.ResultEnvelope = nil
	}
	return r, err
}

// AgentRunsForTask lists immutable execution runs for one remediation agent task.
func (s *Store) AgentRunsForTask(ctx context.Context, orgID, taskID uuid.UUID) ([]AgentRun, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+agentRunCols+` FROM agent_runs
		WHERE org_id=$1 AND agent_task_id=$2
		ORDER BY created_at DESC, attempt DESC`, orgID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentRun{}
	for rows.Next() {
		r, err := scanAgentRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ExpireAgentLeases reconciles running agent attempts whose lease deadline passed.
func (s *Store) ExpireAgentLeases(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		WITH expired AS (
			UPDATE agent_runs r SET
				status = CASE WHEN t.cancellation_reason <> '' THEN 'cancelled' ELSE 'failed' END,
				cancellation_reason = CASE WHEN t.cancellation_reason <> '' THEN t.cancellation_reason ELSE 'lease expired' END,
				finished_at = now(), updated_at = now()
			FROM agent_tasks t
			WHERE t.id = r.agent_task_id AND r.status = 'running' AND r.lease_expires_at <= now()
			RETURNING r.agent_task_id, t.cancellation_reason AS task_reason
		)
		UPDATE agent_tasks t SET
			status = CASE WHEN e.task_reason <> '' THEN 'cancelled' ELSE 'failed' END,
			updated_at = now()
		FROM expired e
		WHERE t.id = e.agent_task_id AND t.status = 'running'`)
	return err
}

// ClaimAgentRun atomically leases one queued propose or explicitly approved apply task.
func (s *Store) ClaimAgentRun(ctx context.Context, worker AgentWorker) (AgentRun, agentcontract.WorkEnvelope, error) {
	if err := s.ExpireAgentLeases(ctx); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	task, err := scanAgentTask(tx.QueryRow(ctx, `
		SELECT `+agentTaskCols+` FROM agent_tasks
		WHERE org_id=$1
			AND (
				(phase = 'propose' AND status = 'queued')
				OR (phase = 'apply' AND status = 'approved' AND approved_proposal_digest <> '' AND approved_proposal_digest = proposal_digest)
			)
			AND (SELECT (capabilities->'phases' ? agent_tasks.phase) AND (capabilities->'providers' ? agent_tasks.provider) FROM agent_workers WHERE id=$2)
		ORDER BY created_at ASC
		FOR UPDATE SKIP LOCKED
		LIMIT 1`, worker.OrgID, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRun{}, agentcontract.WorkEnvelope{}, ErrNotFound
	}
	if err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}

	var attempt int
	if err := tx.QueryRow(ctx, `SELECT count(*) + 1 FROM agent_runs WHERE agent_task_id=$1 AND phase=$2`, task.ID, task.Phase).Scan(&attempt); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}

	var targetPaths []string
	if len(task.TargetPaths) > 0 {
		if err := json.Unmarshal(task.TargetPaths, &targetPaths); err != nil {
			return AgentRun{}, agentcontract.WorkEnvelope{}, err
		}
	}
	var policy agentcontract.Policy
	if err := json.Unmarshal(task.Policy, &policy); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	var isolation agentcontract.IsolationPolicy
	if err := json.Unmarshal(task.Isolation, &isolation); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	var approvedProposal *agentcontract.ProposalArtifact
	if task.Phase == string(agentcontract.PhaseApply) && len(task.ProposalPayload) > 0 {
		var parsed agentcontract.ProposalArtifact
		if err := json.Unmarshal(task.ProposalPayload, &parsed); err != nil {
			return AgentRun{}, agentcontract.WorkEnvelope{}, err
		}
		approvedProposal = &parsed
	}

	runID := uuid.New()
	lease := agentcontract.Lease{
		ID:                       uuid.New(),
		ExpiresAt:                time.Now().UTC().Add(5 * time.Minute),
		HeartbeatIntervalSeconds: 15,
	}
	work := agentcontract.WorkEnvelope{
		Contract:               agentcontract.Version,
		AgentTaskID:            task.ID,
		AgentRunID:             runID,
		OrgID:                  task.OrgID,
		ProjectID:              task.ProjectID,
		RemediationPlanID:      task.RemediationPlanID,
		SnapshotID:             task.SnapshotID,
		CommitSHA:              task.CommitSHA,
		Provider:               agentcontract.Provider(task.Provider),
		Phase:                  agentcontract.Phase(task.Phase),
		IdempotencyKey:         task.IdempotencyKey,
		Title:                  task.Title,
		Objective:              task.Objective,
		TargetPaths:            targetPaths,
		Policy:                 policy,
		Isolation:              isolation,
		ApprovedProposalDigest: task.ApprovedProposalDigest,
		ApprovedProposal:       approvedProposal,
		TimeoutSeconds:         600,
		Lease:                  lease,
		Attempt:                attempt,
	}
	if err := work.SealInputDigest(); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	if work.InputDigest != task.InputDigest {
		return AgentRun{}, agentcontract.WorkEnvelope{}, fmt.Errorf("stored input digest does not match agent task input")
	}
	if err := work.Validate(); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	envelopeJSON, err := json.Marshal(work)
	if err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}

	run, err := scanAgentRun(tx.QueryRow(ctx, `
		INSERT INTO agent_runs (id, org_id, agent_task_id, project_id, worker_id, phase, attempt,
			input_digest, approved_proposal_digest, lease_id, lease_expires_at, work_envelope)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING `+agentRunCols,
		runID, task.OrgID, task.ID, task.ProjectID, worker.ID, task.Phase, attempt,
		task.InputDigest, task.ApprovedProposalDigest, lease.ID, lease.ExpiresAt, string(envelopeJSON)))
	if err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE agent_tasks SET status='running', updated_at=now() WHERE id=$1`, task.ID); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE agent_workers SET status='online', last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentRun{}, agentcontract.WorkEnvelope{}, err
	}
	return run, work, nil
}

// ActiveAgentRunForWorker returns an actively running leased agent run for the worker.
func (s *Store) ActiveAgentRunForWorker(ctx context.Context, worker AgentWorker, runID uuid.UUID) (AgentRun, error) {
	if err := s.ExpireAgentLeases(ctx); err != nil {
		return AgentRun{}, err
	}
	run, err := scanAgentRun(s.pool.QueryRow(ctx, `
		SELECT `+agentRunCols+` FROM agent_runs
		WHERE id=$1 AND worker_id=$2 AND org_id=$3 AND status='running' AND lease_expires_at > now()`,
		runID, worker.ID, worker.OrgID))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRun{}, ErrConflict
	}
	return run, err
}

// AgentRunState holds heartbeat lease renewal and cooperative cancellation status.
type AgentRunState struct {
	Run                AgentRun `json:"run"`
	Cancel             bool     `json:"cancel"`
	CancellationReason string   `json:"cancellation_reason"`
}

// HeartbeatAgentRun extends an active lease unless expired or unknown.
func (s *Store) HeartbeatAgentRun(ctx context.Context, worker AgentWorker, runID uuid.UUID) (AgentRunState, error) {
	if err := s.ExpireAgentLeases(ctx); err != nil {
		return AgentRunState{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return AgentRunState{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	run, err := scanAgentRun(tx.QueryRow(ctx, `
		UPDATE agent_runs SET heartbeat_at=now(), lease_expires_at=now() + interval '5 minutes', updated_at=now()
		WHERE id=$1 AND worker_id=$2 AND status='running' RETURNING `+agentRunCols,
		runID, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRunState{}, ErrConflict
	}
	if err != nil {
		return AgentRunState{}, err
	}
	var status, reason string
	if err := tx.QueryRow(ctx, `SELECT status, cancellation_reason FROM agent_tasks WHERE id=$1`, run.AgentTaskID).Scan(&status, &reason); err != nil {
		return AgentRunState{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE agent_workers SET status='online', last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return AgentRunState{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentRunState{}, err
	}
	return AgentRunState{
		Run:                run,
		Cancel:             status == "cancelled" || strings.TrimSpace(reason) != "",
		CancellationReason: reason,
	}, nil
}

// CompleteAgentRun persists terminal propose or apply outcomes fail-closed.
func (s *Store) CompleteAgentRun(ctx context.Context, worker AgentWorker, result agentcontract.ResultEnvelope) error {
	if err := s.ExpireAgentLeases(ctx); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	run, err := scanAgentRun(tx.QueryRow(ctx, `SELECT `+agentRunCols+` FROM agent_runs WHERE id=$1 AND worker_id=$2 FOR UPDATE`, result.AgentRunID, worker.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if run.Status != "running" {
		return ErrConflict
	}
	if time.Now().After(run.LeaseExpiresAt) {
		return ErrConflict
	}
	var work agentcontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		return err
	}
	if err := result.ValidateAgainst(work); err != nil {
		return fmt.Errorf("result does not match leased agent run: %w", err)
	}

	encodedResult, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE agent_runs SET status=$3, result_envelope=$4, cancellation_reason=$5, finished_at=$6, updated_at=now()
		WHERE id=$1 AND worker_id=$2 AND status='running'`,
		run.ID, worker.ID, string(result.Status), string(encodedResult), result.CancellationReason, result.FinishedAt); err != nil {
		return err
	}

	switch result.Status {
	case agentcontract.ResultSucceeded:
		if result.Phase == agentcontract.PhasePropose {
			propJSON, err := json.Marshal(result.Proposal)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				UPDATE agent_tasks SET status='proposed', proposal_digest=$2, proposal_payload=$3, updated_at=now()
				WHERE id=$1`, run.AgentTaskID, result.ProposalDigest, string(propJSON)); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `
				UPDATE agent_tasks SET status='pr_opened', pr_number=$2, pr_url=$3, pr_branch=$4, pr_head_sha=$5, updated_at=now()
				WHERE id=$1`,
				run.AgentTaskID, result.PullRequest.Number, result.PullRequest.URL, result.PullRequest.Branch, result.PullRequest.HeadSHA); err != nil {
				return err
			}
		}
	case agentcontract.ResultFailed:
		if _, err := tx.Exec(ctx, `UPDATE agent_tasks SET status='failed', updated_at=now() WHERE id=$1`, run.AgentTaskID); err != nil {
			return err
		}
	case agentcontract.ResultCancelled:
		if _, err := tx.Exec(ctx, `
			UPDATE agent_tasks SET status='cancelled', cancellation_reason=COALESCE(NULLIF($2,''), cancellation_reason), updated_at=now()
			WHERE id=$1`, run.AgentTaskID, result.CancellationReason); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE agent_workers SET status='online', last_seen_at=now(), updated_at=now() WHERE id=$1`, worker.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ApproveAgentTask promotes one proposed patch matching expectedProposalDigest to apply/approved.
func (s *Store) ApproveAgentTask(ctx context.Context, orgID, taskID, actorID uuid.UUID, expectedProposalDigest, note string) (AgentTask, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return AgentTask{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	task, err := scanAgentTask(tx.QueryRow(ctx, `SELECT `+agentTaskCols+` FROM agent_tasks WHERE org_id=$1 AND id=$2 FOR UPDATE`, orgID, taskID))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentTask{}, ErrNotFound
	}
	if err != nil {
		return AgentTask{}, err
	}
	if task.Phase != string(agentcontract.PhasePropose) || task.Status != "proposed" || task.ProposalDigest == "" || task.ProposalDigest != expectedProposalDigest {
		return AgentTask{}, ErrConflict
	}

	applyIso, err := json.Marshal(agentcontract.DefaultIsolation(agentcontract.PhaseApply))
	if err != nil {
		return AgentTask{}, err
	}

	updated, err := scanAgentTask(tx.QueryRow(ctx, `
		UPDATE agent_tasks SET
			phase='apply',
			status='approved',
			approved_proposal_digest=$3,
			approved_by=$4,
			approved_at=now(),
			decision_note=$5,
			isolation=$6,
			updated_at=now()
		WHERE org_id=$1 AND id=$2 AND phase='propose' AND status='proposed' AND proposal_digest=$3
		RETURNING `+agentTaskCols,
		orgID, taskID, expectedProposalDigest, actorID, note, string(applyIso)))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentTask{}, ErrConflict
	}
	if err != nil {
		return AgentTask{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentTask{}, err
	}
	return updated, nil
}

// RejectAgentTask marks a proposed remediation task as rejected.
func (s *Store) RejectAgentTask(ctx context.Context, orgID, taskID, actorID uuid.UUID, note string) (AgentTask, error) {
	t, err := scanAgentTask(s.pool.QueryRow(ctx, `
		UPDATE agent_tasks SET status='rejected', approved_by=$3, approved_at=now(), decision_note=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2 AND status='proposed'
		RETURNING `+agentTaskCols, orgID, taskID, actorID, note))
	if errors.Is(err, pgx.ErrNoRows) {
		if _, checkErr := s.AgentTaskByID(ctx, orgID, taskID); errors.Is(checkErr, ErrNotFound) {
			return AgentTask{}, ErrNotFound
		}
		return AgentTask{}, ErrConflict
	}
	return t, err
}

// CancelAgentTask cancels a non-terminal task immediately or signals active leases to cancel.
func (s *Store) CancelAgentTask(ctx context.Context, orgID, taskID uuid.UUID, reason string) (AgentTask, error) {
	t, err := scanAgentTask(s.pool.QueryRow(ctx, `
		UPDATE agent_tasks SET
			status = CASE WHEN status='running' THEN 'running' ELSE 'cancelled' END,
			cancellation_reason = $3,
			updated_at = now()
		WHERE org_id=$1 AND id=$2 AND status IN ('queued','running','proposed','approved')
		RETURNING `+agentTaskCols, orgID, taskID, reason))
	if errors.Is(err, pgx.ErrNoRows) {
		if _, checkErr := s.AgentTaskByID(ctx, orgID, taskID); errors.Is(checkErr, ErrNotFound) {
			return AgentTask{}, ErrNotFound
		}
		return AgentTask{}, ErrConflict
	}
	return t, err
}
