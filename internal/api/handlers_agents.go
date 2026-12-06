package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/agentcontract"
	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/store"
)

const agentWorkerTokenPrefix = "hexu_agentworker_"

func currentAgentWorker(c *gin.Context) (store.AgentWorker, bool) {
	v, ok := c.Get("hexu.agent_worker")
	if !ok {
		return store.AgentWorker{}, false
	}
	worker, ok := v.(store.AgentWorker)
	return worker, ok
}

func (s *Server) requireAgentWorker() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := bearer(c)
		if token == "" || !strings.HasPrefix(token, agentWorkerTokenPrefix) {
			fail(c, http.StatusUnauthorized, "unauthenticated", "agent worker token required")
			return
		}
		worker, err := s.Store.AgentWorkerByToken(c.Request.Context(), auth.HashToken(token))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusUnauthorized, "invalid_token", "agent worker token is invalid")
				return
			}
			s.internalError(c, err)
			return
		}
		if worker.Status == "disabled" {
			fail(c, http.StatusForbidden, "worker_disabled", "agent worker is disabled")
			return
		}
		c.Set("hexu.agent_worker", worker)
		c.Next()
	}
}

type createAgentWorkerRequest struct {
	Name           string          `json:"name"`
	Capabilities   json.RawMessage `json:"capabilities"`
	Pool           string          `json:"pool"`
	Region         string          `json:"region"`
	MaxConcurrency int             `json:"max_concurrency"`
}

func (s *Server) createAgentWorker(c *gin.Context) {
	user, _ := currentUser(c)
	var req createAgentWorkerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if len(req.Name) < 2 || len(req.Name) > 80 || strings.ContainsAny(req.Name, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_worker", "worker name must be 2-80 single-line characters")
		return
	}
	if len(req.Capabilities) == 0 {
		req.Capabilities = json.RawMessage(`{"phases":["propose"],"providers":["command"]}`)
	}
	var capabilities struct {
		Phases    []agentcontract.Phase    `json:"phases"`
		Providers []agentcontract.Provider `json:"providers"`
	}
	if len(req.Capabilities) > 8192 || json.Unmarshal(req.Capabilities, &capabilities) != nil {
		fail(c, http.StatusBadRequest, "invalid_worker", "capabilities must be a bounded json object")
		return
	}
	if len(capabilities.Phases) == 0 || len(capabilities.Phases) > 2 {
		fail(c, http.StatusBadRequest, "invalid_worker", "capabilities.phases must declare 1-2 phases (propose, apply)")
		return
	}
	seenPhases := map[agentcontract.Phase]bool{}
	for _, phase := range capabilities.Phases {
		if err := agentcontract.ValidatePhase(phase); err != nil || seenPhases[phase] {
			fail(c, http.StatusBadRequest, "invalid_worker", "capabilities.phases contains an unsupported or duplicate phase")
			return
		}
		seenPhases[phase] = true
	}
	if len(capabilities.Providers) == 0 || len(capabilities.Providers) > 3 {
		fail(c, http.StatusBadRequest, "invalid_worker", "capabilities.providers must declare 1-3 providers (command, claude-code, codex)")
		return
	}
	seenProviders := map[agentcontract.Provider]bool{}
	for _, p := range capabilities.Providers {
		norm, err := agentcontract.NormalizeProvider(string(p))
		if err != nil || p == "" || seenProviders[norm] {
			fail(c, http.StatusBadRequest, "invalid_worker", "capabilities.providers contains an unsupported or duplicate provider")
			return
		}
		seenProviders[norm] = true
	}

	pool, err := validateWorkerPool(req.Pool)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_worker", err.Error())
		return
	}
	region, err := validateWorkerRegion(req.Region)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_worker", err.Error())
		return
	}
	maxConc, err := validateWorkerConcurrency(req.MaxConcurrency)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_worker", err.Error())
		return
	}

	token, hash, err := auth.NewToken(agentWorkerTokenPrefix)
	if err != nil {
		s.internalError(c, err)
		return
	}
	worker, err := s.Store.CreateAgentWorker(c.Request.Context(), store.AgentWorker{
		OrgID:          user.OrgID,
		Name:           req.Name,
		TokenHash:      hash,
		TokenPrefix:    auth.TokenPrefix(token),
		Capabilities:   req.Capabilities,
		Pool:           pool,
		Region:         region,
		MaxConcurrency: maxConc,
		RegisteredBy:   &user.ID,
	})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "worker_exists", "an agent worker with this name already exists")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "agent_worker.create", worker.Name)
	c.JSON(http.StatusCreated, gin.H{"worker": worker, "token": token})
}

func (s *Server) listAgentWorkers(c *gin.Context) {
	user, _ := currentUser(c)
	workers, err := s.Store.AgentWorkers(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"workers": workers})
}

func (s *Server) disableAgentWorker(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "worker id must be a uuid")
		return
	}
	if err := s.Store.SetAgentWorkerStatus(c.Request.Context(), user.OrgID, id, "disabled"); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "agent worker not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "agent_worker.disable", id.String())
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

type queueAgentTaskBody struct {
	Provider          string          `json:"provider"`
	Title             string          `json:"title"`
	Objective         string          `json:"objective"`
	RemediationPlanID *uuid.UUID      `json:"remediation_plan_id"`
	SnapshotID        *uuid.UUID      `json:"snapshot_id"`
	TargetPaths       []string        `json:"target_paths"`
	Policy            json.RawMessage `json:"policy"`
	IdempotencyKey    string          `json:"idempotency_key"`
}

func (s *Server) queueAgentTask(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	if _, err := s.Store.ProjectByID(ctx, user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	var body queueAgentTaskBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}

	provider, err := agentcontract.NormalizeProvider(body.Provider)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_provider", err.Error())
		return
	}
	title := strings.TrimSpace(body.Title)
	if len(title) < 3 || len(title) > 140 || strings.ContainsAny(title, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_title", "title must be 3-140 single-line characters")
		return
	}
	objective := strings.TrimSpace(body.Objective)
	if len(objective) < 10 || len(objective) > 4000 || strings.ContainsRune(objective, 0) {
		fail(c, http.StatusBadRequest, "invalid_objective", "objective must be 10-4000 characters")
		return
	}
	if body.RemediationPlanID != nil {
		plan, _, planErr := s.Store.RemediationPlanByID(ctx, user.OrgID, *body.RemediationPlanID)
		if planErr != nil {
			if errors.Is(planErr, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "remediation plan not found")
				return
			}
			s.internalError(c, planErr)
			return
		}
		if plan.ProjectID != projectID {
			fail(c, http.StatusBadRequest, "remediation_plan_mismatch", "remediation plan belongs to a different project")
			return
		}
	}

	var snapshot store.RepositorySnapshot
	if body.SnapshotID != nil {
		snapshot, err = s.Store.RepositorySnapshotByID(ctx, user.OrgID, projectID, *body.SnapshotID)
	} else {
		snapshot, err = s.Store.LatestRepositorySnapshot(ctx, user.OrgID, projectID)
	}
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusConflict, "no_snapshot", "project has no repository snapshot yet; wait for inventory to complete")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if snapshot.Truncated || snapshot.Error != "" {
		fail(c, http.StatusConflict, "snapshot_incomplete", "target repository snapshot is incomplete")
		return
	}

	targetPaths, err := agentcontract.NormalizeTargetPaths(body.TargetPaths)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_target_paths", err.Error())
		return
	}
	policy, warnings, err := agentcontract.NormalizePolicy(body.Policy)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_policy", err.Error())
		return
	}
	if warnings == nil {
		warnings = []string{}
	}

	idempotencyKey := strings.TrimSpace(body.IdempotencyKey)
	if idempotencyKey == "" {
		idempotencyKey = "agent-" + projectID.String() + "-" + uuid.NewString()
	} else if len(idempotencyKey) < 8 || len(idempotencyKey) > 128 || strings.ContainsAny(idempotencyKey, " \t\r\n\x00") {
		fail(c, http.StatusBadRequest, "invalid_idempotency_key", "idempotency_key must be 8-128 non-whitespace characters")
		return
	}

	snapshotID := snapshot.ID
	iso := agentcontract.DefaultIsolation(agentcontract.PhasePropose)
	env := agentcontract.WorkEnvelope{
		Contract:          agentcontract.Version,
		OrgID:             user.OrgID,
		ProjectID:         projectID,
		RemediationPlanID: body.RemediationPlanID,
		SnapshotID:        &snapshotID,
		CommitSHA:         snapshot.CommitSHA,
		Provider:          provider,
		Title:             title,
		Objective:         objective,
		TargetPaths:       targetPaths,
		Policy:            policy,
		Isolation:         iso,
	}
	if err := env.SealInputDigest(); err != nil {
		s.internalError(c, err)
		return
	}
	targetPathsJSON, _ := json.Marshal(targetPaths)
	policyJSON, _ := json.Marshal(policy)
	isoJSON, _ := json.Marshal(iso)

	task, err := s.Store.CreateAgentTask(ctx, store.AgentTask{
		OrgID:             user.OrgID,
		ProjectID:         projectID,
		RemediationPlanID: body.RemediationPlanID,
		SnapshotID:        &snapshotID,
		CommitSHA:         snapshot.CommitSHA,
		Provider:          string(provider),
		Title:             title,
		Objective:         objective,
		TargetPaths:       targetPathsJSON,
		Policy:            policyJSON,
		Isolation:         isoJSON,
		InputDigest:       env.InputDigest,
		IdempotencyKey:    idempotencyKey,
		RequestedBy:       &user.ID,
	})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "duplicate_agent_task", "agent task idempotency key already exists")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "agent_task.queue", task.ID.String()+":"+string(provider))
	c.JSON(http.StatusCreated, gin.H{"agent_task": task, "sanitization_warnings": warnings})
}

func (s *Server) listAgentTasks(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	if status != "" {
		switch status {
		case "queued", "running", "proposed", "approved", "rejected", "pr_opened", "failed", "cancelled":
		default:
			fail(c, http.StatusBadRequest, "invalid_status", "unsupported agent task status "+status)
			return
		}
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	tasks, err := s.Store.AgentTasks(c.Request.Context(), user.OrgID, projectID, status, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"agent_tasks": tasks})
}

func (s *Server) getAgentTask(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "agent task id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	task, err := s.Store.AgentTaskByID(ctx, user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "agent task not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, task.ProjectID, "read") {
		return
	}
	runs, err := s.Store.AgentRunsForTask(ctx, user.OrgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	grants, err := s.Store.CredentialGrantsForAgentTask(ctx, user.OrgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"agent_task": task, "runs": runs, "credential_grants": grants})
}

type approveAgentTaskBody struct {
	ProposalDigest string `json:"proposal_digest"`
	Note           string `json:"note"`
}

func (s *Server) approveAgentTask(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "agent task id must be a uuid")
		return
	}
	var body approveAgentTaskBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "approval body must be valid json")
		return
	}
	body.ProposalDigest = strings.TrimSpace(strings.ToLower(body.ProposalDigest))
	body.Note = strings.TrimSpace(body.Note)
	if len(body.ProposalDigest) != 64 {
		fail(c, http.StatusBadRequest, "invalid_proposal_digest", "proposal_digest must be a 64-hex sha256 digest matching the proposed patch")
		return
	}
	if len(body.Note) > 1000 || strings.ContainsRune(body.Note, 0) {
		fail(c, http.StatusBadRequest, "invalid_note", "note exceeds size limit")
		return
	}
	updated, err := s.Store.ApproveAgentTask(c.Request.Context(), user.OrgID, id, user.ID, body.ProposalDigest, body.Note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "agent task not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "approval_conflict", "agent task is not proposed or proposal_digest does not match")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "agent_task.approve", id.String()+":"+updated.ApprovedProposalDigest)
	c.JSON(http.StatusOK, gin.H{"agent_task": updated})
}

func (s *Server) rejectAgentTask(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "agent task id must be a uuid")
		return
	}
	var body struct {
		Note string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "rejection body must be valid json")
		return
	}
	body.Note = strings.TrimSpace(body.Note)
	if len(body.Note) > 1000 || strings.ContainsRune(body.Note, 0) {
		fail(c, http.StatusBadRequest, "invalid_note", "note exceeds size limit")
		return
	}
	updated, err := s.Store.RejectAgentTask(c.Request.Context(), user.OrgID, id, user.ID, body.Note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "agent task not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "only proposed agent tasks can be rejected")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "agent_task.reject", id.String())
	c.JSON(http.StatusOK, gin.H{"agent_task": updated})
}

func (s *Server) cancelAgentTask(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "agent task id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	existing, err := s.Store.AgentTaskByID(ctx, user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "agent task not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, existing.ProjectID, "maintain") {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "cancellation body must be valid json")
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "cancelled by operator"
	}
	if len(reason) > 512 || strings.ContainsRune(reason, 0) {
		fail(c, http.StatusBadRequest, "invalid_reason", "cancellation reason exceeds size limit")
		return
	}
	updated, err := s.Store.CancelAgentTask(ctx, user.OrgID, id, reason)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "agent task not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "agent task cannot be cancelled in its current state")
			return
		}
		s.internalError(c, err)
		return
	}
	s.revokeRequestGrants(ctx, "agent", user.OrgID, id, "task_cancelled")
	s.Store.Audit(ctx, user.OrgID, &user.ID, "agent_task.cancel", id.String())
	c.JSON(http.StatusOK, gin.H{"agent_task": updated})
}

func (s *Server) activeLeasedAgentRun(c *gin.Context) (store.AgentRun, bool) {
	worker, _ := currentAgentWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "agent run id must be a uuid")
		return store.AgentRun{}, false
	}
	run, err := s.Store.ActiveAgentRunForWorker(c.Request.Context(), worker, runID)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "agent run is not actively leased to this worker")
			return store.AgentRun{}, false
		}
		s.internalError(c, err)
		return store.AgentRun{}, false
	}
	return run, true
}

func (s *Server) claimAgentWork(c *gin.Context) {
	worker, _ := currentAgentWorker(c)
	_, work, err := s.Store.ClaimAgentRun(c.Request.Context(), worker)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusOK, gin.H{"work": nil})
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work": work})
}

func (s *Server) heartbeatAgentRun(c *gin.Context) {
	worker, _ := currentAgentWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "agent run id must be a uuid")
		return
	}
	state, err := s.Store.HeartbeatAgentRun(c.Request.Context(), worker, runID)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "agent run is not actively leased to this worker")
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"agent_run_id":        state.Run.ID,
		"lease_id":            state.Run.LeaseID,
		"lease_expires_at":    state.Run.LeaseExpiresAt,
		"cancel":              state.Cancel,
		"cancellation_reason": state.CancellationReason,
	})
}

func (s *Server) materializeAgentSnapshot(c *gin.Context) {
	worker, _ := currentAgentWorker(c)
	run, ok := s.activeLeasedAgentRun(c)
	if !ok {
		return
	}
	var work agentcontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	maxBytes := min(int64(work.Isolation.MaxDiskMiB)*1024*1024, 32*1024*1024)
	s.streamSnapshotMaterializationTar(c, worker.OrgID, run.ProjectID, work.SnapshotID, work.CommitSHA, observationScanInputKinds, maxBytes, "agent run")
}

func (s *Server) completeAgentRun(c *gin.Context) {
	worker, _ := currentAgentWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "agent run id must be a uuid")
		return
	}
	var result agentcontract.ResultEnvelope
	if err := c.ShouldBindJSON(&result); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be an agent result envelope")
		return
	}
	if result.AgentRunID != runID {
		fail(c, http.StatusBadRequest, "invalid_result", "result agent_run_id must match the path")
		return
	}
	if err := s.Store.CompleteAgentRun(c.Request.Context(), worker, result); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "agent run not found for this worker")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "agent run is already terminal")
			return
		}
		if strings.Contains(err.Error(), "does not match") || strings.Contains(err.Error(), "invalid") {
			fail(c, http.StatusConflict, "result_mismatch", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	if result.Status == agentcontract.ResultSucceeded {
		if result.Phase == agentcontract.PhasePropose {
			s.Store.Audit(c.Request.Context(), worker.OrgID, nil, "agent_task.proposed", result.AgentTaskID.String()+":"+result.ProposalDigest)
		} else if result.PullRequest != nil {
			s.Store.Audit(c.Request.Context(), worker.OrgID, nil, "agent_task.pr_opened", result.AgentTaskID.String()+":"+result.PullRequest.URL)
		}
	} else {
		s.Store.Audit(c.Request.Context(), worker.OrgID, nil, "agent_task."+string(result.Status), result.AgentTaskID.String())
	}
	s.revokeRunGrants(c.Request.Context(), "agent", runID, "run_"+string(result.Status))
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
