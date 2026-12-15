package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/updatecontract"
)

const updateWorkerTokenPrefix = "hexu_updateworker_"

func currentUpdateWorker(c *gin.Context) (store.UpdateWorker, bool) {
	v, ok := c.Get("hexu.update_worker")
	if !ok {
		return store.UpdateWorker{}, false
	}
	worker, ok := v.(store.UpdateWorker)
	return worker, ok
}

func (s *Server) requireUpdateWorker() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := bearer(c)
		if token == "" || !strings.HasPrefix(token, updateWorkerTokenPrefix) {
			fail(c, http.StatusUnauthorized, "unauthenticated", "update worker token required")
			return
		}
		worker, err := s.Store.UpdateWorkerByToken(c.Request.Context(), auth.HashToken(token))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusUnauthorized, "invalid_token", "update worker token is invalid")
				return
			}
			s.internalError(c, err)
			return
		}
		if worker.Status == "disabled" {
			fail(c, http.StatusForbidden, "worker_disabled", "update worker is disabled")
			return
		}
		c.Set("hexu.update_worker", worker)
		c.Next()
	}
}

type createUpdateWorkerRequest struct {
	Name           string          `json:"name"`
	Capabilities   json.RawMessage `json:"capabilities"`
	Pool           string          `json:"pool"`
	Region         string          `json:"region"`
	MaxConcurrency int             `json:"max_concurrency"`
}

func (s *Server) createUpdateWorker(c *gin.Context) {
	user, _ := currentUser(c)
	var req createUpdateWorkerRequest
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
		req.Capabilities = json.RawMessage(`{"phases":["plan"]}`)
	}
	var capabilities struct {
		Phases []updatecontract.Phase `json:"phases"`
	}
	if len(req.Capabilities) > 8192 || json.Unmarshal(req.Capabilities, &capabilities) != nil {
		fail(c, http.StatusBadRequest, "invalid_worker", "capabilities must be a bounded json object")
		return
	}
	if len(capabilities.Phases) == 0 || len(capabilities.Phases) > 2 {
		fail(c, http.StatusBadRequest, "invalid_worker", "capabilities.phases must declare 1-2 phases (plan, apply)")
		return
	}
	seenPhases := map[updatecontract.Phase]bool{}
	for _, phase := range capabilities.Phases {
		if (phase != updatecontract.PhasePlan && phase != updatecontract.PhaseApply) || seenPhases[phase] {
			fail(c, http.StatusBadRequest, "invalid_worker", "capabilities.phases contains an unsupported or duplicate phase")
			return
		}
		seenPhases[phase] = true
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
	token, hash, err := auth.NewToken(updateWorkerTokenPrefix)
	if err != nil {
		s.internalError(c, err)
		return
	}
	worker, err := s.Store.CreateUpdateWorker(c.Request.Context(), store.UpdateWorker{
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
			fail(c, http.StatusConflict, "worker_exists", "an update worker with this name already exists")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "update_worker.create", worker.Name)
	c.JSON(http.StatusCreated, gin.H{"worker": worker, "token": token})
}

func (s *Server) listUpdateWorkers(c *gin.Context) {
	user, _ := currentUser(c)
	workers, err := s.Store.UpdateWorkers(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"workers": workers})
}

func (s *Server) disableUpdateWorker(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "worker id must be a uuid")
		return
	}
	if err := s.Store.SetUpdateWorkerStatus(c.Request.Context(), user.OrgID, id, "disabled"); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "update worker not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "update_worker.disable", id.String())
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

type queueUpdatePlanBody struct {
	EngineVersion string          `json:"engine_version"`
	Policy        json.RawMessage `json:"policy"`
	Grouping      string          `json:"grouping"`
	TargetPaths   []string        `json:"target_paths"`
	Incremental   bool            `json:"incremental"`
}

type updatePlanError struct {
	status  int
	code    string
	message string
}

func (e *updatePlanError) Error() string { return e.message }

type updatePlanInput struct {
	EngineVersion       string
	EngineName          string
	TargetPatches       []updatecontract.TargetPatch
	Policy              json.RawMessage
	Grouping            string
	TargetPaths         []string
	Incremental         bool
	PortfolioCampaignID *uuid.UUID
	IdempotencyKey      string
	ScheduleID          *uuid.UUID
	RequestedBy         *uuid.UUID
}

// enqueueUpdatePlan builds and persists one immutable, credential-free plan-phase
// request. It is shared by manual queueing and recurring schedule evaluation so
// both paths carry identical policy sanitization and digest evidence.
func (s *Server) enqueueUpdatePlan(ctx context.Context, orgID, projectID uuid.UUID, input updatePlanInput) (store.UpdateRequest, []string, error) {
	snapshot, err := s.Store.LatestRepositorySnapshot(ctx, orgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusConflict, "no_snapshot", "project has no repository snapshot yet; wait for inventory to complete"}
	}
	if err != nil {
		return store.UpdateRequest{}, nil, err
	}
	if snapshot.Truncated || snapshot.Error != "" {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusConflict, "snapshot_incomplete", "latest repository snapshot is incomplete"}
	}
	if snapshot.ManifestCount+snapshot.LockfileCount == 0 {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusConflict, "no_dependency_files", "latest repository snapshot contains no dependency manifests or lockfiles"}
	}

	targetPaths, err := updatecontract.NormalizeTargetPaths(input.TargetPaths)
	if err != nil {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusBadRequest, "invalid_target_paths", err.Error()}
	}
	if input.Incremental && len(targetPaths) == 0 {
		_, _, workspaces, wsErr := s.Store.ProjectWorkspaces(ctx, orgID, projectID)
		if wsErr != nil {
			return store.UpdateRequest{}, nil, wsErr
		}
		for _, ws := range workspaces {
			if ws.ChangedSinceLastPlan {
				targetPaths = append(targetPaths, ws.Path)
			}
		}
		if len(targetPaths) == 0 {
			return store.UpdateRequest{}, nil, &updatePlanError{http.StatusConflict, "no_changed_workspaces", "no monorepo workspaces changed since the last completed update plan"}
		}
		targetPaths, err = updatecontract.NormalizeTargetPaths(targetPaths)
		if err != nil {
			return store.UpdateRequest{}, nil, err
		}
	} else if len(targetPaths) > 0 {
		entries, err := s.Store.RepositoryDependencyEntries(ctx, orgID, snapshot.ID)
		if err != nil {
			return store.UpdateRequest{}, nil, err
		}
		matched := false
		for _, entry := range entries {
			if (entry.FileKind == "manifest" || entry.FileKind == "lockfile") && updatecontract.MatchesTargetPaths(entry.Path, targetPaths) {
				matched = true
				break
			}
		}
		if !matched {
			return store.UpdateRequest{}, nil, &updatePlanError{http.StatusBadRequest, "invalid_target_paths", "no dependency manifests matched the requested target_paths"}
		}
	}

	engineName := strings.TrimSpace(input.EngineName)
	if engineName == "" {
		engineName = updatecontract.EngineRenovate
	}
	if engineName != updatecontract.EngineRenovate && engineName != updatecontract.EngineLockfileRegen {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusBadRequest, "invalid_engine", "engine_name must be renovate or lockfile-regen"}
	}
	targetPatches, patchErr := updatecontract.NormalizeTargetPatches(input.TargetPatches)
	if patchErr != nil {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusBadRequest, "invalid_target_patches", patchErr.Error()}
	}
	if engineName == updatecontract.EngineLockfileRegen && len(targetPatches) == 0 {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusBadRequest, "invalid_target_patches", "lockfile-regen requires at least one target patch"}
	}
	// Lockfile-regen patches scope materialization to their workspaces when
	// the caller did not pick explicit target_paths.
	if len(targetPaths) == 0 && len(targetPatches) > 0 {
		for _, p := range targetPatches {
			targetPaths = append(targetPaths, updatecontract.WorkspaceDirForPath(p.SourcePath))
		}
		targetPaths, _ = updatecontract.NormalizeTargetPaths(targetPaths)
	}
	engineVersion := strings.TrimSpace(input.EngineVersion)
	if engineVersion == "" {
		if engineName == updatecontract.EngineLockfileRegen {
			engineVersion = "1.0.0"
		} else {
			engineVersion = "39.0.0"
		}
	}
	if len(engineVersion) > 64 || strings.ContainsAny(engineVersion, "\x00\r\n") {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusBadRequest, "invalid_engine", "engine_version must be 1-64 single-line characters"}
	}
	grouping, err := updatecontract.NormalizeGroupingPolicy(input.Grouping)
	if err != nil {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusBadRequest, "invalid_grouping", err.Error()}
	}
	rawPolicy := input.Policy
	if len(rawPolicy) == 0 || string(rawPolicy) == "null" {
		rawPolicy = json.RawMessage(`{}`)
	}
	sanitizedPolicy, warnings, err := updatecontract.SanitizeRepoConfig(rawPolicy)
	if err != nil {
		return store.UpdateRequest{}, nil, &updatePlanError{http.StatusBadRequest, "invalid_policy", err.Error()}
	}
	if warnings == nil {
		warnings = []string{}
	}
	policySum := sha256.Sum256(sanitizedPolicy)
	engine := updatecontract.EngineSpec{
		Name:         engineName,
		Version:      engineVersion,
		PolicySHA256: hex.EncodeToString(policySum[:]),
	}
	isolation := updatecontract.DefaultIsolation(updatecontract.PhasePlan)
	snapshotID := snapshot.ID
	reqID := uuid.New()
	idempotencyKey := strings.TrimSpace(input.IdempotencyKey)
	if idempotencyKey == "" {
		idempotencyKey = "upd-" + projectID.String() + "-" + uuid.NewString()
	}

	digest, err := updatecontract.WorkEnvelope{
		Contract:      updatecontract.Version,
		OrgID:         orgID,
		ProjectID:     projectID,
		SnapshotID:    &snapshotID,
		CommitSHA:     snapshot.CommitSHA,
		Engine:        engine,
		Isolation:     isolation,
		Grouping:      grouping,
		TargetPaths:   targetPaths,
		TargetPatches: targetPatches,
	}.ComputeInputDigest()
	if err != nil {
		return store.UpdateRequest{}, nil, err
	}

	engineJSON, err := json.Marshal(engine)
	if err != nil {
		return store.UpdateRequest{}, nil, err
	}
	isolationJSON, err := json.Marshal(isolation)
	if err != nil {
		return store.UpdateRequest{}, nil, err
	}
	stored, err := s.Store.CreateUpdatePlanRequest(ctx, store.UpdateRequest{
		ID:                  reqID,
		OrgID:               orgID,
		ProjectID:           projectID,
		SnapshotID:          &snapshotID,
		CommitSHA:           snapshot.CommitSHA,
		Engine:              engineJSON,
		Policy:              sanitizedPolicy,
		Isolation:           isolationJSON,
		InputDigest:         digest,
		IdempotencyKey:      idempotencyKey,
		Grouping:            string(grouping),
		UpdateScheduleID:    input.ScheduleID,
		TargetPaths:         targetPaths,
		Incremental:         input.Incremental,
		PortfolioCampaignID: input.PortfolioCampaignID,
		RequestedBy:         input.RequestedBy,
		EngineName:          engineName,
		TargetPatches:       targetPatches,
	})
	if err != nil {
		return store.UpdateRequest{}, nil, err
	}
	return stored, warnings, nil
}

func (s *Server) queueUpdatePlan(c *gin.Context) {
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

	var body queueUpdatePlanBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	stored, warnings, err := s.enqueueUpdatePlan(ctx, user.OrgID, projectID, updatePlanInput{
		EngineVersion: body.EngineVersion,
		Policy:        body.Policy,
		Grouping:      body.Grouping,
		TargetPaths:   body.TargetPaths,
		Incremental:   body.Incremental,
		RequestedBy:   &user.ID,
	})
	if err != nil {
		var planErr *updatePlanError
		if errors.As(err, &planErr) {
			fail(c, planErr.status, planErr.code, planErr.message)
			return
		}
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "duplicate_update_request", "update request idempotency key already exists")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "update.plan_queued", stored.ID.String())
	c.JSON(http.StatusCreated, gin.H{"update_request": stored, "sanitization_warnings": warnings})
}

type queueSecurityFixBody struct {
	PackageName   string                       `json:"package_name"`
	Ecosystem     string                       `json:"ecosystem"`
	TargetVersion string                       `json:"target_version"`
	SourcePath    string                       `json:"source_path"`
	Patches       []updatecontract.TargetPatch `json:"patches"`
	EngineVersion string                       `json:"engine_version"`
}

// queueSecurityFix queues an MIT lockfile-regen dry-run plan for one explicit
// patch (or a patches[] set), so lockfile-blocked findings can reach a
// proposed PR plan in one step without Renovate.
func (s *Server) queueSecurityFix(c *gin.Context) {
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
	var body queueSecurityFixBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	patches := body.Patches
	if len(patches) == 0 {
		patches = []updatecontract.TargetPatch{{
			Ecosystem:     body.Ecosystem,
			PackageName:   body.PackageName,
			TargetVersion: body.TargetVersion,
			SourcePath:    body.SourcePath,
		}}
	}
	normalized, patchErr := updatecontract.NormalizeTargetPatches(patches)
	if patchErr != nil {
		fail(c, http.StatusBadRequest, "invalid_target_patches", patchErr.Error())
		return
	}
	stored, warnings, err := s.enqueueUpdatePlan(ctx, user.OrgID, projectID, updatePlanInput{
		EngineName:    updatecontract.EngineLockfileRegen,
		EngineVersion: body.EngineVersion,
		TargetPatches: normalized,
		RequestedBy:   &user.ID,
	})
	if err != nil {
		var planErr *updatePlanError
		if errors.As(err, &planErr) {
			fail(c, planErr.status, planErr.code, planErr.message)
			return
		}
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "duplicate_update_request", "update request idempotency key already exists")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "update.lockfile_regen_queued", stored.ID.String())
	c.JSON(http.StatusCreated, gin.H{"update_request": stored, "sanitization_warnings": warnings})
}

func (s *Server) listUpdateRequests(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	rows, err := s.Store.UpdateRequests(c.Request.Context(), user.OrgID, projectID, status, limit)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported update status") {
			fail(c, http.StatusBadRequest, "invalid_status", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"update_requests": rows})
}

func (s *Server) getUpdateRequest(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "update request id must be a uuid")
		return
	}
	req, err := s.Store.UpdateRequestByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "update request not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, req.ProjectID, "read") {
		return
	}
	runs, err := s.Store.UpdateRunsForRequest(c.Request.Context(), user.OrgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"update_request": req, "runs": runs})
}

type approveUpdateBody struct {
	PlanDigest string `json:"plan_digest"`
	Note       string `json:"note"`
}

func (s *Server) approveUpdateRequest(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "update request id must be a uuid")
		return
	}
	var body approveUpdateBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "approval body must be valid json")
		return
	}
	body.PlanDigest = strings.TrimSpace(strings.ToLower(body.PlanDigest))
	body.Note = strings.TrimSpace(body.Note)
	if len(body.PlanDigest) != 64 {
		fail(c, http.StatusBadRequest, "invalid_plan_digest", "plan_digest must be a 64-hex sha256 digest matching the proposed plan")
		return
	}
	if len(body.Note) > 1000 || strings.ContainsRune(body.Note, 0) {
		fail(c, http.StatusBadRequest, "invalid_note", "note exceeds size limit")
		return
	}
	updated, err := s.Store.ApproveUpdateRequest(c.Request.Context(), user.OrgID, id, user.ID, body.PlanDigest, body.Note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "update request not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "approval_conflict", "update request is not proposed or plan_digest does not match")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "update.approved", id.String()+":"+updated.ApprovedPlanDigest)
	c.JSON(http.StatusOK, gin.H{"update_request": updated})
}

type rejectUpdateBody struct {
	Note string `json:"note"`
}

func (s *Server) rejectUpdateRequest(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "update request id must be a uuid")
		return
	}
	var body rejectUpdateBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "rejection body must be valid json")
		return
	}
	body.Note = strings.TrimSpace(body.Note)
	if len(body.Note) > 1000 || strings.ContainsRune(body.Note, 0) {
		fail(c, http.StatusBadRequest, "invalid_note", "note exceeds size limit")
		return
	}
	updated, err := s.Store.RejectUpdateRequest(c.Request.Context(), user.OrgID, id, user.ID, body.Note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "update request not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "only proposed update requests can be rejected")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "update.rejected", id.String())
	c.JSON(http.StatusOK, gin.H{"update_request": updated})
}

type cancelUpdateBody struct {
	Reason string `json:"reason"`
}

func (s *Server) cancelUpdateRequest(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "update request id must be a uuid")
		return
	}
	var body cancelUpdateBody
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
	updated, err := s.Store.CancelUpdateRequest(c.Request.Context(), user.OrgID, id, reason)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "update request not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "update request cannot be cancelled in its current state")
			return
		}
		s.internalError(c, err)
		return
	}
	s.revokeRequestGrants(c.Request.Context(), "update", user.OrgID, id, "request_cancelled")
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "update.cancelled", id.String())
	c.JSON(http.StatusOK, gin.H{"update_request": updated})
}

func (s *Server) activeLeasedUpdateRun(c *gin.Context) (store.UpdateRun, bool) {
	worker, _ := currentUpdateWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "update run id must be a uuid")
		return store.UpdateRun{}, false
	}
	run, err := s.Store.ActiveUpdateRunForWorker(c.Request.Context(), worker, runID)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "update run is not actively leased to this worker")
			return store.UpdateRun{}, false
		}
		s.internalError(c, err)
		return store.UpdateRun{}, false
	}
	return run, true
}

func (s *Server) materializeUpdateSnapshot(c *gin.Context) {
	worker, _ := currentUpdateWorker(c)
	run, ok := s.activeLeasedUpdateRun(c)
	if !ok {
		return
	}
	var work updatecontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	maxBytes := min(int64(work.Isolation.MaxDiskMiB)*1024*1024, 32*1024*1024)
	s.streamSnapshotMaterializationTarFiltered(c, worker.OrgID, run.ProjectID, work.SnapshotID, work.CommitSHA, dependencyScanInputKinds, work.TargetPaths, maxBytes, "update run")
}

func (s *Server) claimUpdateWork(c *gin.Context) {
	worker, _ := currentUpdateWorker(c)
	_, work, err := s.Store.ClaimUpdateRun(c.Request.Context(), worker)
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

func (s *Server) heartbeatUpdateRun(c *gin.Context) {
	worker, _ := currentUpdateWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "update run id must be a uuid")
		return
	}
	state, err := s.Store.HeartbeatUpdateRun(c.Request.Context(), worker, runID)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "update run is not actively leased to this worker")
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"update_run_id":       state.Run.ID,
		"lease_id":            state.Run.LeaseID,
		"lease_expires_at":    state.Run.LeaseExpiresAt,
		"cancel":              state.Cancel,
		"cancellation_reason": state.CancellationReason,
	})
}

func (s *Server) completeUpdateRun(c *gin.Context) {
	worker, _ := currentUpdateWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "update run id must be a uuid")
		return
	}
	var result updatecontract.ResultEnvelope
	if err := c.ShouldBindJSON(&result); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be an update result envelope")
		return
	}
	if result.UpdateRunID != runID {
		fail(c, http.StatusBadRequest, "invalid_result", "result update_run_id must match the path")
		return
	}
	if err := result.Validate(); err != nil {
		fail(c, http.StatusBadRequest, "invalid_result", err.Error())
		return
	}
	if err := s.Store.CompleteUpdateRun(c.Request.Context(), worker, result); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "update run not found for this worker")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "update run is already terminal")
			return
		}
		if strings.Contains(err.Error(), "does not match") || strings.Contains(err.Error(), "outside target_paths") {
			fail(c, http.StatusConflict, "result_mismatch", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	if result.Status == updatecontract.ResultSucceeded {
		if result.Phase == updatecontract.PhasePlan {
			s.Store.Audit(c.Request.Context(), worker.OrgID, nil, "update.plan_ready", result.UpdateRequestID.String()+":"+result.PlanDigest)
		} else if result.PullRequest != nil {
			s.Store.Audit(c.Request.Context(), worker.OrgID, nil, "update.pr_opened", result.UpdateRequestID.String()+":"+result.PullRequest.URL)
		}
	}
	s.revokeRunGrants(c.Request.Context(), "update", runID, "run_"+string(result.Status))
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
