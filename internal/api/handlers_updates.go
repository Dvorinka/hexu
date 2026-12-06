package api

import (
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
	Name         string          `json:"name"`
	Capabilities json.RawMessage `json:"capabilities"`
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
	token, hash, err := auth.NewToken(updateWorkerTokenPrefix)
	if err != nil {
		s.internalError(c, err)
		return
	}
	worker, err := s.Store.CreateUpdateWorker(c.Request.Context(), store.UpdateWorker{
		OrgID:        user.OrgID,
		Name:         req.Name,
		TokenHash:    hash,
		TokenPrefix:  auth.TokenPrefix(token),
		Capabilities: req.Capabilities,
		RegisteredBy: &user.ID,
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
	snapshot, err := s.Store.LatestRepositorySnapshot(ctx, user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusConflict, "no_snapshot", "project has no repository snapshot yet; wait for inventory to complete")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if snapshot.Truncated || snapshot.Error != "" {
		fail(c, http.StatusConflict, "snapshot_incomplete", "latest repository snapshot is incomplete")
		return
	}
	if snapshot.ManifestCount+snapshot.LockfileCount == 0 {
		fail(c, http.StatusConflict, "no_dependency_files", "latest repository snapshot contains no dependency manifests or lockfiles")
		return
	}

	var body queueUpdatePlanBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	engineVersion := strings.TrimSpace(body.EngineVersion)
	if engineVersion == "" {
		engineVersion = "39.0.0"
	}
	rawPolicy := body.Policy
	if len(rawPolicy) == 0 || string(rawPolicy) == "null" {
		rawPolicy = json.RawMessage(`{}`)
	}
	sanitizedPolicy, warnings, err := updatecontract.SanitizeRepoConfig(rawPolicy)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_policy", err.Error())
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	policySum := sha256.Sum256(sanitizedPolicy)
	engine := updatecontract.EngineSpec{
		Name:         "renovate",
		Version:      engineVersion,
		PolicySHA256: hex.EncodeToString(policySum[:]),
	}
	isolation := updatecontract.DefaultIsolation(updatecontract.PhasePlan)
	snapshotID := snapshot.ID
	reqID := uuid.New()
	idempotencyKey := "upd-" + projectID.String() + "-" + uuid.NewString()

	digest, err := updatecontract.WorkEnvelope{
		Contract:   updatecontract.Version,
		OrgID:      user.OrgID,
		ProjectID:  projectID,
		SnapshotID: &snapshotID,
		CommitSHA:  snapshot.CommitSHA,
		Engine:     engine,
		Isolation:  isolation,
	}.ComputeInputDigest()
	if err != nil {
		s.internalError(c, err)
		return
	}

	engineJSON, err := json.Marshal(engine)
	if err != nil {
		s.internalError(c, err)
		return
	}
	isolationJSON, err := json.Marshal(isolation)
	if err != nil {
		s.internalError(c, err)
		return
	}
	stored, err := s.Store.CreateUpdatePlanRequest(ctx, store.UpdateRequest{
		ID:             reqID,
		OrgID:          user.OrgID,
		ProjectID:      projectID,
		SnapshotID:     &snapshotID,
		CommitSHA:      snapshot.CommitSHA,
		Engine:         engineJSON,
		Policy:         sanitizedPolicy,
		Isolation:      isolationJSON,
		InputDigest:    digest,
		IdempotencyKey: idempotencyKey,
		RequestedBy:    &user.ID,
	})
	if err != nil {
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

func (s *Server) listUpdateRequests(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok {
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
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "update.cancelled", id.String())
	c.JSON(http.StatusOK, gin.H{"update_request": updated})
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
		if strings.Contains(err.Error(), "does not match") {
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
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
