package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/torq/internal/auth"
	"github.com/dvorinka/torq/internal/scancontract"
	"github.com/dvorinka/torq/internal/store"
)

const scanWorkerTokenPrefix = "torq_scanworker_"

type createScanWorkerRequest struct {
	Name         string          `json:"name"`
	Capabilities json.RawMessage `json:"capabilities"`
}

func (s *Server) createScanWorker(c *gin.Context) {
	user, _ := currentUser(c)
	var req createScanWorkerRequest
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
		req.Capabilities = json.RawMessage(`{}`)
	}
	var capabilities struct {
		ScanTypes []scancontract.ScanType `json:"scan_types"`
	}
	if len(req.Capabilities) > 8192 || json.Unmarshal(req.Capabilities, &capabilities) != nil {
		fail(c, http.StatusBadRequest, "invalid_worker", "capabilities must be a bounded json object")
		return
	}
	if len(capabilities.ScanTypes) == 0 || len(capabilities.ScanTypes) > 16 {
		fail(c, http.StatusBadRequest, "invalid_worker", "capabilities.scan_types must declare 1-16 scan types")
		return
	}
	seenTypes := map[scancontract.ScanType]bool{}
	for _, scanType := range capabilities.ScanTypes {
		if !scancontract.ValidScanType(scanType) || seenTypes[scanType] {
			fail(c, http.StatusBadRequest, "invalid_worker", "capabilities.scan_types contains an unsupported or duplicate scan type")
			return
		}
		seenTypes[scanType] = true
	}
	token, hash, err := auth.NewToken(scanWorkerTokenPrefix)
	if err != nil {
		s.internalError(c, err)
		return
	}
	worker, err := s.Store.CreateScanWorker(c.Request.Context(), store.ScanWorker{
		OrgID: user.OrgID, Name: req.Name, TokenHash: hash, TokenPrefix: auth.TokenPrefix(token),
		Capabilities: req.Capabilities, RegisteredBy: &user.ID,
	})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "worker_exists", "a scan worker with this name already exists")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "scan_worker.register", worker.Name)
	c.JSON(http.StatusCreated, gin.H{"worker": worker, "token": token})
}

func (s *Server) listScanWorkers(c *gin.Context) {
	user, _ := currentUser(c)
	workers, err := s.Store.ScanWorkers(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"workers": workers})
}

func (s *Server) disableScanWorker(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "worker id must be a uuid")
		return
	}
	if err := s.Store.SetScanWorkerStatus(c.Request.Context(), user.OrgID, id, "disabled"); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan worker not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "scan_worker.disable", id.String())
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

type createScanRequestBody struct {
	ProjectID      uuid.UUID                    `json:"project_id"`
	ScanType       scancontract.ScanType        `json:"scan_type"`
	Target         scancontract.ScanTarget      `json:"target"`
	Engine         scancontract.EngineSpec      `json:"engine"`
	InputArtifacts []scancontract.ArtifactRef   `json:"input_artifacts"`
	Isolation      scancontract.IsolationPolicy `json:"isolation"`
	TimeoutSeconds int                          `json:"timeout_seconds"`
	Priority       int                          `json:"priority"`
	IdempotencyKey string                       `json:"idempotency_key"`
}

func validateScanIntent(user store.User, req createScanRequestBody) (scancontract.WorkEnvelope, error) {
	requestID := uuid.New()
	runID := uuid.New()
	if req.Priority == 0 {
		req.Priority = 100
	}
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: requestID, ScanRunID: runID,
		OrgID: user.OrgID, ProjectID: req.ProjectID, IdempotencyKey: req.IdempotencyKey,
		ScanType: req.ScanType, Engine: req.Engine, Target: req.Target, InputArtifacts: req.InputArtifacts,
		Isolation: req.Isolation, TimeoutSeconds: req.TimeoutSeconds,
		Lease:    scancontract.Lease{ID: uuid.New(), ExpiresAt: time.Now().UTC().Add(time.Duration(req.TimeoutSeconds) * time.Second), HeartbeatIntervalSeconds: 15},
		Priority: req.Priority, Attempt: 1,
	}
	if err := work.SealInputDigest(); err != nil {
		return work, err
	}
	if err := work.Validate(); err != nil {
		return work, err
	}
	return work, nil
}

func (s *Server) createScanRequest(c *gin.Context) {
	user, _ := currentUser(c)
	var req createScanRequestBody
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, req.ProjectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	work, err := validateScanIntent(user, req)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_scan_request", err.Error())
		return
	}
	target, _ := json.Marshal(work.Target)
	engine, _ := json.Marshal(work.Engine)
	isolation, _ := json.Marshal(work.Isolation)
	artifacts := make([]store.ScanArtifact, 0, len(work.InputArtifacts))
	for _, input := range work.InputArtifacts {
		artifacts = append(artifacts, store.ScanArtifact{
			Kind: string(input.Kind), Storage: input.Storage, Key: input.Key, SHA256: input.SHA256,
			SizeBytes: input.SizeBytes, MediaType: input.MediaType, Schema: input.Schema,
		})
	}
	stored, err := s.Store.CreateScanRequest(c.Request.Context(), store.ScanRequest{
		ID: work.ScanRequestID, OrgID: user.OrgID, ProjectID: req.ProjectID, ScanType: string(work.ScanType),
		Target: target, Engine: engine, Isolation: isolation, InputDigest: work.InputDigest,
		IdempotencyKey: work.IdempotencyKey, Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds,
		RequestedBy: &user.ID,
	}, artifacts)
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "scan_request_exists", "idempotency key already exists for this organization")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "scan_request.create", stored.ID.String())
	c.JSON(http.StatusCreated, gin.H{"scan_request": stored})
}

func (s *Server) listScanRequests(c *gin.Context) {
	user, _ := currentUser(c)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	requests, err := s.Store.ScanRequests(c.Request.Context(), user.OrgID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_requests": requests})
}

func (s *Server) getScanRequest(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
		return
	}
	request, err := s.Store.ScanRequestByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan request not found")
			return
		}
		s.internalError(c, err)
		return
	}
	artifacts, err := s.Store.ScanArtifacts(c.Request.Context(), user.OrgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_request": request, "artifacts": artifacts})
}

func (s *Server) cancelScanRequest(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body)
	body.Reason = strings.TrimSpace(body.Reason)
	if body.Reason == "" {
		body.Reason = "cancelled by operator"
	}
	if len(body.Reason) > 512 || strings.ContainsAny(body.Reason, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_cancellation", "cancellation reason must be a bounded single line")
		return
	}
	request, err := s.Store.CancelScanRequest(c.Request.Context(), user.OrgID, id, body.Reason)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "only queued or running scan requests can be cancelled")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "scan_request.cancel", id.String())
	c.JSON(http.StatusOK, gin.H{"scan_request": request})
}

func currentScanWorker(c *gin.Context) (store.ScanWorker, bool) {
	v, ok := c.Get("torq.scan_worker")
	if !ok {
		return store.ScanWorker{}, false
	}
	worker, ok := v.(store.ScanWorker)
	return worker, ok
}

func (s *Server) requireScanWorker() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := bearer(c)
		if token == "" || !strings.HasPrefix(token, scanWorkerTokenPrefix) {
			fail(c, http.StatusUnauthorized, "unauthenticated", "scan worker token required")
			return
		}
		worker, err := s.Store.ScanWorkerByToken(c.Request.Context(), auth.HashToken(token))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusUnauthorized, "invalid_token", "scan worker token is invalid")
				return
			}
			s.internalError(c, err)
			return
		}
		if worker.Status == "disabled" {
			fail(c, http.StatusForbidden, "worker_disabled", "scan worker is disabled")
			return
		}
		c.Set("torq.scan_worker", worker)
		c.Next()
	}
}

func (s *Server) claimScanWork(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	_, work, err := s.Store.ClaimScanRun(c.Request.Context(), worker)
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

func (s *Server) heartbeatScanRun(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan run id must be a uuid")
		return
	}
	state, err := s.Store.HeartbeatScanRun(c.Request.Context(), worker, runID)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "scan run is not actively leased to this worker")
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"scan_run_id":         state.Run.ID,
		"lease_id":            state.Run.LeaseID,
		"lease_expires_at":    state.Run.LeaseExpiresAt,
		"cancel":              state.RequestStatus == "cancelling",
		"cancellation_reason": state.CancellationReason,
	})
}

func (s *Server) completeScanRun(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan run id must be a uuid")
		return
	}
	var result scancontract.ResultEnvelope
	if err := c.ShouldBindJSON(&result); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be a scan result envelope")
		return
	}
	if result.ScanRunID != runID {
		fail(c, http.StatusBadRequest, "invalid_result", "result scan_run_id must match the path")
		return
	}
	if err := result.Validate(); err != nil {
		fail(c, http.StatusBadRequest, "invalid_result", err.Error())
		return
	}
	if err := s.Store.CompleteScanRun(c.Request.Context(), worker, result); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan run not found for this worker")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "scan run is already terminal")
			return
		}
		if strings.Contains(err.Error(), "does not match") {
			fail(c, http.StatusConflict, "result_mismatch", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
