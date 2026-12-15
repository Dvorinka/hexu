package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/sbom"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
)

const scanWorkerTokenPrefix = "hexu_scanworker_"

type createScanWorkerRequest struct {
	Name           string          `json:"name"`
	Capabilities   json.RawMessage `json:"capabilities"`
	Pool           string          `json:"pool"`
	Region         string          `json:"region"`
	MaxConcurrency int             `json:"max_concurrency"`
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
	token, hash, err := auth.NewToken(scanWorkerTokenPrefix)
	if err != nil {
		s.internalError(c, err)
		return
	}
	worker, err := s.Store.CreateScanWorker(c.Request.Context(), store.ScanWorker{
		OrgID: user.OrgID, Name: req.Name, TokenHash: hash, TokenPrefix: auth.TokenPrefix(token),
		Capabilities: req.Capabilities, Pool: pool, Region: region, MaxConcurrency: maxConc, RegisteredBy: &user.ID,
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
	WorkerPool     string                       `json:"worker_pool"`
	TimeoutSeconds int                          `json:"timeout_seconds"`
	MaxAttempts    int                          `json:"max_attempts"`
	Priority       int                          `json:"priority"`
	IdempotencyKey string                       `json:"idempotency_key"`
}

func validateScanIntent(user store.User, req createScanRequestBody) (scancontract.WorkEnvelope, error) {
	requestID := uuid.New()
	runID := uuid.New()
	if req.Priority == 0 {
		req.Priority = 100
	}
	if req.MaxAttempts == 0 {
		req.MaxAttempts = 3
	}
	if req.MaxAttempts < 1 || req.MaxAttempts > 10 {
		return scancontract.WorkEnvelope{}, errors.New("max_attempts must be between 1 and 10")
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
	s.submitScanIntent(c, user, req)
}

// submitScanIntent validates, persists, and audits one scan request and writes
// the HTTP response. The project must already be authorized by the caller.
func (s *Server) submitScanIntent(c *gin.Context, user store.User, req createScanRequestBody) {
	if req.MaxAttempts == 0 {
		req.MaxAttempts = 3
	}
	workerPool, err := validateWorkerPool(req.WorkerPool)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_scan_request", err.Error())
		return
	}
	work, err := validateScanIntent(user, req)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_scan_request", err.Error())
		return
	}
	if len(work.InputArtifacts) > 0 {
		if s.Artifacts == nil {
			fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
			return
		}
		for _, input := range work.InputArtifacts {
			if !s.Artifacts.Supports(input.Storage) {
				fail(c, http.StatusBadRequest, "invalid_scan_request", fmt.Sprintf("artifact storage backend %q is not configured on this control plane", input.Storage))
				return
			}
			if !strings.HasPrefix(input.Key, artifacts.OrgKeyPrefix(user.OrgID)) {
				fail(c, http.StatusBadRequest, "invalid_scan_request", "input artifact keys must be scoped to the organization artifact namespace")
				return
			}
			if err := s.Artifacts.Verify(c.Request.Context(), input); err != nil {
				writeArtifactError(c, err)
				return
			}
		}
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
		Target: target, Engine: engine, Isolation: isolation, WorkerPool: workerPool, InputDigest: work.InputDigest,
		IdempotencyKey: work.IdempotencyKey, Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds,
		MaxAttempts: req.MaxAttempts, RequestedBy: &user.ID,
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
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := boundedPageParams(c, 50, 200)
	if !ok {
		return
	}
	status := strings.ToLower(strings.TrimSpace(c.Query("status")))
	switch status {
	case "", "all", "active", "queued", "running", "cancelling", "succeeded", "failed", "cancelled":
	default:
		fail(c, http.StatusBadRequest, "invalid_status", "status must be all, active, queued, running, cancelling, succeeded, failed, or cancelled")
		return
	}
	scanType := strings.TrimSpace(c.Query("scan_type"))
	if scanType != "" {
		switch scancontract.ScanType(scanType) {
		case scancontract.ScanDependencyVulnerabilities, scancontract.ScanSBOM, scancontract.ScanSecretDetection, scancontract.ScanMisconfiguration, scancontract.ScanContainerVulnerabilities:
		default:
			fail(c, http.StatusBadRequest, "invalid_scan_type", "unsupported scan_type")
			return
		}
	}
	requests, summary, total, err := s.Store.ScanRequestsFiltered(c.Request.Context(), user.OrgID, store.ScanRequestsFilter{
		ProjectID: projectID,
		Status:    status,
		ScanType:  scanType,
		Query:     strings.TrimSpace(c.Query("q")),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"scan_requests": requests,
		"summary":       summary,
		"page":          gin.H{"limit": limit, "offset": offset, "total": total},
	})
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
	if !s.ensureProjectPermission(c, user, request.ProjectID, "read") {
		return
	}
	artifacts, err := s.Store.ScanArtifacts(c.Request.Context(), user.OrgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	runs, err := s.Store.ScanRunsForRequest(c.Request.Context(), user.OrgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_request": request, "artifacts": artifacts, "runs": runs})
}

func (s *Server) downloadScanSBOM(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
		return
	}
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "cyclonedx")))
	if format != "cyclonedx" && format != "spdx" {
		fail(c, http.StatusBadRequest, "invalid_format", "format must be cyclonedx or spdx")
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
	if !s.ensureProjectPermission(c, user, request.ProjectID, "read") {
		return
	}
	if request.Status != "succeeded" {
		fail(c, http.StatusConflict, "invalid_state", "only succeeded scans with persisted evidence can be exported as SBOM")
		return
	}
	if request.ScanType != string(scancontract.ScanDependencyVulnerabilities) && request.ScanType != string(scancontract.ScanSBOM) {
		fail(c, http.StatusConflict, "invalid_scan_type", "only dependency-vulnerabilities and sbom-analysis scans can be exported as SBOM")
		return
	}
	evidence, err := s.Store.ScanEvidenceForRequest(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "evidence_not_found", "scan has no persisted normalized evidence")
			return
		}
		s.internalError(c, err)
		return
	}
	packages, err := s.Store.ScanPackages(c.Request.Context(), user.OrgID, evidence.ScanRunID, evidence.PackageCount, 0)
	if err != nil {
		s.internalError(c, err)
		return
	}
	var (
		document    []byte
		filename    string
		contentType string
		schema      string
	)
	if format == "spdx" {
		document, err = sbom.SPDX(evidence, request, packages)
		filename = "hexu-scan-" + id.String() + ".spdx.json"
		contentType = "application/spdx+json"
		schema = "SPDX-2.3"
	} else {
		document, err = sbom.CycloneDX(evidence, request, packages)
		filename = "hexu-scan-" + id.String() + ".cdx.json"
		contentType = "application/vnd.cyclonedx+json"
		schema = "CycloneDX-1.6"
	}
	if err != nil {
		fail(c, http.StatusUnprocessableEntity, "sbom_evidence_invalid", err.Error())
		return
	}
	c.Header("Content-Type", contentType)
	c.Header("Content-Disposition", "attachment; filename="+strconv.Quote(filename))
	c.Header("X-Hexu-SBOM-Schema", schema)
	c.Data(http.StatusOK, contentType, document)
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
	s.revokeRequestGrants(c.Request.Context(), "scan", user.OrgID, id, "request_cancelled")
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "scan_request.cancel", id.String())
	c.JSON(http.StatusOK, gin.H{"scan_request": request})
}

func currentScanWorker(c *gin.Context) (store.ScanWorker, bool) {
	v, ok := c.Get("hexu.scan_worker")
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
		c.Set("hexu.scan_worker", worker)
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
	if !s.verifyResultArtifactBytes(c, worker, runID, result) {
		return
	}
	var evidence *store.ScanEvidenceInput
	var completedDepScan bool
	var completedProjectID uuid.UUID
	if result.Status == scancontract.ResultSucceeded {
		// A run that is not actively leased falls through to CompleteScanRun,
		// which reports the exact not-found/conflict state; it can never succeed
		// without evidence.
		run, err := s.Store.ActiveScanRunForWorker(c.Request.Context(), worker, runID)
		if err != nil && !errors.Is(err, store.ErrConflict) {
			s.internalError(c, err)
			return
		}
		if err == nil {
			var work scancontract.WorkEnvelope
			if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
				s.internalError(c, err)
				return
			}
			if work.ScanType == scancontract.ScanDependencyVulnerabilities {
				completedDepScan = true
				completedProjectID = run.ProjectID
			}
			evidence, err = s.loadResultEvidence(c, runID, work.ScanType, work.Target.Kind, result)
			if err != nil {
				if errors.Is(err, errInvalidNormalizedOutput) {
					fail(c, http.StatusUnprocessableEntity, "invalid_normalized_output", err.Error())
					return
				}
				writeArtifactError(c, err)
				return
			}
		}
	}
	if err := s.Store.CompleteScanRun(c.Request.Context(), worker, result, evidence); err != nil {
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
	s.revokeRunGrants(c.Request.Context(), "scan", runID, "run_"+string(result.Status))
	if completedDepScan {
		ctx := c.Request.Context()
		_ = s.Store.RebuildIntelligenceMatchesForScanRun(ctx, worker.OrgID, completedProjectID, runID)
		s.evaluatePolicyForRun(ctx, worker.OrgID, completedProjectID, runID)
		if pol, polErr := s.Store.GitHubAutomationPolicy(ctx, worker.OrgID, completedProjectID); polErr == nil && (pol.AutoPREnabled || pol.AutoIssueEnabled) {
			_, _, _ = s.enqueueAutomationReconcile(ctx, worker.OrgID, completedProjectID, uuid.Nil)
		}
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

var dependencyScanInputKinds = []string{"manifest", "lockfile", "both"}
var configScanInputKinds = []string{"config"}
var observationScanInputKinds = []string{"manifest", "lockfile", "both", "config"}

func materializationInputKinds(scanType scancontract.ScanType) []string {
	switch scanType {
	case scancontract.ScanSecretDetection:
		return observationScanInputKinds
	case scancontract.ScanMisconfiguration:
		return configScanInputKinds
	default:
		return dependencyScanInputKinds
	}
}

// materializeScanSnapshot streams a deterministic tar containing only regular
// input files reconstructed from immutable repository blob evidence. Dependency
// scans receive manifests/lockfiles; observation scans receive the honest config
// boundary required by their scan type.
// It is deliberately not a full git checkout and never uses provider credentials.
func (s *Server) materializeScanSnapshot(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	run, ok := s.activeLeasedScanRun(c)
	if !ok {
		return
	}
	var work scancontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	if work.Target.Kind != scancontract.TargetRepositorySnapshot || work.Target.SnapshotID == nil {
		fail(c, http.StatusConflict, "materialization_unavailable", "scan target is not a repository snapshot")
		return
	}
	snapshot, err := s.Store.RepositorySnapshotByID(c.Request.Context(), worker.OrgID, run.ProjectID, *work.Target.SnapshotID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "repository snapshot not found for this scan")
			return
		}
		s.internalError(c, err)
		return
	}
	if snapshot.CommitSHA != work.Target.Reference {
		fail(c, http.StatusConflict, "materialization_mismatch", "snapshot commit does not match the immutable scan target")
		return
	}
	if snapshot.Truncated || snapshot.Error != "" {
		fail(c, http.StatusConflict, "materialization_unavailable", "repository snapshot inventory is incomplete")
		return
	}
	files, incomplete, err := s.Store.ManifestMaterializationFiles(c.Request.Context(), worker.OrgID, snapshot.ID, materializationInputKinds(work.ScanType), work.Isolation.MaxArtifactBytes)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrMaterializationIncomplete):
			fail(c, http.StatusConflict, "materialization_incomplete", strconv.Itoa(incomplete)+" scan input files do not have fetched immutable blob bytes")
		case errors.Is(err, store.ErrMaterializationTooLarge):
			fail(c, http.StatusRequestEntityTooLarge, "materialization_too_large", "scan input materialization exceeds the leased artifact byte limit")
		default:
			s.internalError(c, err)
		}
		return
	}

	archive, err := manifestTar(files)
	if err != nil {
		s.internalError(c, err)
		return
	}
	digest := sha256.Sum256(archive)
	c.Header("Content-Type", "application/x-tar")
	c.Header("Content-Length", strconv.Itoa(len(archive)))
	c.Header("X-Hexu-Materialization-Files", strconv.Itoa(len(files)))
	c.Header("X-Hexu-Materialization-SHA256", hex.EncodeToString(digest[:]))
	c.Data(http.StatusOK, "application/x-tar", archive)
}

// writeArtifactError maps byte-plane failures onto explicit API responses.
func writeArtifactError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, artifacts.ErrNotFound):
		fail(c, http.StatusNotFound, "artifact_not_found", "referenced artifact bytes do not exist")
	case errors.Is(err, artifacts.ErrConflict):
		fail(c, http.StatusConflict, "artifact_conflict", "artifact key is already immutable evidence for different bytes")
	case errors.Is(err, artifacts.ErrIntegrity):
		fail(c, http.StatusBadRequest, "artifact_integrity", err.Error())
	case errors.Is(err, artifacts.ErrUnsupportedStorage):
		fail(c, http.StatusNotImplemented, "unsupported_storage", "requested artifact storage backend is not configured")
	default:
		fail(c, http.StatusInternalServerError, "internal_error", "artifact storage failed")
	}
}

func (s *Server) activeLeasedScanRun(c *gin.Context) (store.ScanRun, bool) {
	worker, _ := currentScanWorker(c)
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan run id must be a uuid")
		return store.ScanRun{}, false
	}
	run, err := s.Store.ActiveScanRunForWorker(c.Request.Context(), worker, runID)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", "scan run is not actively leased to this worker")
			return store.ScanRun{}, false
		}
		s.internalError(c, err)
		return store.ScanRun{}, false
	}
	return run, true
}

func outputArtifactKind(kind scancontract.ArtifactKind) bool {
	return kind == scancontract.ArtifactRawOutput || kind == scancontract.ArtifactNormalizedOutput || kind == scancontract.ArtifactLog
}

// uploadScanArtifact accepts immutable output bytes for the worker's active run.
// Metadata travels in explicit headers so the body remains a byte stream and no
// credential or signed URL is ever placed in the path.
func (s *Server) uploadScanArtifact(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	run, ok := s.activeLeasedScanRun(c)
	if !ok {
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}
	size, err := strconv.ParseInt(c.GetHeader("X-Hexu-Artifact-Size-Bytes"), 10, 64)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_artifact", "X-Hexu-Artifact-Size-Bytes must be an integer")
		return
	}
	storage := strings.TrimSpace(c.GetHeader("X-Hexu-Artifact-Storage"))
	if storage == "" {
		storage = s.Artifacts.DefaultStorage()
	}
	ref := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactKind(c.GetHeader("X-Hexu-Artifact-Kind")), Storage: storage,
		Key: c.GetHeader("X-Hexu-Artifact-Key"), SHA256: c.GetHeader("X-Hexu-Artifact-SHA256"),
		SizeBytes: size, MediaType: c.GetHeader("Content-Type"), Schema: c.GetHeader("X-Hexu-Artifact-Schema"),
	}
	if err := scancontract.ValidateArtifactRef(ref, "artifact"); err != nil {
		fail(c, http.StatusBadRequest, "invalid_artifact", err.Error())
		return
	}
	if !s.Artifacts.Supports(ref.Storage) {
		writeArtifactError(c, artifacts.ErrUnsupportedStorage)
		return
	}
	if !outputArtifactKind(ref.Kind) {
		fail(c, http.StatusBadRequest, "invalid_artifact", "only raw-output, normalized-output, and execution-log bytes may be uploaded")
		return
	}
	prefix := artifacts.RunKeyPrefix(worker.OrgID, run.ID)
	if !strings.HasPrefix(ref.Key, prefix) || len(ref.Key) == len(prefix) {
		fail(c, http.StatusForbidden, "artifact_namespace", "output artifact keys must be scoped to the active organization and scan run")
		return
	}
	var work scancontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	if ref.SizeBytes > work.Isolation.MaxArtifactBytes {
		fail(c, http.StatusRequestEntityTooLarge, "artifact_too_large", "artifact exceeds the leased isolation byte limit")
		return
	}
	if c.Request.ContentLength >= 0 && c.Request.ContentLength != ref.SizeBytes {
		fail(c, http.StatusBadRequest, "invalid_artifact", "content length does not match artifact size_bytes")
		return
	}
	if _, _, err := s.Artifacts.Put(c.Request.Context(), ref, c.Request.Body); err != nil {
		writeArtifactError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"artifact": ref})
}

// downloadScanInputArtifact streams one input artifact named exactly by the
// active work envelope. Artifacts outside the envelope or org namespace are not
// readable through a worker token.
func (s *Server) downloadScanInputArtifact(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	run, ok := s.activeLeasedScanRun(c)
	if !ok {
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}
	key := c.Query("key")
	sha256 := c.Query("sha256")
	if key == "" || sha256 == "" {
		fail(c, http.StatusBadRequest, "invalid_artifact", "key and sha256 query parameters are required")
		return
	}
	var work scancontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	var selected *scancontract.ArtifactRef
	for i := range work.InputArtifacts {
		input := work.InputArtifacts[i]
		if input.Key == key && input.SHA256 == sha256 {
			copy := input
			selected = &copy
			break
		}
	}
	if selected == nil || !strings.HasPrefix(selected.Key, artifacts.OrgKeyPrefix(worker.OrgID)) {
		fail(c, http.StatusForbidden, "artifact_forbidden", "artifact is not leased input evidence for this worker")
		return
	}
	if err := s.Artifacts.Verify(c.Request.Context(), *selected); err != nil {
		writeArtifactError(c, err)
		return
	}
	reader, err := s.Artifacts.Open(c.Request.Context(), *selected)
	if err != nil {
		writeArtifactError(c, err)
		return
	}
	defer func() { _ = reader.Close() }()
	c.Header("Content-Type", selected.MediaType)
	c.Header("Content-Length", strconv.FormatInt(selected.SizeBytes, 10))
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, reader)
}

// verifyResultArtifactBytes proves that every output reference in a terminal
// envelope is immutable control-plane evidence belonging to this exact run.
func (s *Server) verifyResultArtifactBytes(c *gin.Context, worker store.ScanWorker, runID uuid.UUID, result scancontract.ResultEnvelope) bool {
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return false
	}
	prefix := artifacts.RunKeyPrefix(worker.OrgID, runID)
	for _, artifact := range []*scancontract.ArtifactRef{result.RawOutput, result.NormalizedOutput, result.Log} {
		if artifact == nil {
			continue
		}
		if !s.Artifacts.Supports(artifact.Storage) {
			fail(c, http.StatusBadRequest, "invalid_result", fmt.Sprintf("artifact storage backend %q is not configured on this control plane", artifact.Storage))
			return false
		}
		if !strings.HasPrefix(artifact.Key, prefix) || len(artifact.Key) == len(prefix) {
			fail(c, http.StatusConflict, "result_mismatch", "result artifact keys must belong to the active scan run")
			return false
		}
		if err := s.Artifacts.Verify(c.Request.Context(), *artifact); err != nil {
			writeArtifactError(c, err)
			return false
		}
	}
	return true
}
