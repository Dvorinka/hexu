package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/grypescanner"
	"github.com/dvorinka/hexu/internal/scanner/osvscanner"
	"github.com/dvorinka/hexu/internal/scanner/syftscanner"
	"github.com/dvorinka/hexu/internal/scanner/trivyscanner"
	"github.com/dvorinka/hexu/internal/store"
)

type scanStartError struct {
	status  int
	code    string
	message string
	extra   gin.H
}

func (e *scanStartError) Error() string { return e.message }

func writeScanStartError(c *gin.Context, err *scanStartError) {
	if len(err.extra) == 0 {
		fail(c, err.status, err.code, err.message)
		return
	}
	payload := gin.H{"error": gin.H{"code": err.code, "message": err.message}}
	for k, v := range err.extra {
		payload[k] = v
	}
	c.JSON(err.status, payload)
}

func resolveScanEngineAndIsolation(scanType scancontract.ScanType, engineName string) (scancontract.EngineSpec, scancontract.IsolationPolicy, *scanStartError) {
	switch scanType {
	case scancontract.ScanDependencyVulnerabilities:
		switch engineName {
		case "", "osv-scanner":
			return scancontract.EngineSpec{Name: "osv-scanner", Version: osvscanner.PinnedVersion, ConfigSHA256: osvscanner.DefaultConfigSHA256}, osvscanner.DefaultIsolation(), nil
		case "grype":
			return scancontract.EngineSpec{Name: "grype", Version: grypescanner.PinnedVersion, ConfigSHA256: grypescanner.DefaultConfigSHA256}, grypescanner.DefaultIsolation(), nil
		case "trivy":
			return scancontract.EngineSpec{Name: "trivy", Version: trivyscanner.PinnedVersion, ConfigSHA256: trivyscanner.DefaultConfigSHA256}, trivyscanner.DefaultIsolation(), nil
		default:
			return scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, &scanStartError{http.StatusBadRequest, "unsupported_engine", "dependency-vulnerabilities scans support the osv-scanner, grype, and trivy engines", nil}
		}
	case scancontract.ScanSBOM:
		if engineName != "" && engineName != "syft" {
			return scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, &scanStartError{http.StatusBadRequest, "unsupported_engine", "sbom-analysis scans support the syft engine", nil}
		}
		return scancontract.EngineSpec{Name: "syft", Version: syftscanner.PinnedVersion, ConfigSHA256: syftscanner.DefaultConfigSHA256}, syftscanner.DefaultIsolation(), nil
	case scancontract.ScanSecretDetection:
		if engineName != "" && engineName != "trivy" {
			return scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, &scanStartError{http.StatusBadRequest, "unsupported_engine", "secret-detection scans support the trivy engine", nil}
		}
		return scancontract.EngineSpec{Name: "trivy", Version: trivyscanner.PinnedVersion, ConfigSHA256: trivyscanner.DefaultConfigSHA256}, trivyscanner.DefaultIsolation(), nil
	case scancontract.ScanMisconfiguration:
		if engineName != "" && engineName != "trivy" {
			return scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, &scanStartError{http.StatusBadRequest, "unsupported_engine", "misconfiguration-detection scans support the trivy engine", nil}
		}
		return scancontract.EngineSpec{Name: "trivy", Version: trivyscanner.PinnedVersion, ConfigSHA256: trivyscanner.DefaultConfigSHA256}, trivyscanner.DefaultIsolation(), nil
	default:
		return scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, &scanStartError{http.StatusBadRequest, "unsupported_scan_type", "project scan currently supports dependency-vulnerabilities, sbom-analysis, secret-detection, and misconfiguration-detection", nil}
	}
}

func (s *Server) queueProjectScanRequest(ctx context.Context, user store.User, projectID uuid.UUID, scanType scancontract.ScanType, engineName, idempotencyKey string) (store.ScanRequest, *scanStartError, error) {
	if _, err := s.Store.ProjectByID(ctx, user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.ScanRequest{}, &scanStartError{http.StatusNotFound, "not_found", "project not found", nil}, nil
		}
		return store.ScanRequest{}, nil, err
	}
	snapshot, err := s.Store.LatestRepositorySnapshot(ctx, user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		return store.ScanRequest{}, &scanStartError{http.StatusConflict, "no_snapshot", "the project has no repository snapshot yet; wait for inventory to complete", nil}, nil
	}
	if err != nil {
		return store.ScanRequest{}, nil, err
	}
	if snapshot.Truncated || snapshot.Error != "" {
		return store.ScanRequest{}, &scanStartError{http.StatusConflict, "snapshot_incomplete", "the latest repository snapshot is incomplete and cannot be scanned", nil}, nil
	}

	engine, isolation, startErr := resolveScanEngineAndIsolation(scanType, strings.TrimSpace(engineName))
	if startErr != nil {
		return store.ScanRequest{}, startErr, nil
	}

	dependencyFiles, configFiles, err := s.Store.SnapshotInputFileCounts(ctx, user.OrgID, snapshot.ID)
	if err != nil {
		return store.ScanRequest{}, nil, err
	}
	switch scanType {
	case scancontract.ScanDependencyVulnerabilities, scancontract.ScanSBOM:
		if dependencyFiles == 0 {
			return store.ScanRequest{}, &scanStartError{http.StatusConflict, "no_dependency_files", "the latest repository snapshot contains no dependency manifests or lockfiles", nil}, nil
		}
	case scancontract.ScanSecretDetection:
		if dependencyFiles+configFiles == 0 {
			return store.ScanRequest{}, &scanStartError{http.StatusConflict, "no_scan_input_files", "the latest repository snapshot contains no dependency or supported configuration files", nil}, nil
		}
	case scancontract.ScanMisconfiguration:
		if configFiles == 0 {
			return store.ScanRequest{}, &scanStartError{http.StatusConflict, "no_config_files", "the latest repository snapshot contains no supported Dockerfile, Terraform, Kubernetes, or CloudFormation configuration files", nil}, nil
		}
	}

	active, err := s.Store.ActiveScanRequestForProject(ctx, user.OrgID, projectID, string(scanType))
	if err == nil {
		return store.ScanRequest{}, &scanStartError{
			status:  http.StatusConflict,
			code:    "scan_in_progress",
			message: "a " + string(scanType) + " scan is already " + active.Status + " for this project",
			extra:   gin.H{"scan_request_id": active.ID},
		}, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return store.ScanRequest{}, nil, err
	}

	snapshotID := snapshot.ID
	if strings.TrimSpace(idempotencyKey) == "" {
		idempotencyKey = "ui-" + projectID.String() + "-" + uuid.NewString()
	}
	work, err := validateScanIntent(user, createScanRequestBody{
		ProjectID:      projectID,
		ScanType:       scanType,
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: snapshot.CommitSHA},
		Engine:         engine,
		Isolation:      isolation,
		TimeoutSeconds: 300,
		Priority:       100,
		MaxAttempts:    3,
		IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		return store.ScanRequest{}, &scanStartError{http.StatusBadRequest, "invalid_scan_request", err.Error(), nil}, nil
	}
	targetJSON, _ := json.Marshal(work.Target)
	engineJSON, _ := json.Marshal(work.Engine)
	isolationJSON, _ := json.Marshal(work.Isolation)
	stored, err := s.Store.CreateScanRequest(ctx, store.ScanRequest{
		ID: work.ScanRequestID, OrgID: user.OrgID, ProjectID: projectID, ScanType: string(work.ScanType),
		Target: targetJSON, Engine: engineJSON, Isolation: isolationJSON, InputDigest: work.InputDigest,
		IdempotencyKey: work.IdempotencyKey, Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds,
		MaxAttempts: 3, RequestedBy: &user.ID,
	}, nil)
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			return store.ScanRequest{}, &scanStartError{http.StatusConflict, "scan_request_exists", "idempotency key already exists for this organization", nil}, nil
		}
		return store.ScanRequest{}, nil, err
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "scan_request.create", stored.ID.String())
	return stored, nil, nil
}

// startProjectScan queues an implemented pinned scanner over the project's
// latest complete repository snapshot. Engine, config, and isolation policy are
// server-owned; the caller chooses only project and implemented scan type.
func (s *Server) startProjectScan(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	scanType := scancontract.ScanDependencyVulnerabilities
	if strings.TrimSpace(c.Query("scan_type")) != "" {
		scanType = scancontract.ScanType(strings.TrimSpace(c.Query("scan_type")))
	}
	stored, startErr, err := s.queueProjectScanRequest(c.Request.Context(), user, projectID, scanType, c.Query("engine"), "")
	if startErr != nil {
		writeScanStartError(c, startErr)
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"scan_request": stored})
}
