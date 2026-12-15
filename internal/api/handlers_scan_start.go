package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/inventory"
	"github.com/dvorinka/hexu/internal/provider"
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
	return s.queueProjectScanRequestInPool(ctx, user, projectID, scanType, engineName, "", idempotencyKey)
}

func (s *Server) queueProjectScanRequestInPool(ctx context.Context, user store.User, projectID uuid.UUID, scanType scancontract.ScanType, engineName, workerPool, idempotencyKey string) (store.ScanRequest, *scanStartError, error) {
	resolvedPool, poolErr := validateWorkerPool(workerPool)
	if poolErr != nil {
		return store.ScanRequest{}, &scanStartError{http.StatusBadRequest, "invalid_worker_pool", poolErr.Error(), nil}, nil
	}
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
		Target: targetJSON, Engine: engineJSON, Isolation: isolationJSON, WorkerPool: resolvedPool, InputDigest: work.InputDigest,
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
// latest complete repository snapshot (or full sanitized repository tarball when
// scope=full-repository). Engine, config, and isolation policy are server-owned.
func (s *Server) startProjectScan(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	scope := strings.TrimSpace(c.Query("scope"))
	if scope != "" && scope != "manifest" && scope != "full-repository" {
		fail(c, http.StatusBadRequest, "invalid_scope", "scope must be manifest or full-repository")
		return
	}
	scanType := scancontract.ScanDependencyVulnerabilities
	if strings.TrimSpace(c.Query("scan_type")) != "" {
		scanType = scancontract.ScanType(strings.TrimSpace(c.Query("scan_type")))
	}
	workerPool, poolErr := validateWorkerPool(c.Query("worker_pool"))
	if poolErr != nil {
		fail(c, http.StatusBadRequest, "invalid_worker_pool", poolErr.Error())
		return
	}
	if scope == "full-repository" {
		s.startProjectFullRepoGitHubScan(c, user, projectID, scanType, c.Query("engine"), workerPool)
		return
	}
	stored, startErr, err := s.queueProjectScanRequestInPool(c.Request.Context(), user, projectID, scanType, c.Query("engine"), workerPool, "")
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

func validateFullRepoScanParams(scanType scancontract.ScanType, engineName string) *scanStartError {
	if scanType != scancontract.ScanSecretDetection && scanType != scancontract.ScanMisconfiguration {
		return &scanStartError{http.StatusBadRequest, "unsupported_scope", "full-repository scope supports secret-detection and misconfiguration-detection scans", nil}
	}
	if engine := strings.TrimSpace(engineName); engine != "" && engine != "trivy" {
		return &scanStartError{http.StatusBadRequest, "unsupported_engine", "full-repository observation scans support the trivy engine", nil}
	}
	return nil
}

func mapArchiveSanitizeError(err error) *scanStartError {
	switch {
	case errors.Is(err, inventory.ErrArchiveTooLarge):
		return &scanStartError{http.StatusRequestEntityTooLarge, "archive_too_large", err.Error(), nil}
	default:
		return &scanStartError{http.StatusBadRequest, "invalid_archive", err.Error(), nil}
	}
}

func (s *Server) queueFilesystemArchiveScanRequest(ctx context.Context, user store.User, projectID uuid.UUID, scanType scancontract.ScanType, engineName, workerPool, keyPrefix string, canonicalTar []byte, summary inventory.ArchiveSummary, idempotencyKey string) (store.ScanRequest, *scanStartError, error) {
	resolvedPool, poolErr := validateWorkerPool(workerPool)
	if poolErr != nil {
		return store.ScanRequest{}, &scanStartError{http.StatusBadRequest, "invalid_worker_pool", poolErr.Error(), nil}, nil
	}
	if s.Artifacts == nil {
		return store.ScanRequest{}, &scanStartError{http.StatusServiceUnavailable, "artifact_storage_unavailable", "artifact storage is not configured", nil}, nil
	}
	engine, _, startErr := resolveScanEngineAndIsolation(scanType, strings.TrimSpace(engineName))
	if startErr != nil {
		return store.ScanRequest{}, startErr, nil
	}
	isolation := trivyscanner.FullRepositoryIsolation()
	if int64(len(canonicalTar)) > isolation.MaxArtifactBytes {
		return store.ScanRequest{}, &scanStartError{http.StatusRequestEntityTooLarge, "archive_too_large", "canonical repository archive exceeds leased artifact byte limit", nil}, nil
	}
	storage := s.Artifacts.DefaultStorage()
	archiveKey := artifacts.OrgKeyPrefix(user.OrgID) + "archives/" + projectID.String() + "/" + keyPrefix + "-" + summary.SHA256[:12] + ".tar"
	archiveRef := scancontract.ArtifactRef{
		Kind:      scancontract.ArtifactInput,
		Storage:   storage,
		Key:       archiveKey,
		SHA256:    summary.SHA256,
		SizeBytes: int64(len(canonicalTar)),
		MediaType: "application/x-tar",
	}
	// Stream the canonical tar to artifact storage from a disk spool
	// instead of handing Put a second in-memory copy of the archive.
	spool, spoolErr := os.CreateTemp("", "hexu-canonical-archive-*.tar")
	if spoolErr != nil {
		return store.ScanRequest{}, nil, spoolErr
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
	}()
	if _, err := spool.Write(canonicalTar); err != nil {
		return store.ScanRequest{}, nil, err
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return store.ScanRequest{}, nil, err
	}
	if _, _, err := s.Artifacts.Put(ctx, archiveRef, spool); err != nil {
		return store.ScanRequest{}, nil, err
	}
	if strings.TrimSpace(idempotencyKey) == "" {
		idempotencyKey = "archive-" + projectID.String() + "-" + uuid.NewString()
	}
	work, err := validateScanIntent(user, createScanRequestBody{
		ProjectID:      projectID,
		ScanType:       scanType,
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: summary.SHA256},
		Engine:         engine,
		InputArtifacts: []scancontract.ArtifactRef{archiveRef},
		Isolation:      isolation,
		TimeoutSeconds: 600,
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
		Target: targetJSON, Engine: engineJSON, Isolation: isolationJSON, WorkerPool: resolvedPool, InputDigest: work.InputDigest,
		IdempotencyKey: work.IdempotencyKey, Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds,
		MaxAttempts: 3, RequestedBy: &user.ID,
	}, []store.ScanArtifact{{
		Kind: string(archiveRef.Kind), Storage: archiveRef.Storage, Key: archiveRef.Key,
		SHA256: archiveRef.SHA256, SizeBytes: archiveRef.SizeBytes, MediaType: archiveRef.MediaType,
	}})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			return store.ScanRequest{}, &scanStartError{http.StatusConflict, "scan_request_exists", "idempotency key already exists for this organization", nil}, nil
		}
		return store.ScanRequest{}, nil, err
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "scan_request.create", stored.ID.String())
	return stored, nil, nil
}

func (s *Server) startProjectFullRepoGitHubScan(c *gin.Context, user store.User, projectID uuid.UUID, scanType scancontract.ScanType, engineName, workerPool string) {
	if startErr := validateFullRepoScanParams(scanType, engineName); startErr != nil {
		writeScanStartError(c, startErr)
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "artifact storage is not configured")
		return
	}
	ctx := c.Request.Context()
	proj, err := s.Store.ProjectByID(ctx, user.OrgID, projectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if proj.ConnectionID == nil {
		fail(c, http.StatusConflict, "no_connection", "project has no connected GitHub repository; upload an archive to /projects/:id/scans/archive instead")
		return
	}
	conn, err := s.Store.ConnectionByID(ctx, user.OrgID, *proj.ConnectionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusConflict, "no_connection", "GitHub connection not found; upload an archive to /projects/:id/scans/archive instead")
			return
		}
		s.internalError(c, err)
		return
	}
	snapshot, err := s.Store.LatestRepositorySnapshot(ctx, user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusConflict, "no_snapshot", "the project has no repository snapshot yet; wait for inventory to complete")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if snapshot.Truncated || snapshot.Error != "" {
		fail(c, http.StatusConflict, "snapshot_incomplete", "the latest repository snapshot is incomplete and cannot be scanned")
		return
	}
	if active, err := s.Store.ActiveScanRequestForProject(ctx, user.OrgID, projectID, string(scanType)); err == nil {
		writeScanStartError(c, &scanStartError{
			status:  http.StatusConflict,
			code:    "scan_in_progress",
			message: "a " + string(scanType) + " scan is already " + active.Status + " for this project",
			extra:   gin.H{"scan_request_id": active.ID},
		})
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}

	owner, repoName, ok := provider.SplitRepoFullName(proj.RepoFullName)
	if !ok {
		fail(c, http.StatusConflict, "invalid_repository", "project repository name must be owner/repo")
		return
	}
	client, err := s.providerClient(ctx, user.OrgID, conn)
	if err != nil {
		fail(c, http.StatusConflict, "connection_unavailable", "repository provider client unavailable: "+err.Error())
		return
	}
	limits := inventory.DefaultArchiveLimits()
	rawGz, err := client.DownloadTarball(ctx, owner, repoName, snapshot.CommitSHA, limits.MaxCompressedBytes)
	if err != nil {
		if errors.Is(err, github.ErrTarballTooLarge) {
			fail(c, http.StatusRequestEntityTooLarge, "archive_too_large", err.Error())
			return
		}
		fail(c, http.StatusBadGateway, "provider_tarball_failed", "failed to download immutable repository archive")
		return
	}
	spool, spoolErr := os.CreateTemp("", "hexu-github-archive-*.tar")
	if spoolErr != nil {
		s.internalError(c, spoolErr)
		return
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
	}()
	if _, err := spool.Write(rawGz); err != nil {
		s.internalError(c, err)
		return
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		s.internalError(c, err)
		return
	}
	canonicalTar, summary, err := inventory.SanitizeRepositoryArchive(spool, true, limits)
	if err != nil {
		writeScanStartError(c, mapArchiveSanitizeError(err))
		return
	}
	stored, startErr, err := s.queueFilesystemArchiveScanRequest(ctx, user, projectID, scanType, engineName, workerPool, snapshot.CommitSHA, canonicalTar, summary, "")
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

// startProjectArchiveScan accepts a direct .tar or .tar.gz repository archive,
// sanitizes it into a canonical regular-file-only tar artifact, and queues an
// isolated full-repository Trivy secret or misconfiguration scan.
func (s *Server) startProjectArchiveScan(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	scanType := scancontract.ScanSecretDetection
	if q := strings.TrimSpace(c.Query("scan_type")); q != "" {
		scanType = scancontract.ScanType(q)
	}
	if scanType != scancontract.ScanSecretDetection && scanType != scancontract.ScanMisconfiguration {
		fail(c, http.StatusBadRequest, "unsupported_scan_type", "archive scan supports secret-detection and misconfiguration-detection")
		return
	}
	engineName := strings.TrimSpace(c.Query("engine"))
	if engineName != "" && engineName != "trivy" {
		fail(c, http.StatusBadRequest, "unsupported_engine", "archive observation scans support the trivy engine")
		return
	}
	workerPool, poolErr := validateWorkerPool(c.Query("worker_pool"))
	if poolErr != nil {
		fail(c, http.StatusBadRequest, "invalid_worker_pool", poolErr.Error())
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "artifact storage is not configured")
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
	if active, err := s.Store.ActiveScanRequestForProject(ctx, user.OrgID, projectID, string(scanType)); err == nil {
		writeScanStartError(c, &scanStartError{
			status:  http.StatusConflict,
			code:    "scan_in_progress",
			message: "a " + string(scanType) + " scan is already " + active.Status + " for this project",
			extra:   gin.H{"scan_request_id": active.ID},
		})
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}

	limits := inventory.DefaultArchiveLimits()
	// Spool the upload to disk (bounded) instead of buffering it in memory;
	// the sanitizer then streams from the spool file.
	spool, err := os.CreateTemp("", "hexu-upload-archive-*")
	if err != nil {
		s.internalError(c, err)
		return
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
	}()
	spooled, err := io.Copy(spool, io.LimitReader(c.Request.Body, limits.MaxCompressedBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "failed to read archive upload")
		return
	}
	if spooled > limits.MaxCompressedBytes {
		fail(c, http.StatusRequestEntityTooLarge, "archive_too_large", "uploaded archive exceeds maximum compressed size limit")
		return
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		s.internalError(c, err)
		return
	}
	canonicalTar, summary, err := inventory.SanitizeRepositoryArchive(spool, false, limits)
	if err != nil {
		writeScanStartError(c, mapArchiveSanitizeError(err))
		return
	}
	stored, startErr, err := s.queueFilesystemArchiveScanRequest(ctx, user, projectID, scanType, engineName, workerPool, "upload", canonicalTar, summary, "")
	if startErr != nil {
		writeScanStartError(c, startErr)
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"scan_request": stored,
		"archive": gin.H{
			"sha256":           summary.SHA256,
			"size_bytes":       len(canonicalTar),
			"file_count":       summary.FileCount,
			"skipped_special":  summary.SkippedSpecial,
			"skipped_metadata": summary.SkippedMetadata,
			"storage":          s.Artifacts.DefaultStorage(),
		},
	})
}
