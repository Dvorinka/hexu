package api

import (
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
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	snapshot, err := s.Store.LatestRepositorySnapshot(c.Request.Context(), user.OrgID, projectID)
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
	scanType := scancontract.ScanDependencyVulnerabilities
	if strings.TrimSpace(c.Query("scan_type")) != "" {
		scanType = scancontract.ScanType(strings.TrimSpace(c.Query("scan_type")))
	}
	engineName := strings.TrimSpace(c.Query("engine"))
	var engine scancontract.EngineSpec
	var isolation scancontract.IsolationPolicy
	switch scanType {
	case scancontract.ScanDependencyVulnerabilities:
		switch engineName {
		case "", "osv-scanner":
			engine = scancontract.EngineSpec{Name: "osv-scanner", Version: osvscanner.PinnedVersion, ConfigSHA256: osvscanner.DefaultConfigSHA256}
			isolation = osvscanner.DefaultIsolation()
		case "grype":
			engine = scancontract.EngineSpec{Name: "grype", Version: grypescanner.PinnedVersion, ConfigSHA256: grypescanner.DefaultConfigSHA256}
			isolation = grypescanner.DefaultIsolation()
		case "trivy":
			engine = scancontract.EngineSpec{Name: "trivy", Version: trivyscanner.PinnedVersion, ConfigSHA256: trivyscanner.DefaultConfigSHA256}
			isolation = trivyscanner.DefaultIsolation()
		default:
			fail(c, http.StatusBadRequest, "unsupported_engine", "dependency-vulnerabilities scans support the osv-scanner, grype, and trivy engines")
			return
		}
	case scancontract.ScanSBOM:
		if engineName != "" && engineName != "syft" {
			fail(c, http.StatusBadRequest, "unsupported_engine", "sbom-analysis scans support the syft engine")
			return
		}
		engine = scancontract.EngineSpec{Name: "syft", Version: syftscanner.PinnedVersion, ConfigSHA256: syftscanner.DefaultConfigSHA256}
		isolation = syftscanner.DefaultIsolation()
	case scancontract.ScanSecretDetection:
		if engineName != "" && engineName != "trivy" {
			fail(c, http.StatusBadRequest, "unsupported_engine", "secret-detection scans support the trivy engine")
			return
		}
		engine = scancontract.EngineSpec{Name: "trivy", Version: trivyscanner.PinnedVersion, ConfigSHA256: trivyscanner.DefaultConfigSHA256}
		isolation = trivyscanner.DefaultIsolation()
	case scancontract.ScanMisconfiguration:
		if engineName != "" && engineName != "trivy" {
			fail(c, http.StatusBadRequest, "unsupported_engine", "misconfiguration-detection scans support the trivy engine")
			return
		}
		engine = scancontract.EngineSpec{Name: "trivy", Version: trivyscanner.PinnedVersion, ConfigSHA256: trivyscanner.DefaultConfigSHA256}
		isolation = trivyscanner.DefaultIsolation()
	default:
		fail(c, http.StatusBadRequest, "unsupported_scan_type", "project scan currently supports dependency-vulnerabilities, sbom-analysis, secret-detection, and misconfiguration-detection")
		return
	}
	dependencyFiles, configFiles, err := s.Store.SnapshotInputFileCounts(c.Request.Context(), user.OrgID, snapshot.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	switch scanType {
	case scancontract.ScanDependencyVulnerabilities, scancontract.ScanSBOM:
		if dependencyFiles == 0 {
			fail(c, http.StatusConflict, "no_dependency_files", "the latest repository snapshot contains no dependency manifests or lockfiles")
			return
		}
	case scancontract.ScanSecretDetection:
		if dependencyFiles+configFiles == 0 {
			fail(c, http.StatusConflict, "no_scan_input_files", "the latest repository snapshot contains no dependency or supported configuration files")
			return
		}
	case scancontract.ScanMisconfiguration:
		if configFiles == 0 {
			fail(c, http.StatusConflict, "no_config_files", "the latest repository snapshot contains no supported Dockerfile, Terraform, Kubernetes, or CloudFormation configuration files")
			return
		}
	}

	active, err := s.Store.ActiveScanRequestForProject(c.Request.Context(), user.OrgID, projectID, string(scanType))
	if err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": gin.H{"code": "scan_in_progress", "message": "a " + string(scanType) + " scan is already " + active.Status + " for this project"}, "scan_request_id": active.ID})
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}
	snapshotID := snapshot.ID
	s.submitScanIntent(c, user, createScanRequestBody{
		ProjectID: projectID, ScanType: scanType,
		Target: scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: snapshot.CommitSHA},
		Engine: engine, Isolation: isolation, TimeoutSeconds: 300, Priority: 100,
		IdempotencyKey: "ui-" + projectID.String() + "-" + uuid.NewString(),
	})
}
