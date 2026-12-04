package api

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/torq/internal/scancontract"
	"github.com/dvorinka/torq/internal/scanner/osvscanner"
	"github.com/dvorinka/torq/internal/store"
)

// startProjectScan queues the one scan TORQ can honestly run today: the pinned
// OSV-Scanner dependency scan of the project's latest complete repository
// snapshot. Engine, config, and isolation policy are server-owned; the caller
// chooses only the project.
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
	if snapshot.ManifestCount+snapshot.LockfileCount == 0 {
		fail(c, http.StatusConflict, "no_dependency_files", "the latest repository snapshot contains no dependency manifests or lockfiles")
		return
	}
	active, err := s.Store.ActiveScanRequestForProject(c.Request.Context(), user.OrgID, projectID, string(scancontract.ScanDependencyVulnerabilities))
	if err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": gin.H{"code": "scan_in_progress", "message": "a dependency scan is already " + active.Status + " for this project"}, "scan_request_id": active.ID})
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}
	snapshotID := snapshot.ID
	s.submitScanIntent(c, user, createScanRequestBody{
		ProjectID: projectID, ScanType: scancontract.ScanDependencyVulnerabilities,
		Target:    scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: snapshot.CommitSHA},
		Engine:    scancontract.EngineSpec{Name: "osv-scanner", Version: osvscanner.PinnedVersion, ConfigSHA256: osvscanner.DefaultConfigSHA256},
		Isolation: osvscanner.DefaultIsolation(), TimeoutSeconds: 300, Priority: 100,
		IdempotencyKey: "ui-" + projectID.String() + "-" + uuid.NewString(),
	})
}
