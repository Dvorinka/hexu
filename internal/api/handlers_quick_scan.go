package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/ciscan"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

const quickScanJobType = "project.quick_scan"

func (s *Server) startProjectQuickScan(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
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
	snap, err := s.Store.LatestRepositorySnapshot(c.Request.Context(), user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusConflict, "no_snapshot", "the project has no repository snapshot yet; wait for inventory to complete")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if snap.Truncated || snap.Error != "" {
		fail(c, http.StatusConflict, "snapshot_incomplete", "the latest repository snapshot is incomplete and cannot be scanned")
		return
	}

	payload, _ := json.Marshal(map[string]string{
		"project_id":   projectID.String(),
		"requested_by": user.ID.String(),
	})
	job, err := s.Store.EnqueueJob(c.Request.Context(), user.OrgID, &projectID, quickScanJobType, payload, 60)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "project.quick_scan_queued", projectID.String())
	c.JSON(http.StatusAccepted, gin.H{"job": job})
}

func (s *Server) startPortfolioQuickScan(c *gin.Context) {
	user, _ := currentUser(c)
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}
	ctx := c.Request.Context()
	projects, err := s.Store.Projects(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}

	jobIDs := []uuid.UUID{}
	skipped := 0
	for _, p := range projects {
		if p.Archived || p.Status != "active" {
			skipped++
			continue
		}
		snap, snapErr := s.Store.LatestRepositorySnapshot(ctx, user.OrgID, p.ID)
		if snapErr != nil || snap.Truncated || snap.Error != "" {
			skipped++
			continue
		}
		active, actErr := s.Store.HasActiveProjectJob(ctx, user.OrgID, p.ID, quickScanJobType)
		if actErr != nil {
			s.internalError(c, actErr)
			return
		}
		if active {
			skipped++
			continue
		}
		payload, _ := json.Marshal(map[string]string{
			"project_id":   p.ID.String(),
			"requested_by": user.ID.String(),
		})
		job, enqErr := s.Store.EnqueueJob(ctx, user.OrgID, &p.ID, quickScanJobType, payload, 60)
		if enqErr != nil {
			s.internalError(c, enqErr)
			return
		}
		jobIDs = append(jobIDs, job.ID)
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "project.quick_scan_all_queued", fmt.Sprintf("queued=%d skipped=%d", len(jobIDs), skipped))
	c.JSON(http.StatusAccepted, gin.H{
		"queued":  len(jobIDs),
		"skipped": skipped,
		"job_ids": jobIDs,
	})
}

func (s *Server) performProjectQuickScan(ctx context.Context, orgID, projectID, requestedBy uuid.UUID) error {
	if s.Artifacts == nil {
		return fmt.Errorf("artifact storage is not configured")
	}
	snap, err := s.Store.LatestRepositorySnapshot(ctx, orgID, projectID)
	if err != nil {
		return fmt.Errorf("load latest snapshot: %w", err)
	}
	if snap.Truncated || snap.Error != "" {
		return fmt.Errorf("latest repository snapshot %s is incomplete", snap.ID)
	}
	refs, err := s.Store.SnapshotPackagesWithPaths(ctx, orgID, projectID, snap.ID)
	if err != nil {
		return fmt.Errorf("load snapshot dependencies: %w", err)
	}

	var warnings []string
	var osvFindings []ciscan.Finding
	if len(refs) > 0 {
		ciPkgs := make([]ciscan.Package, 0, len(refs))
		for _, r := range refs {
			ciPkgs = append(ciPkgs, ciscan.Package{
				Ecosystem:        r.Ecosystem,
				Name:             r.Name,
				Version:          r.Version,
				PURL:             r.PURL,
				SourcePath:       r.SourcePath,
				SourceType:       r.SourceType,
				DependencyGroups: r.DependencyGroups,
			})
		}
		osvFindings, err = ciscan.QueryOSVBatch(ctx, &http.Client{Timeout: 30 * time.Second}, s.Cfg.OSVBaseURL, ciPkgs, &warnings)
		if err != nil {
			return fmt.Errorf("query OSV batch: %w", err)
		}
		var unknownIDs []string
		for _, f := range osvFindings {
			if ciscan.NormalizeSeverity(f.Severity) == "UNKNOWN" {
				unknownIDs = append(unknownIDs, f.VulnerabilityID)
				unknownIDs = append(unknownIDs, f.Aliases...)
			}
		}
		if len(unknownIDs) > 0 {
			if resolved, rErr := s.Store.ResolveAdvisorySeverities(ctx, orgID, unknownIDs); rErr == nil && len(resolved) > 0 {
				for i := range osvFindings {
					if ciscan.NormalizeSeverity(osvFindings[i].Severity) != "UNKNOWN" {
						continue
					}
					best := "UNKNOWN"
					if cand := resolved[osvFindings[i].VulnerabilityID]; ciscan.SeverityRank(cand) > ciscan.SeverityRank(best) {
						best = cand
					}
					for _, al := range osvFindings[i].Aliases {
						if cand := resolved[al]; ciscan.SeverityRank(cand) > ciscan.SeverityRank(best) {
							best = cand
						}
					}
					if best != "UNKNOWN" {
						osvFindings[i].Severity = best
					}
				}
			}
		}
	}

	storePkgs, normPkgs := convertQuickScanPackages(refs)
	storeFindings, normFindings := convertQuickScanFindings(osvFindings)

	now := time.Now().UTC()
	engineSum := sha256.Sum256([]byte("hexu-osv|1.0.0|" + snap.ID.String()))
	engine := scancontract.EngineSpec{
		Name:         "hexu-osv",
		Version:      "1.0.0",
		ConfigSHA256: hex.EncodeToString(engineSum[:]),
	}
	isolation := scancontract.IsolationPolicy{
		DisposableWorkspace:    true,
		NetworkPolicy:          "control-plane-osv",
		CredentialMode:         "none",
		ReadOnlyRootFilesystem: true,
		NoNewPrivileges:        true,
		MaxOutputBytes:         maxCIIngestBytes,
		MaxArtifactBytes:       maxCIIngestBytes,
		MaxMemoryMiB:           256,
		MaxPIDs:                16,
		MaxCPUMillicores:       1000,
		MaxDiskMiB:             128,
	}

	var target scancontract.ScanTarget
	commit := strings.ToLower(strings.TrimSpace(snap.CommitSHA))
	if snap.ID != uuid.Nil && validGitCommitSHA(commit) {
		snapID := snap.ID
		target = scancontract.ScanTarget{
			Kind:       scancontract.TargetRepositorySnapshot,
			SnapshotID: &snapID,
			Reference:  commit,
		}
	} else {
		target = scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive}
	}

	normOut := evidence.NormalizedOutput{
		Schema:   evidence.NormalizedSchema,
		ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Packages: normPkgs,
		Findings: normFindings,
		Warnings: warnings,
	}
	idemKey := fmt.Sprintf("quick-osv-%s-%s", snap.ID.String(), uuid.NewString())
	if _, _, err := s.persistNormalizedScanRecord(
		ctx, orgID, requestedBy, projectID,
		string(scancontract.ScanDependencyVulnerabilities),
		target, engine, isolation, idemKey,
		evidence.NormalizedSchema, normOut,
		store.ScanEvidenceInput{
			InputScope: "repository-snapshot",
			Warnings:   warnings,
			Packages:   storePkgs,
			Findings:   storeFindings,
		},
		now,
	); err != nil {
		return err
	}

	if err := s.Store.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		return fmt.Errorf("rebuild intelligence matches: %w", err)
	}
	s.reconcileProjectAutomationAfterScan(ctx, orgID, projectID, requestedBy)
	var auditUser *uuid.UUID
	if requestedBy != uuid.Nil {
		id := requestedBy
		auditUser = &id
	}
	s.Store.Audit(ctx, orgID, auditUser, quickScanJobType, fmt.Sprintf("project=%s pkgs=%d findings=%d", projectID, len(storePkgs), len(storeFindings)))
	return nil
}

func convertQuickScanPackages(refs []store.SnapshotPackageRef) ([]store.ScanPackage, []evidence.NormalizedPackage) {
	storePkgs := make([]store.ScanPackage, 0, len(refs))
	for _, r := range refs {
		sourceType := r.SourceType
		if sourceType == "" {
			sourceType = "lockfile"
		}
		storePkgs = append(storePkgs, store.ScanPackage{
			Ecosystem:        r.Ecosystem,
			Name:             r.Name,
			Version:          r.Version,
			PURL:             r.PURL,
			SourcePath:       r.SourcePath,
			SourceType:       sourceType,
			DependencyGroups: r.DependencyGroups,
		})
	}
	storePkgs = store.DeduplicateScanPackages(storePkgs)

	normPkgs := make([]evidence.NormalizedPackage, 0, len(storePkgs))
	for _, p := range storePkgs {
		normPkgs = append(normPkgs, evidence.NormalizedPackage{
			Ecosystem:        p.Ecosystem,
			Name:             p.Name,
			Version:          p.Version,
			PURL:             p.PURL,
			SourcePath:       p.SourcePath,
			SourceType:       p.SourceType,
			DependencyGroups: p.DependencyGroups,
		})
	}
	return storePkgs, normPkgs
}

func convertQuickScanFindings(findings []ciscan.Finding) ([]store.ScanFinding, []evidence.NormalizedFinding) {
	storeFindings := make([]store.ScanFinding, 0, len(findings))
	for _, f := range findings {
		aliases := append([]string(nil), f.Aliases...)
		if aliases == nil {
			aliases = []string{}
		}
		fixed := append([]string(nil), f.FixedVersions...)
		if fixed == nil {
			fixed = []string{}
		}
		storeFindings = append(storeFindings, store.ScanFinding{
			VulnerabilityID: f.VulnerabilityID,
			Aliases:         aliases,
			Summary:         f.Summary,
			Severity:        f.Severity,
			FixedVersions:   fixed,
			RangeEvaluation: evidence.RangeConfirmedSemver,
			PackagePURL:     f.PackagePURL,
			PackageName:     f.PackageName,
			PackageVersion:  f.PackageVersion,
			Ecosystem:       f.Ecosystem,
			SourcePath:      f.SourcePath,
		})
	}
	storeFindings = store.DeduplicateScanFindings(storeFindings)

	normFindings := make([]evidence.NormalizedFinding, 0, len(storeFindings))
	for _, f := range storeFindings {
		normFindings = append(normFindings, evidence.NormalizedFinding{
			ID:              f.VulnerabilityID,
			Aliases:         f.Aliases,
			Summary:         f.Summary,
			Severity:        f.Severity,
			FixedVersions:   f.FixedVersions,
			RangeEvaluation: f.RangeEvaluation,
			PackagePURL:     f.PackagePURL,
			PackageName:     f.PackageName,
			PackageVersion:  f.PackageVersion,
			Ecosystem:       f.Ecosystem,
			SourcePath:      f.SourcePath,
		})
	}
	return storeFindings, normFindings
}
