package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/buildinfo"
	"github.com/dvorinka/hexu/internal/ciscan"
	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/osvmirror"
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

	eligibleIDs := []uuid.UUID{}
	for _, p := range projects {
		if !p.Archived && p.Status == "active" {
			eligibleIDs = append(eligibleIDs, p.ID)
		}
	}
	snapshots, activeJobs, batchErr := s.Store.LatestSnapshotsAndActiveJobs(ctx, user.OrgID, eligibleIDs, quickScanJobType)
	if batchErr != nil {
		s.internalError(c, batchErr)
		return
	}

	jobIDs := []uuid.UUID{}
	skipped := 0
	for _, p := range projects {
		if p.Archived || p.Status != "active" {
			skipped++
			continue
		}
		snap, hasSnap := snapshots[p.ID]
		if !hasSnap || snap.Truncated || snap.Error != "" {
			skipped++
			continue
		}
		if activeJobs[p.ID] {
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

// performProjectQuickScan matches the latest snapshot's packages against OSV
// inside the control-plane process. jobID makes retries of one job idempotent;
// uuid.Nil (direct callers) always records a new scan.
func (s *Server) performProjectQuickScan(ctx context.Context, orgID, projectID, requestedBy, jobID uuid.UUID) error {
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
	localOnly := false
	if len(refs) > 0 {
		osvFindings, localOnly, err = s.quickScanOSVFindings(ctx, refs, &warnings)
		if err != nil {
			return err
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
				applyResolvedSeverities(osvFindings, resolved)
			}
			if isPublicOSVEndpoint(s.Cfg.OSVBaseURL) {
				if extResolved := s.resolveExternalAdvisorySeverities(ctx, osvFindings); len(extResolved) > 0 {
					applyResolvedSeverities(osvFindings, extResolved)
				}
			}
		}
	}

	storePkgs, normPkgs := convertQuickScanPackages(refs)
	storeFindings, normFindings := convertQuickScanFindings(osvFindings)

	now := time.Now().UTC()
	engine, isolation := quickScanEngineAndIsolation(s.Cfg.OSVBaseURL, localOnly)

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
	idemKey := "quick-osv-job-" + jobID.String()
	if jobID == uuid.Nil {
		idemKey = "quick-osv-" + uuid.NewString()
	}
	_, persistedEvidence, persistErr := s.persistNormalizedScanRecord(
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
	)
	if persistErr != nil && !errors.Is(persistErr, store.ErrExists) {
		// ErrExists: a retry of this job already persisted the scan; finish the
		// remaining steps instead of recording a duplicate.
		return persistErr
	}

	if persistedEvidence.ScanRunID != uuid.Nil {
		if err := s.Store.RebuildIntelligenceMatchesForScanRun(ctx, orgID, projectID, persistedEvidence.ScanRunID); err != nil {
			return fmt.Errorf("rebuild intelligence matches: %w", err)
		}
	} else {
		// Idempotent retry: the run id is unknown here, so fall back to the
		// full repair rebuild instead of skipping the rematch entirely.
		if err := s.Store.RebuildIntelligenceMatches(ctx, orgID); err != nil {
			return fmt.Errorf("rebuild intelligence matches: %w", err)
		}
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
			SeveritySource:  f.SeveritySource,
			FixedVersions:   fixed,
			AffectedRanges:  nonNilRanges(f.AffectedRanges),
			RangeEvaluation: f.RangeEvaluation,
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
			SeveritySource:  f.SeveritySource,
			FixedVersions:   f.FixedVersions,
			AffectedRanges:  f.AffectedRanges,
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

func nonNilRanges(ranges []evidence.AffectedRange) []evidence.AffectedRange {
	if ranges == nil {
		return []evidence.AffectedRange{}
	}
	return ranges
}

// canonicalMirrorEcosystem maps a snapshot package ecosystem to the OSV
// ecosystem name the local mirror indexes, e.g. golang -> Go and
// githubactions -> GitHub Actions.
func canonicalMirrorEcosystem(ecosystem string) string {
	if eco, ok := osvmirror.Ecosystem(ecosystem); ok {
		return eco
	}
	return ciscan.OSVEcosystemName(ecosystem)
}

// quickScanOSVFindings partitions packages between the local OSV mirror and
// the OSV API. Packages in a ready mirrored ecosystem are matched locally
// with zero outbound OSV calls; only unmirrored ecosystems fall back to
// QueryOSVBatch. localOnly reports every package was mirror-covered, which
// the caller records as the hexu-osv-mirror engine.
func (s *Server) quickScanOSVFindings(ctx context.Context, refs []store.SnapshotPackageRef, warnings *[]string) ([]ciscan.Finding, bool, error) {
	ready, readyErr := s.Store.ReadyOSVMirrorEcosystems(ctx, 0)
	if readyErr != nil {
		*warnings = append(*warnings, "local OSV mirror readiness check failed; queries fall back to the OSV API: "+readyErr.Error())
		ready = nil
	}
	type localRef struct {
		pkg    ciscan.Package
		osvEco string
		norm   string
	}
	var localRefs []localRef
	var externalPkgs []ciscan.Package
	namesByEco := map[string][]string{}
	seenName := map[string]bool{}
	for _, r := range refs {
		pkg := ciscan.Package{
			Ecosystem:        r.Ecosystem,
			Name:             r.Name,
			Version:          r.Version,
			PURL:             r.PURL,
			SourcePath:       r.SourcePath,
			SourceType:       r.SourceType,
			DependencyGroups: r.DependencyGroups,
		}
		osvEco := canonicalMirrorEcosystem(r.Ecosystem)
		if !ready[osvEco] {
			externalPkgs = append(externalPkgs, pkg)
			continue
		}
		norm := osvmirror.NormalizeName(osvEco, r.Name)
		localRefs = append(localRefs, localRef{pkg: pkg, osvEco: osvEco, norm: norm})
		if key := osvEco + "\x00" + norm; !seenName[key] {
			seenName[key] = true
			namesByEco[osvEco] = append(namesByEco[osvEco], norm)
		}
	}

	var findings []ciscan.Finding
	for eco, names := range namesByEco {
		byName, err := s.Store.LookupOSVMirrorPackages(ctx, eco, names)
		if err != nil {
			return nil, false, fmt.Errorf("lookup local OSV mirror %s: %w", eco, err)
		}
		for _, lr := range localRefs {
			if lr.osvEco != eco {
				continue
			}
			rows := byName[lr.norm]
			if len(rows) == 0 {
				continue
			}
			raws := make([][]byte, 0, len(rows))
			for _, row := range rows {
				raws = append(raws, row.Raw)
			}
			local, err := ciscan.FindingsFromOSVRecords(raws, lr.pkg)
			if err != nil {
				return nil, false, err
			}
			findings = append(findings, local...)
		}
	}
	if len(externalPkgs) > 0 {
		external, err := ciscan.QueryOSVBatch(ctx, s.osvHTTPClient(), s.Cfg.OSVBaseURL, externalPkgs, warnings)
		if err != nil {
			return nil, false, fmt.Errorf("query OSV batch: %w", err)
		}
		findings = append(findings, external...)
	}
	findings = ciscan.DeduplicateFindingsByAlias(findings)
	return findings, len(localRefs) > 0 && len(externalPkgs) == 0, nil
}

// quickScanEngineAndIsolation describes what a quick scan really is: HEXU's
// own OSV matcher running inside the control-plane process. A fully
// mirror-covered scan egresses nowhere and is recorded as hexu-osv-mirror;
// otherwise it egresses only to the OSV API. It records no sandbox
// contract, because none applies.
func quickScanEngineAndIsolation(osvBaseURL string, mirrorLocal bool) (scancontract.EngineSpec, scancontract.IsolationPolicy) {
	build := buildinfo.Current()
	name := "hexu-osv"
	osvURL := strings.TrimRight(strings.TrimSpace(osvBaseURL), "/")
	if osvURL == "" {
		osvURL = ciscan.DefaultOSVBaseURL
	}
	egress := []string{}
	if mirrorLocal {
		name = "hexu-osv-mirror"
	} else if u, err := url.Parse(osvURL); err == nil && u.Hostname() != "" {
		egress = append(egress, u.Hostname())
	}
	sum := sha256.Sum256([]byte(name + "|" + build.Version + "|" + build.Commit + "|" + osvURL + "|" + evidence.NormalizedSchema))
	return scancontract.EngineSpec{
		Name:         name,
		Version:      build.Version,
		ConfigSHA256: hex.EncodeToString(sum[:]),
	}, scancontract.IsolationPolicy{
		NetworkPolicy:  scancontract.NetworkControlPlaneInProcess,
		CredentialMode: scancontract.CredentialControlPlane,
		AllowedEgress:  egress,
	}
}

const (
	defaultGitHubAdvisoryAPI = "https://api.github.com"
	defaultNVDAdvisoryAPI    = "https://services.nvd.nist.gov"
	maxExternalSevLookups    = 25
	extSevCacheTTL           = 24 * time.Hour
	extSevNegativeTTL        = 6 * time.Hour
)

func isPublicOSVEndpoint(raw string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	return trimmed == "" || strings.HasPrefix(trimmed, "https://api.osv.dev")
}

func applyResolvedSeverities(findings []ciscan.Finding, resolved map[string]string) {
	if len(resolved) == 0 {
		return
	}
	for i := range findings {
		if ciscan.NormalizeSeverity(findings[i].Severity) != "UNKNOWN" {
			continue
		}
		best := "UNKNOWN"
		if cand := resolved[findings[i].VulnerabilityID]; ciscan.SeverityRank(cand) > ciscan.SeverityRank(best) {
			best = cand
		}
		for _, al := range findings[i].Aliases {
			if cand := resolved[al]; ciscan.SeverityRank(cand) > ciscan.SeverityRank(best) {
				best = cand
			}
		}
		if best != "UNKNOWN" {
			findings[i].Severity = best
		}
	}
}

func (s *Server) resolveExternalAdvisorySeverities(ctx context.Context, findings []ciscan.Finding) map[string]string {
	return s.resolveExternalAdvisorySeveritiesWithURLs(ctx, findings, &http.Client{Timeout: 6 * time.Second}, defaultGitHubAdvisoryAPI, defaultNVDAdvisoryAPI)
}

func (s *Server) resolveExternalAdvisorySeveritiesWithURLs(ctx context.Context, findings []ciscan.Finding, client *http.Client, ghBase, nvdBase string) map[string]string {
	out := map[string]string{}
	var uncachedCVEs []string
	var uncachedGHSAs []string
	seen := map[string]bool{}
	now := time.Now().UTC()

	for _, f := range findings {
		if ciscan.NormalizeSeverity(f.Severity) != "UNKNOWN" {
			continue
		}
		for _, id := range append([]string{f.VulnerabilityID}, f.Aliases...) {
			clean := strings.TrimSpace(id)
			if clean == "" || seen[clean] {
				continue
			}
			upper := strings.ToUpper(clean)
			if !strings.HasPrefix(upper, "CVE-") && !strings.HasPrefix(upper, "GHSA-") {
				continue
			}
			seen[clean] = true
			if cached, ok := s.cachedExternalSeverity(clean, now); ok {
				if cached != "UNKNOWN" {
					out[clean] = cached
				}
				continue
			}
			if strings.HasPrefix(upper, "CVE-") {
				uncachedCVEs = append(uncachedCVEs, clean)
			} else {
				uncachedGHSAs = append(uncachedGHSAs, clean)
			}
		}
	}

	if len(uncachedCVEs) == 0 && len(uncachedGHSAs) == 0 {
		return out
	}

	lookups := 0
	ghRateLimited := false
	nvdRateLimited := false

	for _, cveID := range uncachedCVEs {
		if lookups >= maxExternalSevLookups {
			break
		}
		lookups++
		sev := "UNKNOWN"
		if !ghRateLimited {
			var limited bool
			sev, limited = s.fetchGitHubSeverityByCVE(ctx, client, ghBase, cveID)
			if limited {
				ghRateLimited = true
			}
		}
		if sev == "UNKNOWN" && !nvdRateLimited {
			var limited bool
			sev, limited = s.fetchNVDSeverityByCVE(ctx, client, nvdBase, cveID)
			if limited {
				nvdRateLimited = true
			}
		}
		s.storeExternalSeverityCache(cveID, sev, now)
		if sev != "UNKNOWN" {
			out[cveID] = sev
		}
	}

	for _, ghsaID := range uncachedGHSAs {
		if lookups >= maxExternalSevLookups || ghRateLimited {
			break
		}
		lookups++
		sev, limited := s.fetchGitHubSeverityByGHSA(ctx, client, ghBase, ghsaID)
		if limited {
			ghRateLimited = true
		}
		s.storeExternalSeverityCache(ghsaID, sev, now)
		if sev != "UNKNOWN" {
			out[ghsaID] = sev
		}
	}
	return out
}

func (s *Server) cachedExternalSeverity(id string, now time.Time) (string, bool) {
	s.extSevMu.Lock()
	defer s.extSevMu.Unlock()
	if s.extSevCache == nil {
		return "", false
	}
	entry, ok := s.extSevCache[id]
	if !ok || now.After(entry.expiresAt) {
		return "", false
	}
	return entry.severity, true
}

func (s *Server) storeExternalSeverityCache(id, sev string, now time.Time) {
	ttl := extSevCacheTTL
	if sev == "UNKNOWN" {
		ttl = extSevNegativeTTL
	}
	s.extSevMu.Lock()
	defer s.extSevMu.Unlock()
	if s.extSevCache == nil {
		s.extSevCache = make(map[string]extSevEntry)
	}
	s.extSevCache[id] = extSevEntry{severity: sev, expiresAt: now.Add(ttl)}
}

type ghAdvisorySeverityItem struct {
	Severity string `json:"severity"`
	CVSS     struct {
		Score        float64 `json:"score"`
		VectorString string  `json:"vector_string"`
	} `json:"cvss"`
}

func (s *Server) doAdvisoryGet(ctx context.Context, client *http.Client, targetURL string, headers map[string]string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "HEXU/0.2 advisory-enrichment")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden {
		return nil, resp.StatusCode, fmt.Errorf("rate limited (%d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body, resp.StatusCode, err
}

func (s *Server) ghAdvisoryHeaders() map[string]string {
	h := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if s.Cfg != nil && s.Cfg.IntelGHSAToken != "" {
		h["Authorization"] = "Bearer " + s.Cfg.IntelGHSAToken
	}
	return h
}

func severityFromGHAdvisoryItem(item ghAdvisorySeverityItem) string {
	best := intel.NormalizeSeverity(item.Severity)
	if best == "UNKNOWN" && item.CVSS.Score > 0 {
		best = intel.SeverityFromCVSSScore(item.CVSS.Score)
	}
	if best == "UNKNOWN" && item.CVSS.VectorString != "" {
		best = intel.SeverityFromCVSSVector(item.CVSS.VectorString)
	}
	return best
}

func (s *Server) fetchGitHubSeverityByCVE(ctx context.Context, client *http.Client, base, cveID string) (string, bool) {
	u := strings.TrimRight(base, "/") + "/advisories?cve_id=" + url.QueryEscape(cveID)
	body, code, err := s.doAdvisoryGet(ctx, client, u, s.ghAdvisoryHeaders())
	if err != nil {
		return "UNKNOWN", code == http.StatusTooManyRequests || code == http.StatusForbidden
	}
	var items []ghAdvisorySeverityItem
	if json.Unmarshal(body, &items) != nil {
		return "UNKNOWN", false
	}
	best := "UNKNOWN"
	for _, it := range items {
		if cand := severityFromGHAdvisoryItem(it); intel.SeverityRank(cand) > intel.SeverityRank(best) {
			best = cand
		}
	}
	return best, false
}

func (s *Server) fetchGitHubSeverityByGHSA(ctx context.Context, client *http.Client, base, ghsaID string) (string, bool) {
	u := strings.TrimRight(base, "/") + "/advisories/" + url.PathEscape(ghsaID)
	body, code, err := s.doAdvisoryGet(ctx, client, u, s.ghAdvisoryHeaders())
	if err != nil {
		return "UNKNOWN", code == http.StatusTooManyRequests || code == http.StatusForbidden
	}
	var item ghAdvisorySeverityItem
	if json.Unmarshal(body, &item) != nil {
		return "UNKNOWN", false
	}
	return severityFromGHAdvisoryItem(item), false
}

func (s *Server) fetchNVDSeverityByCVE(ctx context.Context, client *http.Client, base, cveID string) (string, bool) {
	u := strings.TrimRight(base, "/") + "/rest/json/cves/2.0?cveId=" + url.QueryEscape(cveID)
	headers := map[string]string{"Accept": "application/json"}
	if s.Cfg != nil && s.Cfg.IntelNVDAPIKey != "" {
		headers["apiKey"] = s.Cfg.IntelNVDAPIKey
	}
	body, code, err := s.doAdvisoryGet(ctx, client, u, headers)
	if err != nil {
		return "UNKNOWN", code == http.StatusTooManyRequests
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE struct {
				Metrics map[string][]struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(body, &doc) != nil || len(doc.Vulnerabilities) == 0 {
		return "UNKNOWN", false
	}
	metrics := doc.Vulnerabilities[0].CVE.Metrics
	best := "UNKNOWN"
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		for _, m := range metrics[key] {
			cand := intel.NormalizeSeverity(m.CVSSData.BaseSeverity)
			if cand == "UNKNOWN" && m.CVSSData.BaseScore > 0 {
				cand = intel.SeverityFromCVSSScore(m.CVSSData.BaseScore)
			}
			if intel.SeverityRank(cand) > intel.SeverityRank(best) {
				best = cand
			}
		}
	}
	return best, false
}
