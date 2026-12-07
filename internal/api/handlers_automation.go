package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/remediation"
	"github.com/dvorinka/hexu/internal/store"
)

var branchUnsafePattern = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeGitBranchSegment(raw string) string {
	cleaned := branchUnsafePattern.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "-")
	cleaned = strings.Trim(cleaned, "-.")
	if cleaned == "" {
		cleaned = "dep"
	}
	if len(cleaned) > 64 {
		cleaned = strings.TrimRight(cleaned[:64], "-.")
	}
	return cleaned
}

func automationSeverityRank(sev string) int {
	switch intel.NormalizeSeverity(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func severityLabelName(sev string) string {
	switch intel.NormalizeSeverity(sev) {
	case "CRITICAL":
		return "severity:critical"
	case "HIGH":
		return "severity:high"
	case "MEDIUM":
		return "severity:medium"
	case "LOW":
		return "severity:low"
	default:
		return "severity:unknown"
	}
}

func (s *Server) listPortfolioFindings(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	var severities []string
	for _, raw := range c.QueryArray("severity") {
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				severities = append(severities, trimmed)
			}
		}
	}
	parseBoolQuery := func(key string) bool {
		v := strings.ToLower(strings.TrimSpace(c.Query(key)))
		return v == "true" || v == "1"
	}
	filter := store.PortfolioFindingsFilter{
		ProjectID:      projectID,
		Severities:     severities,
		Ecosystem:      strings.TrimSpace(c.Query("ecosystem")),
		FixableOnly:    parseBoolQuery("fixable"),
		KEVOnly:        parseBoolQuery("kev"),
		UnassessedOnly: parseBoolQuery("unassessed"),
		Query:          strings.TrimSpace(c.Query("q")),
		Limit:          limit,
		Offset:         offset,
	}
	rows, summary, total, err := s.Store.PortfolioFindings(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"findings": rows,
		"summary":  summary,
		"page":     gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) listAutomationItems(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit := 100
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			fail(c, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 200")
			return
		}
		limit = parsed
	}
	kind := strings.TrimSpace(c.Query("kind"))
	if kind != "" && kind != "pull_request" && kind != "issue" {
		fail(c, http.StatusBadRequest, "invalid_kind", "kind must be pull_request or issue")
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	if status != "" && status != "open" && status != "merged" && status != "closed" && status != "failed" {
		fail(c, http.StatusBadRequest, "invalid_status", "status must be open, merged, closed, or failed")
		return
	}
	items, err := s.Store.ListGitHubAutomationItems(c.Request.Context(), user.OrgID, projectID, kind, status, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) getProjectAutomationPolicy(c *gin.Context) {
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
	policy, err := s.Store.GitHubAutomationPolicy(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func (s *Server) upsertProjectAutomationPolicy(c *gin.Context) {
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
	var req struct {
		AutoPREnabled    bool     `json:"auto_pr_enabled"`
		AutoIssueEnabled bool     `json:"auto_issue_enabled"`
		MinSeverity      string   `json:"min_severity"`
		KEVOnly          bool     `json:"kev_only"`
		Grouping         string   `json:"grouping"`
		MaxOpenPRs       int      `json:"max_open_prs"`
		Labels           []string `json:"labels"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	minSev := strings.ToLower(strings.TrimSpace(req.MinSeverity))
	if minSev == "" {
		minSev = "high"
	}
	switch minSev {
	case "critical", "high", "medium", "low":
	default:
		fail(c, http.StatusBadRequest, "invalid_policy", "min_severity must be critical, high, medium, or low")
		return
	}
	grouping := strings.ToLower(strings.TrimSpace(req.Grouping))
	if grouping == "" {
		grouping = "package"
	}
	if grouping != "package" && grouping != "ecosystem" {
		fail(c, http.StatusBadRequest, "invalid_policy", "grouping must be package or ecosystem")
		return
	}
	maxPRs := req.MaxOpenPRs
	if maxPRs == 0 {
		maxPRs = 5
	}
	if maxPRs < 1 || maxPRs > 25 {
		fail(c, http.StatusBadRequest, "invalid_policy", "max_open_prs must be between 1 and 25")
		return
	}
	var cleanLabels []string
	seenLbl := map[string]bool{}
	for _, raw := range req.Labels {
		lbl := strings.TrimSpace(raw)
		if lbl != "" && len(lbl) <= 50 && !seenLbl[strings.ToLower(lbl)] {
			seenLbl[strings.ToLower(lbl)] = true
			cleanLabels = append(cleanLabels, lbl)
		}
	}
	if len(cleanLabels) == 0 {
		cleanLabels = []string{"hexu", "security", "dependencies"}
	}
	stored, err := s.Store.UpsertGitHubAutomationPolicy(c.Request.Context(), store.GitHubAutomationPolicy{
		OrgID:            user.OrgID,
		ProjectID:        projectID,
		AutoPREnabled:    req.AutoPREnabled,
		AutoIssueEnabled: req.AutoIssueEnabled,
		MinSeverity:      minSev,
		KEVOnly:          req.KEVOnly,
		Grouping:         grouping,
		MaxOpenPRs:       maxPRs,
		Labels:           cleanLabels,
		UpdatedBy:        &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "automation.policy_updated", projectID.String())
	c.JSON(http.StatusOK, gin.H{"policy": stored})
}

func (s *Server) projectGitHubClient(ctx context.Context, orgID uuid.UUID, project store.Project) (*github.Client, string, string, error) {
	owner, repo, ok := strings.Cut(project.RepoFullName, "/")
	if !ok || strings.TrimSpace(owner) == "" || strings.TrimSpace(repo) == "" {
		return nil, "", "", fmt.Errorf("project %s has invalid repo_full_name %q", project.ID, project.RepoFullName)
	}
	var conn store.Connection
	var err error
	if project.ConnectionID != nil {
		conn, err = s.Store.ConnectionByID(ctx, orgID, *project.ConnectionID)
	} else {
		conns, listErr := s.Store.Connections(ctx, orgID)
		if listErr != nil {
			return nil, "", "", listErr
		}
		var ghConnected []store.Connection
		for _, cand := range conns {
			if cand.Provider == "github" && cand.Status == "connected" && cand.GitHubAppID != nil && cand.InstallationID != nil {
				ghConnected = append(ghConnected, cand)
				if strings.EqualFold(cand.AccountLogin, owner) {
					conn = cand
					err = nil
					break
				}
			}
		}
		if conn.ID == uuid.Nil {
			if len(ghConnected) == 1 {
				conn = ghConnected[0]
			} else {
				err = store.ErrNotFound
			}
		}
	}
	if err != nil {
		return nil, "", "", err
	}
	ghClient, err := s.installationClient(ctx, orgID, conn)
	if err != nil {
		return nil, "", "", err
	}
	return ghClient, owner, repo, nil
}

func optionalActorPtr(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	v := id
	return &v
}

func (s *Server) openSecurityPR(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req struct {
		PackageName      string   `json:"package_name"`
		Ecosystem        string   `json:"ecosystem"`
		SourcePath       string   `json:"source_path"`
		TargetVersion    string   `json:"target_version"`
		VulnerabilityIDs []string `json:"vulnerability_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.Ecosystem = strings.TrimSpace(req.Ecosystem)
	req.SourcePath = strings.TrimSpace(req.SourcePath)
	req.TargetVersion = strings.TrimSpace(req.TargetVersion)
	if req.PackageName == "" || req.SourcePath == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "package_name and source_path are required")
		return
	}

	ctx := c.Request.Context()
	project, err := s.Store.ProjectByID(ctx, user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "project not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}

	stored, updatedPR, note, statusCode, errCode, err := s.executeOpenSecurityPR(
		ctx, user.OrgID, user.ID, project,
		req.PackageName, req.Ecosystem, req.SourcePath, req.TargetVersion, req.VulnerabilityIDs,
	)
	if err != nil {
		if statusCode >= 500 && errCode == "internal_error" {
			s.internalError(c, err)
			return
		}
		fail(c, statusCode, errCode, err.Error())
		return
	}
	c.JSON(statusCode, gin.H{"item": stored, "updated": updatedPR, "patch_note": note})
}

func (s *Server) executeOpenSecurityPR(
	ctx context.Context,
	orgID, actorID uuid.UUID,
	project store.Project,
	pkgName, ecosystem, sourcePath, targetVersion string,
	vulnerabilityIDs []string,
) (store.GitHubAutomationItem, bool, string, int, string, error) {
	if project.Archived {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "project_archived",
			fmt.Errorf("project is archived; refusing to modify GitHub repository")
	}

	ghClient, owner, repo, err := s.projectGitHubClient(ctx, orgID, project)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "github_connection_required",
			fmt.Errorf("project has no active GitHub App installation: %w", err)
	}
	baseBranch := strings.TrimSpace(project.DefaultBranch)
	if baseBranch == "" {
		repoMeta, metaErr := ghClient.GetRepository(ctx, owner, repo)
		if metaErr != nil {
			return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_repo_lookup_failed", metaErr
		}
		baseBranch = repoMeta.DefaultBranch
	}

	allFindings, _, _, err := s.Store.PortfolioFindings(ctx, orgID, store.PortfolioFindingsFilter{
		ProjectID: &project.ID,
		Limit:     500,
	})
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusInternalServerError, "internal_error", err
	}
	wantVulns := map[string]bool{}
	for _, v := range vulnerabilityIDs {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			wantVulns[trimmed] = true
		}
	}
	var matched []store.PortfolioFinding
	for _, f := range allFindings {
		if !strings.EqualFold(f.PackageName, pkgName) || f.SourcePath != sourcePath {
			continue
		}
		if ecosystem != "" && !strings.EqualFold(f.Ecosystem, ecosystem) {
			continue
		}
		if len(wantVulns) > 0 && !wantVulns[f.VulnerabilityID] {
			continue
		}
		matched = append(matched, f)
	}

	if ecosystem == "" && len(matched) > 0 {
		ecosystem = matched[0].Ecosystem
	}
	curVersion := ""
	if len(matched) > 0 {
		curVersion = matched[0].PackageVersion
	}
	if targetVersion == "" {
		var allFixed []string
		for _, f := range matched {
			allFixed = append(allFixed, f.FixedVersions...)
		}
		targetVersion = remediation.SelectSafeFixedVersion(curVersion, allFixed)
	}
	if targetVersion == "" {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "no_fixed_version",
			fmt.Errorf("no patched version is reported for this finding yet; open a tracking issue instead")
	}

	candidates := remediation.ResolvePatchCandidates(ecosystem, sourcePath)
	var patchPath string
	var fileContent github.FileContent
	var fetchErr error
	for _, cand := range candidates {
		fc, fcErr := ghClient.GetFileContent(ctx, owner, repo, cand, baseBranch)
		if fcErr == nil {
			patchPath = cand
			fileContent = fc
			fetchErr = nil
			break
		}
		if !github.IsHTTPStatus(fcErr, http.StatusNotFound) {
			fetchErr = fcErr
			break
		}
		fetchErr = fcErr
	}
	if patchPath == "" {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "manifest_fetch_failed",
			fmt.Errorf("could not load target manifest for %s: %v", sourcePath, fetchErr)
	}

	updatedText, changed, note, patchErr := remediation.PatchManifest(patchPath, fileContent.DecodedText, pkgName, curVersion, targetVersion, sourcePath)
	if patchErr != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusUnprocessableEntity, "manifest_patch_failed", patchErr
	}
	if !changed {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "manifest_not_directly_patchable", errors.New(note)
	}

	vulnIDs, fingerprints, maxSev, hasKEV := summarizeFindingsGroup(matched, vulnerabilityIDs)
	dirSlug := ""
	if idx := strings.LastIndex(patchPath, "/"); idx > 0 {
		dirSlug = "-" + sanitizeGitBranchSegment(patchPath[:idx])
	}
	branchName := fmt.Sprintf("hexu/security/%s%s-%s", sanitizeGitBranchSegment(pkgName), dirSlug, sanitizeGitBranchSegment(targetVersion))
	dedupKey := fmt.Sprintf("pr:%s:%s:%s:%s", strings.ToLower(ecosystem), strings.ToLower(pkgName), sourcePath, targetVersion)

	baseRef, err := ghClient.GetRef(ctx, owner, repo, "heads/"+baseBranch)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_ref_failed", err
	}
	baseCommit, err := ghClient.GetGitCommit(ctx, owner, repo, baseRef.Object.SHA)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_commit_lookup_failed", err
	}
	blobSHA, err := ghClient.CreateBlob(ctx, owner, repo, updatedText)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_blob_failed", err
	}
	treeSHA, err := ghClient.CreateTree(ctx, owner, repo, baseCommit.Tree.SHA, []github.GitTreeUpdateEntry{{
		Path: patchPath,
		Mode: "100644",
		Type: "blob",
		SHA:  blobSHA,
	}})
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_tree_failed", err
	}
	commitMsg := fmt.Sprintf("chore(security): bump %s to %s in %s\n\nFixes: %s\nSeverity: %s\nAutomated by HEXU",
		pkgName, targetVersion, patchPath, strings.Join(vulnIDs, ", "), maxSev)
	newCommitSHA, err := ghClient.CreateCommit(ctx, owner, repo, commitMsg, treeSHA, []string{baseRef.Object.SHA})
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_commit_failed", err
	}

	if _, err := ghClient.GetRef(ctx, owner, repo, "heads/"+branchName); err == nil {
		if _, err := ghClient.UpdateRef(ctx, owner, repo, "heads/"+branchName, newCommitSHA, true); err != nil {
			return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_ref_update_failed", err
		}
	} else if github.IsHTTPStatus(err, http.StatusNotFound) {
		if _, err := ghClient.CreateRef(ctx, owner, repo, "heads/"+branchName, newCommitSHA); err != nil {
			return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_ref_create_failed", err
		}
	} else {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_ref_check_failed", err
	}

	prTitle := fmt.Sprintf("chore(security): bump %s to %s (%s)", pkgName, targetVersion, maxSev)
	prBody := buildSecurityPRBody(s.Cfg.PublicBaseURL, project, pkgName, curVersion, targetVersion, patchPath, note, dedupKey, matched)

	policy, _ := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	labels := buildAutomationLabels(policy.Labels, maxSev, hasKEV)
	ensureRepositoryLabels(ctx, ghClient, owner, repo, labels)

	existingPRs, err := ghClient.ListPullRequests(ctx, owner, repo, owner+":"+branchName, "open")
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_pr_list_failed", err
	}
	var pr github.PullRequest
	updatedPR := false
	if len(existingPRs) > 0 {
		pr, err = ghClient.UpdatePullRequest(ctx, owner, repo, existingPRs[0].Number, prTitle, prBody)
		updatedPR = true
	} else {
		pr, err = ghClient.CreatePullRequest(ctx, owner, repo, github.CreatePullRequestInput{
			Title: prTitle,
			Head:  branchName,
			Base:  baseBranch,
			Body:  prBody,
		})
	}
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_pr_failed", err
	}
	_ = ghClient.AddLabels(ctx, owner, repo, pr.Number, labels)

	now := time.Now().UTC()
	actorPtr := optionalActorPtr(actorID)
	stored, err := s.Store.UpsertGitHubAutomationItem(ctx, store.GitHubAutomationItem{
		OrgID:               orgID,
		ProjectID:           project.ID,
		Kind:                "pull_request",
		DedupKey:            dedupKey,
		Status:              "open",
		Title:               pr.Title,
		ExternalNumber:      pr.Number,
		ExternalURL:         pr.HTMLURL,
		BranchName:          branchName,
		BaseBranch:          baseBranch,
		CommitSHA:           newCommitSHA,
		PackageName:         pkgName,
		Ecosystem:           ecosystem,
		SourcePath:          sourcePath,
		TargetVersion:       targetVersion,
		MaxSeverity:         maxSev,
		FindingCount:        len(matched),
		VulnerabilityIDs:    vulnIDs,
		FindingFingerprints: fingerprints,
		CreatedBy:           actorPtr,
		LastSyncedAt:        &now,
	})
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusInternalServerError, "internal_error", err
	}
	s.Store.Audit(ctx, orgID, actorPtr, "automation.open_pr", fmt.Sprintf("%s#%d", project.RepoFullName, pr.Number))
	statusCode := http.StatusCreated
	if updatedPR {
		statusCode = http.StatusOK
	}
	return stored, updatedPR, note, statusCode, "", nil
}

func (s *Server) openSecurityIssue(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req struct {
		Mode             string   `json:"mode"`
		PackageName      string   `json:"package_name"`
		Ecosystem        string   `json:"ecosystem"`
		SourcePath       string   `json:"source_path"`
		MinSeverity      string   `json:"min_severity"`
		VulnerabilityIDs []string `json:"vulnerability_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.Ecosystem = strings.TrimSpace(req.Ecosystem)
	req.SourcePath = strings.TrimSpace(req.SourcePath)
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		if req.PackageName != "" {
			mode = "package"
		} else {
			mode = "digest"
		}
	}
	if mode != "package" && mode != "digest" {
		fail(c, http.StatusBadRequest, "invalid_body", "mode must be package or digest")
		return
	}
	if mode == "package" && req.PackageName == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "package_name is required for package issue mode")
		return
	}

	ctx := c.Request.Context()
	project, err := s.Store.ProjectByID(ctx, user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "project not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}

	stored, updatedIssue, statusCode, errCode, err := s.executeOpenSecurityIssue(
		ctx, user.OrgID, user.ID, project,
		mode, req.PackageName, req.Ecosystem, req.SourcePath, req.MinSeverity, req.VulnerabilityIDs,
	)
	if err != nil {
		if statusCode >= 500 && errCode == "internal_error" {
			s.internalError(c, err)
			return
		}
		fail(c, statusCode, errCode, err.Error())
		return
	}
	c.JSON(statusCode, gin.H{"item": stored, "updated": updatedIssue})
}

func (s *Server) executeOpenSecurityIssue(
	ctx context.Context,
	orgID, actorID uuid.UUID,
	project store.Project,
	mode, pkgName, ecosystem, sourcePath, minSeverity string,
	vulnerabilityIDs []string,
) (store.GitHubAutomationItem, bool, int, string, error) {
	if project.Archived {
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "project_archived",
			fmt.Errorf("project is archived; refusing to open GitHub issue")
	}

	ghClient, owner, repo, err := s.projectGitHubClient(ctx, orgID, project)
	if err != nil {
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "github_connection_required",
			fmt.Errorf("project has no active GitHub App installation: %w", err)
	}

	allFindings, _, _, err := s.Store.PortfolioFindings(ctx, orgID, store.PortfolioFindingsFilter{
		ProjectID: &project.ID,
		Limit:     500,
	})
	if err != nil {
		return store.GitHubAutomationItem{}, false, http.StatusInternalServerError, "internal_error", err
	}
	minSev := strings.ToLower(strings.TrimSpace(minSeverity))
	if minSev == "" {
		minSev = "high"
	}
	minRank := automationSeverityRank(minSev)
	wantVulns := map[string]bool{}
	for _, v := range vulnerabilityIDs {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			wantVulns[trimmed] = true
		}
	}

	var matched []store.PortfolioFinding
	for _, f := range allFindings {
		if f.AssessmentState == "not_affected" || f.AssessmentState == "fixed" {
			continue
		}
		if mode == "package" {
			if !strings.EqualFold(f.PackageName, pkgName) {
				continue
			}
			if sourcePath != "" && f.SourcePath != sourcePath {
				continue
			}
			if ecosystem != "" && !strings.EqualFold(f.Ecosystem, ecosystem) {
				continue
			}
			if len(wantVulns) > 0 && !wantVulns[f.VulnerabilityID] {
				continue
			}
		} else if minSev != "all" && automationSeverityRank(f.Severity) < minRank && !f.KEVExploited {
			continue
		}
		matched = append(matched, f)
	}
	if len(matched) == 0 {
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "no_matching_findings",
			fmt.Errorf("no active vulnerability findings match the issue filter")
	}

	vulnIDs, fingerprints, maxSev, hasKEV := summarizeFindingsGroup(matched, vulnerabilityIDs)
	eco := ecosystem
	if eco == "" {
		eco = matched[0].Ecosystem
	}
	var dedupKey, title string
	if mode == "package" {
		dedupKey = fmt.Sprintf("pkg:%s:%s:%s", strings.ToLower(eco), strings.ToLower(pkgName), sourcePath)
		title = fmt.Sprintf("[HEXU][%s] Security vulnerability in %s@%s (%d advisories)", maxSev, pkgName, matched[0].PackageVersion, len(matched))
	} else {
		dedupKey = fmt.Sprintf("digest:%s", minSev)
		title = fmt.Sprintf("[HEXU][%s] Security advisories for %s (%d active findings)", maxSev, project.RepoFullName, len(matched))
	}
	body := buildSecurityIssueBody(s.Cfg.PublicBaseURL, project, dedupKey, matched)

	policy, _ := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	labels := buildAutomationLabels(policy.Labels, maxSev, hasKEV)
	ensureRepositoryLabels(ctx, ghClient, owner, repo, labels)

	existingNumber := 0
	if item, err := s.Store.GitHubAutomationItemByDedupKey(ctx, orgID, project.ID, "issue", dedupKey); err == nil && item.Status == "open" && item.ExternalNumber > 0 {
		if live, getErr := ghClient.GetIssue(ctx, owner, repo, item.ExternalNumber); getErr == nil && strings.EqualFold(live.State, "open") {
			existingNumber = live.Number
		}
	}
	if existingNumber == 0 {
		if openIssues, listErr := ghClient.ListIssues(ctx, owner, repo, "hexu", "open"); listErr == nil {
			marker := fmt.Sprintf("<!-- hexu:issue-key:%s -->", dedupKey)
			for _, iss := range openIssues {
				if strings.Contains(iss.Body, marker) {
					existingNumber = iss.Number
					break
				}
			}
		}
	}

	var iss github.Issue
	updatedIssue := false
	if existingNumber > 0 {
		iss, err = ghClient.UpdateIssue(ctx, owner, repo, existingNumber, title, body, "open")
		updatedIssue = true
	} else {
		iss, err = ghClient.CreateIssue(ctx, owner, repo, title, body, labels)
	}
	if err != nil {
		return store.GitHubAutomationItem{}, false, http.StatusBadGateway, "github_issue_failed", err
	}
	_ = ghClient.AddLabels(ctx, owner, repo, iss.Number, labels)

	targetPkg := pkgName
	targetEco := eco
	if mode == "digest" {
		targetPkg = "portfolio-digest"
		targetEco = "multi"
	}
	now := time.Now().UTC()
	actorPtr := optionalActorPtr(actorID)
	stored, err := s.Store.UpsertGitHubAutomationItem(ctx, store.GitHubAutomationItem{
		OrgID:               orgID,
		ProjectID:           project.ID,
		Kind:                "issue",
		DedupKey:            dedupKey,
		Status:              "open",
		Title:               iss.Title,
		ExternalNumber:      iss.Number,
		ExternalURL:         iss.HTMLURL,
		PackageName:         targetPkg,
		Ecosystem:           targetEco,
		SourcePath:          sourcePath,
		TargetVersion:       bestTargetForFindings(matched),
		MaxSeverity:         maxSev,
		FindingCount:        len(matched),
		VulnerabilityIDs:    vulnIDs,
		FindingFingerprints: fingerprints,
		CreatedBy:           actorPtr,
		LastSyncedAt:        &now,
	})
	if err != nil {
		return store.GitHubAutomationItem{}, false, http.StatusInternalServerError, "internal_error", err
	}
	s.Store.Audit(ctx, orgID, actorPtr, "automation.open_issue", fmt.Sprintf("%s#%d", project.RepoFullName, iss.Number))
	statusCode := http.StatusCreated
	if updatedIssue {
		statusCode = http.StatusOK
	}
	return stored, updatedIssue, statusCode, "", nil
}

func (s *Server) syncAutomationItems(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		ProjectID *uuid.UUID `json:"project_id"`
	}
	if c.Request.Body != nil {
		_ = c.ShouldBindJSON(&req)
	}
	ctx := c.Request.Context()
	if !s.ensureOptionalProjectRead(c, user, req.ProjectID) {
		return
	}
	synced, merged, closed, syncErrors, err := s.executeSyncAutomationItems(ctx, user.OrgID, req.ProjectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"synced": synced,
		"merged": merged,
		"closed": closed,
		"errors": syncErrors,
	})
}

func (s *Server) executeSyncAutomationItems(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID) (int, int, int, []string, error) {
	items, err := s.Store.OpenGitHubAutomationItems(ctx, orgID, projectID, "")
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if len(items) == 0 {
		return 0, 0, 0, []string{}, nil
	}

	type projectState struct {
		project store.Project
		client  *github.Client
		owner   string
		repo    string
		ev      *store.ScanEvidence
		active  map[string]bool
	}
	cache := map[uuid.UUID]*projectState{}
	loadProjectState := func(pid uuid.UUID) (*projectState, error) {
		if st, ok := cache[pid]; ok {
			return st, nil
		}
		proj, err := s.Store.ProjectByID(ctx, orgID, pid)
		if err != nil {
			return nil, err
		}
		cl, owner, repo, err := s.projectGitHubClient(ctx, orgID, proj)
		if err != nil {
			return nil, err
		}
		st := &projectState{project: proj, client: cl, owner: owner, repo: repo}
		if ev, evErr := s.Store.LatestScanEvidence(ctx, orgID, pid, "dependency-vulnerabilities"); evErr == nil {
			st.ev = &ev
			rows, _, _, fErr := s.Store.PortfolioFindings(ctx, orgID, store.PortfolioFindingsFilter{ProjectID: &pid, Limit: 500})
			if fErr == nil {
				st.active = make(map[string]bool, len(rows))
				for _, r := range rows {
					if r.AssessmentState == "not_affected" || r.AssessmentState == "fixed" {
						continue
					}
					st.active[r.Fingerprint] = true
				}
			}
		}
		cache[pid] = st
		return st, nil
	}

	synced := 0
	merged := 0
	closed := 0
	syncErrors := []string{}
	for _, it := range items {
		pst, err := loadProjectState(it.ProjectID)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("%s#%d: %v", it.PackageName, it.ExternalNumber, err))
			continue
		}
		now := time.Now().UTC()
		if it.Kind == "pull_request" {
			pr, err := pst.client.GetPullRequest(ctx, pst.owner, pst.repo, it.ExternalNumber)
			if err != nil {
				_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "open", nil, err.Error())
				syncErrors = append(syncErrors, fmt.Sprintf("PR #%d: %v", it.ExternalNumber, err))
				continue
			}
			synced++
			nextStatus := "open"
			var closedAt *time.Time
			if pr.Merged {
				nextStatus = "merged"
				closedAt = &now
				merged++
			} else if strings.EqualFold(pr.State, "closed") {
				nextStatus = "closed"
				closedAt = &now
				closed++
			}
			_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, nextStatus, closedAt, "")
			continue
		}

		if it.Kind == "issue" {
			iss, err := pst.client.GetIssue(ctx, pst.owner, pst.repo, it.ExternalNumber)
			if err != nil {
				_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "open", nil, err.Error())
				syncErrors = append(syncErrors, fmt.Sprintf("Issue #%d: %v", it.ExternalNumber, err))
				continue
			}
			synced++
			if strings.EqualFold(iss.State, "closed") {
				closed++
				_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "closed", &now, "")
				continue
			}
			if pst.ev != nil && pst.active != nil && len(it.FindingFingerprints) > 0 && pst.ev.FinishedAt.After(it.CreatedAt) {
				remaining := 0
				for _, fp := range it.FindingFingerprints {
					if pst.active[fp] {
						remaining++
					}
				}
				if remaining == 0 {
					comment := fmt.Sprintf("Resolved: all %d tracked vulnerabilities are no longer present in the latest HEXU scan (`%s`). Automatically closing this issue.",
						len(it.FindingFingerprints), pst.ev.ScanRequestID)
					_ = pst.client.CreateIssueComment(ctx, pst.owner, pst.repo, iss.Number, comment)
					if _, closeErr := pst.client.UpdateIssue(ctx, pst.owner, pst.repo, iss.Number, "", "", "closed"); closeErr == nil {
						closed++
						_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "closed", &now, "")
						continue
					}
				}
			}
			_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "open", nil, "")
		}
	}
	return synced, merged, closed, syncErrors, nil
}

func (s *Server) reconcileProjectAutomationAfterScan(ctx context.Context, orgID, projectID, actorID uuid.UUID) {
	if _, _, _, syncErrs, err := s.executeSyncAutomationItems(ctx, orgID, &projectID); err != nil {
		if s.Log != nil {
			s.Log.Warn("post-scan automation sync failed", zap.String("project_id", projectID.String()), zap.Error(err))
		}
	} else if len(syncErrs) > 0 && s.Log != nil {
		s.Log.Warn("post-scan automation sync reported errors", zap.String("project_id", projectID.String()), zap.Strings("errors", syncErrs))
	}

	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, projectID)
	if err != nil || (!policy.AutoPREnabled && !policy.AutoIssueEnabled) {
		return
	}
	project, err := s.Store.ProjectByID(ctx, orgID, projectID)
	if err != nil || project.Archived || project.Provider != "github" {
		return
	}
	findings, _, _, err := s.Store.PortfolioFindings(ctx, orgID, store.PortfolioFindingsFilter{
		ProjectID: &projectID,
		Limit:     500,
	})
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("post-scan automation findings load failed", zap.String("project_id", projectID.String()), zap.Error(err))
		}
		return
	}

	minRank := automationSeverityRank(policy.MinSeverity)
	var eligible []store.PortfolioFinding
	for _, f := range findings {
		if f.AssessmentState == "not_affected" || f.AssessmentState == "fixed" {
			continue
		}
		if policy.KEVOnly {
			if !f.KEVExploited {
				continue
			}
		} else if automationSeverityRank(f.Severity) < minRank && !f.KEVExploited {
			continue
		}
		eligible = append(eligible, f)
	}
	if len(eligible) == 0 {
		return
	}

	if policy.AutoPREnabled {
		openPRs, err := s.Store.OpenGitHubAutomationItems(ctx, orgID, &projectID, "pull_request")
		if err == nil {
			openCount := len(openPRs)
			type groupKey struct {
				ecosystem   string
				packageName string
				sourcePath  string
			}
			groups := map[groupKey][]store.PortfolioFinding{}
			var order []groupKey
			for _, f := range eligible {
				if f.OpenPRNumber > 0 {
					continue
				}
				k := groupKey{
					ecosystem:   strings.ToLower(f.Ecosystem),
					packageName: f.PackageName,
					sourcePath:  f.SourcePath,
				}
				if _, seen := groups[k]; !seen {
					order = append(order, k)
				}
				groups[k] = append(groups[k], f)
			}
			for _, k := range order {
				if openCount >= policy.MaxOpenPRs {
					break
				}
				grp := groups[k]
				var allFixed []string
				var vulnIDs []string
				for _, f := range grp {
					allFixed = append(allFixed, f.FixedVersions...)
					vulnIDs = append(vulnIDs, f.VulnerabilityID)
				}
				targetVer := remediation.SelectSafeFixedVersion(grp[0].PackageVersion, allFixed)
				if targetVer == "" {
					continue
				}
				_, updatedPR, _, _, _, prErr := s.executeOpenSecurityPR(
					ctx, orgID, actorID, project,
					k.packageName, grp[0].Ecosystem, k.sourcePath, targetVer, vulnIDs,
				)
				if prErr != nil {
					if s.Log != nil {
						s.Log.Debug("auto security PR skipped", zap.String("project_id", projectID.String()), zap.String("package", k.packageName), zap.Error(prErr))
					}
					continue
				}
				if !updatedPR {
					openCount++
				}
			}
		}
	}

	if policy.AutoIssueEnabled {
		if _, _, _, _, issErr := s.executeOpenSecurityIssue(
			ctx, orgID, actorID, project, "digest", "", "", "", policy.MinSeverity, nil,
		); issErr != nil && s.Log != nil {
			s.Log.Warn("auto security digest issue failed", zap.String("project_id", projectID.String()), zap.Error(issErr))
		}
	}
}

func summarizeFindingsGroup(findings []store.PortfolioFinding, fallbackIDs []string) ([]string, []string, string, bool) {
	vulnSet := map[string]bool{}
	fpSet := map[string]bool{}
	maxSev := "LOW"
	maxRank := 0
	hasKEV := false
	for _, f := range findings {
		if f.VulnerabilityID != "" {
			vulnSet[f.VulnerabilityID] = true
		}
		if f.Fingerprint != "" {
			fpSet[f.Fingerprint] = true
		}
		norm := intel.NormalizeSeverity(f.Severity)
		if r := automationSeverityRank(norm); r > maxRank {
			maxRank = r
			maxSev = norm
		}
		if f.KEVExploited {
			hasKEV = true
		}
	}
	if len(vulnSet) == 0 {
		for _, id := range fallbackIDs {
			if trimmed := strings.TrimSpace(id); trimmed != "" {
				vulnSet[trimmed] = true
			}
		}
	}
	vulnIDs := make([]string, 0, len(vulnSet))
	for id := range vulnSet {
		vulnIDs = append(vulnIDs, id)
	}
	sort.Strings(vulnIDs)
	fps := make([]string, 0, len(fpSet))
	for fp := range fpSet {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	if maxRank == 0 {
		maxSev = "HIGH"
	}
	return vulnIDs, fps, maxSev, hasKEV
}

func bestTargetForFindings(findings []store.PortfolioFinding) string {
	byPkg := map[string][]string{}
	curByPkg := map[string]string{}
	for _, f := range findings {
		byPkg[f.PackageName] = append(byPkg[f.PackageName], f.FixedVersions...)
		curByPkg[f.PackageName] = f.PackageVersion
	}
	if len(byPkg) != 1 {
		return ""
	}
	for pkg, fixes := range byPkg {
		return remediation.SelectSafeFixedVersion(curByPkg[pkg], fixes)
	}
	return ""
}

func buildAutomationLabels(base []string, maxSev string, hasKEV bool) []string {
	out := make([]string, 0, len(base)+2)
	seen := map[string]bool{}
	add := func(l string) {
		trimmed := strings.TrimSpace(l)
		if trimmed != "" && !seen[strings.ToLower(trimmed)] {
			seen[strings.ToLower(trimmed)] = true
			out = append(out, trimmed)
		}
	}
	for _, l := range base {
		add(l)
	}
	add("hexu")
	add(severityLabelName(maxSev))
	if hasKEV {
		add("kev")
	}
	return out
}

func ensureRepositoryLabels(ctx context.Context, client *github.Client, owner, repo string, labels []string) {
	colors := map[string]string{
		"hexu":              "0c0c0d",
		"security":          "b60205",
		"dependencies":      "0366d6",
		"kev":               "d93f0b",
		"severity:critical": "b60205",
		"severity:high":     "d93f0b",
		"severity:medium":   "fbca04",
		"severity:low":      "0e8a16",
	}
	for _, lbl := range labels {
		color := colors[strings.ToLower(lbl)]
		if color == "" {
			color = "5319e7"
		}
		_ = client.EnsureLabel(ctx, owner, repo, lbl, color, "Managed by HEXU dependency security control plane")
	}
}

func buildSecurityPRBody(publicURL string, project store.Project, pkg, currentVer, targetVer, patchPath, note, dedupKey string, findings []store.PortfolioFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- hexu:pr-key:%s -->\n", dedupKey)
	fmt.Fprintf(&b, "## HEXU Security Update: `%s` -> `%s`\n\n", pkg, targetVer)
	fmt.Fprintf(&b, "- **Repository:** `%s`\n", project.RepoFullName)
	fmt.Fprintf(&b, "- **Manifest modified:** `%s`\n", patchPath)
	if currentVer != "" {
		fmt.Fprintf(&b, "- **Detected version:** `%s`\n", currentVer)
	}
	fmt.Fprintf(&b, "- **Target version:** `%s`\n", targetVer)
	if note != "" {
		fmt.Fprintf(&b, "- **Change summary:** %s\n", note)
	}
	if publicURL != "" {
		fmt.Fprintf(&b, "- **HEXU Project:** %s/projects/%s\n", strings.TrimRight(publicURL, "/"), project.ID)
	}
	b.WriteString("\n### Addressed Vulnerabilities\n\n")
	if len(findings) == 0 {
		b.WriteString("Targeted remediation requested via HEXU operator.\n")
	} else {
		b.WriteString("| Advisory | Severity | Intelligence | Summary |\n")
		b.WriteString("| --- | --- | --- | --- |\n")
		for _, f := range findings {
			sig := "-"
			if f.KEVExploited {
				sig = "**CISA KEV**"
			} else if f.MaxEPSS != nil {
				sig = fmt.Sprintf("EPSS %.1f%%", *f.MaxEPSS*100)
			}
			summary := strings.ReplaceAll(strings.TrimSpace(f.Summary), "|", "\\|")
			if len(summary) > 120 {
				summary = summary[:117] + "..."
			}
			fmt.Fprintf(&b, "| [`%s`](https://osv.dev/vulnerability/%s) | `%s` | %s | %s |\n",
				f.VulnerabilityID, f.VulnerabilityID, intel.NormalizeSeverity(f.Severity), sig, summary)
		}
	}
	b.WriteString("\n---\n*Opened by HEXU security automation (`automerge` is permanently disabled by policy).*")
	return b.String()
}

func buildSecurityIssueBody(publicURL string, project store.Project, dedupKey string, findings []store.PortfolioFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- hexu:issue-key:%s -->\n", dedupKey)
	fmt.Fprintf(&b, "## HEXU Security Advisories for `%s`\n\n", project.RepoFullName)
	if publicURL != "" {
		fmt.Fprintf(&b, "View full provenance, VEX triage, and remediation orchestration in [HEXU](%s/vulnerabilities?project=%s).\n\n",
			strings.TrimRight(publicURL, "/"), project.ID)
	}
	b.WriteString("| Severity | Advisory | Package | Fixed Version | Source | Intelligence |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	limit := len(findings)
	if limit > 50 {
		limit = 50
	}
	for _, f := range findings[:limit] {
		fix := remediation.SelectSafeFixedVersion(f.PackageVersion, f.FixedVersions)
		if fix == "" {
			fix = "none reported"
		}
		sig := "-"
		if f.KEVExploited {
			sig = "**CISA KEV**"
		} else if f.MaxEPSS != nil {
			sig = fmt.Sprintf("EPSS %.1f%%", *f.MaxEPSS*100)
		}
		fmt.Fprintf(&b, "| `%s` | [`%s`](https://osv.dev/vulnerability/%s) | `%s@%s` (%s) | `%s` | `%s` | %s |\n",
			intel.NormalizeSeverity(f.Severity), f.VulnerabilityID, f.VulnerabilityID,
			f.PackageName, f.PackageVersion, f.Ecosystem, fix, f.SourcePath, sig)
	}
	if len(findings) > limit {
		fmt.Fprintf(&b, "\n*Showing top %d of %d matching findings.*\n", limit, len(findings))
	}
	b.WriteString("\n### Lifecycle\n- HEXU keeps this issue updated idempotently and will **auto-close** it with verification evidence once a subsequent scan confirms these findings are resolved.\n")
	return b.String()
}
