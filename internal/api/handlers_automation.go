package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/remediation"
	"github.com/dvorinka/hexu/internal/reports"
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

// automationSuppressed reports findings HEXU must not open fix PRs or
// issues for: resolved by assessment, or deferred by a time-boxed `affected`
// decision such as `@hexu ignore` (expired assessments never reach here).
func automationSuppressed(f store.PortfolioFinding) bool {
	switch f.AssessmentState {
	case "not_affected", "fixed":
		return true
	case "affected":
		return f.AssessmentExpiresAt != nil
	}
	return false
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

func (s *Server) parsePortfolioFindingsFilter(c *gin.Context, projectID *uuid.UUID, limit, offset int) (store.PortfolioFindingsFilter, bool) {
	var severities []string
	for _, raw := range c.QueryArray("severity") {
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				severities = append(severities, trimmed)
			}
		}
	}
	fixable, ok := parseBoolQuery(c, "fixable")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	kev, ok := parseBoolQuery(c, "kev")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	unassessed, ok := parseBoolQuery(c, "unassessed")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	hasPR, ok := parseOptionalBoolQuery(c, "has_pr")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	exposure := strings.ToLower(strings.TrimSpace(c.Query("exposure")))
	switch exposure {
	case "", store.ExposureRuntime, store.ExposureDevelopment, store.ExposureUnknown:
	default:
		fail(c, http.StatusBadRequest, "invalid_exposure", "exposure must be runtime, development, or unknown")
		return store.PortfolioFindingsFilter{}, false
	}
	reachability := strings.ToLower(strings.TrimSpace(c.Query("reachability")))
	switch reachability {
	case "", "reachable", "imported", "unreachable", "unknown":
	default:
		fail(c, http.StatusBadRequest, "invalid_reachability", "reachability must be reachable, imported, unreachable, or unknown")
		return store.PortfolioFindingsFilter{}, false
	}
	sourceKey := strings.TrimSpace(c.Query("source"))
	if sourceKey != "" {
		if _, exists := s.intelligenceDefinition(sourceKey); !exists {
			fail(c, http.StatusBadRequest, "invalid_source", "source must be a valid intelligence mirror key")
			return store.PortfolioFindingsFilter{}, false
		}
	}
	return store.PortfolioFindingsFilter{
		ProjectID:      projectID,
		Severities:     severities,
		Ecosystem:      strings.TrimSpace(c.Query("ecosystem")),
		FixableOnly:    fixable,
		KEVOnly:        kev,
		UnassessedOnly: unassessed,
		HasPR:          hasPR,
		Source:         sourceKey,
		PackageName:    strings.TrimSpace(c.Query("package_name")),
		SourcePath:     strings.TrimSpace(c.Query("source_path")),
		Exposure:       exposure,
		Reachability:   reachability,
		Sort:           strings.TrimSpace(c.Query("sort")),
		Query:          strings.TrimSpace(c.Query("q")),
		Limit:          limit,
		Offset:         offset,
	}, true
}

func (s *Server) orgSeverityPolicy(ctx context.Context, orgID uuid.UUID) (intel.SeverityPolicy, error) {
	rec, err := s.Store.SeverityPolicy(ctx, orgID)
	if err != nil {
		return intel.SeverityPolicy{}, err
	}
	return rec.SeverityPolicy, nil
}

func (s *Server) listPortfolioFindings(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	if format != "" && format != "json" && format != "csv" {
		fail(c, http.StatusBadRequest, "invalid_format", "format must be json or csv")
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	filter, ok := s.parsePortfolioFindingsFilter(c, projectID, limit, offset)
	if !ok {
		return
	}
	switch strings.ToLower(filter.Sort) {
	case "", "risk", "epss", "severity", "package", "repo":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be risk, epss, severity, package, or repo")
		return
	}
	if format == "csv" {
		filter.Limit = 5000
		filter.Offset = 0
		policy, err := s.orgSeverityPolicy(c.Request.Context(), user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		rows, _, _, err := s.Store.PortfolioFindings(c.Request.Context(), user.OrgID, filter)
		if err != nil {
			s.internalError(c, err)
			return
		}
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		if err := w.Write([]string{
			"vulnerability_id", "severity", "effective_severity", "kev_exploited", "max_epss", "project",
			"package_name", "package_version", "ecosystem", "source_path",
			"fixed_versions", "assessment_state", "open_pr_url", "summary", "exposure", "reachability", "reachability_source",
		}); err != nil {
			s.internalError(c, err)
			return
		}
		for _, f := range rows {
			eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
				Severity:     f.Severity,
				KEVExploited: f.KEVExploited,
				MaxEPSS:      f.MaxEPSS,
				SourceKeys:   f.SourceKeys,
			})
			epss := ""
			if f.MaxEPSS != nil {
				epss = fmt.Sprintf("%.4f", *f.MaxEPSS)
			}
			kev := "false"
			if f.KEVExploited {
				kev = "true"
			}
			if err := w.Write([]string{
				reports.NeutralizeCSVCell(f.VulnerabilityID),
				f.Severity,
				eval.EffectiveSeverity,
				kev,
				epss,
				reports.NeutralizeCSVCell(f.ProjectName),
				reports.NeutralizeCSVCell(f.PackageName),
				f.PackageVersion,
				f.Ecosystem,
				reports.NeutralizeCSVCell(f.SourcePath),
				strings.Join(f.FixedVersions, ";"),
				f.AssessmentState,
				f.OpenPRURL,
				reports.NeutralizeCSVCell(f.Summary),
				f.Exposure,
				f.Reachability,
				f.ReachabilitySource,
			}); err != nil {
				s.internalError(c, err)
				return
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			s.internalError(c, err)
			return
		}
		c.Header("Content-Disposition", `attachment; filename="hexu-findings.csv"`)
		c.Data(http.StatusOK, "text/csv; charset=utf-8", buf.Bytes())
		return
	}
	policy, err := s.orgSeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rows, summary, total, err := s.Store.PortfolioFindings(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	for i := range rows {
		eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
			Severity:     rows[i].Severity,
			KEVExploited: rows[i].KEVExploited,
			MaxEPSS:      rows[i].MaxEPSS,
			SourceKeys:   rows[i].SourceKeys,
		})
		rows[i].EffectiveSeverity = eval.EffectiveSeverity
	}
	c.JSON(http.StatusOK, gin.H{
		"findings": rows,
		"summary":  summary,
		"page":     gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) listPortfolioPackages(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	if limit > 200 {
		fail(c, http.StatusBadRequest, "invalid_limit", "package group limit must be between 1 and 200")
		return
	}
	filter, ok := s.parsePortfolioFindingsFilter(c, projectID, limit, offset)
	if !ok {
		return
	}
	switch strings.ToLower(filter.Sort) {
	case "", "risk", "impact", "epss", "package":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be risk, impact, epss, or package")
		return
	}
	policy, err := s.orgSeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rows, summary, total, err := s.Store.PortfolioPackages(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	for i := range rows {
		eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
			Severity:     rows[i].MaxSeverity,
			KEVExploited: rows[i].KEVExploited,
			MaxEPSS:      rows[i].MaxEPSS,
			SourceKeys:   rows[i].SourceKeys,
		})
		rows[i].EffectiveSeverity = eval.EffectiveSeverity
	}
	c.JSON(http.StatusOK, gin.H{
		"packages": rows,
		"summary":  summary,
		"page":     gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) listPortfolioAdvisories(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := boundedPageParams(c, 25, 200)
	if !ok {
		return
	}
	filter, ok := s.parsePortfolioFindingsFilter(c, projectID, limit, offset)
	if !ok {
		return
	}
	switch strings.ToLower(filter.Sort) {
	case "", "risk", "repos", "packages", "epss", "advisory":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be risk, repos, packages, epss, or advisory")
		return
	}
	policy, err := s.orgSeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rows, summary, total, err := s.Store.PortfolioAdvisories(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	for i := range rows {
		eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
			Severity:     rows[i].Severity,
			KEVExploited: rows[i].KEVExploited,
			MaxEPSS:      rows[i].MaxEPSS,
			SourceKeys:   rows[i].SourceKeys,
		})
		rows[i].EffectiveSeverity = eval.EffectiveSeverity
	}
	c.JSON(http.StatusOK, gin.H{
		"advisories": rows,
		"summary":    summary,
		"page":       gin.H{"limit": limit, "offset": offset, "total": total},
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
	project, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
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
	c.JSON(http.StatusOK, gin.H{"policy": policy, "effective_disclosure": effectiveDisclosure(policy, project)})
}

const automationReconcileJobType = "automation.reconcile"

type parsedAutomationPolicy struct {
	AutoPREnabled    bool
	AutoIssueEnabled bool
	MinSeverity      string
	KEVOnly          bool
	Grouping         string
	MaxOpenPRs       int
	Labels           []string
	Disclosure       string
}

func parseAutomationPolicyInput(c *gin.Context) (parsedAutomationPolicy, bool) {
	var req struct {
		AutoPREnabled    bool     `json:"auto_pr_enabled"`
		AutoIssueEnabled bool     `json:"auto_issue_enabled"`
		MinSeverity      string   `json:"min_severity"`
		KEVOnly          bool     `json:"kev_only"`
		Grouping         string   `json:"grouping"`
		MaxOpenPRs       int      `json:"max_open_prs"`
		Labels           []string `json:"labels"`
		Disclosure       string   `json:"disclosure"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return parsedAutomationPolicy{}, false
	}
	minSev := strings.ToLower(strings.TrimSpace(req.MinSeverity))
	if minSev == "" {
		minSev = "high"
	}
	switch minSev {
	case "critical", "high", "medium", "low":
	default:
		fail(c, http.StatusBadRequest, "invalid_policy", "min_severity must be critical, high, medium, or low")
		return parsedAutomationPolicy{}, false
	}
	grouping := strings.ToLower(strings.TrimSpace(req.Grouping))
	if grouping == "" {
		grouping = "package"
	}
	if grouping != "package" && grouping != "ecosystem" && grouping != "all" {
		fail(c, http.StatusBadRequest, "invalid_policy", "grouping must be package, ecosystem, or all")
		return parsedAutomationPolicy{}, false
	}
	maxPRs := req.MaxOpenPRs
	if maxPRs == 0 {
		maxPRs = 5
	}
	if maxPRs < 1 || maxPRs > 25 {
		fail(c, http.StatusBadRequest, "invalid_policy", "max_open_prs must be between 1 and 25")
		return parsedAutomationPolicy{}, false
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
	disclosure := strings.ToLower(strings.TrimSpace(req.Disclosure))
	if disclosure == "" {
		disclosure = store.DisclosureAuto
	}
	if !validDisclosure(disclosure) {
		fail(c, http.StatusBadRequest, "invalid_policy", "disclosure must be auto, public, or confidential")
		return parsedAutomationPolicy{}, false
	}
	return parsedAutomationPolicy{
		AutoPREnabled:    req.AutoPREnabled,
		AutoIssueEnabled: req.AutoIssueEnabled,
		MinSeverity:      minSev,
		KEVOnly:          req.KEVOnly,
		Grouping:         grouping,
		MaxOpenPRs:       maxPRs,
		Labels:           cleanLabels,
		Disclosure:       disclosure,
	}, true
}

func (s *Server) enqueueAutomationReconcile(ctx context.Context, orgID, projectID, actorID uuid.UUID) (bool, uuid.UUID, error) {
	active, err := s.Store.HasActiveProjectJob(ctx, orgID, projectID, automationReconcileJobType)
	if err != nil || active {
		return false, uuid.Nil, err
	}
	payloadMap := map[string]string{"project_id": projectID.String()}
	if actorID != uuid.Nil {
		payloadMap["actor_id"] = actorID.String()
	}
	payload, _ := json.Marshal(payloadMap)
	job, err := s.Store.EnqueueJob(ctx, orgID, &projectID, automationReconcileJobType, payload, 65)
	if err != nil {
		return false, uuid.Nil, err
	}
	return true, job.ID, nil
}

func (s *Server) listAutomationPolicies(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	projects, err := s.Store.Projects(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	policies, err := s.Store.ListGitHubAutomationPolicies(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	byProject := make(map[uuid.UUID]store.GitHubAutomationPolicy, len(policies))
	for _, p := range policies {
		byProject[p.ProjectID] = p
	}
	totalGitHub := 0
	autoPRCount := 0
	autoIssueCount := 0
	for _, proj := range projects {
		if proj.Provider != "github" || proj.Status != "active" || proj.Archived {
			continue
		}
		totalGitHub++
		if pol, ok := byProject[proj.ID]; ok {
			if pol.AutoPREnabled {
				autoPRCount++
			}
			if pol.AutoIssueEnabled {
				autoIssueCount++
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"total_github_projects": totalGitHub,
		"auto_pr_enabled":       autoPRCount,
		"auto_issue_enabled":    autoIssueCount,
		"policies":              policies,
	})
}

func (s *Server) applyAllAutomationPolicies(c *gin.Context) {
	user, _ := currentUser(c)
	parsed, ok := parseAutomationPolicyInput(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	projects, err := s.Store.Projects(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	updated := 0
	skipped := 0
	lastStored := store.GitHubAutomationPolicy{
		OrgID:            user.OrgID,
		AutoPREnabled:    parsed.AutoPREnabled,
		AutoIssueEnabled: parsed.AutoIssueEnabled,
		MinSeverity:      parsed.MinSeverity,
		KEVOnly:          parsed.KEVOnly,
		Grouping:         parsed.Grouping,
		MaxOpenPRs:       parsed.MaxOpenPRs,
		Labels:           parsed.Labels,
		Disclosure:       parsed.Disclosure,
		UpdatedBy:        &user.ID,
	}
	for _, proj := range projects {
		if proj.Provider != "github" || proj.Status != "active" || proj.Archived {
			skipped++
			continue
		}
		stored, upErr := s.Store.UpsertGitHubAutomationPolicy(ctx, store.GitHubAutomationPolicy{
			OrgID:            user.OrgID,
			ProjectID:        proj.ID,
			AutoPREnabled:    parsed.AutoPREnabled,
			AutoIssueEnabled: parsed.AutoIssueEnabled,
			MinSeverity:      parsed.MinSeverity,
			KEVOnly:          parsed.KEVOnly,
			Grouping:         parsed.Grouping,
			MaxOpenPRs:       parsed.MaxOpenPRs,
			Labels:           parsed.Labels,
			Disclosure:       parsed.Disclosure,
			UpdatedBy:        &user.ID,
		})
		if upErr != nil {
			s.internalError(c, upErr)
			return
		}
		lastStored = stored
		updated++
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "automation.policies_apply_all", fmt.Sprintf("updated=%d skipped=%d", updated, skipped))
	c.JSON(http.StatusOK, gin.H{
		"updated": updated,
		"skipped": skipped,
		"policy":  lastStored,
	})
}

func (s *Server) reconcileAllAutomation(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	projects, err := s.Store.Projects(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	policies, err := s.Store.ListGitHubAutomationPolicies(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	polByProj := make(map[uuid.UUID]store.GitHubAutomationPolicy, len(policies))
	for _, p := range policies {
		polByProj[p.ProjectID] = p
	}
	jobIDs := []uuid.UUID{}
	skipped := 0
	for _, proj := range projects {
		if proj.Provider != "github" || proj.Status != "active" || proj.Archived {
			skipped++
			continue
		}
		pol, ok := polByProj[proj.ID]
		if !ok || (!pol.AutoPREnabled && !pol.AutoIssueEnabled) {
			skipped++
			continue
		}
		enq, jobID, enqErr := s.enqueueAutomationReconcile(ctx, user.OrgID, proj.ID, user.ID)
		if enqErr != nil {
			s.internalError(c, enqErr)
			return
		}
		if enq {
			jobIDs = append(jobIDs, jobID)
		} else {
			skipped++
		}
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "automation.reconcile_all", fmt.Sprintf("queued=%d skipped=%d", len(jobIDs), skipped))
	c.JSON(http.StatusAccepted, gin.H{
		"queued":  len(jobIDs),
		"skipped": skipped,
		"job_ids": jobIDs,
	})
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
	parsed, ok := parseAutomationPolicyInput(c)
	if !ok {
		return
	}
	stored, err := s.Store.UpsertGitHubAutomationPolicy(c.Request.Context(), store.GitHubAutomationPolicy{
		OrgID:            user.OrgID,
		ProjectID:        projectID,
		AutoPREnabled:    parsed.AutoPREnabled,
		AutoIssueEnabled: parsed.AutoIssueEnabled,
		MinSeverity:      parsed.MinSeverity,
		KEVOnly:          parsed.KEVOnly,
		Grouping:         parsed.Grouping,
		MaxOpenPRs:       parsed.MaxOpenPRs,
		Labels:           parsed.Labels,
		Disclosure:       parsed.Disclosure,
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

// forgeAutomationClient unifies GitHub App, GitHub PAT, GitLab, Gitea, and
// Forgejo behind the provider write interfaces. Read-only providers
// (Bitbucket, Azure DevOps, generic git) resolve to ErrWriteUnsupported.
type forgeAutomationClient struct {
	gh           *github.Client
	client       provider.RepoClient
	providerName string
	owner        string
	repo         string
}

func (s *Server) projectForgeAutomation(ctx context.Context, orgID uuid.UUID, project store.Project) (*forgeAutomationClient, error) {
	providerName := strings.ToLower(strings.TrimSpace(project.Provider))
	if providerName == "" {
		providerName = provider.ProviderGitHub
	}
	if !provider.WriteSupportedProvider(providerName) {
		return nil, fmt.Errorf("%w: %s connections cannot receive automated writes yet", provider.ErrWriteUnsupported, providerName)
	}
	owner, repo, ok := provider.SplitRepoFullName(project.RepoFullName)
	if !ok || strings.TrimSpace(owner) == "" || strings.TrimSpace(repo) == "" {
		return nil, fmt.Errorf("project %s has invalid repo_full_name %q", project.ID, project.RepoFullName)
	}
	if providerName == provider.ProviderGitHub {
		ghClient, ghOwner, ghRepo, err := s.projectGitHubClient(ctx, orgID, project)
		if err != nil {
			return nil, err
		}
		return &forgeAutomationClient{gh: ghClient, providerName: providerName, owner: ghOwner, repo: ghRepo}, nil
	}
	var conn store.Connection
	var err error
	if project.ConnectionID != nil {
		conn, err = s.Store.ConnectionByID(ctx, orgID, *project.ConnectionID)
		if err != nil {
			return nil, err
		}
	} else {
		conns, listErr := s.Store.Connections(ctx, orgID)
		if listErr != nil {
			return nil, listErr
		}
		var candidates []store.Connection
		for _, cand := range conns {
			if cand.Provider == providerName && cand.Status == "connected" {
				candidates = append(candidates, cand)
				if strings.EqualFold(cand.AccountLogin, owner) {
					conn = cand
					break
				}
			}
		}
		if conn.ID == uuid.Nil {
			if len(candidates) == 1 {
				conn = candidates[0]
			} else {
				return nil, store.ErrNotFound
			}
		}
	}
	client, err := s.providerClient(ctx, orgID, conn)
	if err != nil {
		return nil, err
	}
	return &forgeAutomationClient{client: client, providerName: providerName, owner: owner, repo: repo}, nil
}

func (f *forgeAutomationClient) isNotFound(err error) bool {
	return github.IsHTTPStatus(err, http.StatusNotFound) || provider.IsHTTPStatus(err, http.StatusNotFound)
}

func (f *forgeAutomationClient) getRepository(ctx context.Context) (github.Repository, error) {
	if f.gh != nil {
		return f.gh.GetRepository(ctx, f.owner, f.repo)
	}
	return f.client.GetRepository(ctx, f.owner, f.repo)
}

func (f *forgeAutomationClient) getFileText(ctx context.Context, path, ref string) (string, error) {
	if f.gh != nil {
		fc, err := f.gh.GetFileContent(ctx, f.owner, f.repo, path, ref)
		if err != nil {
			return "", err
		}
		return fc.DecodedText, nil
	}
	reader, ok := f.client.(provider.FileContentReader)
	if !ok {
		return "", provider.ErrWriteUnsupported
	}
	return reader.GetFileContent(ctx, f.owner, f.repo, path, ref)
}

// commitAndOpen mirrors commitAndOpenGitHubPR's result shape for every forge.
func (f *forgeAutomationClient) commitAndOpen(
	ctx context.Context,
	s *Server,
	baseBranch, branchName, commitMsg, prTitle, prBody string,
	fileUpdates map[string]string,
	labels []string,
) (provider.ChangeRequest, bool, string, int, string, error) {
	if f.gh != nil {
		pr, updated, sha, status, code, err := s.commitAndOpenGitHubPR(ctx, f.gh, f.owner, f.repo, baseBranch, branchName, commitMsg, prTitle, prBody, fileUpdates, labels)
		return provider.ChangeRequest{Number: pr.Number, Title: pr.Title, HTMLURL: pr.HTMLURL, State: pr.State, Merged: pr.Merged, HeadRef: pr.Head.Ref}, updated, sha, status, code, err
	}
	writer, ok := f.client.(provider.ChangeRequestWriter)
	if !ok {
		return provider.ChangeRequest{}, false, "", http.StatusConflict, "provider_write_unsupported", provider.ErrWriteUnsupported
	}
	cr, updated, err := writer.CreateOrUpdateChangeRequest(ctx, provider.ChangeRequestInput{
		Owner: f.owner, Repo: f.repo, BaseBranch: baseBranch, Branch: branchName,
		Title: prTitle, Body: prBody, CommitMessage: commitMsg, Files: fileUpdates, Labels: labels,
	})
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return provider.ChangeRequest{}, false, "", http.StatusConflict, "provider_write_unsupported", err
		}
		return provider.ChangeRequest{}, false, "", http.StatusBadGateway, "provider_write_failed", err
	}
	return cr, updated, "", 0, "", nil
}

func (f *forgeAutomationClient) ensureLabels(ctx context.Context, labels []string) {
	if f.gh != nil {
		ensureRepositoryLabels(ctx, f.gh, f.owner, f.repo, labels)
	}
	// GitLab/Gitea writers accept labels at create time; no pre-creation step.
}

func (f *forgeAutomationClient) listIssues(ctx context.Context, label, state string) ([]provider.Issue, error) {
	if f.gh != nil {
		raw, err := f.gh.ListIssues(ctx, f.owner, f.repo, label, state)
		if err != nil {
			return nil, err
		}
		out := make([]provider.Issue, 0, len(raw))
		for _, it := range raw {
			out = append(out, provider.Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL})
		}
		return out, nil
	}
	w, ok := f.client.(provider.IssueWriter)
	if !ok {
		return nil, provider.ErrWriteUnsupported
	}
	return w.ListIssues(ctx, f.owner, f.repo, label, state)
}

func (f *forgeAutomationClient) getIssue(ctx context.Context, number int) (provider.Issue, error) {
	if f.gh != nil {
		it, err := f.gh.GetIssue(ctx, f.owner, f.repo, number)
		return provider.Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL}, err
	}
	w, ok := f.client.(provider.IssueWriter)
	if !ok {
		return provider.Issue{}, provider.ErrWriteUnsupported
	}
	return w.GetIssue(ctx, f.owner, f.repo, number)
}

func (f *forgeAutomationClient) createIssue(ctx context.Context, title, body string, labels []string) (provider.Issue, error) {
	if f.gh != nil {
		it, err := f.gh.CreateIssue(ctx, f.owner, f.repo, title, body, labels)
		return provider.Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL}, err
	}
	w, ok := f.client.(provider.IssueWriter)
	if !ok {
		return provider.Issue{}, provider.ErrWriteUnsupported
	}
	return w.CreateIssue(ctx, provider.IssueInput{Owner: f.owner, Repo: f.repo, Title: title, Body: body, Labels: labels})
}

func (f *forgeAutomationClient) updateIssue(ctx context.Context, number int, title, body, state string, labels []string) (provider.Issue, error) {
	if f.gh != nil {
		it, err := f.gh.UpdateIssue(ctx, f.owner, f.repo, number, title, body, state)
		return provider.Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL}, err
	}
	w, ok := f.client.(provider.IssueWriter)
	if !ok {
		return provider.Issue{}, provider.ErrWriteUnsupported
	}
	return w.UpdateIssue(ctx, provider.IssueUpdateInput{Owner: f.owner, Repo: f.repo, Number: number, Title: title, Body: body, State: state, Labels: labels})
}

func (f *forgeAutomationClient) addLabels(ctx context.Context, number int, labels []string) {
	if f.gh != nil {
		_ = f.gh.AddLabels(ctx, f.owner, f.repo, number, labels)
	}
}

func (f *forgeAutomationClient) getChangeRequest(ctx context.Context, number int) (provider.ChangeRequest, error) {
	if f.gh != nil {
		pr, err := f.gh.GetPullRequest(ctx, f.owner, f.repo, number)
		return provider.ChangeRequest{Number: pr.Number, Title: pr.Title, HTMLURL: pr.HTMLURL, State: pr.State, Merged: pr.Merged, HeadRef: pr.Head.Ref}, err
	}
	r, ok := f.client.(provider.ChangeRequestReader)
	if !ok {
		return provider.ChangeRequest{}, provider.ErrWriteUnsupported
	}
	return r.GetChangeRequest(ctx, f.owner, f.repo, number)
}

func (f *forgeAutomationClient) closeChangeRequest(ctx context.Context, number int) (provider.ChangeRequest, error) {
	if f.gh != nil {
		pr, err := f.gh.ClosePullRequest(ctx, f.owner, f.repo, number)
		return provider.ChangeRequest{Number: pr.Number, Title: pr.Title, HTMLURL: pr.HTMLURL, State: pr.State, Merged: pr.Merged, HeadRef: pr.Head.Ref}, err
	}
	r, ok := f.client.(provider.ChangeRequestReader)
	if !ok {
		return provider.ChangeRequest{}, provider.ErrWriteUnsupported
	}
	return r.CloseChangeRequest(ctx, f.owner, f.repo, number)
}

func (f *forgeAutomationClient) createIssueComment(ctx context.Context, number int, body string) error {
	if f.gh != nil {
		return f.gh.CreateIssueComment(ctx, f.owner, f.repo, number, body)
	}
	r, ok := f.client.(provider.ChangeRequestReader)
	if !ok {
		return provider.ErrWriteUnsupported
	}
	return r.CreateIssueComment(ctx, f.owner, f.repo, number, body)
}

func (f *forgeAutomationClient) createChangeRequestComment(ctx context.Context, number int, body string) error {
	if f.gh != nil {
		return f.gh.CreateIssueComment(ctx, f.owner, f.repo, number, body)
	}
	r, ok := f.client.(provider.ChangeRequestReader)
	if !ok {
		return provider.ErrWriteUnsupported
	}
	return r.CreateChangeRequestComment(ctx, f.owner, f.repo, number, body)
}

func (f *forgeAutomationClient) deleteBranch(ctx context.Context, branch string) {
	if branch == "" {
		return
	}
	if f.gh != nil {
		bestEffortDeleteSecurityBranch(ctx, f.gh, f.owner, f.repo, branch)
		return
	}
	if r, ok := f.client.(provider.ChangeRequestReader); ok {
		_ = r.DeleteBranch(ctx, f.owner, f.repo, branch)
	}
}

// PublishCommitStatusForScan publishes an external commit status for a
// project's commit through whichever forge connection owns the project.
// Read-only providers return provider.ErrWriteUnsupported.
func (s *Server) PublishCommitStatusForScan(ctx context.Context, orgID, projectID uuid.UUID, commitSHA, state, description, targetURL string) error {
	project, err := s.Store.ProjectByID(ctx, orgID, projectID)
	if err != nil {
		return err
	}
	providerName := strings.ToLower(strings.TrimSpace(project.Provider))
	if providerName == "" {
		providerName = provider.ProviderGitHub
	}
	if !provider.WriteSupportedProvider(providerName) {
		return fmt.Errorf("%w: %s connections cannot receive commit statuses yet", provider.ErrWriteUnsupported, providerName)
	}
	normalized, err := provider.NormalizeCommitStatusState(state)
	if err != nil {
		return err
	}
	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		return err
	}
	if forge.gh != nil {
		_, err := forge.gh.CreateCommitStatus(ctx, forge.owner, forge.repo, commitSHA, github.CommitStatusInput{
			State: normalized, TargetURL: targetURL, Description: description, Context: "hexu/security-scan",
		})
		return err
	}
	writer, ok := forge.client.(provider.CommitStatusWriter)
	if !ok {
		return provider.ErrWriteUnsupported
	}
	return writer.CreateCommitStatus(ctx, provider.CommitStatusInput{
		Owner: forge.owner, Repo: forge.repo, SHA: commitSHA, State: normalized,
		TargetURL: targetURL, Description: description, Context: "hexu/security-scan",
	})
}

func (s *Server) publishCommitStatus(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req struct {
		CommitSHA   string `json:"commit_sha"`
		State       string `json:"state"`
		Description string `json:"description"`
		TargetURL   string `json:"target_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	if !validGitCommitSHA(strings.ToLower(strings.TrimSpace(req.CommitSHA))) {
		fail(c, http.StatusBadRequest, "invalid_commit_sha", "commit_sha must be a 40-character lowercase hex SHA")
		return
	}
	ctx := c.Request.Context()
	err = s.PublishCommitStatusForScan(ctx, user.OrgID, projectID, strings.ToLower(strings.TrimSpace(req.CommitSHA)), req.State, strings.TrimSpace(req.Description), strings.TrimSpace(req.TargetURL))
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			fail(c, http.StatusConflict, "provider_write_unsupported", err.Error())
			return
		}
		if _, verr := provider.NormalizeCommitStatusState(req.State); verr != nil {
			fail(c, http.StatusBadRequest, "invalid_state", verr.Error())
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func optionalActorPtr(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	v := id
	return &v
}

// GroupedPRPackageInput identifies one dependency target inside a grouped security PR request.
type GroupedPRPackageInput struct {
	PackageName      string   `json:"package_name"`
	Ecosystem        string   `json:"ecosystem"`
	SourcePath       string   `json:"source_path"`
	TargetVersion    string   `json:"target_version"`
	VulnerabilityIDs []string `json:"vulnerability_ids"`
}

// GroupedPRPatchResult records one dependency updated inside a grouped security PR.
type GroupedPRPatchResult struct {
	PackageName    string `json:"package_name"`
	Ecosystem      string `json:"ecosystem"`
	SourcePath     string `json:"source_path"`
	ManifestPath   string `json:"manifest_path"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	Note           string `json:"note"`
}

// GroupedPRSkipResult records a dependency skipped during grouped PR creation.
type GroupedPRSkipResult struct {
	PackageName string `json:"package_name"`
	Ecosystem   string `json:"ecosystem"`
	SourcePath  string `json:"source_path"`
	Reason      string `json:"reason"`
}

// ReconcileAutomationSummary reports the outcome of running project security automation policies.
type ReconcileAutomationSummary struct {
	Synced        int      `json:"synced"`
	Merged        int      `json:"merged"`
	Closed        int      `json:"closed"`
	OpenedPRs     int      `json:"opened_prs"`
	UpdatedPRs    int      `json:"updated_prs"`
	OpenedIssues  int      `json:"opened_issues"`
	UpdatedIssues int      `json:"updated_issues"`
	Skipped       int      `json:"skipped"`
	Redacted      int      `json:"redacted"`
	Errors        []string `json:"errors"`
}

func normalizeAutomationEcosystem(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "go", "golang":
		return "golang"
	case "rubygems", "gem":
		return "gem"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func validGroupEcosystem(raw string) bool {
	switch normalizeAutomationEcosystem(raw) {
	case "npm", "golang", "cargo", "pypi", "maven", "gem", "composer", "all":
		return true
	default:
		return false
	}
}

func (s *Server) openSecurityPR(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req struct {
		PackageName      string                  `json:"package_name"`
		Ecosystem        string                  `json:"ecosystem"`
		SourcePath       string                  `json:"source_path"`
		TargetVersion    string                  `json:"target_version"`
		VulnerabilityIDs []string                `json:"vulnerability_ids"`
		GroupEcosystem   string                  `json:"group_ecosystem"`
		Packages         []GroupedPRPackageInput `json:"packages"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.Ecosystem = strings.TrimSpace(req.Ecosystem)
	req.SourcePath = strings.TrimSpace(req.SourcePath)
	req.TargetVersion = strings.TrimSpace(req.TargetVersion)
	req.GroupEcosystem = normalizeAutomationEcosystem(req.GroupEcosystem)

	if req.GroupEcosystem != "" {
		if !validGroupEcosystem(req.GroupEcosystem) {
			fail(c, http.StatusBadRequest, "invalid_body", "group_ecosystem must be npm, golang, cargo, pypi, maven, gem, composer, or all")
			return
		}
	} else if len(req.Packages) >= 1 {
		for i := range req.Packages {
			req.Packages[i].PackageName = strings.TrimSpace(req.Packages[i].PackageName)
			req.Packages[i].Ecosystem = strings.TrimSpace(req.Packages[i].Ecosystem)
			req.Packages[i].SourcePath = strings.TrimSpace(req.Packages[i].SourcePath)
			req.Packages[i].TargetVersion = strings.TrimSpace(req.Packages[i].TargetVersion)
			if req.Packages[i].PackageName == "" || req.Packages[i].SourcePath == "" {
				fail(c, http.StatusBadRequest, "invalid_body", "packages entries must include package_name and source_path")
				return
			}
		}
	} else if req.PackageName == "" || req.SourcePath == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "package_name and source_path (or group_ecosystem / packages) are required")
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

	if req.GroupEcosystem != "" || len(req.Packages) > 1 {
		stored, updatedPR, patched, skipped, note, statusCode, errCode, execErr := s.executeOpenGroupedSecurityPR(
			ctx, user.OrgID, user.ID, project, req.GroupEcosystem, req.Packages,
		)
		if execErr != nil {
			if statusCode >= 500 && errCode == "internal_error" {
				s.internalError(c, execErr)
				return
			}
			fail(c, statusCode, errCode, execErr.Error())
			return
		}
		c.JSON(statusCode, gin.H{
			"item":             stored,
			"updated":          updatedPR,
			"patch_note":       note,
			"patched_packages": patched,
			"skipped_packages": skipped,
		})
		return
	}

	pkgName := req.PackageName
	ecosystem := req.Ecosystem
	sourcePath := req.SourcePath
	targetVersion := req.TargetVersion
	vulnIDs := req.VulnerabilityIDs
	if len(req.Packages) == 1 {
		pkgName = req.Packages[0].PackageName
		ecosystem = req.Packages[0].Ecosystem
		sourcePath = req.Packages[0].SourcePath
		targetVersion = req.Packages[0].TargetVersion
		vulnIDs = req.Packages[0].VulnerabilityIDs
	}

	stored, updatedPR, note, statusCode, errCode, err := s.executeOpenSecurityPR(
		ctx, user.OrgID, user.ID, project,
		pkgName, ecosystem, sourcePath, targetVersion, vulnIDs,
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

	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "provider_write_unsupported", err
		}
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "github_connection_required",
			fmt.Errorf("project has no active write-capable forge connection: %w", err)
	}
	baseBranch := strings.TrimSpace(project.DefaultBranch)
	if baseBranch == "" {
		repoMeta, metaErr := forge.getRepository(ctx)
		if metaErr != nil {
			return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_repo_lookup_failed", metaErr
		}
		baseBranch = repoMeta.DefaultBranch
	}

	allFindings, err := s.allProjectFindings(ctx, orgID, project.ID)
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
		if ecosystem != "" && normalizeAutomationEcosystem(f.Ecosystem) != normalizeAutomationEcosystem(ecosystem) {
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
		perFindingFixed := make([][]string, 0, len(matched))
		for _, f := range matched {
			perFindingFixed = append(perFindingFixed, f.FixedVersions)
		}
		targetVersion = remediation.SelectSafeFixedVersionForGroup(curVersion, perFindingFixed)
	}
	if targetVersion == "" {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "no_fixed_version",
			fmt.Errorf("no patched version is reported for this finding yet; open a tracking issue instead")
	}
	if majors := installedMajors(matched); len(majors) > 1 {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "multiple_installed_majors",
			fmt.Errorf("%s is installed at several major versions (%s) in %s; one manifest pin cannot serve them all", pkgName, strings.Join(majors, ", "), sourcePath)
	}
	sample := store.PortfolioFinding{PackageName: pkgName, Ecosystem: ecosystem}
	if len(matched) > 0 {
		sample = matched[0]
	}
	verified, block := s.vetFixTarget(ctx, sample, sourcePath, targetVersion, func(p string) (string, error) {
		return forge.getFileText(ctx, p, baseBranch)
	})
	if block != nil {
		return store.GitHubAutomationItem{}, false, "", block.status, block.code, block
	}
	targetVersion = verified

	candidates := remediation.ResolvePatchCandidates(ecosystem, sourcePath)
	var patchPath string
	var fileText string
	var fetchErr error
	for _, cand := range candidates {
		txt, fcErr := forge.getFileText(ctx, cand, baseBranch)
		if fcErr == nil {
			patchPath = cand
			fileText = txt
			fetchErr = nil
			break
		}
		if !forge.isNotFound(fcErr) {
			fetchErr = fcErr
			break
		}
		fetchErr = fcErr
	}
	if patchPath == "" {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "manifest_fetch_failed",
			fmt.Errorf("could not load target manifest for %s: %v", sourcePath, fetchErr)
	}

	updatedText, changed, note, patchErr := remediation.PatchManifest(patchPath, fileText, pkgName, curVersion, targetVersion, sourcePath)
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
	dedupKey := fmt.Sprintf("pr:%s:%s:%s", normalizeAutomationEcosystem(ecosystem), strings.ToLower(pkgName), sourcePath)
	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusInternalServerError, "internal_error", err
	}
	confidential := automationConfidential(policy, project)
	branchName := s.automationBranch(ctx, orgID, project.ID, dedupKey, sanitizeGitBranchSegment(pkgName)+dirSlug, confidential)

	commitMsg := fmt.Sprintf("chore(security): bump %s to %s in %s\n\nFixes: %s\nSeverity: %s\nAutomated by HEXU",
		pkgName, targetVersion, patchPath, strings.Join(vulnIDs, ", "), maxSev)
	prTitle := fmt.Sprintf("chore(security): bump %s to %s (%s)", pkgName, targetVersion, maxSev)
	prBody := buildSecurityPRBody(s.Cfg.PublicBaseURL, project, pkgName, curVersion, targetVersion, patchPath, note, dedupKey, matched)
	if confidential {
		commitMsg = fmt.Sprintf("chore(deps): %s in %s\n\nAutomated by HEXU", bumpPhrase(pkgName, curVersion, targetVersion), patchPath)
		prTitle = confidentialPRTitle(pkgName, curVersion, targetVersion)
		prBody = buildConfidentialPRBody(s.Cfg.PublicBaseURL, project, pkgName, curVersion, targetVersion, patchPath, dedupKey)
	}

	pr, updatedPR, newCommitSHA, statusCode, errCode, err := forge.commitAndOpen(
		ctx, s, baseBranch, branchName,
		commitMsg, prTitle, prBody, map[string]string{patchPath: updatedText},
		automationLabels(policy.Labels, maxSev, hasKEV, confidential),
	)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", statusCode, errCode, err
	}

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
	respStatus := http.StatusCreated
	if updatedPR {
		respStatus = http.StatusOK
	}
	return stored, updatedPR, note, respStatus, "", nil
}

func (s *Server) executeOpenGroupedSecurityPR(
	ctx context.Context,
	orgID, actorID uuid.UUID,
	project store.Project,
	groupEcosystem string,
	explicitPackages []GroupedPRPackageInput,
) (store.GitHubAutomationItem, bool, []GroupedPRPatchResult, []GroupedPRSkipResult, string, int, string, error) {
	if project.Archived {
		return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusConflict, "project_archived",
			fmt.Errorf("project is archived; refusing to modify GitHub repository")
	}

	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusConflict, "provider_write_unsupported", err
		}
		return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusConflict, "github_connection_required",
			fmt.Errorf("project has no active write-capable forge connection: %w", err)
	}
	owner, repo := forge.owner, forge.repo
	_ = owner
	_ = repo
	baseBranch := strings.TrimSpace(project.DefaultBranch)
	if baseBranch == "" {
		repoMeta, metaErr := forge.getRepository(ctx)
		if metaErr != nil {
			return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusBadGateway, "github_repo_lookup_failed", metaErr
		}
		baseBranch = repoMeta.DefaultBranch
	}

	allFindings, err := s.allProjectFindings(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusInternalServerError, "internal_error", err
	}

	type pkgTarget struct {
		key           string
		packageName   string
		ecosystem     string
		sourcePath    string
		curVersion    string
		targetVersion string
		vulnIDs       []string
		matched       []store.PortfolioFinding
	}
	groupEco := normalizeAutomationEcosystem(groupEcosystem)

	var targets []*pkgTarget
	targetMap := map[string]*pkgTarget{}
	ensureTarget := func(eco, pkgName, sourcePath string) *pkgTarget {
		normEco := normalizeAutomationEcosystem(eco)
		k := normEco + "\x00" + strings.ToLower(pkgName) + "\x00" + sourcePath
		if t, ok := targetMap[k]; ok {
			return t
		}
		t := &pkgTarget{
			key:         k,
			packageName: pkgName,
			ecosystem:   eco,
			sourcePath:  sourcePath,
		}
		targetMap[k] = t
		targets = append(targets, t)
		return t
	}

	if len(explicitPackages) > 0 {
		for _, inp := range explicitPackages {
			t := ensureTarget(inp.Ecosystem, inp.PackageName, inp.SourcePath)
			if inp.TargetVersion != "" {
				t.targetVersion = inp.TargetVersion
			}
			wantVulns := map[string]bool{}
			for _, v := range inp.VulnerabilityIDs {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					wantVulns[trimmed] = true
					t.vulnIDs = append(t.vulnIDs, trimmed)
				}
			}
			for _, f := range allFindings {
				if automationSuppressed(f) {
					continue
				}
				if !strings.EqualFold(f.PackageName, inp.PackageName) || f.SourcePath != inp.SourcePath {
					continue
				}
				if inp.Ecosystem != "" && normalizeAutomationEcosystem(f.Ecosystem) != normalizeAutomationEcosystem(inp.Ecosystem) {
					continue
				}
				if len(wantVulns) > 0 && !wantVulns[f.VulnerabilityID] {
					continue
				}
				if t.ecosystem == "" {
					t.ecosystem = f.Ecosystem
				}
				if t.curVersion == "" {
					t.curVersion = f.PackageVersion
				}
				t.matched = append(t.matched, f)
			}
		}
	} else {
		for _, f := range allFindings {
			if automationSuppressed(f) {
				continue
			}
			normEco := normalizeAutomationEcosystem(f.Ecosystem)
			if groupEco != "" && groupEco != "all" && normEco != groupEco {
				continue
			}
			t := ensureTarget(f.Ecosystem, f.PackageName, f.SourcePath)
			if t.curVersion == "" {
				t.curVersion = f.PackageVersion
			}
			t.matched = append(t.matched, f)
		}
	}

	if len(targets) == 0 {
		return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusConflict, "no_matching_findings",
			fmt.Errorf("no active vulnerability findings match the grouped PR filter")
	}

	// Fixes are chosen within the installed major, so a package installed at
	// several majors in one source becomes one target per major.
	split := make([]*pkgTarget, 0, len(targets))
	for _, t := range targets {
		groups := splitByInstalledMajor(t.matched)
		if len(groups) <= 1 {
			split = append(split, t)
			continue
		}
		for _, g := range groups {
			c := *t
			c.key = t.key + "\x00" + g[0].PackageVersion
			c.matched = g
			c.curVersion = g[0].PackageVersion
			split = append(split, &c)
		}
	}
	targets = split

	sort.Slice(targets, func(i, j int) bool {
		if targets[i].ecosystem != targets[j].ecosystem {
			return normalizeAutomationEcosystem(targets[i].ecosystem) < normalizeAutomationEcosystem(targets[j].ecosystem)
		}
		if !strings.EqualFold(targets[i].packageName, targets[j].packageName) {
			return strings.ToLower(targets[i].packageName) < strings.ToLower(targets[j].packageName)
		}
		if targets[i].sourcePath != targets[j].sourcePath {
			return targets[i].sourcePath < targets[j].sourcePath
		}
		return targets[i].curVersion < targets[j].curVersion
	})

	manifestFiles := map[string]string{}
	missingManifests := map[string]error{}
	dirtyFiles := map[string]bool{}
	loadManifest := func(cand string) (string, error) {
		if content, ok := manifestFiles[cand]; ok {
			return content, nil
		}
		if prevErr, missing := missingManifests[cand]; missing {
			return "", prevErr
		}
		txt, fcErr := forge.getFileText(ctx, cand, baseBranch)
		if fcErr != nil {
			missingManifests[cand] = fcErr
			return "", fcErr
		}
		manifestFiles[cand] = txt
		return txt, nil
	}

	patched := []GroupedPRPatchResult{}
	skipped := []GroupedPRSkipResult{}
	var patchedFindings []store.PortfolioFinding
	var fallbackVulnIDs []string
	pinned := map[string]string{}

	for _, t := range targets {
		if t.targetVersion == "" {
			perFindingFixed := make([][]string, 0, len(t.matched))
			for _, f := range t.matched {
				perFindingFixed = append(perFindingFixed, f.FixedVersions)
			}
			t.targetVersion = remediation.SelectSafeFixedVersionForGroup(t.curVersion, perFindingFixed)
		}
		if t.targetVersion == "" {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      "no safe fixed version reported",
			})
			continue
		}
		sample := store.PortfolioFinding{PackageName: t.packageName, Ecosystem: t.ecosystem}
		if len(t.matched) > 0 {
			sample = t.matched[0]
		}
		verified, block := s.vetFixTarget(ctx, sample, t.sourcePath, t.targetVersion, loadManifest)
		if block != nil {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      block.reason,
			})
			continue
		}
		t.targetVersion = verified

		cands := remediation.ResolvePatchCandidates(t.ecosystem, t.sourcePath)
		var patchPath, currentText string
		var fetchErr error
		for _, cand := range cands {
			txt, lErr := loadManifest(cand)
			if lErr == nil {
				patchPath = cand
				currentText = txt
				fetchErr = nil
				break
			}
			fetchErr = lErr
			if !forge.isNotFound(lErr) {
				break
			}
		}
		if patchPath == "" {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      fmt.Sprintf("could not load target manifest: %v", fetchErr),
			})
			continue
		}

		pinKey := patchPath + "\x00" + strings.ToLower(t.packageName)
		if prev, ok := pinned[pinKey]; ok {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      fmt.Sprintf("%s is already pinned to %s in %s for another installed major; one manifest entry cannot serve both", t.packageName, prev, patchPath),
			})
			continue
		}

		updatedText, changed, note, patchErr := remediation.PatchManifest(
			patchPath, currentText, t.packageName, t.curVersion, t.targetVersion, t.sourcePath,
		)
		if patchErr != nil {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      patchErr.Error(),
			})
			continue
		}
		if !changed {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      note,
			})
			continue
		}

		manifestFiles[patchPath] = updatedText
		dirtyFiles[patchPath] = true
		pinned[pinKey] = t.targetVersion
		patched = append(patched, GroupedPRPatchResult{
			PackageName:    t.packageName,
			Ecosystem:      t.ecosystem,
			SourcePath:     t.sourcePath,
			ManifestPath:   patchPath,
			CurrentVersion: t.curVersion,
			TargetVersion:  t.targetVersion,
			Note:           note,
		})
		patchedFindings = append(patchedFindings, t.matched...)
		fallbackVulnIDs = append(fallbackVulnIDs, t.vulnIDs...)
	}

	if len(patched) == 0 {
		firstReason := "no dependencies could be directly patched in manifests"
		if len(skipped) > 0 {
			firstReason = fmt.Sprintf("%d packages skipped (first: %s: %s)", len(skipped), skipped[0].PackageName, skipped[0].Reason)
		}
		return store.GitHubAutomationItem{}, false, patched, skipped, "", http.StatusConflict, "manifest_not_directly_patchable", errors.New(firstReason)
	}

	ecoSet := map[string]bool{}
	var onlyEco string
	for _, p := range patched {
		n := normalizeAutomationEcosystem(p.Ecosystem)
		if n != "" {
			ecoSet[n] = true
			onlyEco = n
		}
	}

	var slug, label, storedEco string
	switch {
	case groupEco != "" && groupEco != "all":
		slug = sanitizeGitBranchSegment(groupEco)
		label = groupEco
		storedEco = groupEco
	case len(ecoSet) == 1 && onlyEco != "":
		slug = sanitizeGitBranchSegment(onlyEco)
		label = onlyEco
		storedEco = onlyEco
	case groupEco == "all":
		slug = "all"
		label = "multi-ecosystem"
		storedEco = "multi"
	default:
		slug = "batch"
		label = "batch"
		storedEco = "multi"
	}

	dedupKey := "pr:group:" + slug
	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, patched, skipped, "", http.StatusInternalServerError, "internal_error", err
	}
	confidential := automationConfidential(policy, project)
	branchName := s.automationBranch(ctx, orgID, project.ID, dedupKey, "group-"+slug, confidential)

	sortedDirtyPaths := make([]string, 0, len(dirtyFiles))
	fileUpdates := make(map[string]string, len(dirtyFiles))
	for p := range dirtyFiles {
		sortedDirtyPaths = append(sortedDirtyPaths, p)
		fileUpdates[p] = manifestFiles[p]
	}
	sort.Strings(sortedDirtyPaths)

	vulnIDs, fingerprints, maxSev, hasKEV := summarizeFindingsGroup(patchedFindings, fallbackVulnIDs)
	summaryNote := fmt.Sprintf("patched %d packages across %d manifests (%d skipped)", len(patched), len(sortedDirtyPaths), len(skipped))

	commitMsg := fmt.Sprintf("chore(security): update %d %s packages\n\nFixes: %s\nSeverity: %s\nAutomated by HEXU",
		len(patched), label, strings.Join(vulnIDs, ", "), maxSev)
	prTitle := fmt.Sprintf("chore(security): update %d %s packages (%s)", len(patched), label, maxSev)
	prBody := buildGroupedSecurityPRBody(s.Cfg.PublicBaseURL, project, label, dedupKey, patched, skipped, patchedFindings)
	if confidential {
		commitMsg = fmt.Sprintf("chore(deps): update %d %s packages\n\nAutomated by HEXU", len(patched), label)
		prTitle = confidentialGroupedPRTitle(len(patched), label)
		prBody = buildConfidentialGroupedPRBody(s.Cfg.PublicBaseURL, project, label, dedupKey, patched, len(skipped))
	}

	pr, updatedPR, newCommitSHA, statusCode, errCode, err := forge.commitAndOpen(
		ctx, s, baseBranch, branchName,
		commitMsg, prTitle, prBody, fileUpdates,
		automationLabels(policy.Labels, maxSev, hasKEV, confidential),
	)
	if err != nil {
		return store.GitHubAutomationItem{}, false, patched, skipped, "", statusCode, errCode, err
	}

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
		PackageName:         fmt.Sprintf("%s (%d packages)", label, len(patched)),
		Ecosystem:           storedEco,
		SourcePath:          strings.Join(sortedDirtyPaths, ", "),
		TargetVersion:       fmt.Sprintf("%d updates", len(patched)),
		MaxSeverity:         maxSev,
		FindingCount:        len(patchedFindings),
		VulnerabilityIDs:    vulnIDs,
		FindingFingerprints: fingerprints,
		CreatedBy:           actorPtr,
		LastSyncedAt:        &now,
	})
	if err != nil {
		return store.GitHubAutomationItem{}, false, patched, skipped, "", http.StatusInternalServerError, "internal_error", err
	}
	s.Store.Audit(ctx, orgID, actorPtr, "automation.open_grouped_pr", fmt.Sprintf("%s#%d packages=%d", project.RepoFullName, pr.Number, len(patched)))
	respStatus := http.StatusCreated
	if updatedPR {
		respStatus = http.StatusOK
	}
	return stored, updatedPR, patched, skipped, summaryNote, respStatus, "", nil
}

func (s *Server) commitAndOpenGitHubPR(
	ctx context.Context,
	ghClient *github.Client,
	owner, repo, baseBranch, branchName, commitMsg, prTitle, prBody string,
	fileUpdates map[string]string,
	labels []string,
) (github.PullRequest, bool, string, int, string, error) {
	baseRef, err := ghClient.GetRef(ctx, owner, repo, "heads/"+baseBranch)
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_ref_failed", err
	}
	baseCommit, err := ghClient.GetGitCommit(ctx, owner, repo, baseRef.Object.SHA)
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_commit_lookup_failed", err
	}

	paths := make([]string, 0, len(fileUpdates))
	for p := range fileUpdates {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	treeEntries := make([]github.GitTreeUpdateEntry, 0, len(paths))
	for _, p := range paths {
		blobSHA, bErr := ghClient.CreateBlob(ctx, owner, repo, fileUpdates[p])
		if bErr != nil {
			return github.PullRequest{}, false, "", http.StatusBadGateway, "github_blob_failed", bErr
		}
		treeEntries = append(treeEntries, github.GitTreeUpdateEntry{
			Path: p,
			Mode: "100644",
			Type: "blob",
			SHA:  blobSHA,
		})
	}

	treeSHA, err := ghClient.CreateTree(ctx, owner, repo, baseCommit.Tree.SHA, treeEntries)
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_tree_failed", err
	}
	newCommitSHA, err := ghClient.CreateCommit(ctx, owner, repo, commitMsg, treeSHA, []string{baseRef.Object.SHA})
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_commit_failed", err
	}

	if _, err := ghClient.GetRef(ctx, owner, repo, "heads/"+branchName); err == nil {
		if _, err := ghClient.UpdateRef(ctx, owner, repo, "heads/"+branchName, newCommitSHA, true); err != nil {
			return github.PullRequest{}, false, "", http.StatusBadGateway, "github_ref_update_failed", err
		}
	} else if github.IsHTTPStatus(err, http.StatusNotFound) {
		if _, err := ghClient.CreateRef(ctx, owner, repo, "heads/"+branchName, newCommitSHA); err != nil {
			return github.PullRequest{}, false, "", http.StatusBadGateway, "github_ref_create_failed", err
		}
	} else {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_ref_check_failed", err
	}

	ensureRepositoryLabels(ctx, ghClient, owner, repo, labels)

	existingPRs, err := ghClient.ListPullRequests(ctx, owner, repo, owner+":"+branchName, "open")
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_pr_list_failed", err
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
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_pr_failed", err
	}
	_ = ghClient.AddLabels(ctx, owner, repo, pr.Number, labels)
	return pr, updatedPR, newCommitSHA, 0, "", nil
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

	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, http.StatusInternalServerError, "internal_error", err
	}
	if automationConfidential(policy, project) {
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "disclosure_confidential",
			fmt.Errorf("%s uses confidential disclosure, so HEXU keeps vulnerability detail in the control plane and does not open GitHub issues; set the automation policy's disclosure to public to allow them", project.RepoFullName)
	}

	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return store.GitHubAutomationItem{}, false, http.StatusConflict, "provider_write_unsupported", err
		}
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "github_connection_required",
			fmt.Errorf("project has no active write-capable forge connection: %w", err)
	}
	owner, repo := forge.owner, forge.repo
	_, _ = owner, repo

	allFindings, err := s.allProjectFindings(ctx, orgID, project.ID)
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

	sevPolicy, err := s.orgSeverityPolicy(ctx, orgID)
	if err != nil {
		sevPolicy = intel.DefaultSeverityPolicy()
	}

	var matched []store.PortfolioFinding
	for _, f := range allFindings {
		if automationSuppressed(f) {
			continue
		}
		eval := intel.EvaluateMatch(sevPolicy, intel.MatchEvaluationInput{
			Severity:     f.Severity,
			KEVExploited: f.KEVExploited,
			MaxEPSS:      f.MaxEPSS,
			SourceKeys:   f.SourceKeys,
		})
		f.EffectiveSeverity = eval.EffectiveSeverity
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
		} else if minSev != "all" && automationSeverityRank(f.EffectiveSeverity) < minRank && !f.KEVExploited {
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

	labels := buildAutomationLabels(policy.Labels, maxSev, hasKEV)
	forge.ensureLabels(ctx, labels)

	existingNumber := 0
	if item, err := s.Store.GitHubAutomationItemByDedupKey(ctx, orgID, project.ID, "issue", dedupKey); err == nil && item.Status == "open" && item.ExternalNumber > 0 {
		if live, getErr := forge.getIssue(ctx, item.ExternalNumber); getErr == nil && strings.EqualFold(live.State, "open") {
			existingNumber = live.Number
		}
	}
	if existingNumber == 0 {
		if openIssues, listErr := forge.listIssues(ctx, "hexu", "open"); listErr == nil {
			marker := fmt.Sprintf("<!-- hexu:issue-key:%s -->", dedupKey)
			for _, iss := range openIssues {
				if strings.Contains(iss.Body, marker) {
					existingNumber = iss.Number
					break
				}
			}
		}
	}

	var iss provider.Issue
	updatedIssue := false
	if existingNumber > 0 {
		iss, err = forge.updateIssue(ctx, existingNumber, title, body, "open", labels)
		updatedIssue = true
	} else {
		iss, err = forge.createIssue(ctx, title, body, labels)
	}
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return store.GitHubAutomationItem{}, false, http.StatusConflict, "provider_write_unsupported", err
		}
		return store.GitHubAutomationItem{}, false, http.StatusBadGateway, "github_issue_failed", err
	}
	forge.addLabels(ctx, iss.Number, labels)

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
		project      store.Project
		forge        *forgeAutomationClient
		ev           *store.ScanEvidence
		active       map[string]bool
		confidential bool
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
		forge, err := s.projectForgeAutomation(ctx, orgID, proj)
		if err != nil {
			return nil, err
		}
		policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, pid)
		if err != nil {
			return nil, err
		}
		st := &projectState{project: proj, forge: forge, confidential: automationConfidential(policy, proj)}
		if ev, evErr := s.Store.LatestScanEvidence(ctx, orgID, pid, "dependency-vulnerabilities"); evErr == nil {
			st.ev = &ev
			rows, fErr := s.allProjectFindings(ctx, orgID, pid)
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
			pr, err := pst.forge.getChangeRequest(ctx, it.ExternalNumber)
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
				pst.forge.deleteBranch(ctx, it.BranchName)
			} else if strings.EqualFold(pr.State, "closed") {
				nextStatus = "closed"
				closedAt = &now
				closed++
				pst.forge.deleteBranch(ctx, it.BranchName)
			} else if pst.ev != nil && pst.active != nil && len(it.FindingFingerprints) > 0 && pst.ev.FinishedAt.After(it.UpdatedAt) {
				remaining := 0
				for _, fp := range it.FindingFingerprints {
					if pst.active[fp] {
						remaining++
					}
				}
				if remaining == 0 {
					comment := fmt.Sprintf("Resolved: all %d tracked vulnerabilities are no longer present in the latest HEXU scan (`%s`). Automatically closing this PR and cleaning up the branch.",
						len(it.FindingFingerprints), pst.ev.ScanRequestID)
					if pst.confidential {
						comment = fmt.Sprintf("The latest HEXU scan (`%s`) no longer needs this update. Closing this PR and deleting its branch.", pst.ev.ScanRequestID)
					}
					_ = pst.forge.createChangeRequestComment(ctx, pr.Number, comment)
					if _, closeErr := pst.forge.closeChangeRequest(ctx, pr.Number); closeErr == nil {
						nextStatus = "closed"
						closedAt = &now
						closed++
						pst.forge.deleteBranch(ctx, it.BranchName)
					}
				}
			}
			_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, nextStatus, closedAt, "")
			continue
		}

		if it.Kind == "issue" {
			iss, err := pst.forge.getIssue(ctx, it.ExternalNumber)
			if err != nil {
				_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "open", nil, err.Error())
				syncErrors = append(syncErrors, fmt.Sprintf("Issue #%d: %v", it.ExternalNumber, err))
				continue
			}
			synced++
			if pst.confidential && pst.forge.gh != nil {
				// Confidential projects keep no public tracking issue, open
				// or closed.
				if _, redactErr := s.redactIssue(ctx, orgID, pst.project, pst.forge.gh, pst.forge.owner, pst.forge.repo, it); redactErr != nil {
					syncErrors = append(syncErrors, redactErr.Error())
				} else {
					closed++
				}
				continue
			}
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
					_ = pst.forge.createIssueComment(ctx, iss.Number, comment)
					if _, closeErr := pst.forge.updateIssue(ctx, iss.Number, "", "", "closed", nil); closeErr == nil {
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

func (s *Server) reconcileProjectAutomation(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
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
	if project.Archived {
		fail(c, http.StatusConflict, "project_archived", "project is archived; refusing to run GitHub security automation")
		return
	}
	summary, err := s.executeReconcileProjectAutomation(ctx, user.OrgID, projectID, user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "automation.reconcile", projectID.String())
	c.JSON(http.StatusOK, summary)
}

func (s *Server) reconcileProjectAutomationAfterScan(ctx context.Context, orgID, projectID, actorID uuid.UUID) {
	summary, err := s.executeReconcileProjectAutomation(ctx, orgID, projectID, actorID)
	if err != nil && s.Log != nil {
		s.Log.Warn("post-scan automation reconcile failed", zap.String("project_id", projectID.String()), zap.Error(err))
		return
	}
	if len(summary.Errors) > 0 && s.Log != nil {
		s.Log.Warn("post-scan automation reported errors", zap.String("project_id", projectID.String()), zap.Strings("errors", summary.Errors))
	}
}

func (s *Server) executeReconcileProjectAutomation(ctx context.Context, orgID, projectID, actorID uuid.UUID) (ReconcileAutomationSummary, error) {
	summary := ReconcileAutomationSummary{Errors: []string{}}
	synced, merged, closed, syncErrs, err := s.executeSyncAutomationItems(ctx, orgID, &projectID)
	if err != nil {
		summary.Errors = append(summary.Errors, err.Error())
	} else {
		summary.Synced = synced
		summary.Merged = merged
		summary.Closed = closed
		summary.Errors = append(summary.Errors, syncErrs...)
	}

	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, projectID)
	if err != nil || (!policy.AutoPREnabled && !policy.AutoIssueEnabled) {
		return summary, nil
	}
	project, err := s.Store.ProjectByID(ctx, orgID, projectID)
	if err != nil || project.Archived || !provider.WriteSupportedProvider(project.Provider) {
		return summary, nil
	}
	confidential := automationConfidential(policy, project)
	if confidential && project.Provider == "github" {
		client, owner, repo, cliErr := s.projectGitHubClient(ctx, orgID, project)
		if cliErr != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("confidential redaction skipped for %s: %v", project.RepoFullName, cliErr))
		} else {
			// Superseded PRs are reopened below only when auto PRs are on.
			redacted, redactErrs := s.redactPublicAutomation(ctx, orgID, project, client, owner, repo, policy.AutoPREnabled)
			summary.Redacted = redacted
			summary.Errors = append(summary.Errors, redactErrs...)
		}
	}
	findings, err := s.allProjectFindings(ctx, orgID, projectID)
	if err != nil {
		return summary, err
	}

	sevPolicy, err := s.orgSeverityPolicy(ctx, orgID)
	if err != nil {
		sevPolicy = intel.DefaultSeverityPolicy()
	}
	minRank := automationSeverityRank(policy.MinSeverity)
	var eligible []store.PortfolioFinding
	for _, f := range findings {
		if automationSuppressed(f) {
			continue
		}
		eval := intel.EvaluateMatch(sevPolicy, intel.MatchEvaluationInput{
			Severity:     f.Severity,
			KEVExploited: f.KEVExploited,
			MaxEPSS:      f.MaxEPSS,
			SourceKeys:   f.SourceKeys,
		})
		f.EffectiveSeverity = eval.EffectiveSeverity
		if policy.KEVOnly {
			if !f.KEVExploited {
				continue
			}
		} else if automationSeverityRank(f.EffectiveSeverity) < minRank && !f.KEVExploited {
			continue
		}
		eligible = append(eligible, f)
	}
	if len(eligible) == 0 {
		return summary, nil
	}

	if policy.AutoPREnabled {
		openPRs, prListErr := s.Store.OpenGitHubAutomationItems(ctx, orgID, &projectID, "pull_request")
		if prListErr != nil {
			summary.Errors = append(summary.Errors, prListErr.Error())
		} else {
			openCount := len(openPRs)
			openByDedup := make(map[string]store.GitHubAutomationItem, len(openPRs))
			for _, it := range openPRs {
				openByDedup[it.DedupKey] = it
			}

			openGroupedPRForFindings := func(groupSlug string, groupFindings []store.PortfolioFinding, existingGroupPR store.GitHubAutomationItem, hasGroupPR bool) {
				hasUncovered := false
				for _, f := range groupFindings {
					if f.OpenPRNumber == 0 {
						hasUncovered = true
						break
					}
				}
				if !hasUncovered {
					return
				}
				if !hasGroupPR && openCount >= policy.MaxOpenPRs {
					summary.Skipped += len(groupFindings)
					return
				}
				type pkgKey struct {
					eco string
					pkg string
					src string
				}
				pkgInputsMap := map[pkgKey]*GroupedPRPackageInput{}
				var pkgOrder []pkgKey
				for _, f := range groupFindings {
					if f.OpenPRNumber != 0 && (!hasGroupPR || f.OpenPRNumber != existingGroupPR.ExternalNumber) {
						continue
					}
					k := pkgKey{
						eco: normalizeAutomationEcosystem(f.Ecosystem),
						pkg: strings.ToLower(f.PackageName),
						src: f.SourcePath,
					}
					inp, exists := pkgInputsMap[k]
					if !exists {
						inp = &GroupedPRPackageInput{
							PackageName: f.PackageName,
							Ecosystem:   f.Ecosystem,
							SourcePath:  f.SourcePath,
						}
						pkgInputsMap[k] = inp
						pkgOrder = append(pkgOrder, k)
					}
					inp.VulnerabilityIDs = append(inp.VulnerabilityIDs, f.VulnerabilityID)
				}
				if len(pkgOrder) == 0 {
					return
				}
				explicit := make([]GroupedPRPackageInput, 0, len(pkgOrder))
				for _, k := range pkgOrder {
					explicit = append(explicit, *pkgInputsMap[k])
				}
				_, updatedPR, _, skippedPkgs, _, _, _, prErr := s.executeOpenGroupedSecurityPR(
					ctx, orgID, actorID, project, groupSlug, explicit,
				)
				summary.Skipped += len(skippedPkgs)
				if prErr != nil {
					if s.Log != nil {
						s.Log.Debug("auto grouped security PR skipped", zap.String("project_id", projectID.String()), zap.String("group", groupSlug), zap.Error(prErr))
					}
					summary.Errors = append(summary.Errors, fmt.Sprintf("%s: %v", groupSlug, prErr))
					return
				}
				if updatedPR {
					summary.UpdatedPRs++
				} else {
					summary.OpenedPRs++
					openCount++
				}
			}

			switch policy.Grouping {
			case "all":
				allEcos := map[string]bool{}
				var singleEco string
				for _, f := range eligible {
					if n := normalizeAutomationEcosystem(f.Ecosystem); n != "" {
						allEcos[n] = true
						singleEco = n
					}
				}
				existingGroupPR, hasGroupPR := openByDedup["pr:group:all"]
				if !hasGroupPR && len(allEcos) == 1 && singleEco != "" {
					existingGroupPR, hasGroupPR = openByDedup["pr:group:"+sanitizeGitBranchSegment(singleEco)]
				}
				openGroupedPRForFindings("all", eligible, existingGroupPR, hasGroupPR)
			case "ecosystem":
				byEco := map[string][]store.PortfolioFinding{}
				for _, f := range eligible {
					eco := normalizeAutomationEcosystem(f.Ecosystem)
					byEco[eco] = append(byEco[eco], f)
				}
				ecos := make([]string, 0, len(byEco))
				for eco := range byEco {
					ecos = append(ecos, eco)
				}
				sort.Strings(ecos)

				for _, eco := range ecos {
					existingGroupPR, hasGroupPR := openByDedup["pr:group:"+eco]
					openGroupedPRForFindings(eco, byEco[eco], existingGroupPR, hasGroupPR)
				}
			default:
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
						summary.Skipped += len(groups[k])
						continue
					}
					grp := groups[k]
					perFindingFixed := make([][]string, 0, len(grp))
					vulnIDs := make([]string, 0, len(grp))
					for _, f := range grp {
						perFindingFixed = append(perFindingFixed, f.FixedVersions)
						vulnIDs = append(vulnIDs, f.VulnerabilityID)
					}
					targetVer := remediation.SelectSafeFixedVersionForGroup(grp[0].PackageVersion, perFindingFixed)
					if targetVer == "" {
						summary.Skipped++
						continue
					}
					_, updatedPR, _, _, _, prErr := s.executeOpenSecurityPR(
						ctx, orgID, actorID, project,
						k.packageName, grp[0].Ecosystem, k.sourcePath, targetVer, vulnIDs,
					)
					if prErr != nil {
						summary.Skipped++
						if s.Log != nil {
							s.Log.Debug("auto security PR skipped", zap.String("project_id", projectID.String()), zap.String("package", k.packageName), zap.Error(prErr))
						}
						continue
					}
					if updatedPR {
						summary.UpdatedPRs++
					} else {
						summary.OpenedPRs++
						openCount++
					}
				}
			}
		}
	}

	if policy.AutoIssueEnabled && !confidential {
		_, updatedIssue, _, _, issErr := s.executeOpenSecurityIssue(
			ctx, orgID, actorID, project, "digest", "", "", "", policy.MinSeverity, nil,
		)
		if issErr != nil {
			summary.Errors = append(summary.Errors, issErr.Error())
		} else if updatedIssue {
			summary.UpdatedIssues++
		} else {
			summary.OpenedIssues++
		}
	}
	return summary, nil
}

// splitByInstalledMajor groups findings by the semver major of the installed
// version, in first-seen order. Non-semver versions form their own group.
func splitByInstalledMajor(findings []store.PortfolioFinding) [][]store.PortfolioFinding {
	index := map[string]int{}
	var groups [][]store.PortfolioFinding
	for _, f := range findings {
		m := remediation.InstalledMajor(f.PackageVersion)
		i, ok := index[m]
		if !ok {
			i = len(groups)
			index[m] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], f)
	}
	return groups
}

// installedMajors lists the distinct semver majors findings were reported at.
func installedMajors(findings []store.PortfolioFinding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if m := remediation.InstalledMajor(f.PackageVersion); m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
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
	byPkg := map[string][][]string{}
	curByPkg := map[string]string{}
	for _, f := range findings {
		byPkg[f.PackageName] = append(byPkg[f.PackageName], f.FixedVersions)
		curByPkg[f.PackageName] = f.PackageVersion
	}
	if len(byPkg) != 1 {
		return ""
	}
	for pkg, perFinding := range byPkg {
		return remediation.SelectSafeFixedVersionForGroup(curByPkg[pkg], perFinding)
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
		_ = client.EnsureLabel(ctx, owner, repo, lbl, color, "Managed by HEXU")
	}
}

func appendFindingsMarkdownTable(b *strings.Builder, findings []store.PortfolioFinding) {
	if len(findings) == 0 {
		b.WriteString("Targeted remediation requested via HEXU operator.\n")
		return
	}
	b.WriteString("| Advisory | Package | Severity | Intelligence | Summary |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, f := range findings {
		sig := "-"
		if f.KEVExploited {
			sig = "**CISA KEV**"
		} else if f.MaxEPSS != nil {
			sig = fmt.Sprintf("EPSS %.1f%%", *f.MaxEPSS*100)
		}
		summary := strings.ToValidUTF8(strings.ReplaceAll(strings.TrimSpace(f.Summary), "|", "\\|"), "")
		if len(summary) > 120 {
			end := 117
			for end > 0 && !utf8.ValidString(summary[:end]) {
				end--
			}
			summary = summary[:end] + "..."
		}
		fmt.Fprintf(b, "| [`%s`](https://osv.dev/vulnerability/%s) | `%s` | `%s` | %s | %s |\n",
			f.VulnerabilityID, f.VulnerabilityID, f.PackageName, intel.NormalizeSeverity(f.Severity), sig, summary)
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
	appendFindingsMarkdownTable(&b, findings)
	appendPRCommandsFooter(&b)
	b.WriteString("\n---\n*Opened by HEXU security automation (`automerge` is permanently disabled by policy).*")
	return b.String()
}

func appendPRCommandsFooter(b *strings.Builder) {
	b.WriteString(`
<details>
<summary>HEXU commands and options</summary>

You can trigger HEXU actions by commenting on this PR (repository write access required):
- ` + "`@hexu rebase`" + ` will rebase/recreate this PR against the base branch
- ` + "`@hexu close`" + ` will close this PR and delete the branch
- ` + "`@hexu ignore`" + ` (maintain access) will defer the tracked advisories for 90 days as OpenVEX ` + "`affected`" + ` (risk accepted) and close this PR

</details>
`)
}

func bestEffortDeleteSecurityBranch(ctx context.Context, client *github.Client, owner, repo, branchName string) {
	if hexuManagedBranch(branchName) {
		_ = client.DeleteRef(ctx, owner, repo, "heads/"+branchName)
	}
}

func buildGroupedSecurityPRBody(
	publicURL string,
	project store.Project,
	label, dedupKey string,
	patched []GroupedPRPatchResult,
	skipped []GroupedPRSkipResult,
	findings []store.PortfolioFinding,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- hexu:pr-key:%s -->\n", dedupKey)
	fmt.Fprintf(&b, "## HEXU Grouped Security Update: `%s` (%d packages)\n\n", label, len(patched))
	fmt.Fprintf(&b, "- **Repository:** `%s`\n", project.RepoFullName)
	if publicURL != "" {
		fmt.Fprintf(&b, "- **HEXU Project:** %s/projects/%s\n", strings.TrimRight(publicURL, "/"), project.ID)
	}
	b.WriteString("\n### Updated Packages\n\n")
	b.WriteString("| Package | Manifest | Upgrade | Notes |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, p := range patched {
		from := p.CurrentVersion
		if from == "" {
			from = "?"
		}
		fmt.Fprintf(&b, "| `%s` (%s) | `%s` | `%s` → `%s` | %s |\n",
			p.PackageName, p.Ecosystem, p.ManifestPath, from, p.TargetVersion, strings.ReplaceAll(p.Note, "|", "\\|"))
	}
	b.WriteString("\n### Addressed Vulnerabilities\n\n")
	appendFindingsMarkdownTable(&b, findings)
	if len(skipped) > 0 {
		b.WriteString("\n### Skipped Packages (Requires Lockfile Update or Issue Tracking)\n\n")
		for _, s := range skipped {
			fmt.Fprintf(&b, "- `%s` (`%s`): %s\n", s.PackageName, s.SourcePath, s.Reason)
		}
	}
	appendPRCommandsFooter(&b)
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
