package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/policy"
	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/store"
)

func (s *Server) getOrgPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	rec, err := s.Store.OrgPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": rec})
}

type upsertPolicyRequest struct {
	AllowedLicenses     []string       `json:"allowed_licenses"`
	DeniedLicenses      []string       `json:"denied_licenses"`
	WarnUnknownLicenses bool           `json:"warn_unknown_licenses"`
	BlockMalicious      *bool          `json:"block_malicious"`
	WarnUnpinnedActions bool           `json:"warn_unpinned_actions"`
	WarnFloatingImages  bool           `json:"warn_floating_images"`
	WarnEOLRuntimes     *bool          `json:"warn_eol_runtimes"`
	BlockEOLRuntimes    *bool          `json:"block_eol_runtimes"`
	SLADays             map[string]int `json:"sla_days"`
	FailOnSeverity      string         `json:"fail_on_severity"`
}

func (s *Server) upsertOrgPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes*4)
	var req upsertPolicyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid policy payload")
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.FailOnSeverity)) {
	case "", "critical", "high", "medium", "low":
	default:
		fail(c, http.StatusBadRequest, "invalid_body", "fail_on_severity must be empty, critical, high, medium, or low")
		return
	}
	blockMal := true
	if req.BlockMalicious != nil {
		blockMal = *req.BlockMalicious
	}
	p := policy.OrgPolicy{
		AllowedLicenses: req.AllowedLicenses, DeniedLicenses: req.DeniedLicenses,
		WarnUnknownLicenses: req.WarnUnknownLicenses, BlockMalicious: blockMal,
		WarnUnpinnedActions: req.WarnUnpinnedActions, WarnFloatingImages: req.WarnFloatingImages,
		SLADays: req.SLADays, FailOnSeverity: req.FailOnSeverity,
	}
	if req.WarnEOLRuntimes != nil {
		p.WarnEOLRuntimes = *req.WarnEOLRuntimes
	}
	if req.BlockEOLRuntimes != nil {
		p.BlockEOLRuntimes = *req.BlockEOLRuntimes
	}
	rec, err := s.Store.UpsertOrgPolicy(c.Request.Context(), user.OrgID, p, &user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "org.policy.update", "revision")
	c.JSON(http.StatusOK, gin.H{"policy": rec})
}

func (s *Server) listProjectPolicyEvaluations(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	limit := 50
	if v := c.Query("limit"); v != "" {
		var n int
		if _, err := parseIntQuery(v, &n); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	evals, err := s.Store.ListPolicyEvaluations(c.Request.Context(), user.OrgID, projectID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"evaluations": evals})
}

func parseIntQuery(s string, out *int) (bool, error) {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return false, nil
		}
		n = n*10 + int(r-'0')
	}
	*out = n
	return true, nil
}

// evaluateAndPersistPolicy loads the org policy, evaluates a completed scan
// run, and persists the evaluation. Errors are returned for logging by caller;
// callers in scan completion treat policy persistence as best-effort after the
// scan itself succeeded (they log, not fail the scan response).
func (s *Server) evaluateAndPersistPolicy(ctx context.Context, orgID, projectID, scanRunID uuid.UUID) (store.PolicyEvaluation, policy.Result, error) {
	rec, err := s.Store.OrgPolicy(ctx, orgID)
	if err != nil {
		return store.PolicyEvaluation{}, policy.Result{}, err
	}
	pol := policy.OrgPolicy{
		Revision: rec.Revision, AllowedLicenses: rec.AllowedLicenses, DeniedLicenses: rec.DeniedLicenses,
		WarnUnknownLicenses: rec.WarnUnknownLicenses, BlockMalicious: rec.BlockMalicious,
		WarnUnpinnedActions: rec.WarnUnpinnedActions, WarnFloatingImages: rec.WarnFloatingImages,
		SLADays: rec.SLADays, FailOnSeverity: rec.FailOnSeverity,
		WarnEOLRuntimes: rec.WarnEOLRuntimes, BlockEOLRuntimes: rec.BlockEOLRuntimes,
	}
	pkgs, findings, commit, err := s.Store.PolicyPackagesForRun(ctx, orgID, scanRunID)
	if err != nil {
		return store.PolicyEvaluation{}, policy.Result{}, err
	}
	var sigRefs []policy.SignalRef
	if refs, serr := s.Store.SupplyChainPolicySignals(ctx, orgID, projectID); serr == nil {
		sigRefs = refs
	}
	res := policy.EvaluateWithSignals(pol, pkgs, findings, sigRefs, time.Now().UTC())
	violRaw, _ := json.Marshal(res.Violations)
	var runPtr *uuid.UUID
	if scanRunID != uuid.Nil {
		runPtr = &scanRunID
	}
	ev, err := s.Store.RecordPolicyEvaluation(ctx, store.PolicyEvaluation{
		OrgID: orgID, ProjectID: projectID, ScanRunID: runPtr, CommitSHA: commit,
		PolicyRevision: res.PolicyRevision, Verdict: res.Verdict,
		ViolationCount: res.ViolationCount, WarningCount: res.WarningCount, Violations: violRaw,
	})
	if err != nil {
		return store.PolicyEvaluation{}, res, err
	}
	return ev, res, nil
}

// --- Native PR gating (Wave 6A) ---

var (
	errGateEvaluationNotFound = errors.New("policy_evaluation_not_found")
	errGateNoCommit           = errors.New("policy evaluation has no usable commit_sha")
)

type gatePublishResult struct {
	Verdict       string `json:"verdict"`
	Conclusion    string `json:"conclusion"`
	CommitSHA     string `json:"commit_sha"`
	PRNumber      int    `json:"pr_number"`
	Commented     bool   `json:"commented"`
	Disclosure    string `json:"disclosure"`
	PRGateEnabled bool   `json:"pr_gate_enabled"`
	CheckRunID    int64  `json:"check_run_id,omitempty"`
	CheckRunURL   string `json:"check_run_url,omitempty"`
	CommentError  string `json:"comment_error,omitempty"`
}

func gateConclusion(verdict string) string {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case "pass":
		return "success"
	case "warn":
		return "action_required"
	default:
		return "failure"
	}
}

// buildGateTexts renders the check-run title/summary/text for one evaluation.
// Confidential disclosure (effectiveDisclosure == confidential, e.g. public
// repositories) emits only the neutral verdict plus a link back to HEXU —
// never CVE ids, package names, or violation detail.
func buildGateTexts(confidential bool, ev store.PolicyEvaluation, project store.Project, publicURL string) (title, summary, text string) {
	verdict := strings.ToLower(strings.TrimSpace(ev.Verdict))
	if verdict == "" {
		verdict = "fail"
	}
	title = "HEXU policy gate: " + verdict
	link := hexuProjectLink(publicURL, project)
	if confidential {
		summary = "Policy evaluation " + verdict + " for this commit."
		if link != "" {
			summary += " Details in HEXU: " + link
		}
		text = "HEXU policy gate verdict: **" + verdict + "**.\n"
		if link != "" {
			text += "\nSee HEXU for details: " + link + " (sign-in required).\n"
		}
		return title, summary, text
	}
	summary = fmt.Sprintf("Verdict %s · %d violation(s), %d warning(s).", verdict, ev.ViolationCount, ev.WarningCount)
	if link != "" {
		summary += " Details: " + link
	}
	var b strings.Builder
	fmt.Fprintf(&b, "HEXU policy gate verdict: **%s** (policy revision %d, %d violation(s), %d warning(s)).\n",
		verdict, ev.PolicyRevision, ev.ViolationCount, ev.WarningCount)
	var violations []policy.Violation
	if len(ev.Violations) > 0 {
		_ = json.Unmarshal(ev.Violations, &violations)
	}
	if len(violations) > 0 {
		b.WriteString("\nTop findings:\n")
		for i, v := range violations {
			if i >= 20 {
				fmt.Fprintf(&b, "- …and %d more in HEXU.\n", len(violations)-20)
				break
			}
			line := "- [" + v.Level + "] " + v.Kind + ": " + v.Detail
			if v.Package != "" {
				line += " (" + v.Package + ")"
			}
			b.WriteString(line + "\n")
		}
	}
	if link != "" {
		b.WriteString("\nFull evidence in HEXU: " + link + " (sign-in required).\n")
	}
	return title, summary, b.String()
}

// publishGateForProject publishes the gate verdict for one commit evaluation
// as a native GitHub Check Run when the project is on GitHub App, otherwise
// as a commit status via the forge's writer. Read-only providers (and
// projects with no write-capable connection) return an error the handler
// maps to 409.
func (s *Server) publishGateForProject(ctx context.Context, orgID uuid.UUID, project store.Project, commitSHA string, prNumber int) (gatePublishResult, error) {
	evals, err := s.Store.ListPolicyEvaluations(ctx, orgID, project.ID, 50)
	if err != nil {
		return gatePublishResult{}, err
	}
	sha := strings.ToLower(strings.TrimSpace(commitSHA))
	var ev *store.PolicyEvaluation
	for i := range evals {
		if sha == "" || strings.EqualFold(evals[i].CommitSHA, sha) {
			ev = &evals[i]
			break
		}
	}
	if ev == nil {
		return gatePublishResult{}, errGateEvaluationNotFound
	}
	sha = strings.ToLower(strings.TrimSpace(ev.CommitSHA))
	if !validGitCommitSHA(sha) {
		return gatePublishResult{}, errGateNoCommit
	}
	pol, err := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	if err != nil {
		return gatePublishResult{}, err
	}
	confidential := automationConfidential(pol, project)
	title, summary, text := buildGateTexts(confidential, *ev, project, s.Cfg.PublicBaseURL)
	conclusion := gateConclusion(ev.Verdict)
	gateEnabled, _ := s.Store.ProjectPRGateEnabled(ctx, orgID, project.ID)
	result := gatePublishResult{
		Verdict:       strings.ToLower(strings.TrimSpace(ev.Verdict)),
		Conclusion:    conclusion,
		CommitSHA:     sha,
		PRNumber:      prNumber,
		Disclosure:    effectiveDisclosure(pol, project),
		PRGateEnabled: gateEnabled,
	}
	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		return gatePublishResult{}, err
	}
	targetURL := hexuProjectLink(s.Cfg.PublicBaseURL, project)
	switch {
	case forge.gh != nil:
		cr, err := forge.gh.CreateCheckRun(ctx, forge.owner, forge.repo, github.CheckRunInput{
			Name: "hexu/policy-gate", HeadSHA: sha, Status: "completed", Conclusion: conclusion,
			Output: github.CheckRunOutput{Title: title, Summary: summary, Text: text},
		})
		if err != nil {
			return gatePublishResult{}, err
		}
		result.CheckRunID = cr.ID
		result.CheckRunURL = cr.HTMLURL
	case forge.client != nil:
		if w, ok := forge.client.(provider.CheckRunWriter); ok {
			res, err := w.CreateOrUpdateCheckRun(ctx, provider.CheckRunInput{
				Owner: forge.owner, Repo: forge.repo, Name: "hexu/policy-gate", SHA: sha,
				Conclusion: conclusion, Title: title, Summary: summary, Text: text, TargetURL: targetURL,
			})
			if err != nil {
				return gatePublishResult{}, err
			}
			result.CheckRunID = res.ID
			result.CheckRunURL = res.HTMLURL
		} else if w, ok := forge.client.(provider.CommitStatusWriter); ok {
			state, _ := provider.CheckRunConclusionCommitStatus(conclusion)
			if err := w.CreateCommitStatus(ctx, provider.CommitStatusInput{
				Owner: forge.owner, Repo: forge.repo, SHA: sha, State: state,
				TargetURL: targetURL, Description: summary, Context: "hexu/policy-gate",
			}); err != nil {
				return gatePublishResult{}, err
			}
		} else {
			return gatePublishResult{}, provider.ErrWriteUnsupported
		}
	default:
		return gatePublishResult{}, provider.ErrWriteUnsupported
	}
	if prNumber > 0 {
		comment := "<!-- hexu:pr-gate:" + sha + " -->\n## " + title + "\n\n" + text
		if err := forge.createChangeRequestComment(ctx, prNumber, comment); err != nil {
			result.CommentError = err.Error()
		} else {
			result.Commented = true
		}
	}
	return result, nil
}

type publishGateRequest struct {
	CommitSHA     string `json:"commit_sha"`
	PRNumber      int    `json:"pr_number"`
	PRGateEnabled *bool  `json:"pr_gate_enabled,omitempty"`
}

func (s *Server) publishProjectGate(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req publishGateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "commit_sha and pr_number must be valid")
		return
	}
	if req.PRNumber < 0 {
		fail(c, http.StatusBadRequest, "invalid_body", "pr_number must not be negative")
		return
	}
	sha := strings.ToLower(strings.TrimSpace(req.CommitSHA))
	if sha != "" && !validGitCommitSHA(sha) {
		fail(c, http.StatusBadRequest, "invalid_commit_sha", "commit_sha must be a 40-character lowercase hex SHA")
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
	if req.PRGateEnabled != nil {
		if err := s.Store.SetProjectPRGateEnabled(ctx, user.OrgID, project.ID, *req.PRGateEnabled); err != nil {
			s.internalError(c, err)
			return
		}
	}
	result, err := s.publishGateForProject(ctx, user.OrgID, project, sha, req.PRNumber)
	if err != nil {
		switch {
		case errors.Is(err, errGateEvaluationNotFound):
			fail(c, http.StatusNotFound, "policy_evaluation_not_found", "no policy evaluation found for this project and commit")
		case errors.Is(err, errGateNoCommit):
			fail(c, http.StatusConflict, "no_commit_sha", "the latest policy evaluation has no usable commit_sha to gate")
		case provider.IsWriteUnsupported(err):
			fail(c, http.StatusConflict, "provider_write_unsupported", err.Error())
		case errors.Is(err, store.ErrNotFound):
			fail(c, http.StatusConflict, "provider_not_connected", "no write-capable forge connection for this project")
		default:
			s.internalError(c, err)
		}
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "project.policy.publish_gate", result.CommitSHA)
	c.JSON(http.StatusOK, result)
}

// evaluatePolicyForInputs is for CI ingest where packages/findings are in memory
// and also persisted; it still persists via run id when available.
func (s *Server) evaluatePolicyForRun(ctx context.Context, orgID, projectID, scanRunID uuid.UUID) {
	if s.Store == nil || orgID == uuid.Nil || projectID == uuid.Nil {
		return
	}
	if _, _, err := s.evaluateAndPersistPolicy(ctx, orgID, projectID, scanRunID); err != nil {
		if s.Log != nil {
			s.Log.Warn("policy evaluation failed")
		}
		_ = errors.Is
	}
}
