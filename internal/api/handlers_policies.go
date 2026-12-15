package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/policy"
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
	}
	pkgs, findings, commit, err := s.Store.PolicyPackagesForRun(ctx, orgID, scanRunID)
	if err != nil {
		return store.PolicyEvaluation{}, policy.Result{}, err
	}
	res := policy.Evaluate(pol, pkgs, findings, time.Now().UTC())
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
