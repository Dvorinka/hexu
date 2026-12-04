package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/store"
)

func (s *Server) ensureIntelligenceSources(ctx context.Context, orgID uuid.UUID) error {
	for _, def := range intel.Definitions() {
		url := def.UpstreamURL
		if def.Key == intel.KEVKey && s.Cfg.IntelKEVURL != "" {
			url = s.Cfg.IntelKEVURL
		}
		if def.Key == intel.EPSSKey && s.Cfg.IntelEPSSURL != "" {
			url = s.Cfg.IntelEPSSURL
		}
		_, err := s.Store.EnsureIntelligenceSource(ctx, store.IntelligenceSource{
			OrgID: orgID, Key: def.Key, Name: def.Name, UpstreamURL: url, License: def.License,
			Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) listIntelligenceSources(c *gin.Context) {
	user, _ := currentUser(c)
	if err := s.ensureIntelligenceSources(c.Request.Context(), user.OrgID); err != nil {
		s.internalError(c, err)
		return
	}
	rows, err := s.Store.IntelligenceSources(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sources": rows})
}

func (s *Server) syncIntelligenceSource(c *gin.Context) {
	user, _ := currentUser(c)
	key := c.Param("key")
	if _, ok := intel.Definition(key); !ok {
		fail(c, http.StatusNotFound, "not_found", "intelligence source not found")
		return
	}
	if err := s.ensureIntelligenceSources(c.Request.Context(), user.OrgID); err != nil {
		s.internalError(c, err)
		return
	}
	if err := s.Store.MarkIntelligenceSourceQueued(c.Request.Context(), user.OrgID, key); err != nil {
		s.internalError(c, err)
		return
	}
	payload, _ := json.Marshal(map[string]string{"source_key": key})
	job, err := s.Store.EnqueueJob(c.Request.Context(), user.OrgID, nil, "intelligence.sync", payload, 40)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "intelligence.sync", key)
	c.JSON(http.StatusAccepted, gin.H{"job": job})
}

func parseOptionalProjectID(c *gin.Context) (*uuid.UUID, bool) {
	value := strings.TrimSpace(c.Query("project_id"))
	if value == "" {
		return nil, true
	}
	id, err := uuid.Parse(value)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
		return nil, false
	}
	return &id, true
}

func exploitationAssessment(match store.IntelligenceMatch) (string, []string) {
	if match.KEVExploited {
		return "observed_exploitation", []string{"CISA KEV records observed exploitation for this CVE; scanner evidence ties the CVE to the latest scan of this repository."}
	}
	if match.MaxEPSS != nil {
		switch {
		case *match.MaxEPSS >= 0.5:
			return "high_probability", []string{fmt.Sprintf("FIRST EPSS score %.3f is at or above 0.500 for this exact CVE.", *match.MaxEPSS)}
		case *match.MaxEPSS >= 0.1:
			return "elevated_probability", []string{fmt.Sprintf("FIRST EPSS score %.3f is at or above 0.100 for this exact CVE.", *match.MaxEPSS)}
		default:
			return "low_modeled_probability", []string{fmt.Sprintf("FIRST EPSS score %.3f is currently below 0.100; EPSS is a probability signal, not proof of safety.", *match.MaxEPSS)}
		}
	}
	return "unscored", []string{"No KEV or EPSS signal exists for this exact CVE in the synchronized local mirrors."}
}

func (s *Server) listIntelligenceMatches(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok {
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	rows, total, err := s.Store.IntelligenceMatches(c.Request.Context(), user.OrgID, projectID, limit, offset)
	if err != nil {
		s.internalError(c, err)
		return
	}
	enriched := make([]gin.H, 0, len(rows))
	for _, row := range rows {
		likelihood, explanation := exploitationAssessment(row)
		signals := json.RawMessage(row.Signals)
		if len(signals) == 0 {
			signals = json.RawMessage(`[]`)
		}
		enriched = append(enriched, gin.H{
			"scan_finding_id": row.ScanFindingID, "project_id": row.ProjectID, "project_name": row.ProjectName,
			"scan_request_id": row.ScanRequestID, "scan_run_id": row.ScanRunID,
			"vulnerability_id": row.VulnerabilityID, "summary": row.Summary, "severity": row.Severity,
			"package_purl": row.PackagePURL, "package_name": row.PackageName, "package_version": row.PackageVersion,
			"ecosystem": row.Ecosystem, "source_path": row.SourcePath, "signals": signals,
			"max_epss": row.MaxEPSS, "max_epss_percentile": row.MaxEPSSPercentile, "kev_exploited": row.KEVExploited,
			"finished_at": row.FinishedAt, "exploitation_likelihood": likelihood, "priority_explanation": explanation,
		})
	}
	c.JSON(http.StatusOK, gin.H{"matches": enriched, "page": gin.H{"limit": limit, "offset": offset, "total": total}})
}

// performIntelligenceSync fetches, validates, replaces, and rematches one
// customer-local intelligence mirror. Sync is explicit job execution in the
// trusted control plane; scanner workers never receive network credentials.
func (s *Server) performIntelligenceSync(ctx context.Context, orgID uuid.UUID, key string) error {
	if err := s.ensureIntelligenceSources(ctx, orgID); err != nil {
		return err
	}
	source, err := s.Store.IntelligenceSourceByKey(ctx, orgID, key)
	if err != nil {
		return err
	}
	if err := s.Store.MarkIntelligenceSourceRunning(ctx, source.ID); err != nil {
		return err
	}
	failSync := func(err error) error {
		_ = s.Store.MarkIntelligenceSourceFailed(context.Background(), source.ID, err)
		return err
	}
	data, _, err := intel.Fetch(ctx, source.UpstreamURL, 128<<20)
	if err != nil {
		return failSync(err)
	}
	var items []intel.Item
	var revision string
	switch key {
	case intel.KEVKey:
		items, revision, err = intel.ParseKEV(data)
	case intel.EPSSKey:
		items, revision, err = intel.ParseEPSS(data, 1000000)
	default:
		err = fmt.Errorf("unknown intelligence source %q", key)
	}
	if err != nil {
		return failSync(err)
	}
	inputs := make([]store.IntelligenceItemInput, 0, len(items))
	for _, item := range items {
		inputs = append(inputs, store.IntelligenceItemInput(item))
	}
	if err := s.Store.ReplaceIntelligenceItems(ctx, orgID, source.ID, inputs); err != nil {
		return failSync(err)
	}
	if err := s.Store.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		return failSync(err)
	}
	sum := sha256.Sum256(data)
	if err := s.Store.MarkIntelligenceSourceSucceeded(ctx, source.ID, len(inputs), hex.EncodeToString(sum[:]), revision); err != nil {
		return failSync(err)
	}
	s.Store.Audit(ctx, orgID, nil, "intelligence.synced", fmt.Sprintf("%s:%d", key, len(inputs)))
	return nil
}
