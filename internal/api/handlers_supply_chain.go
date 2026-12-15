package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/supplychain"
)

func (s *Server) getProjectSupplyChainSignals(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	signals, summary, err := s.Store.ListProjectSupplyChainSignals(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"signals": signals, "summary": summary})
}

type refreshSupplyChainRequest struct {
	IncludeScorecard bool `json:"include_scorecard"`
}

// refreshProjectSupplyChainSignals re-evaluates deterministic supply-chain
// signals over the project's latest snapshot files and latest scan packages,
// replaces the persisted snapshot, and re-evaluates org policy. OpenSSF
// Scorecard is fetched only when include_scorecard=true and never fails the
// refresh.
func (s *Server) refreshProjectSupplyChainSignals(c *gin.Context) {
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
	var req refreshSupplyChainRequest
	if c.Request.Body != nil {
		body, rerr := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
		if rerr == nil && len(strings.TrimSpace(string(body))) > 0 {
			var parsed refreshSupplyChainRequest
			if jerr := json.Unmarshal(body, &parsed); jerr != nil {
				fail(c, http.StatusBadRequest, "invalid_body", "invalid supply-chain refresh payload")
				return
			}
			req = parsed
		}
	}

	// Manifest/config contents from the latest inventory snapshot when every
	// blob is fetched; otherwise fall back to package-only evaluation.
	files := map[string]string{}
	if snapshot, serr := s.Store.LatestRepositorySnapshot(ctx, user.OrgID, projectID); serr == nil {
		if matFiles, _, merr := s.Store.ManifestMaterializationFiles(ctx, user.OrgID, snapshot.ID,
			[]string{"manifest", "lockfile", "both", "config"}, 8<<20); merr == nil {
			for _, f := range matFiles {
				files[f.Path] = string(f.Content)
			}
		}
	}

	var pkgRefs []supplychain.PackageRef
	var latestRunID uuid.UUID
	if evidence, eerr := s.Store.LatestScanEvidence(ctx, user.OrgID, projectID, string(scancontract.ScanDependencyVulnerabilities)); eerr == nil {
		latestRunID = evidence.ScanRunID
		if pkgs, perr := s.Store.ScanPackages(ctx, user.OrgID, evidence.ScanRunID, 5000, 0); perr == nil {
			for _, p := range pkgs {
				pkgRefs = append(pkgRefs, supplychain.PackageRef{
					Name: p.Name, Version: p.Version, Ecosystem: p.Ecosystem, PURL: p.PURL, SourcePath: p.SourcePath,
				})
			}
		}
	}

	signals := supplychain.Evaluate(ctx, supplychain.Input{
		Packages:         pkgRefs,
		Files:            files,
		RepoFullName:     project.RepoFullName,
		IncludeScorecard: req.IncludeScorecard,
		Now:              time.Now().UTC(),
	})
	persisted, summary, err := s.Store.ReplaceProjectSupplyChainSignals(ctx, user.OrgID, projectID, signals)
	if err != nil {
		s.internalError(c, err)
		return
	}
	evaluation, _, policyErr := s.evaluateAndPersistPolicy(ctx, user.OrgID, projectID, latestRunID)
	meta := map[string]any{"signals": summary.Total, "include_scorecard": req.IncludeScorecard}
	if policyErr != nil {
		meta["policy_error"] = policyErr.Error()
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "project.supply_chain.refresh", project.RepoFullName, meta)
	body := gin.H{"signals": persisted, "summary": summary}
	if policyErr == nil {
		body["policy_evaluation"] = evaluation
	}
	c.JSON(http.StatusOK, body)
}
