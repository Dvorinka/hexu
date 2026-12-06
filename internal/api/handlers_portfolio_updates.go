package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/updatecontract"
)

func (s *Server) getProjectWorkspaces(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	snap, baselineID, workspaces, err := s.Store.ProjectWorkspaces(c.Request.Context(), user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{
			"snapshot_id":          nil,
			"commit_sha":           "",
			"baseline_snapshot_id": nil,
			"workspaces":           []store.WorkspaceSummary{},
		})
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"snapshot_id":          snap.ID,
		"commit_sha":           snap.CommitSHA,
		"baseline_snapshot_id": baselineID,
		"workspaces":           workspaces,
	})
}

func (s *Server) listPortfolioUpdateCampaigns(c *gin.Context) {
	user, _ := currentUser(c)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "25"))
	campaigns, err := s.Store.PortfolioUpdateCampaigns(c.Request.Context(), user.OrgID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"campaigns": campaigns})
}

type portfolioPlanRequest struct {
	Name          string          `json:"name"`
	ProjectIDs    []string        `json:"project_ids"`
	Grouping      string          `json:"grouping"`
	Incremental   *bool           `json:"incremental"`
	MaxProjects   int             `json:"max_projects"`
	EngineVersion string          `json:"engine_version"`
	Policy        json.RawMessage `json:"policy"`
}

type portfolioProjectDecision struct {
	ProjectID       uuid.UUID  `json:"project_id"`
	RepoFullName    string     `json:"repo_full_name"`
	Outcome         string     `json:"outcome"`
	Reason          string     `json:"reason,omitempty"`
	UpdateRequestID *uuid.UUID `json:"update_request_id,omitempty"`
	TargetPaths     []string   `json:"target_paths"`
}

func (s *Server) createPortfolioUpdateCampaign(c *gin.Context) {
	user, _ := currentUser(c)
	var body portfolioPlanRequest
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}

	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "portfolio-incremental-sweep"
	}
	if len(name) > 120 || strings.ContainsAny(name, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_campaign", "campaign name must be 1-120 single-line characters")
		return
	}

	incremental := true
	if body.Incremental != nil {
		incremental = *body.Incremental
	}

	maxProjects := body.MaxProjects
	if maxProjects == 0 {
		maxProjects = 50
	}
	if maxProjects < 1 || maxProjects > 100 {
		fail(c, http.StatusBadRequest, "invalid_campaign", "max_projects must be between 1 and 100")
		return
	}

	engineVersion := strings.TrimSpace(body.EngineVersion)
	if engineVersion == "" {
		engineVersion = "39.0.0"
	}
	if len(engineVersion) > 64 || strings.ContainsAny(engineVersion, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_engine", "engine_version must be 1-64 single-line characters")
		return
	}

	grouping, err := updatecontract.NormalizeGroupingPolicy(body.Grouping)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_grouping", err.Error())
		return
	}

	rawPolicy := body.Policy
	if len(rawPolicy) == 0 || string(rawPolicy) == "null" {
		rawPolicy = json.RawMessage(`{}`)
	}
	sanitizedPolicy, warnings, err := updatecontract.SanitizeRepoConfig(rawPolicy)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_policy", err.Error())
		return
	}
	if warnings == nil {
		warnings = []string{}
	}

	filterSet := map[uuid.UUID]bool{}
	for _, rawID := range body.ProjectIDs {
		parsed, err := uuid.Parse(strings.TrimSpace(rawID))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "project_ids must contain valid uuids")
			return
		}
		filterSet[parsed] = true
	}

	ctx := c.Request.Context()
	allProjects, err := s.Store.Projects(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	candidates := make([]store.Project, 0, len(allProjects))
	for _, p := range allProjects {
		if p.Status != "active" || p.Archived {
			continue
		}
		if len(filterSet) > 0 && !filterSet[p.ID] {
			continue
		}
		candidates = append(candidates, p)
		if len(candidates) >= maxProjects {
			break
		}
	}

	campaign, err := s.Store.CreatePortfolioUpdateCampaign(ctx, store.PortfolioUpdateCampaign{
		OrgID:         user.OrgID,
		Name:          name,
		Grouping:      string(grouping),
		Incremental:   incremental,
		MaxProjects:   maxProjects,
		EngineVersion: engineVersion,
		Policy:        sanitizedPolicy,
		CreatedBy:     &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}

	decisions := make([]portfolioProjectDecision, 0, len(candidates))
	var queuedCount, unchangedCount, activeCount, ineligibleCount int
	for _, proj := range candidates {
		dec := portfolioProjectDecision{
			ProjectID:    proj.ID,
			RepoFullName: proj.RepoFullName,
			TargetPaths:  []string{},
		}
		if _, err := s.Store.InFlightUpdateRequestForProject(ctx, user.OrgID, proj.ID); err == nil {
			activeCount++
			dec.Outcome = "skipped_active"
			dec.Reason = "in-flight update request already exists"
			decisions = append(decisions, dec)
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			s.internalError(c, err)
			return
		}

		snap, _, workspaces, wsErr := s.Store.ProjectWorkspaces(ctx, user.OrgID, proj.ID)
		if errors.Is(wsErr, store.ErrNotFound) || snap == nil || snap.Truncated || snap.Error != "" || len(workspaces) == 0 {
			ineligibleCount++
			dec.Outcome = "skipped_ineligible"
			if errors.Is(wsErr, store.ErrNotFound) {
				dec.Reason = "project has no repository snapshot yet"
			} else if wsErr != nil {
				s.internalError(c, wsErr)
				return
			} else {
				dec.Reason = "snapshot incomplete or contains no dependency manifests"
			}
			decisions = append(decisions, dec)
			continue
		} else if wsErr != nil {
			s.internalError(c, wsErr)
			return
		}

		var targetPaths []string
		if incremental {
			for _, ws := range workspaces {
				if ws.ChangedSinceLastPlan {
					targetPaths = append(targetPaths, ws.Path)
				}
			}
			if len(targetPaths) == 0 {
				unchangedCount++
				dec.Outcome = "skipped_unchanged"
				dec.Reason = "no monorepo workspaces changed since last plan"
				decisions = append(decisions, dec)
				continue
			}
		}

		stored, _, enqueueErr := s.enqueueUpdatePlan(ctx, user.OrgID, proj.ID, updatePlanInput{
			EngineVersion:       engineVersion,
			Policy:              sanitizedPolicy,
			Grouping:            string(grouping),
			TargetPaths:         targetPaths,
			Incremental:         incremental,
			PortfolioCampaignID: &campaign.ID,
			IdempotencyKey:      fmt.Sprintf("campaign-%s-%s", campaign.ID, proj.ID),
			RequestedBy:         &user.ID,
		})
		if enqueueErr != nil {
			var planErr *updatePlanError
			if errors.As(enqueueErr, &planErr) {
				ineligibleCount++
				dec.Outcome = "skipped_ineligible"
				dec.Reason = planErr.message
				decisions = append(decisions, dec)
				continue
			}
			s.internalError(c, enqueueErr)
			return
		}

		queuedCount++
		id := stored.ID
		dec.Outcome = "queued"
		dec.UpdateRequestID = &id
		dec.TargetPaths = stored.TargetPaths
		decisions = append(decisions, dec)
	}

	updatedCampaign, err := s.Store.UpdatePortfolioCampaignCounts(
		ctx, user.OrgID, campaign.ID,
		len(candidates), queuedCount, unchangedCount, activeCount, ineligibleCount,
	)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "update.portfolio_campaign", updatedCampaign.ID.String())
	c.JSON(http.StatusCreated, gin.H{
		"campaign":              updatedCampaign,
		"decisions":             decisions,
		"sanitization_warnings": warnings,
	})
}
