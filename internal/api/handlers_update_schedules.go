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

	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/updatecontract"
)

func (s *Server) getUpdateSchedule(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := s.projectForSchedule(c, user.OrgID)
	if !ok {
		return
	}
	schedule, err := s.Store.UpdateScheduleForProject(c.Request.Context(), user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{"update_schedule": nil})
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"update_schedule": schedule})
}

type upsertUpdateScheduleBody struct {
	Enabled         *bool           `json:"enabled"`
	IntervalSeconds int             `json:"interval_seconds"`
	EngineVersion   string          `json:"engine_version"`
	Policy          json.RawMessage `json:"policy"`
	Grouping        string          `json:"grouping"`
}

func (s *Server) upsertUpdateSchedule(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := s.projectForSchedule(c, user.OrgID)
	if !ok {
		return
	}
	var body upsertUpdateScheduleBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	if body.IntervalSeconds == 0 {
		body.IntervalSeconds = 86400
	}
	if body.IntervalSeconds < 300 || body.IntervalSeconds > 604800 {
		fail(c, http.StatusBadRequest, "invalid_interval", "interval_seconds must be between 300 and 604800")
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
	schedule, err := s.Store.UpsertUpdateSchedule(c.Request.Context(), store.UpdateSchedule{
		OrgID: user.OrgID, ProjectID: projectID, Enabled: enabled, IntervalSeconds: body.IntervalSeconds,
		EngineVersion: engineVersion, Policy: sanitizedPolicy, Grouping: string(grouping),
		NextRunAt: time.Now().UTC().Add(time.Duration(body.IntervalSeconds) * time.Second), CreatedBy: &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "update_schedule.upsert", projectID.String())
	c.JSON(http.StatusOK, gin.H{"update_schedule": schedule, "sanitization_warnings": warnings})
}

// ProcessDueSchedules runs all control-plane schedule and lease-reconciliation
// maintenance before job claiming.
func (s *Server) ProcessDueSchedules(ctx context.Context) error {
	scanErr := s.ProcessDueScanSchedules(ctx)
	updateErr := s.ProcessDueUpdateSchedules(ctx)
	agentErr := s.Store.ExpireAgentLeases(ctx)
	credErr := errors.Join(s.ReconcileExpiredCredentialGrants(ctx), s.Store.ExpireRegistryCredentialGrants(ctx))
	autoErr := s.ProcessDueAutomationMaintenance(ctx)
	siemErr := s.ProcessDueSIEMFlush(ctx)
	var intelErr error
	if s.Cfg != nil && s.Cfg.AutoSyncIntelligence {
		intelErr = s.ProcessDueIntelligenceSync(ctx)
	}
	return errors.Join(scanErr, updateErr, agentErr, credErr, autoErr, siemErr, intelErr)
}

// ProcessDueAutomationMaintenance queues daily quick OSV scans for repositories
// with Auto-PR or Auto-Issue policies enabled and performs a 15-minute fallback sync
// of open GitHub PRs and issues in case optional webhook events are disabled.
func (s *Server) ProcessDueAutomationMaintenance(ctx context.Context) error {
	var firstErr error
	if s.Artifacts != nil {
		due, err := s.Store.ProjectsNeedingAutomationQuickScan(ctx, time.Now().UTC().Add(-24*time.Hour), 20)
		if err != nil {
			firstErr = err
		} else {
			for _, pol := range due {
				active, actErr := s.Store.HasActiveProjectJob(ctx, pol.OrgID, pol.ProjectID, quickScanJobType)
				if actErr != nil || active {
					continue
				}
				payload, _ := json.Marshal(map[string]string{"project_id": pol.ProjectID.String()})
				if _, enqErr := s.Store.EnqueueJob(ctx, pol.OrgID, &pol.ProjectID, quickScanJobType, payload, 60); enqErr != nil && firstErr == nil {
					firstErr = enqErr
				}
			}
		}
	}

	nowUnix := time.Now().UTC().Unix()
	last := s.lastAutomationSync.Load()
	if nowUnix-last >= 15*60 && s.lastAutomationSync.CompareAndSwap(last, nowUnix) {
		orgIDs, err := s.Store.OrgsWithOpenGitHubAutomationItems(ctx, 20)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		for _, orgID := range orgIDs {
			if _, _, _, _, syncErr := s.executeSyncAutomationItems(ctx, orgID, nil); syncErr != nil && firstErr == nil {
				firstErr = syncErr
			}
		}
	}

	lastCleanup := s.lastMaintenanceCleanup.Load()
	if nowUnix-lastCleanup >= 60*60 && s.lastMaintenanceCleanup.CompareAndSwap(lastCleanup, nowUnix) {
		orgIDs, err := s.Store.OrgsWithCompletedQueueWork(ctx, 50)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
		} else {
			for _, orgID := range orgIDs {
				active, actErr := s.Store.HasActiveOrgJob(ctx, orgID, maintenanceCleanupJobType)
				if actErr != nil {
					if firstErr == nil {
						firstErr = actErr
					}
					continue
				}
				if active {
					continue
				}
				if _, enqErr := s.Store.EnqueueJob(ctx, orgID, nil, maintenanceCleanupJobType, json.RawMessage(`{}`), 150); enqErr != nil && firstErr == nil {
					firstErr = enqErr
				}
			}
		}
	}
	return firstErr
}

// ProcessDueUpdateSchedules evaluates due recurring update plan policies. It only
// enqueues control-plane requests; Renovate execution remains external and isolated.
func (s *Server) ProcessDueUpdateSchedules(ctx context.Context) error {
	schedules, err := s.Store.DueUpdateSchedules(ctx, time.Now().UTC(), 20)
	if err != nil {
		return err
	}
	var firstErr error
	for _, schedule := range schedules {
		updateRequestID, enqueueErr := s.enqueueScheduledUpdatePlan(ctx, schedule)
		message := ""
		if enqueueErr != nil {
			message = boundedScheduleError(enqueueErr)
			if firstErr == nil {
				firstErr = enqueueErr
			}
		}
		next := time.Now().UTC().Add(time.Duration(schedule.IntervalSeconds) * time.Second)
		if err := s.Store.AdvanceUpdateSchedule(ctx, schedule.ID, next, updateRequestID, message); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) enqueueScheduledUpdatePlan(ctx context.Context, schedule store.UpdateSchedule) (*uuid.UUID, error) {
	if _, err := s.Store.ActiveUpdateRequestForProject(ctx, schedule.OrgID, schedule.ProjectID); err == nil {
		return nil, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	key := fmt.Sprintf("update-schedule-%s-%d", schedule.ID.String(), schedule.NextRunAt.UTC().Unix())
	req, _, err := s.enqueueUpdatePlan(ctx, schedule.OrgID, schedule.ProjectID, updatePlanInput{
		EngineVersion:  schedule.EngineVersion,
		Policy:         schedule.Policy,
		Grouping:       schedule.Grouping,
		IdempotencyKey: key,
		ScheduleID:     &schedule.ID,
	})
	if errors.Is(err, store.ErrExists) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.Store.Audit(ctx, schedule.OrgID, nil, "update_schedule.enqueue", req.ID.String())
	return &req.ID, nil
}
