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

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/osvscanner"
	"github.com/dvorinka/hexu/internal/store"
)

const scheduledDependencyScanType = string(scancontract.ScanDependencyVulnerabilities)

func validScheduleScanType(value string) bool {
	return value == scheduledDependencyScanType
}

func (s *Server) projectForSchedule(c *gin.Context, orgID uuid.UUID) (uuid.UUID, bool) {
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return uuid.Nil, false
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), orgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return uuid.Nil, false
		}
		s.internalError(c, err)
		return uuid.Nil, false
	}
	return projectID, true
}

func (s *Server) listScanSchedules(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := s.projectForSchedule(c, user.OrgID)
	if !ok {
		return
	}
	schedules, err := s.Store.ScanSchedulesForProject(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_schedules": schedules})
}

func (s *Server) upsertScanSchedule(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := s.projectForSchedule(c, user.OrgID)
	if !ok {
		return
	}
	scanType := c.Param("scan_type")
	if !validScheduleScanType(scanType) {
		fail(c, http.StatusBadRequest, "unsupported_scan_type", "only dependency-vulnerabilities schedules are currently executable")
		return
	}
	var req struct {
		Enabled         *bool `json:"enabled"`
		IntervalSeconds int   `json:"interval_seconds"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "enabled and interval_seconds are required")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.IntervalSeconds == 0 {
		req.IntervalSeconds = 86400
	}
	if req.IntervalSeconds < 300 || req.IntervalSeconds > 604800 {
		fail(c, http.StatusBadRequest, "invalid_interval", "interval_seconds must be between 300 and 604800")
		return
	}
	schedule, err := s.Store.UpsertScanSchedule(c.Request.Context(), store.ScanSchedule{
		OrgID: user.OrgID, ProjectID: projectID, ScanType: scanType, Enabled: enabled,
		IntervalSeconds: req.IntervalSeconds, NextRunAt: time.Now().UTC().Add(time.Duration(req.IntervalSeconds) * time.Second), CreatedBy: &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "scan_schedule.upsert", projectID.String())
	c.JSON(http.StatusOK, gin.H{"scan_schedule": schedule})
}

// ProcessDueScanSchedules evaluates a bounded set of due recurring scan
// policies. It runs in the trusted control-plane job loop; scanner execution
// remains isolated in scan workers.
func (s *Server) ProcessDueScanSchedules(ctx context.Context) error {
	schedules, err := s.Store.DueScanSchedules(ctx, time.Now().UTC(), 20)
	if err != nil {
		return err
	}
	var firstErr error
	for _, schedule := range schedules {
		scanRequestID, enqueueErr := s.enqueueScheduledScan(ctx, schedule)
		message := ""
		if enqueueErr != nil {
			message = boundedScheduleError(enqueueErr)
			if firstErr == nil {
				firstErr = enqueueErr
			}
		}
		next := time.Now().UTC().Add(time.Duration(schedule.IntervalSeconds) * time.Second)
		if err := s.Store.AdvanceScanSchedule(ctx, schedule.ID, next, scanRequestID, message); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func boundedScheduleError(err error) string {
	message := strings.Join(strings.Fields(err.Error()), " ")
	if len(message) > 300 {
		return message[:300]
	}
	return message
}

func (s *Server) enqueueScheduledScan(ctx context.Context, schedule store.ScanSchedule) (*uuid.UUID, error) {
	snapshot, err := s.Store.LatestRepositorySnapshot(ctx, schedule.OrgID, schedule.ProjectID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("project has no repository snapshot yet")
	}
	if err != nil {
		return nil, err
	}
	if snapshot.Truncated || snapshot.Error != "" {
		return nil, fmt.Errorf("latest repository snapshot is incomplete")
	}
	if snapshot.ManifestCount+snapshot.LockfileCount == 0 {
		return nil, fmt.Errorf("latest repository snapshot contains no dependency manifests or lockfiles")
	}
	if _, err := s.Store.ActiveScanRequestForProject(ctx, schedule.OrgID, schedule.ProjectID, schedule.ScanType); err == nil {
		return nil, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	snapshotID := snapshot.ID
	key := fmt.Sprintf("schedule-%s-%d", schedule.ID.String(), schedule.NextRunAt.UTC().Unix())
	req := createScanRequestBody{
		ProjectID: schedule.ProjectID, ScanType: scancontract.ScanType(schedule.ScanType),
		Target:    scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: snapshot.CommitSHA},
		Engine:    scancontract.EngineSpec{Name: "osv-scanner", Version: osvscanner.PinnedVersion, ConfigSHA256: osvscanner.DefaultConfigSHA256},
		Isolation: osvscanner.DefaultIsolation(), TimeoutSeconds: 300, MaxAttempts: 3, Priority: 150, IdempotencyKey: key,
	}
	work, err := validateScanIntent(store.User{OrgID: schedule.OrgID}, req)
	if err != nil {
		return nil, err
	}
	target, _ := json.Marshal(work.Target)
	engine, _ := json.Marshal(work.Engine)
	isolation, _ := json.Marshal(work.Isolation)
	stored, err := s.Store.CreateScanRequest(ctx, store.ScanRequest{
		ID: work.ScanRequestID, OrgID: schedule.OrgID, ProjectID: schedule.ProjectID, ScanType: schedule.ScanType,
		Target: target, Engine: engine, Isolation: isolation, InputDigest: work.InputDigest,
		IdempotencyKey: work.IdempotencyKey, Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds, MaxAttempts: req.MaxAttempts,
	}, nil)
	if errors.Is(err, store.ErrExists) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.Store.Audit(ctx, schedule.OrgID, nil, "scan_schedule.enqueue", stored.ID.String())
	id := stored.ID
	return &id, nil
}
