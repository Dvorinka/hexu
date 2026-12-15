package api

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

var workerSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func validateWorkerPool(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "default", nil
	}
	if !workerSlugPattern.MatchString(trimmed) {
		return "", fmt.Errorf("worker pool must be a lowercase alphanumeric/hyphen slug (1-63 chars)")
	}
	return trimmed, nil
}

func validateWorkerRegion(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", nil
	}
	if !workerSlugPattern.MatchString(trimmed) {
		return "", fmt.Errorf("worker region must be a lowercase alphanumeric/hyphen slug (1-63 chars)")
	}
	return trimmed, nil
}

func validateWorkerConcurrency(n int) (int, error) {
	if n == 0 {
		return 1, nil
	}
	if n < 1 || n > 16 {
		return 0, fmt.Errorf("max_concurrency must be between 1 and 16")
	}
	return n, nil
}

func (s *Server) getFleetStatus(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	pools, workers, err := s.Store.FleetStatus(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}

	instanceID := s.Cfg.InstanceID
	if instanceID == "" {
		instanceID = "control-plane"
	}
	jobConc := s.Cfg.JobConcurrency
	if jobConc < 1 {
		jobConc = 1
	}

	var leaderPayload gin.H
	lease, err := s.Store.ControlPlaneLeaseByName(ctx, "control-plane-scheduler")
	switch {
	case err == nil:
		leaderPayload = gin.H{
			"lease_name":         lease.LeaseName,
			"holder_id":          lease.HolderID,
			"region":             lease.Region,
			"lease_expires_at":   lease.LeaseExpiresAt,
			"acquired_at":        lease.AcquiredAt,
			"renewed_at":         lease.RenewedAt,
			"is_current_replica": lease.HolderID == instanceID && lease.LeaseExpiresAt.After(time.Now().UTC()),
		}
	case errors.Is(err, store.ErrNotFound):
		leaderPayload = gin.H{
			"lease_name":         "control-plane-scheduler",
			"holder_id":          "",
			"region":             "",
			"lease_expires_at":   nil,
			"acquired_at":        nil,
			"renewed_at":         nil,
			"is_current_replica": false,
		}
	default:
		s.internalError(c, err)
		return
	}

	fleetCounts, err := s.Store.FleetWorkerCounts(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	isLeader, _ := s.Metrics.SchedulerStatus()
	c.JSON(http.StatusOK, gin.H{
		"fleet": gin.H{
			"instance": gin.H{
				"instance_id":         instanceID,
				"region":              s.Cfg.Region,
				"job_concurrency":     jobConc,
				"is_scheduler_leader": isLeader,
			},
			"scheduler_leader": leaderPayload,
			"pools":            pools,
			"workers":          workers,
			"scan_workers":     workers,
			"update_workers":   fleetCounts.UpdateWorkers,
			"agent_workers":    fleetCounts.AgentWorkers,
			"worker_counts": gin.H{
				"scan_total":       len(workers),
				"update_total":     fleetCounts.UpdateTotal,
				"agent_total":      fleetCounts.AgentTotal,
				"update_online":    fleetCounts.UpdateOnline,
				"agent_online":     fleetCounts.AgentOnline,
				"update_by_status": fleetCounts.UpdateByStatus,
				"agent_by_status":  fleetCounts.AgentByStatus,
			},
		},
	})
}

func (s *Server) drainScanWorker(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "worker id must be a uuid")
		return
	}
	worker, err := s.Store.ScanWorkerByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan worker not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if worker.Status == "disabled" {
		fail(c, http.StatusConflict, "worker_disabled", "cannot drain a disabled scan worker; enable it first")
		return
	}
	if err := s.Store.SetScanWorkerStatus(c.Request.Context(), user.OrgID, id, "draining"); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan worker not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "scan_worker.drain", id.String())
	c.JSON(http.StatusOK, gin.H{"ok": true, "status": "draining"})
}

func (s *Server) enableScanWorker(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "worker id must be a uuid")
		return
	}
	worker, err := s.Store.ScanWorkerByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan worker not found")
			return
		}
		s.internalError(c, err)
		return
	}
	nextStatus := "offline"
	if worker.Status == "online" {
		nextStatus = "online"
	} else {
		if err := s.Store.SetScanWorkerStatus(c.Request.Context(), user.OrgID, id, nextStatus); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "scan worker not found")
				return
			}
			s.internalError(c, err)
			return
		}
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "scan_worker.enable", id.String())
	c.JSON(http.StatusOK, gin.H{"ok": true, "status": nextStatus})
}
