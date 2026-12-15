package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

const maintenanceCleanupJobType = "maintenance.cleanup"

// QueueCleanupSummary counts deleted terminal queue and tracking records.
type QueueCleanupSummary struct {
	JobsDeleted              int64 `json:"jobs_deleted"`
	WebhookDeliveriesDeleted int64 `json:"webhook_deliveries_deleted"`
	AutomationItemsDeleted   int64 `json:"automation_items_deleted"`
}

func (s *Server) overview(c *gin.Context) {
	user, _ := currentUser(c)
	counts, err := s.Store.Counts(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"overview": counts})
}

func (s *Server) listProjects(c *gin.Context) {
	user, _ := currentUser(c)
	var projects []store.Project
	var err error
	if roleRank(user.Role) >= roleRank("admin") {
		projects, err = s.Store.Projects(c.Request.Context(), user.OrgID)
	} else {
		projects, err = s.Store.VisibleProjectsForUser(c.Request.Context(), user.OrgID, user.ID)
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"projects": projects})
}

func (s *Server) listJobs(c *gin.Context) {
	user, _ := currentUser(c)
	limit, offset, ok := boundedPageParams(c, 50, 200)
	if !ok {
		return
	}
	status := strings.ToLower(strings.TrimSpace(c.Query("status")))
	switch status {
	case "", "all", "active", "queued", "running", "succeeded", "failed", "cancelled":
	default:
		fail(c, http.StatusBadRequest, "invalid_status", "status must be all, active, queued, running, succeeded, failed, or cancelled")
		return
	}
	jobs, summary, total, err := s.Store.JobsFiltered(c.Request.Context(), user.OrgID, store.JobsFilter{
		Status: status,
		Type:   strings.TrimSpace(c.Query("type")),
		Query:  strings.TrimSpace(c.Query("q")),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	jobs = s.visibleRedactedJobs(c, user, jobs)
	c.JSON(http.StatusOK, gin.H{
		"jobs":    jobs,
		"summary": summary,
		"page":    gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) getJob(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "job id must be a uuid")
		return
	}
	job, err := s.Store.JobByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "job not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if visible := s.visibleRedactedJobs(c, user, []store.Job{job}); len(visible) == 0 {
		fail(c, http.StatusNotFound, "not_found", "job not found")
		return
	} else {
		job = visible[0]
	}
	c.JSON(http.StatusOK, gin.H{"job": job})
}

// visibleRedactedJobs gates cross-project jobs for non-admin members and
// strips raw payloads (which can embed webhook bodies) for non-admins.
func (s *Server) visibleRedactedJobs(c *gin.Context, user store.User, jobs []store.Job) []store.Job {
	if roleRank(user.Role) >= roleRank("admin") {
		return jobs
	}
	out := make([]store.Job, 0, len(jobs))
	for _, job := range jobs {
		if job.ProjectID != nil {
			perm, exists, err := s.Store.EffectiveProjectPermission(c.Request.Context(), user.OrgID, user.ID, *job.ProjectID)
			if err != nil || !exists || store.ProjectPermissionRank(perm) < store.ProjectPermissionRank("read") {
				continue
			}
		}
		job.Payload = json.RawMessage(`{}`)
		out = append(out, job)
	}
	return out
}

func (s *Server) listWebhookDeliveries(c *gin.Context) {
	user, _ := currentUser(c)
	limit, offset, ok := boundedPageParams(c, 100, 200)
	if !ok {
		return
	}
	rows, total, err := s.Store.WebhookDeliveriesFiltered(c.Request.Context(), user.OrgID, store.WebhookDeliveryFilter{
		Status:   strings.TrimSpace(c.Query("status")),
		Provider: strings.TrimSpace(c.Query("provider")),
		Limit:    limit,
		Offset:   offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"deliveries": rows,
		"page":       gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) listConnections(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.Connections(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"connections": rows})
}

func (s *Server) performMaintenanceCleanup(ctx context.Context, orgID uuid.UUID, includeRecentCompleted bool) (QueueCleanupSummary, error) {
	now := time.Now().UTC()
	fastCutoff := now.Add(-24 * time.Hour)
	standardCutoff := now.Add(-7 * 24 * time.Hour)
	failedCutoff := now.Add(-14 * 24 * time.Hour)
	ignoredWebhookCutoff := now.Add(-24 * time.Hour)
	processedWebhookCutoff := now.Add(-7 * 24 * time.Hour)
	closedAutomationCutoff := now.Add(-30 * 24 * time.Hour)
	if includeRecentCompleted {
		fastCutoff = now
		standardCutoff = now
		ignoredWebhookCutoff = now
	}

	const batchLimit = 2000
	var out QueueCleanupSummary
	jobsDeleted, err := s.Store.PruneCompletedJobs(ctx, &orgID, fastCutoff, standardCutoff, failedCutoff, batchLimit)
	out.JobsDeleted = jobsDeleted
	if err != nil {
		return out, err
	}
	deliveriesDeleted, err := s.Store.PruneWebhookDeliveries(ctx, &orgID, ignoredWebhookCutoff, processedWebhookCutoff, batchLimit)
	out.WebhookDeliveriesDeleted = deliveriesDeleted
	if err != nil {
		return out, err
	}
	itemsDeleted, err := s.Store.PruneResolvedAutomationItems(ctx, &orgID, closedAutomationCutoff, batchLimit)
	out.AutomationItemsDeleted = itemsDeleted
	if err != nil {
		return out, err
	}
	return out, nil
}

func (s *Server) cleanupCompletedQueue(c *gin.Context) {
	user, _ := currentUser(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4<<10)
	var req struct {
		IncludeRecentCompleted bool `json:"include_recent_completed"`
	}
	if c.Request.Body != nil {
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
			return
		}
	}
	summary, err := s.performMaintenanceCleanup(c.Request.Context(), user.OrgID, req.IncludeRecentCompleted)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(
		c.Request.Context(),
		user.OrgID,
		&user.ID,
		"queue.cleanup",
		fmt.Sprintf("jobs=%d webhooks=%d automation=%d recent=%t",
			summary.JobsDeleted, summary.WebhookDeliveriesDeleted, summary.AutomationItemsDeleted, req.IncludeRecentCompleted),
	)
	c.JSON(http.StatusOK, summary)
}
