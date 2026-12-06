package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/telemetry"
)

func (s *Server) observabilityMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.Path == "/metrics" {
			c.Next()
			return
		}
		start := time.Now()
		ctx, span := s.activeTracer().StartFromHTTP(c.Request.Context(), c.Request, c.Request.Method+" unmatched")
		c.Request = c.Request.WithContext(ctx)
		c.Header("traceparent", telemetry.FormatTraceparent(span.Context()))

		c.Next()

		route := c.FullPath()
		if route == "" {
			route = "unmatched"
		}
		status := c.Writer.Status()
		span.SetName(c.Request.Method + " " + route)
		span.SetAttr(telemetry.StringAttr("http.method", c.Request.Method))
		span.SetAttr(telemetry.StringAttr("http.route", route))
		span.SetAttr(telemetry.IntAttr("http.status_code", int64(status)))
		if status >= 500 {
			span.SetStatus(telemetry.StatusError, http.StatusText(status))
		} else {
			span.SetStatus(telemetry.StatusOK, "")
		}
		span.End()
		s.Metrics.RecordHTTP(c.Request.Method, route, status, time.Since(start))
	}
}

func (s *Server) metricsAuthMode() string {
	if strings.TrimSpace(s.Cfg.MetricsToken) != "" {
		return "token"
	}
	if s.Cfg.Env == "development" {
		return "development_open"
	}
	return "admin_auth"
}

func (s *Server) authorizeMetricsScrape(c *gin.Context) bool {
	if token := strings.TrimSpace(s.Cfg.MetricsToken); token != "" {
		got := bearer(c)
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			fail(c, http.StatusUnauthorized, "unauthenticated", "valid metrics bearer token required")
			return false
		}
		return true
	}
	if s.Cfg.Env == "development" {
		return true
	}
	if s.Store == nil {
		fail(c, http.StatusServiceUnavailable, "unavailable", "store unavailable")
		return false
	}
	if tok := bearer(c); tok != "" {
		user, grant, err := s.Store.UserAndTokenByAPIToken(c.Request.Context(), auth.HashToken(tok))
		if err != nil {
			s.authLookup(c, err, "API token is invalid or expired")
			return false
		}
		var scopes []string
		_ = json.Unmarshal(grant.Scopes, &scopes)
		hasAdmin := false
		for _, sc := range scopes {
			if sc == "admin" {
				hasAdmin = true
				break
			}
		}
		if !hasAdmin || roleRank(user.Role) < roleRank("admin") {
			fail(c, http.StatusForbidden, "forbidden", "metrics scrape requires admin role and admin token scope")
			return false
		}
		return true
	}
	if cookie, err := c.Cookie(auth.SessionCookie); err == nil && cookie != "" {
		user, err := s.Store.UserBySession(c.Request.Context(), auth.HashToken(cookie))
		if err != nil {
			s.authLookup(c, err, "session is invalid or expired")
			return false
		}
		if roleRank(user.Role) < roleRank("admin") {
			fail(c, http.StatusForbidden, "forbidden", "metrics scrape requires admin role")
			return false
		}
		return true
	}
	fail(c, http.StatusUnauthorized, "unauthenticated", "metrics scrape requires authentication in production")
	return false
}

func (s *Server) loadOperationalSnapshot(ctx context.Context) (*telemetry.OperationalMetricsSnapshot, bool) {
	if s.Store == nil {
		return nil, false
	}
	scrapeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	op, err := s.Store.OperationalMetrics(scrapeCtx)
	if err != nil {
		return nil, false
	}
	return &telemetry.OperationalMetricsSnapshot{
		Jobs:                   op.Jobs,
		ScanRequests:           op.ScanRequests,
		ScanWorkers:            op.ScanWorkers,
		UpdateRequests:         op.UpdateRequests,
		UpdateWorkers:          op.UpdateWorkers,
		AgentTasks:             op.AgentTasks,
		AgentWorkers:           op.AgentWorkers,
		RemediationPlans:       op.RemediationPlans,
		RiskAcceptances:        op.RiskAcceptances,
		IntelligenceSources:    op.IntelligenceSources,
		ScanArtifacts:          op.ScanArtifacts,
		WorkerPoolCapacity:     op.WorkerPoolCapacity,
		WorkerPoolActiveRuns:   op.WorkerPoolActiveRuns,
		WorkerPoolQueuedScans:  op.WorkerPoolQueuedScans,
		ActiveCredentialGrants: op.ActiveCredentialGrants,
	}, true
}

func (s *Server) prometheusMetrics(c *gin.Context) {
	if !s.authorizeMetricsScrape(c) {
		return
	}
	snap, dbOK := s.loadOperationalSnapshot(c.Request.Context())
	var buf bytes.Buffer
	s.Metrics.WritePrometheus(&buf, s.Started, s.activeTracer().Snapshot(), snap, dbOK)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", buf.Bytes())
}

func (s *Server) observabilityStatus(c *gin.Context) {
	tracerStats := s.activeTracer().Snapshot()
	snap, _ := s.loadOperationalSnapshot(c.Request.Context())

	var (
		jobsQueued, jobsRunning, jobsFailed  int
		scansActive, scanWorkersOnline       int
		updatesActive, updateWorkersOnline   int
		agentTasksActive, agentWorkersOnline int
		activeGrants                         int
	)
	if snap != nil {
		jobsQueued = snap.Jobs["queued"]
		jobsRunning = snap.Jobs["running"]
		jobsFailed = snap.Jobs["failed"]
		scansActive = snap.ScanRequests["queued"] + snap.ScanRequests["running"] + snap.ScanRequests["cancelling"]
		scanWorkersOnline = snap.ScanWorkers["online"]
		updatesActive = snap.UpdateRequests["queued"] + snap.UpdateRequests["running"] + snap.UpdateRequests["proposed"] + snap.UpdateRequests["approved"]
		updateWorkersOnline = snap.UpdateWorkers["online"]
		agentTasksActive = snap.AgentTasks["queued"] + snap.AgentTasks["running"] + snap.AgentTasks["proposed"] + snap.AgentTasks["approved"]
		agentWorkersOnline = snap.AgentWorkers["online"]
		activeGrants = snap.ActiveCredentialGrants
	}

	uptime := time.Since(s.Started).Seconds()
	if uptime < 0 {
		uptime = 0
	}

	var artStatus artifacts.BackendStatus
	if s.Artifacts != nil {
		artStatus = s.Artifacts.Status()
	}
	isLeader, leaderHolder := s.Metrics.SchedulerStatus()
	instanceID := s.Cfg.InstanceID
	if instanceID == "" {
		instanceID = "control-plane"
	}
	jobConc := s.Cfg.JobConcurrency
	if jobConc < 1 {
		jobConc = 1
	}

	c.JSON(http.StatusOK, gin.H{
		"observability": gin.H{
			"service_name":                   tracerStats.ServiceName,
			"instance_id":                    instanceID,
			"region":                         s.Cfg.Region,
			"job_concurrency":                jobConc,
			"is_scheduler_leader":            isLeader,
			"scheduler_leader_holder":        leaderHolder,
			"otlp_enabled":                   tracerStats.OTLPEnabled,
			"otlp_protocol":                  tracerStats.OTLPProtocol,
			"otlp_endpoint":                  tracerStats.OTLPEndpoint,
			"sample_ratio":                   tracerStats.SampleRatio,
			"metrics_auth_mode":              s.metricsAuthMode(),
			"spans_recorded":                 tracerStats.SpansRecorded,
			"spans_exported":                 tracerStats.SpansExported,
			"spans_dropped":                  tracerStats.SpansDropped,
			"export_errors":                  tracerStats.ExportErrors,
			"last_export_at":                 tracerStats.LastExportAt,
			"last_export_error":              tracerStats.LastExportError,
			"uptime_seconds":                 uptime,
			"jobs_queued":                    jobsQueued,
			"jobs_running":                   jobsRunning,
			"jobs_failed":                    jobsFailed,
			"scans_active":                   scansActive,
			"scan_workers_online":            scanWorkersOnline,
			"updates_active":                 updatesActive,
			"update_workers_online":          updateWorkersOnline,
			"agent_tasks_active":             agentTasksActive,
			"agent_workers_online":           agentWorkersOnline,
			"active_credential_grants":       activeGrants,
			"artifact_storage_backend":       artStatus.DefaultBackend,
			"artifact_control_plane_enabled": artStatus.ControlPlaneEnabled,
			"artifact_object_store_enabled":  artStatus.ObjectStoreEnabled,
			"artifact_object_store_endpoint": artStatus.ObjectStoreEndpoint,
			"artifact_object_store_bucket":   artStatus.ObjectStoreBucket,
		},
	})
}
