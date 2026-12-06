package telemetry

import (
	"fmt"
	"io"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var histogramBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type httpMetricKey struct {
	method      string
	route       string
	statusClass string
}

type jobMetricKey struct {
	jobType string
	outcome string
}

type histogramData struct {
	buckets []uint64
	count   uint64
	sum     float64
}

func newHistogramData() *histogramData {
	return &histogramData{buckets: make([]uint64, len(histogramBuckets)+1)}
}

func (h *histogramData) observe(seconds float64) {
	placed := false
	for i, bound := range histogramBuckets {
		if seconds <= bound {
			h.buckets[i]++
			placed = true
			break
		}
	}
	if !placed {
		h.buckets[len(histogramBuckets)]++
	}
	h.count++
	h.sum += seconds
}

func (h *histogramData) clone() histogramData {
	cp := make([]uint64, len(h.buckets))
	copy(cp, h.buckets)
	return histogramData{buckets: cp, count: h.count, sum: h.sum}
}

// OperationalMetricsSnapshot holds live control-plane counts scraped from
// PostgreSQL for Prometheus gauge exposition without coupling telemetry to store.
type OperationalMetricsSnapshot struct {
	Jobs                   map[string]int
	ScanRequests           map[string]int
	ScanWorkers            map[string]int
	UpdateRequests         map[string]int
	UpdateWorkers          map[string]int
	AgentTasks             map[string]int
	AgentWorkers           map[string]int
	RemediationPlans       map[string]int
	RiskAcceptances        map[string]int
	IntelligenceSources    map[string]int
	ScanArtifacts          map[string]int
	WorkerPoolCapacity     map[string]int
	WorkerPoolActiveRuns   map[string]int
	WorkerPoolQueuedScans  map[string]int
	ActiveCredentialGrants int
}

// Metrics tracks HTTP and background-job counters and latency histograms.
type Metrics struct {
	mu                          sync.Mutex
	httpCounts                  map[httpMetricKey]uint64
	httpDurations               map[httpMetricKey]*histogramData
	jobCounts                   map[jobMetricKey]uint64
	jobDurations                map[jobMetricKey]*histogramData
	artifactBackend             string
	artifactControlPlaneEnabled bool
	artifactObjectStoreEnabled  bool
	schedulerIsLeader           bool
	schedulerHolder             string
}

// SetSchedulerLeader records whether this replica holds the control-plane scheduler lease.
func (m *Metrics) SetSchedulerLeader(isLeader bool, holder string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.schedulerIsLeader = isLeader
	m.schedulerHolder = strings.TrimSpace(holder)
	m.mu.Unlock()
}

// SchedulerStatus returns the replica's last observed scheduler leadership state.
func (m *Metrics) SchedulerStatus() (bool, string) {
	if m == nil {
		return false, ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.schedulerIsLeader, m.schedulerHolder
}

// SetArtifactStorageInfo records non-secret active artifact byte-plane storage flags.
func (m *Metrics) SetArtifactStorageInfo(backend string, controlPlaneEnabled, objectStoreEnabled bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.artifactBackend = strings.TrimSpace(backend)
	m.artifactControlPlaneEnabled = controlPlaneEnabled
	m.artifactObjectStoreEnabled = objectStoreEnabled
	m.mu.Unlock()
}

func NewMetrics() *Metrics {
	return &Metrics{
		httpCounts:    make(map[httpMetricKey]uint64),
		httpDurations: make(map[httpMetricKey]*histogramData),
		jobCounts:     make(map[jobMetricKey]uint64),
		jobDurations:  make(map[jobMetricKey]*histogramData),
	}
}

func statusClass(status int) string {
	switch {
	case status >= 500:
		return "5xx"
	case status >= 400:
		return "4xx"
	case status >= 300:
		return "3xx"
	case status >= 200:
		return "2xx"
	default:
		return "1xx"
	}
}

// RecordHTTP records one completed HTTP request with bounded route cardinality.
func (m *Metrics) RecordHTTP(method, route string, status int, d time.Duration) {
	if m == nil {
		return
	}
	if strings.TrimSpace(route) == "" {
		route = "unmatched"
	}
	key := httpMetricKey{method: method, route: route, statusClass: statusClass(status)}
	sec := d.Seconds()
	m.mu.Lock()
	m.httpCounts[key]++
	hist := m.httpDurations[key]
	if hist == nil {
		hist = newHistogramData()
		m.httpDurations[key] = hist
	}
	hist.observe(sec)
	m.mu.Unlock()
}

// RecordJob records one completed internal control-plane job execution.
func (m *Metrics) RecordJob(jobType, outcome string, d time.Duration) {
	if m == nil {
		return
	}
	key := jobMetricKey{jobType: jobType, outcome: outcome}
	sec := d.Seconds()
	m.mu.Lock()
	m.jobCounts[key]++
	hist := m.jobDurations[key]
	if hist == nil {
		hist = newHistogramData()
		m.jobDurations[key] = hist
	}
	hist.observe(sec)
	m.mu.Unlock()
}

// WritePrometheus writes Prometheus 0.0.4 text exposition lines deterministically.
func (m *Metrics) WritePrometheus(w io.Writer, started time.Time, tracerStats TracerStats, db *OperationalMetricsSnapshot, dbOK bool) {
	m.mu.Lock()
	httpKeys := make([]httpMetricKey, 0, len(m.httpCounts))
	for k := range m.httpCounts {
		httpKeys = append(httpKeys, k)
	}
	httpCounts := make(map[httpMetricKey]uint64, len(m.httpCounts))
	httpDurations := make(map[httpMetricKey]histogramData, len(m.httpDurations))
	for k, v := range m.httpCounts {
		httpCounts[k] = v
	}
	for k, h := range m.httpDurations {
		httpDurations[k] = h.clone()
	}

	jobKeys := make([]jobMetricKey, 0, len(m.jobCounts))
	for k := range m.jobCounts {
		jobKeys = append(jobKeys, k)
	}
	jobCounts := make(map[jobMetricKey]uint64, len(m.jobCounts))
	jobDurations := make(map[jobMetricKey]histogramData, len(m.jobDurations))
	for k, v := range m.jobCounts {
		jobCounts[k] = v
	}
	for k, h := range m.jobDurations {
		jobDurations[k] = h.clone()
	}
	artifactBackend := m.artifactBackend
	artifactCP := m.artifactControlPlaneEnabled
	artifactS3 := m.artifactObjectStoreEnabled
	schedulerLeader := m.schedulerIsLeader
	m.mu.Unlock()

	sort.Slice(httpKeys, func(i, j int) bool {
		if httpKeys[i].route != httpKeys[j].route {
			return httpKeys[i].route < httpKeys[j].route
		}
		if httpKeys[i].method != httpKeys[j].method {
			return httpKeys[i].method < httpKeys[j].method
		}
		return httpKeys[i].statusClass < httpKeys[j].statusClass
	})
	sort.Slice(jobKeys, func(i, j int) bool {
		if jobKeys[i].jobType != jobKeys[j].jobType {
			return jobKeys[i].jobType < jobKeys[j].jobType
		}
		return jobKeys[i].outcome < jobKeys[j].outcome
	})

	_, _ = fmt.Fprintln(w, "# HELP hexu_http_requests_total Total HTTP requests handled by hexu-api.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_http_requests_total counter")
	for _, k := range httpKeys {
		_, _ = fmt.Fprintf(w, "hexu_http_requests_total{method=%q,route=%q,status_class=%q} %d\n",
			k.method, k.route, k.statusClass, httpCounts[k])
	}

	_, _ = fmt.Fprintln(w, "# HELP hexu_http_request_duration_seconds HTTP request latency histogram in seconds.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_http_request_duration_seconds histogram")
	for _, k := range httpKeys {
		writeHistogram(w, "hexu_http_request_duration_seconds",
			fmt.Sprintf("method=%q,route=%q,status_class=%q", k.method, k.route, k.statusClass),
			httpDurations[k])
	}

	_, _ = fmt.Fprintln(w, "# HELP hexu_jobs_executed_total Total internal control-plane jobs executed.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_jobs_executed_total counter")
	for _, k := range jobKeys {
		_, _ = fmt.Fprintf(w, "hexu_jobs_executed_total{type=%q,outcome=%q} %d\n",
			k.jobType, k.outcome, jobCounts[k])
	}

	_, _ = fmt.Fprintln(w, "# HELP hexu_job_duration_seconds Control-plane job duration histogram in seconds.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_job_duration_seconds histogram")
	for _, k := range jobKeys {
		writeHistogram(w, "hexu_job_duration_seconds",
			fmt.Sprintf("type=%q,outcome=%q", k.jobType, k.outcome),
			jobDurations[k])
	}

	_, _ = fmt.Fprintln(w, "# HELP hexu_telemetry_spans_recorded_total Total spans recorded by hexu-api.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_telemetry_spans_recorded_total counter")
	_, _ = fmt.Fprintf(w, "hexu_telemetry_spans_recorded_total %d\n", tracerStats.SpansRecorded)

	_, _ = fmt.Fprintln(w, "# HELP hexu_telemetry_spans_exported_total Total spans exported via OTLP/HTTP.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_telemetry_spans_exported_total counter")
	_, _ = fmt.Fprintf(w, "hexu_telemetry_spans_exported_total %d\n", tracerStats.SpansExported)

	_, _ = fmt.Fprintln(w, "# HELP hexu_telemetry_spans_dropped_total Total spans dropped when the export queue was full.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_telemetry_spans_dropped_total counter")
	_, _ = fmt.Fprintf(w, "hexu_telemetry_spans_dropped_total %d\n", tracerStats.SpansDropped)

	_, _ = fmt.Fprintln(w, "# HELP hexu_telemetry_export_errors_total Total OTLP/HTTP export batch failures.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_telemetry_export_errors_total counter")
	_, _ = fmt.Fprintf(w, "hexu_telemetry_export_errors_total %d\n", tracerStats.ExportErrors)

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	uptime := time.Since(started).Seconds()
	if uptime < 0 {
		uptime = 0
	}
	_, _ = fmt.Fprintln(w, "# HELP hexu_process_uptime_seconds Process uptime in seconds.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_process_uptime_seconds gauge")
	_, _ = fmt.Fprintf(w, "hexu_process_uptime_seconds %.3f\n", uptime)

	_, _ = fmt.Fprintln(w, "# HELP hexu_go_goroutines Current number of Go goroutines.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_go_goroutines gauge")
	_, _ = fmt.Fprintf(w, "hexu_go_goroutines %d\n", runtime.NumGoroutine())

	_, _ = fmt.Fprintln(w, "# HELP hexu_go_mem_alloc_bytes Bytes of allocated heap objects.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_go_mem_alloc_bytes gauge")
	_, _ = fmt.Fprintf(w, "hexu_go_mem_alloc_bytes %d\n", mem.Alloc)

	dbFlag := 0
	if dbOK {
		dbFlag = 1
	}
	_, _ = fmt.Fprintln(w, "# HELP hexu_metrics_db_scrape_ok Whether the PostgreSQL operational gauge scrape succeeded.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_metrics_db_scrape_ok gauge")
	_, _ = fmt.Fprintf(w, "hexu_metrics_db_scrape_ok %d\n", dbFlag)

	leaderFlag := 0
	if schedulerLeader {
		leaderFlag = 1
	}
	_, _ = fmt.Fprintln(w, "# HELP hexu_scheduler_is_leader Whether this control-plane replica currently holds the PostgreSQL scheduler leader lease.")
	_, _ = fmt.Fprintln(w, "# TYPE hexu_scheduler_is_leader gauge")
	_, _ = fmt.Fprintf(w, "hexu_scheduler_is_leader %d\n", leaderFlag)

	if artifactBackend != "" {
		_, _ = fmt.Fprintln(w, "# HELP hexu_artifact_storage_info Active HEXU artifact byte-plane storage configuration.")
		_, _ = fmt.Fprintln(w, "# TYPE hexu_artifact_storage_info gauge")
		_, _ = fmt.Fprintf(w, "hexu_artifact_storage_info{backend=%q,control_plane_enabled=%q,object_store_enabled=%q} 1\n",
			artifactBackend, strconv.FormatBool(artifactCP), strconv.FormatBool(artifactS3))
	}

	if db != nil {
		writeStatusGauge(w, "hexu_jobs_by_status", "Control-plane jobs grouped by status.", db.Jobs)
		writeStatusGauge(w, "hexu_scan_requests_by_status", "Scan requests grouped by status.", db.ScanRequests)
		writeStatusGauge(w, "hexu_scan_workers_by_status", "Registered scan workers grouped by status.", db.ScanWorkers)
		writeStatusGauge(w, "hexu_update_requests_by_status", "Update requests grouped by status.", db.UpdateRequests)
		writeStatusGauge(w, "hexu_update_workers_by_status", "Registered update workers grouped by status.", db.UpdateWorkers)
		writeStatusGauge(w, "hexu_agent_tasks_by_status", "Remediation agent tasks grouped by status.", db.AgentTasks)
		writeStatusGauge(w, "hexu_agent_workers_by_status", "Registered remediation agent workers grouped by status.", db.AgentWorkers)
		writeStatusGauge(w, "hexu_remediation_plans_by_status", "Remediation plans grouped by status.", db.RemediationPlans)
		writeStatusGauge(w, "hexu_risk_acceptances_by_status", "Risk acceptance requests grouped by status.", db.RiskAcceptances)
		writeStatusGauge(w, "hexu_intelligence_sources_by_status", "Intelligence mirrors grouped by last sync status.", db.IntelligenceSources)
		writeLabeledGauge(w, "hexu_scan_artifacts_by_storage", "Persisted scan artifact references grouped by storage backend.", "storage", db.ScanArtifacts)
		writeLabeledGauge(w, "hexu_worker_pool_capacity", "Configured online scan worker concurrency slots grouped by worker pool.", "pool", db.WorkerPoolCapacity)
		writeLabeledGauge(w, "hexu_worker_pool_active_runs", "Active running scan attempts grouped by worker pool.", "pool", db.WorkerPoolActiveRuns)
		writeLabeledGauge(w, "hexu_worker_pool_queued_scans", "Queued scan requests waiting to be claimed grouped by worker pool.", "pool", db.WorkerPoolQueuedScans)
		_, _ = fmt.Fprintln(w, "# HELP hexu_active_credential_grants Active unrevoked brokered GitHub credential grants.")
		_, _ = fmt.Fprintln(w, "# TYPE hexu_active_credential_grants gauge")
		_, _ = fmt.Fprintf(w, "hexu_active_credential_grants %d\n", db.ActiveCredentialGrants)
	}
}

func writeHistogram(w io.Writer, metric, labels string, h histogramData) {
	var cumulative uint64
	for i, bound := range histogramBuckets {
		cumulative += h.buckets[i]
		_, _ = fmt.Fprintf(w, "%s_bucket{%s,le=%q} %d\n",
			metric, labels, strconv.FormatFloat(bound, 'g', -1, 64), cumulative)
	}
	cumulative += h.buckets[len(histogramBuckets)]
	_, _ = fmt.Fprintf(w, "%s_bucket{%s,le=\"+Inf\"} %d\n", metric, labels, cumulative)
	_, _ = fmt.Fprintf(w, "%s_sum{%s} %.6f\n", metric, labels, h.sum)
	_, _ = fmt.Fprintf(w, "%s_count{%s} %d\n", metric, labels, h.count)
}

func writeStatusGauge(w io.Writer, metric, help string, counts map[string]int) {
	writeLabeledGauge(w, metric, help, "status", counts)
}

func writeLabeledGauge(w io.Writer, metric, help, labelName string, counts map[string]int) {
	_, _ = fmt.Fprintf(w, "# HELP %s %s\n", metric, help)
	_, _ = fmt.Fprintf(w, "# TYPE %s gauge\n", metric)
	if len(counts) == 0 {
		return
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = fmt.Fprintf(w, "%s{%s=%q} %d\n", metric, labelName, k, counts[k])
	}
}
