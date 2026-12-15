package api

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/hexu/internal/store"
)

func clampTrendDays(raw string) int {
	days := 30
	if raw != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
			days = n
		}
	}
	if days < 7 {
		days = 7
	}
	if days > 365 {
		days = 365
	}
	return days
}

type trendSummary struct {
	Current             *store.OrgPostureSnapshot `json:"current"`
	Earliest            *store.OrgPostureSnapshot `json:"earliest"`
	DeltaTotalFindings  int                       `json:"delta_total_findings"`
	DeltaCritical       int                       `json:"delta_critical"`
	DeltaHigh           int                       `json:"delta_high"`
	DeltaKEV            int                       `json:"delta_kev"`
	PolicyCompliancePct *float64                  `json:"policy_compliance_pct"`
}

func summarizeTrends(snapshots []store.OrgPostureSnapshot) trendSummary {
	sum := trendSummary{}
	if len(snapshots) == 0 {
		return sum
	}
	current := snapshots[len(snapshots)-1]
	earliest := snapshots[0]
	sum.Current = &current
	sum.Earliest = &earliest
	sum.DeltaTotalFindings = current.TotalFindings - earliest.TotalFindings
	sum.DeltaCritical = current.Critical - earliest.Critical
	sum.DeltaHigh = current.High - earliest.High
	sum.DeltaKEV = current.KEVCount - earliest.KEVCount
	sum.PolicyCompliancePct = current.PolicyCompliancePct()
	return sum
}

func (s *Server) postureTrends(c *gin.Context) {
	user, _ := currentUser(c)
	days := clampTrendDays(c.Query("days"))
	ctx := c.Request.Context()
	today := time.Now().UTC()
	if _, err := s.Store.CaptureOrgPostureSnapshot(ctx, user.OrgID, today); err != nil {
		s.internalError(c, err)
		return
	}
	from := today.AddDate(0, 0, -(days - 1))
	snapshots, err := s.Store.ListOrgPostureSnapshots(ctx, user.OrgID, from, today)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if snapshots == nil {
		snapshots = []store.OrgPostureSnapshot{}
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{
		"days":      days,
		"snapshots": snapshots,
		"summary":   summarizeTrends(snapshots),
	})
}

func (s *Server) capturePostureSnapshot(c *gin.Context) {
	user, _ := currentUser(c)
	snap, err := s.Store.CaptureOrgPostureSnapshot(c.Request.Context(), user.OrgID, time.Now().UTC())
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{"snapshot": snap})
}

type executiveReport struct {
	Schema              string                        `json:"schema"`
	GeneratedAt         time.Time                     `json:"generated_at"`
	Snapshot            store.OrgPostureSnapshot      `json:"snapshot"`
	Summary             trendSummary                  `json:"summary"`
	Days                int                           `json:"days"`
	Snapshots30d        []store.OrgPostureSnapshot    `json:"snapshots_30d"`
	TopProjects         []store.PortfolioProjectRow   `json:"top_projects"`
	TopEcosystems       []store.PortfolioEcosystemRow `json:"top_ecosystems"`
	PolicyCompliancePct *float64                      `json:"policy_compliance_pct"`
}

func (r executiveReport) HasPolicyCompliance() bool { return r.PolicyCompliancePct != nil }

func (r executiveReport) PolicyComplianceValue() float64 {
	if r.PolicyCompliancePct == nil {
		return 0
	}
	return *r.PolicyCompliancePct
}

func derefFloat(v *float64) float64 {
	if v == nil {
		return 0
	}
	return *v
}

const executiveHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HEXU Executive Security Report</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#1c1917;background:#fff}h1{font-size:1.4rem}table{border-collapse:collapse;margin:1rem 0}th,td{border:1px solid #d6d3d1;padding:.4rem .7rem;text-align:left}.kpis{display:flex;gap:1rem;flex-wrap:wrap}.kpi{border:1px solid #d6d3d1;border-radius:.5rem;padding:.7rem 1rem}.kpi strong{display:block;font-size:1.3rem}</style></head>
<body><h1>HEXU Executive Security Report</h1>
<p>Generated {{.GeneratedAt.Format "2006-01-02 15:04 UTC"}} · Snapshot {{.Snapshot.SnapshotDate}}</p>
<div class="kpis">
<div class="kpi"><span>Total findings</span><strong>{{.Snapshot.TotalFindings}}</strong></div>
<div class="kpi"><span>Critical</span><strong>{{.Snapshot.Critical}}</strong></div>
<div class="kpi"><span>High</span><strong>{{.Snapshot.High}}</strong></div>
<div class="kpi"><span>Known exploited (KEV)</span><strong>{{.Snapshot.KEVCount}}</strong></div>
<div class="kpi"><span>Reachable</span><strong>{{.Snapshot.ReachableCount}}</strong></div>
<div class="kpi"><span>Scanned projects</span><strong>{{.Snapshot.ScannedProjects}}/{{.Snapshot.TotalProjects}}</strong></div>
<div class="kpi"><span>Policy compliance</span><strong>{{if .HasPolicyCompliance}}{{printf "%.1f" .PolicyComplianceValue}}%{{else}}—{{end}}</strong></div>
<div class="kpi"><span>Remediated (7d)</span><strong>{{.Snapshot.Remediated7D}}</strong></div>
<div class="kpi"><span>Avg remediation hours</span><strong>{{if .Snapshot.AvgRemediationHours}}{{printf "%.1f" (derefFloat .Snapshot.AvgRemediationHours)}}{{else}}—{{end}}</strong></div>
</div>
<h2>30-day posture deltas</h2>
<p>Findings {{.Summary.DeltaTotalFindings}} · Critical {{.Summary.DeltaCritical}} · High {{.Summary.DeltaHigh}} · KEV {{.Summary.DeltaKEV}}</p>
<h2>Most affected projects</h2>
<table><thead><tr><th>Project</th><th>Findings</th><th>Critical</th><th>High</th><th>KEV</th></tr></thead><tbody>
{{range .TopProjects}}<tr><td>{{.RepoFullName}}</td><td>{{.FindingCount}}</td><td>{{.Critical}}</td><td>{{.High}}</td><td>{{.KEVExploited}}</td></tr>{{end}}
</tbody></table>
<h2>Top ecosystems</h2>
<table><thead><tr><th>Ecosystem</th><th>Findings</th><th>Critical</th><th>High</th><th>Packages</th></tr></thead><tbody>
{{range .TopEcosystems}}<tr><td>{{.Ecosystem}}</td><td>{{.Findings}}</td><td>{{.Critical}}</td><td>{{.High}}</td><td>{{.Packages}}</td></tr>{{end}}
</tbody></table>
<p style="color:#78716c">Computed from latest default-branch scan evidence. No historical scan is aggregated as current.</p>
</body></html>`

func (s *Server) executiveReportHandler(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	today := time.Now().UTC()
	snap, err := s.Store.CaptureOrgPostureSnapshot(ctx, user.OrgID, today)
	if err != nil {
		s.internalError(c, err)
		return
	}
	snapshots, err := s.Store.ListOrgPostureSnapshots(ctx, user.OrgID, today.AddDate(0, 0, -29), today)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if snapshots == nil {
		snapshots = []store.OrgPostureSnapshot{}
	}
	portfolio, err := s.Store.PortfolioReport(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	topProjects := portfolio.Projects
	if len(topProjects) > 10 {
		topProjects = topProjects[:10]
	}
	topEco := portfolio.Ecosystems
	if len(topEco) > 10 {
		topEco = topEco[:10]
	}
	if topProjects == nil {
		topProjects = []store.PortfolioProjectRow{}
	}
	if topEco == nil {
		topEco = []store.PortfolioEcosystemRow{}
	}
	report := executiveReport{
		Schema:              "hexu.report.executive.v1",
		GeneratedAt:         time.Now().UTC(),
		Snapshot:            snap,
		Summary:             summarizeTrends(snapshots),
		Days:                30,
		Snapshots30d:        snapshots,
		TopProjects:         topProjects,
		TopEcosystems:       topEco,
		PolicyCompliancePct: snap.PolicyCompliancePct(),
	}
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "json")))
	c.Header("Cache-Control", "private, no-store")
	if format == "html" {
		tmpl, err := template.New("executive").Funcs(template.FuncMap{"derefFloat": derefFloat}).Parse(executiveHTML)
		if err != nil {
			s.internalError(c, fmt.Errorf("parse executive template: %w", err))
			return
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, report); err != nil {
			s.internalError(c, err)
			return
		}
		c.Header("X-Hexu-Report-Schema", report.Schema)
		c.Data(http.StatusOK, "text/html; charset=utf-8", buf.Bytes())
		return
	}
	if format != "json" {
		fail(c, http.StatusBadRequest, "invalid_format", "format must be json or html")
		return
	}
	c.Header("X-Hexu-Report-Schema", report.Schema)
	c.JSON(http.StatusOK, report)
}
