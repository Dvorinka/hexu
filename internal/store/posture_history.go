package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

// OrgPostureSnapshot is one day's organization posture rollup, computed
// from the latest default-branch scan evidence at capture time.
type OrgPostureSnapshot struct {
	ID                  uuid.UUID `json:"id"`
	OrgID               uuid.UUID `json:"org_id"`
	SnapshotDate        string    `json:"snapshot_date"`
	TotalProjects       int       `json:"total_projects"`
	ScannedProjects     int       `json:"scanned_projects"`
	TotalFindings       int       `json:"total_findings"`
	Critical            int       `json:"critical"`
	High                int       `json:"high"`
	Medium              int       `json:"medium"`
	Low                 int       `json:"low"`
	KEVCount            int       `json:"kev_count"`
	ReachableCount      int       `json:"reachable_count"`
	ImportedCount       int       `json:"imported_count"`
	FixableCount        int       `json:"fixable_count"`
	PolicyPassProjects  int       `json:"policy_pass_projects"`
	PolicyTotalProjects int       `json:"policy_total_projects"`
	Remediated7D        int       `json:"remediated_7d"`
	AvgRemediationHours *float64  `json:"avg_remediation_hours"`
	CapturedAt          time.Time `json:"captured_at"`
}

// PolicyCompliancePct returns the share of evaluated projects whose latest
// policy evaluation passed, or nil when no project has been evaluated.
func (s OrgPostureSnapshot) PolicyCompliancePct() *float64 {
	if s.PolicyTotalProjects <= 0 {
		return nil
	}
	pct := float64(s.PolicyPassProjects) / float64(s.PolicyTotalProjects) * 100
	return &pct
}

const orgPostureSnapshotCols = `id, org_id, snapshot_date, total_projects, scanned_projects, total_findings,
	critical, high, medium, low, kev_count, reachable_count, imported_count, fixable_count,
	policy_pass_projects, policy_total_projects, remediated_7d, avg_remediation_hours, captured_at`

func scanOrgPostureSnapshot(row interface{ Scan(...any) error }) (OrgPostureSnapshot, error) {
	var s OrgPostureSnapshot
	var day time.Time
	if err := row.Scan(&s.ID, &s.OrgID, &day, &s.TotalProjects, &s.ScannedProjects, &s.TotalFindings,
		&s.Critical, &s.High, &s.Medium, &s.Low, &s.KEVCount, &s.ReachableCount, &s.ImportedCount,
		&s.FixableCount, &s.PolicyPassProjects, &s.PolicyTotalProjects, &s.Remediated7D,
		&s.AvgRemediationHours, &s.CapturedAt); err != nil {
		return OrgPostureSnapshot{}, err
	}
	s.SnapshotDate = day.Format("2006-01-02")
	return s, nil
}

// CaptureOrgPostureSnapshot computes posture for snapshotDate from current
// persisted evidence and upserts the (org_id, snapshot_date) row. Finding
// counts come only from the latest default-branch
// 'dependency-vulnerabilities' scan_evidence per project — the same
// DISTINCT ON pattern used by PortfolioReport — never from aggregating
// historical scans. Remediation uses a 7-day window ending at the
// snapshot date (exclusive end = date+1d).
func (s *Store) CaptureOrgPostureSnapshot(ctx context.Context, orgID uuid.UUID, snapshotDate time.Time) (OrgPostureSnapshot, error) {
	day := time.Date(snapshotDate.Year(), snapshotDate.Month(), snapshotDate.Day(), 0, 0, 0, 0, time.UTC)
	windowEnd := day.AddDate(0, 0, 1)
	windowStart := windowEnd.AddDate(0, 0, -7)

	args := []any{orgID, day, windowStart, windowEnd}
	dayPos, startPos, endPos := 2, 3, 4
	projWhere := "p.org_id=$1 AND p.status='active' AND NOT p.archived"
	projWhere, args = appendProjectVisibilityFilter(ctx, "$1", "p.id", projWhere, args)

	q := fmt.Sprintf(`
		WITH visible_projects AS (
			SELECT p.id FROM projects p WHERE %s
		), latest AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		), latest_policy AS (
			SELECT DISTINCT ON (pe.project_id) pe.project_id, pe.verdict
			FROM policy_evaluations pe
			JOIN visible_projects vp ON vp.id = pe.project_id
			WHERE pe.org_id=$1
			ORDER BY pe.project_id, pe.evaluated_at DESC
		), findings AS (
			SELECT
				count(*)::int AS total,
				count(*) FILTER (WHERE upper(f.severity)='CRITICAL')::int AS critical,
				count(*) FILTER (WHERE upper(f.severity)='HIGH')::int AS high,
				count(*) FILTER (WHERE upper(f.severity) IN ('MEDIUM','MODERATE'))::int AS medium,
				count(*) FILTER (WHERE upper(f.severity)='LOW')::int AS low,
				count(*) FILTER (WHERE EXISTS (
					SELECT 1 FROM intelligence_matches m
					JOIN intelligence_items i ON i.id=m.intelligence_item_id
					WHERE m.org_id=$1 AND m.scan_finding_id=f.id AND i.kev_exploited=true
				))::int AS kev,
				count(*) FILTER (WHERE f.reachability='reachable')::int AS reachable,
				count(*) FILTER (WHERE f.reachability='imported')::int AS imported,
				count(*) FILTER (WHERE cardinality(f.fixed_versions)>0 AND f.severity_source <> '%s')::int AS fixable
			FROM latest l
			JOIN scan_findings f ON f.org_id=$1 AND f.scan_run_id=l.scan_run_id
			JOIN visible_projects vp ON vp.id=l.project_id
		), remediated AS (
			SELECT count(*)::int AS n,
				avg(extract(epoch FROM (closed_at-created_at))/3600.0) AS avg_hours
			FROM (
				SELECT created_at, closed_at FROM github_automation_items
				WHERE org_id=$1 AND closed_at IS NOT NULL
					AND closed_at >= $%d AND closed_at < $%d
				UNION ALL
				SELECT created_at, verified_at AS closed_at FROM remediation_plans
				WHERE org_id=$1 AND status='verified' AND verified_at IS NOT NULL
					AND verified_at >= $%d AND verified_at < $%d
			) r
		)
		INSERT INTO org_posture_snapshots (
			org_id, snapshot_date, total_projects, scanned_projects, total_findings,
			critical, high, medium, low, kev_count, reachable_count, imported_count,
			fixable_count, policy_pass_projects, policy_total_projects, remediated_7d,
			avg_remediation_hours, captured_at)
		SELECT $1, $%d::date,
			(SELECT count(*)::int FROM visible_projects),
			(SELECT count(*)::int FROM latest l JOIN visible_projects vp ON vp.id=l.project_id),
			f.total, f.critical, f.high, f.medium, f.low, f.kev, f.reachable, f.imported,
			f.fixable,
			(SELECT count(*)::int FROM latest_policy WHERE verdict='pass'),
			(SELECT count(*)::int FROM latest_policy),
			r.n, r.avg_hours, now()
		FROM findings f CROSS JOIN remediated r
		ON CONFLICT (org_id, snapshot_date) DO UPDATE SET
			total_projects=EXCLUDED.total_projects,
			scanned_projects=EXCLUDED.scanned_projects,
			total_findings=EXCLUDED.total_findings,
			critical=EXCLUDED.critical,
			high=EXCLUDED.high,
			medium=EXCLUDED.medium,
			low=EXCLUDED.low,
			kev_count=EXCLUDED.kev_count,
			reachable_count=EXCLUDED.reachable_count,
			imported_count=EXCLUDED.imported_count,
			fixable_count=EXCLUDED.fixable_count,
			policy_pass_projects=EXCLUDED.policy_pass_projects,
			policy_total_projects=EXCLUDED.policy_total_projects,
			remediated_7d=EXCLUDED.remediated_7d,
			avg_remediation_hours=EXCLUDED.avg_remediation_hours,
			captured_at=now()
		RETURNING `+orgPostureSnapshotCols,
		projWhere, evidence.SeverityInformational, startPos, endPos, startPos, endPos, dayPos)

	return scanOrgPostureSnapshot(s.pool.QueryRow(ctx, q, args...))
}

// ListOrgPostureSnapshots returns snapshots in [from, to] ascending by date.
func (s *Store) ListOrgPostureSnapshots(ctx context.Context, orgID uuid.UUID, fromDate, toDate time.Time) ([]OrgPostureSnapshot, error) {
	from := time.Date(fromDate.Year(), fromDate.Month(), fromDate.Day(), 0, 0, 0, 0, time.UTC)
	to := time.Date(toDate.Year(), toDate.Month(), toDate.Day(), 0, 0, 0, 0, time.UTC)
	rows, err := s.pool.Query(ctx, `
		SELECT `+orgPostureSnapshotCols+`
		FROM org_posture_snapshots
		WHERE org_id=$1 AND snapshot_date >= $2::date AND snapshot_date <= $3::date
		ORDER BY snapshot_date ASC`, orgID, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OrgPostureSnapshot{}
	for rows.Next() {
		snap, err := scanOrgPostureSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}
