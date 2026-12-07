package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// FindingIdentityKey returns the canonical unambiguous identity key for a
// finding across a package PURL, vulnerability ID, and source manifest path.
func FindingIdentityKey(packagePURL, vulnerabilityID, sourcePath string) string {
	return fmt.Sprintf("%d:%s\n%d:%s\n%d:%s\n",
		len(packagePURL), packagePURL,
		len(vulnerabilityID), vulnerabilityID,
		len(sourcePath), sourcePath)
}

// FindingFingerprint returns the SHA-256 hex digest of FindingIdentityKey,
// matching the key stored on persisted finding_assessments.
func FindingFingerprint(packagePURL, vulnerabilityID, sourcePath string) string {
	sum := sha256.Sum256([]byte(FindingIdentityKey(packagePURL, vulnerabilityID, sourcePath)))
	return hex.EncodeToString(sum[:])
}

// FindingIntelligenceSummary captures matched local threat-intelligence signals
// attached to one finding within a persisted scan run.
type FindingIntelligenceSummary struct {
	KEVExploited      bool     `json:"kev_exploited"`
	MaxEPSS           *float64 `json:"max_epss"`
	MaxEPSSPercentile *float64 `json:"max_epss_percentile"`
	MatchedSources    []string `json:"matched_sources"`
}

// PortfolioSummary aggregates org-wide scan, SBOM, finding, KEV, and VEX coverage.
type PortfolioSummary struct {
	ActiveProjects       int `json:"active_projects"`
	ScannedProjects      int `json:"scanned_projects"`
	UnscannedProjects    int `json:"unscanned_projects"`
	SBOMCoveredProjects  int `json:"sbom_covered_projects"`
	TotalFindings        int `json:"total_findings"`
	CriticalFindings     int `json:"critical_findings"`
	HighFindings         int `json:"high_findings"`
	MediumFindings       int `json:"medium_findings"`
	LowFindings          int `json:"low_findings"`
	UnknownFindings      int `json:"unknown_findings"`
	KEVExploitedFindings int `json:"kev_exploited_findings"`
	AssessedFindings     int `json:"assessed_findings"`
	ActiveAssessments    int `json:"active_assessments"`
}

// PortfolioProjectRow summarizes the latest verified posture for one active project.
type PortfolioProjectRow struct {
	ProjectID            uuid.UUID  `json:"project_id"`
	RepoFullName         string     `json:"repo_full_name"`
	DefaultBranch        string     `json:"default_branch"`
	Scanned              bool       `json:"scanned"`
	LatestScanRequestID  *uuid.UUID `json:"latest_scan_request_id"`
	LatestScanFinishedAt *time.Time `json:"latest_scan_finished_at"`
	LatestCommitSHA      string     `json:"latest_commit_sha"`
	HasSBOM              bool       `json:"has_sbom"`
	PackageCount         int        `json:"package_count"`
	FindingCount         int        `json:"finding_count"`
	Critical             int        `json:"critical"`
	High                 int        `json:"high"`
	Medium               int        `json:"medium"`
	Low                  int        `json:"low"`
	Unknown              int        `json:"unknown"`
	Fixable              int        `json:"fixable"`
	KEVExploited         int        `json:"kev_exploited"`
	Assessed             int        `json:"assessed"`
	Truncated            bool       `json:"truncated"`
}

// PortfolioEcosystemRow aggregates active latest-scan exposure by ecosystem.
type PortfolioEcosystemRow struct {
	Ecosystem string `json:"ecosystem"`
	Findings  int    `json:"findings"`
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	Fixable   int    `json:"fixable"`
	Packages  int    `json:"packages"`
}

// PortfolioReportData is the organization-wide compliance posture payload.
type PortfolioReportData struct {
	Schema          string                  `json:"schema"`
	GeneratedAt     time.Time               `json:"generated_at"`
	Summary         PortfolioSummary        `json:"summary"`
	FixableFindings int                     `json:"fixable_findings"`
	Ecosystems      []PortfolioEcosystemRow `json:"ecosystems"`
	Projects        []PortfolioProjectRow   `json:"projects"`
}

// ScanFindingIntelligence returns intelligence match summaries keyed by
// FindingIdentityKey for all matched findings of one persisted scan run.
func (s *Store) ScanFindingIntelligence(ctx context.Context, orgID, scanRunID uuid.UUID) (map[string]FindingIntelligenceSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.package_purl, f.vulnerability_id, f.source_path,
			bool_or(i.kev_exploited),
			max(i.epss_score),
			max(i.epss_percentile),
			array_agg(DISTINCT src.key ORDER BY src.key)
		FROM scan_findings f
		JOIN intelligence_matches m ON m.scan_finding_id = f.id AND m.org_id = $1
		JOIN intelligence_items i ON i.id = m.intelligence_item_id
		JOIN intelligence_sources src ON src.id = i.source_id
		WHERE f.org_id = $1 AND f.scan_run_id = $2
		GROUP BY f.package_purl, f.vulnerability_id, f.source_path`,
		orgID, scanRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]FindingIntelligenceSummary)
	for rows.Next() {
		var purl, vulnID, sourcePath string
		var summary FindingIntelligenceSummary
		if err := rows.Scan(&purl, &vulnID, &sourcePath, &summary.KEVExploited, &summary.MaxEPSS, &summary.MaxEPSSPercentile, &summary.MatchedSources); err != nil {
			return nil, err
		}
		if summary.MatchedSources == nil {
			summary.MatchedSources = []string{}
		}
		out[FindingIdentityKey(purl, vulnID, sourcePath)] = summary
	}
	return out, rows.Err()
}

// PortfolioReport computes an accurate, latest-scan portfolio rollup across all
// active projects in an organization without join fan-out.
func (s *Store) PortfolioReport(ctx context.Context, orgID uuid.UUID) (PortfolioReportData, error) {
	out := PortfolioReportData{
		Schema:      "hexu.report.portfolio.v1",
		GeneratedAt: time.Now().UTC(),
		Ecosystems:  []PortfolioEcosystemRow{},
		Projects:    []PortfolioProjectRow{},
	}
	args := []any{orgID}
	where := "p.org_id = $1 AND p.status = 'active'"
	where, args = appendProjectVisibilityFilter(ctx, "$1", "p.id", where, args)
	rows, err := s.pool.Query(ctx, `
		WITH latest_vuln AS (
			SELECT DISTINCT ON (e.project_id)
				e.project_id,
				e.scan_run_id,
				e.scan_request_id,
				e.finished_at,
				e.package_count,
				e.finding_count,
				e.truncated,
				COALESCE(r.target->>'reference', '') AS commit_sha
			FROM scan_evidence e
			JOIN scan_requests r ON r.id = e.scan_request_id
			WHERE e.org_id = $1 AND e.scan_type = 'dependency-vulnerabilities'
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		), latest_sbom AS (
			SELECT DISTINCT ON (e.project_id)
				e.project_id,
				e.package_count
			FROM scan_evidence e
			WHERE e.org_id = $1 AND e.scan_type IN ('sbom-analysis', 'dependency-vulnerabilities')
			ORDER BY e.project_id, (e.scan_type = 'sbom-analysis') DESC, e.finished_at DESC, e.created_at DESC
		), finding_stats AS (
			SELECT
				lv.project_id,
				count(*) FILTER (WHERE upper(f.severity) = 'CRITICAL')::int AS critical,
				count(*) FILTER (WHERE upper(f.severity) = 'HIGH')::int AS high,
				count(*) FILTER (WHERE upper(f.severity) IN ('MEDIUM', 'MODERATE'))::int AS medium,
				count(*) FILTER (WHERE upper(f.severity) = 'LOW')::int AS low,
				count(*) FILTER (WHERE upper(f.severity) NOT IN ('CRITICAL', 'HIGH', 'MEDIUM', 'MODERATE', 'LOW'))::int AS unknown,
				count(*) FILTER (WHERE cardinality(f.fixed_versions) > 0)::int AS fixable,
				count(*) FILTER (WHERE EXISTS (
					SELECT 1 FROM intelligence_matches m
					JOIN intelligence_items i ON i.id = m.intelligence_item_id
					WHERE m.org_id = $1 AND m.scan_finding_id = f.id AND i.kev_exploited = true
				))::int AS kev_exploited,
				count(*) FILTER (WHERE EXISTS (
					SELECT 1 FROM finding_assessments fa
					WHERE fa.org_id = $1
						AND fa.project_id = lv.project_id
						AND fa.vulnerability_id = f.vulnerability_id
						AND fa.package_purl = f.package_purl
						AND fa.source_path = f.source_path
						AND (fa.expires_at IS NULL OR fa.expires_at > now())
				))::int AS assessed
			FROM latest_vuln lv
			JOIN scan_findings f ON f.org_id = $1 AND f.scan_run_id = lv.scan_run_id
			GROUP BY lv.project_id
		)
		SELECT
			p.id,
			p.repo_full_name,
			p.default_branch,
			(lv.scan_run_id IS NOT NULL) AS scanned,
			lv.scan_request_id,
			lv.finished_at,
			COALESCE(lv.commit_sha, '') AS latest_commit_sha,
			(ls.project_id IS NOT NULL) AS has_sbom,
			COALESCE(lv.package_count, ls.package_count, 0)::int AS package_count,
			COALESCE(lv.finding_count, 0)::int AS finding_count,
			COALESCE(fs.critical, 0)::int AS critical,
			COALESCE(fs.high, 0)::int AS high,
			COALESCE(fs.medium, 0)::int AS medium,
			COALESCE(fs.low, 0)::int AS low,
			COALESCE(fs.unknown, 0)::int AS unknown,
			COALESCE(fs.fixable, 0)::int AS fixable,
			COALESCE(fs.kev_exploited, 0)::int AS kev_exploited,
			COALESCE(fs.assessed, 0)::int AS assessed,
			COALESCE(lv.truncated, false) AS truncated
		FROM projects p
		LEFT JOIN latest_vuln lv ON lv.project_id = p.id
		LEFT JOIN latest_sbom ls ON ls.project_id = p.id
		LEFT JOIN finding_stats fs ON fs.project_id = p.id
		WHERE `+where+`
		ORDER BY COALESCE(fs.kev_exploited, 0) DESC,
			COALESCE(fs.critical, 0) DESC,
			COALESCE(fs.high, 0) DESC,
			COALESCE(lv.finding_count, 0) DESC,
			p.repo_full_name ASC`, args...)
	if err != nil {
		return PortfolioReportData{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var row PortfolioProjectRow
		if err := rows.Scan(
			&row.ProjectID, &row.RepoFullName, &row.DefaultBranch, &row.Scanned,
			&row.LatestScanRequestID, &row.LatestScanFinishedAt, &row.LatestCommitSHA,
			&row.HasSBOM, &row.PackageCount, &row.FindingCount,
			&row.Critical, &row.High, &row.Medium, &row.Low, &row.Unknown, &row.Fixable,
			&row.KEVExploited, &row.Assessed, &row.Truncated,
		); err != nil {
			return PortfolioReportData{}, err
		}
		out.FixableFindings += row.Fixable
		out.Projects = append(out.Projects, row)
	}
	if err := rows.Err(); err != nil {
		return PortfolioReportData{}, err
	}
	ecoWhere := "p.org_id = $1 AND p.status = 'active'"
	ecoArgs := []any{orgID}
	ecoWhere, ecoArgs = appendProjectVisibilityFilter(ctx, "$1", "p.id", ecoWhere, ecoArgs)
	ecoRows, err := s.pool.Query(ctx, `
		WITH latest_vuln AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			JOIN projects p ON p.id = e.project_id
			WHERE e.org_id = $1 AND e.scan_type = 'dependency-vulnerabilities' AND `+ecoWhere+`
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		)
		SELECT `+normalizedEcosystemSQLExpr("f.ecosystem")+` AS eco,
			COUNT(*)::int AS findings,
			COUNT(*) FILTER (WHERE upper(f.severity) = 'CRITICAL')::int AS critical,
			COUNT(*) FILTER (WHERE upper(f.severity) = 'HIGH')::int AS high,
			COUNT(*) FILTER (WHERE cardinality(f.fixed_versions) > 0)::int AS fixable,
			COUNT(DISTINCT (lv.project_id, f.package_name, f.package_version, f.source_path))::int AS packages
		FROM latest_vuln lv
		JOIN scan_findings f ON f.org_id = $1 AND f.scan_run_id = lv.scan_run_id
		GROUP BY eco
		ORDER BY findings DESC, eco ASC`, ecoArgs...)
	if err != nil {
		return PortfolioReportData{}, err
	}
	for ecoRows.Next() {
		var er PortfolioEcosystemRow
		if err := ecoRows.Scan(&er.Ecosystem, &er.Findings, &er.Critical, &er.High, &er.Fixable, &er.Packages); err != nil {
			ecoRows.Close()
			return PortfolioReportData{}, err
		}
		out.Ecosystems = append(out.Ecosystems, er)
	}
	if err := ecoRows.Err(); err != nil {
		ecoRows.Close()
		return PortfolioReportData{}, err
	}
	ecoRows.Close()
	assessWhere := "fa.org_id = $1 AND p.org_id = $1 AND p.status = 'active' AND (fa.expires_at IS NULL OR fa.expires_at > now())"
	assessArgs := []any{orgID}
	assessWhere, assessArgs = appendProjectVisibilityFilter(ctx, "$1", "p.id", assessWhere, assessArgs)
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int
		FROM finding_assessments fa
		JOIN projects p ON p.id = fa.project_id
		WHERE `+assessWhere, assessArgs...).Scan(&out.Summary.ActiveAssessments); err != nil {
		return PortfolioReportData{}, err
	}
	out.Summary.ActiveProjects = len(out.Projects)
	for _, row := range out.Projects {
		if row.Scanned {
			out.Summary.ScannedProjects++
		} else {
			out.Summary.UnscannedProjects++
		}
		if row.HasSBOM {
			out.Summary.SBOMCoveredProjects++
		}
		out.Summary.TotalFindings += row.FindingCount
		out.Summary.CriticalFindings += row.Critical
		out.Summary.HighFindings += row.High
		out.Summary.MediumFindings += row.Medium
		out.Summary.LowFindings += row.Low
		out.Summary.UnknownFindings += row.Unknown
		out.Summary.KEVExploitedFindings += row.KEVExploited
		out.Summary.AssessedFindings += row.Assessed
	}
	return out, nil
}
