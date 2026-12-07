package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// DependencyIndexEntry is the cross-project blast-radius view of one exact
// package version enriched with latest-scan vulnerability counts.
type DependencyIndexEntry struct {
	Package         DependencyPackage `json:"package"`
	ProjectCount    int               `json:"project_count"`
	Occurrences     int               `json:"occurrences"`
	DirectCount     int               `json:"direct_count"`
	TransitiveCount int               `json:"transitive_count"`
	UnknownCount    int               `json:"unknown_count"`
	ProjectNames    []string          `json:"project_names"`
	ProjectIDs      []uuid.UUID       `json:"project_ids"`
	VulnCount       int               `json:"vuln_count"`
	MaxSeverity     string            `json:"max_severity"`
	KEVExploited    bool              `json:"kev_exploited"`
	LastUpdatedAt   time.Time         `json:"last_updated_at"`
}

// DependencyEcosystemCount summarizes package inventory and vulnerable counts for one ecosystem.
type DependencyEcosystemCount struct {
	Ecosystem  string `json:"ecosystem"`
	Packages   int    `json:"packages"`
	Vulnerable int    `json:"vulnerable"`
}

// DependencyIndexSummary summarizes portfolio dependency index totals and ecosystems.
type DependencyIndexSummary struct {
	TotalPackages      int                        `json:"total_packages"`
	VulnerablePackages int                        `json:"vulnerable_packages"`
	Ecosystems         []DependencyEcosystemCount `json:"ecosystems"`
}

// DependencyIndexFilter configures filtering and ordering of the dependency index.
type DependencyIndexFilter struct {
	Ecosystem      string
	ProjectID      *uuid.UUID
	Relationship   string
	Query          string
	VulnerableOnly bool
	KEVOnly        bool
	Sort           string
	Limit          int
	Offset         int
}

func validDependencyIndexEcosystem(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "npm", "golang", "pypi", "cargo", "maven", "gem", "composer":
		return true
	default:
		return false
	}
}

// DependencyIndex lists package versions across the latest inventory snapshot
// of every project in the organization.
func (s *Store) DependencyIndex(ctx context.Context, orgID uuid.UUID, ecosystem, query string, limit, offset int) ([]DependencyIndexEntry, int, error) {
	entries, _, total, err := s.DependencyIndexFiltered(ctx, orgID, DependencyIndexFilter{
		Ecosystem: ecosystem,
		Query:     query,
		Limit:     limit,
		Offset:    offset,
	})
	return entries, total, err
}

// DependencyIndexFiltered lists package versions across latest inventory snapshots with
// ecosystem facets, optional vulnerable-only filter, sort ordering, and vulnerability counts.
func (s *Store) DependencyIndexFiltered(ctx context.Context, orgID uuid.UUID, filter DependencyIndexFilter) ([]DependencyIndexEntry, DependencyIndexSummary, int, error) {
	ecosystem := strings.ToLower(strings.TrimSpace(filter.Ecosystem))
	if !validDependencyIndexEcosystem(ecosystem) {
		return nil, DependencyIndexSummary{}, 0, fmt.Errorf("unsupported ecosystem %q", filter.Ecosystem)
	}
	relationship := strings.ToLower(strings.TrimSpace(filter.Relationship))
	switch relationship {
	case "", "direct", "transitive", "unknown":
	default:
		return nil, DependencyIndexSummary{}, 0, fmt.Errorf("unsupported relationship %q", filter.Relationship)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var orderSQL string
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "", "projects":
		orderSQL = "project_count DESC, occurrences DESC, vuln_count DESC, ecosystem, namespace, name, version"
	case "vulns":
		orderSQL = "kev_exploited DESC, max_sev_rank DESC, vuln_count DESC, project_count DESC, name, version"
	case "occurrences":
		orderSQL = "occurrences DESC, project_count DESC, vuln_count DESC, name, version"
	case "name":
		orderSQL = "name ASC, version ASC, ecosystem ASC"
	default:
		return nil, DependencyIndexSummary{}, 0, fmt.Errorf("unsupported sort %q", filter.Sort)
	}

	args := []any{orgID}
	occWhere := ""
	occWhere, args = appendProjectVisibilityFilter(ctx, "$1", "o.project_id", occWhere, args)
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		occWhere += fmt.Sprintf(" AND (lower(p.name) LIKE $%d OR lower(p.namespace) LIKE $%d OR lower(p.purl) LIKE $%d)", pos, pos, pos)
	}

	vulnVisWhere := ""
	vulnVisWhere, args = appendProjectVisibilityFilter(ctx, "$1", "lv.project_id", vulnVisWhere, args)

	projScopeCond := "1=1"
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		projScopeCond = fmt.Sprintf("$%d = ANY(a.project_ids)", len(args))
	}

	baseCTE := `
		WITH latest_snap AS (
			SELECT DISTINCT ON (project_id) id, project_id
			FROM repository_snapshots WHERE org_id=$1
			ORDER BY project_id, created_at DESC
		), latest_vuln AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		), kev_by_finding AS (
			SELECT m.scan_finding_id, bool_or(i.kev_exploited) AS kev_exploited
			FROM intelligence_matches m
			JOIN intelligence_items i ON i.id=m.intelligence_item_id
			WHERE m.org_id=$1
			GROUP BY m.scan_finding_id
		), vuln_by_purl AS (
			SELECT f.package_purl,
				COUNT(DISTINCT f.vulnerability_id)::int AS vuln_count,
				max(CASE upper(f.severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)::int AS max_sev_rank,
				bool_or(COALESCE(kf.kev_exploited, false)) AS kev_exploited
			FROM scan_findings f
			JOIN latest_vuln lv ON lv.scan_run_id = f.scan_run_id
			LEFT JOIN kev_by_finding kf ON kf.scan_finding_id = f.id
			WHERE f.org_id=$1` + vulnVisWhere + `
			GROUP BY f.package_purl
		), pkg_agg AS (
			SELECT p.id, p.org_id, ` + normalizedEcosystemSQLExpr("p.ecosystem") + ` AS ecosystem,
				p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at,
				count(DISTINCT o.project_id)::int AS project_count,
				count(*)::int AS occurrences,
				count(*) FILTER (WHERE o.relationship='direct')::int AS direct_count,
				count(*) FILTER (WHERE o.relationship='transitive')::int AS transitive_count,
				array_agg(DISTINCT o.project_id) AS project_ids,
				jsonb_agg(DISTINCT jsonb_build_object('id', pr.id, 'name', pr.repo_full_name)) AS projects_json,
				max(o.updated_at) AS last_updated_at
			FROM dependency_occurrences o
			JOIN latest_snap latest ON latest.id=o.snapshot_id AND latest.project_id=o.project_id
			JOIN dependency_packages p ON p.id=o.dependency_package_id
			JOIN projects pr ON pr.id=o.project_id AND pr.org_id=o.org_id
			WHERE o.org_id=$1 AND pr.status='active'` + occWhere + `
			GROUP BY p.id, p.org_id, ` + normalizedEcosystemSQLExpr("p.ecosystem") + `, p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at
		), enriched AS (
			SELECT a.*,
				COALESCE(v.vuln_count, 0)::int AS vuln_count,
				COALESCE(v.max_sev_rank, 0)::int AS max_sev_rank,
				COALESCE(v.kev_exploited, false) AS kev_exploited
			FROM pkg_agg a
			LEFT JOIN vuln_by_purl v ON v.package_purl = a.purl
			WHERE ` + projScopeCond + `
		)`

	summary := DependencyIndexSummary{Ecosystems: []DependencyEcosystemCount{}}
	ecoRows, err := s.pool.Query(ctx, baseCTE+`
		SELECT ecosystem, COUNT(*)::int AS packages, COUNT(*) FILTER (WHERE vuln_count > 0)::int AS vulnerable
		FROM enriched
		GROUP BY ecosystem
		ORDER BY packages DESC, ecosystem ASC`, args...)
	if err != nil {
		return nil, DependencyIndexSummary{}, 0, err
	}
	for ecoRows.Next() {
		var ec DependencyEcosystemCount
		if err := ecoRows.Scan(&ec.Ecosystem, &ec.Packages, &ec.Vulnerable); err != nil {
			ecoRows.Close()
			return nil, DependencyIndexSummary{}, 0, err
		}
		summary.TotalPackages += ec.Packages
		summary.VulnerablePackages += ec.Vulnerable
		summary.Ecosystems = append(summary.Ecosystems, ec)
	}
	if err := ecoRows.Err(); err != nil {
		ecoRows.Close()
		return nil, DependencyIndexSummary{}, 0, err
	}
	ecoRows.Close()

	queryArgs := append([]any(nil), args...)
	filteredConds := []string{"1=1"}
	if ecosystem != "" {
		queryArgs = append(queryArgs, ecosystem)
		filteredConds = append(filteredConds, fmt.Sprintf("ecosystem=$%d", len(queryArgs)))
	}
	if filter.VulnerableOnly {
		filteredConds = append(filteredConds, "vuln_count > 0")
	}
	if filter.KEVOnly {
		filteredConds = append(filteredConds, "kev_exploited")
	}
	switch relationship {
	case "direct":
		filteredConds = append(filteredConds, "direct_count > 0")
	case "transitive":
		filteredConds = append(filteredConds, "transitive_count > 0")
	case "unknown":
		filteredConds = append(filteredConds, "(occurrences - direct_count - transitive_count) > 0")
	}

	var total int
	if err := s.pool.QueryRow(ctx, baseCTE+` SELECT count(*)::int FROM enriched WHERE `+strings.Join(filteredConds, " AND "), queryArgs...).Scan(&total); err != nil {
		return nil, DependencyIndexSummary{}, 0, err
	}

	queryArgs = append(queryArgs, limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, baseCTE+`
		SELECT id, org_id, ecosystem, namespace, name, version, purl, created_at, updated_at,
			project_count, occurrences, direct_count, transitive_count, projects_json, vuln_count, max_sev_rank, kev_exploited, last_updated_at
		FROM enriched
		WHERE `+strings.Join(filteredConds, " AND ")+`
		ORDER BY `+orderSQL+`
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, DependencyIndexSummary{}, 0, err
	}
	defer rows.Close()

	out := []DependencyIndexEntry{}
	for rows.Next() {
		var entry DependencyIndexEntry
		var projectsRaw json.RawMessage
		var sevRank int
		if err := rows.Scan(&entry.Package.ID, &entry.Package.OrgID, &entry.Package.Ecosystem,
			&entry.Package.Namespace, &entry.Package.Name, &entry.Package.Version, &entry.Package.PURL,
			&entry.Package.CreatedAt, &entry.Package.UpdatedAt, &entry.ProjectCount, &entry.Occurrences,
			&entry.DirectCount, &entry.TransitiveCount, &projectsRaw, &entry.VulnCount, &sevRank, &entry.KEVExploited, &entry.LastUpdatedAt); err != nil {
			return nil, DependencyIndexSummary{}, 0, err
		}
		if entry.VulnCount > 0 {
			entry.MaxSeverity = severityFromRank(sevRank)
		}
		if unk := entry.Occurrences - entry.DirectCount - entry.TransitiveCount; unk > 0 {
			entry.UnknownCount = unk
		}
		entry.ProjectIDs, entry.ProjectNames = decodeProjectRefs(projectsRaw)
		out = append(out, entry)
	}
	return out, summary, total, rows.Err()
}
