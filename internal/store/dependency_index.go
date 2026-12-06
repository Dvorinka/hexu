package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// DependencyIndexEntry is the cross-project blast-radius view of one exact
// package version. It is derived from latest inventory snapshots only.
type DependencyIndexEntry struct {
	Package       DependencyPackage `json:"package"`
	ProjectCount  int               `json:"project_count"`
	Occurrences   int               `json:"occurrences"`
	ProjectNames  []string          `json:"project_names"`
	LastUpdatedAt time.Time         `json:"last_updated_at"`
}

func validDependencyIndexEcosystem(v string) bool {
	switch v {
	case "", "npm", "golang", "pypi", "cargo":
		return true
	default:
		return false
	}
}

// DependencyIndex lists package versions across the latest inventory snapshot
// of every project in the organization. Deleted or superseded snapshots do not
// contribute stale blast-radius rows.
func (s *Store) DependencyIndex(ctx context.Context, orgID uuid.UUID, ecosystem, query string, limit, offset int) ([]DependencyIndexEntry, int, error) {
	if !validDependencyIndexEcosystem(ecosystem) {
		return nil, 0, fmt.Errorf("unsupported ecosystem %q", ecosystem)
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	args := []any{orgID}
	where := ""
	if ecosystem != "" {
		args = append(args, ecosystem)
		where += fmt.Sprintf(" AND p.ecosystem=$%d", len(args))
	}
	if query = strings.TrimSpace(query); query != "" {
		args = append(args, "%"+strings.ToLower(query)+"%")
		where += fmt.Sprintf(" AND (lower(p.name) LIKE $%d OR lower(p.namespace) LIKE $%d OR lower(p.purl) LIKE $%d)", len(args), len(args), len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "o.project_id", where, args)
	base := `
		FROM dependency_occurrences o
		JOIN (
			SELECT DISTINCT ON (project_id) id, project_id
			FROM repository_snapshots WHERE org_id=$1
			ORDER BY project_id, created_at DESC
		) latest ON latest.id=o.snapshot_id AND latest.project_id=o.project_id
		JOIN dependency_packages p ON p.id=o.dependency_package_id
		JOIN projects pr ON pr.id=o.project_id AND pr.org_id=o.org_id
		WHERE o.org_id=$1 AND pr.status='active'` + where + `
		GROUP BY p.id, p.org_id, p.ecosystem, p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1`+base+`) indexed`, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT p.id, p.org_id, p.ecosystem, p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at,
			count(DISTINCT o.project_id)::int, count(*)::int,
			array_agg(DISTINCT pr.repo_full_name), max(o.updated_at)
		`+base+`
		ORDER BY count(DISTINCT o.project_id) DESC, count(*) DESC, p.ecosystem, p.namespace, p.name, p.version
		LIMIT $`+fmt.Sprint(len(args)+1)+` OFFSET $`+fmt.Sprint(len(args)+2), queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []DependencyIndexEntry{}
	for rows.Next() {
		var entry DependencyIndexEntry
		if err := rows.Scan(&entry.Package.ID, &entry.Package.OrgID, &entry.Package.Ecosystem,
			&entry.Package.Namespace, &entry.Package.Name, &entry.Package.Version, &entry.Package.PURL,
			&entry.Package.CreatedAt, &entry.Package.UpdatedAt, &entry.ProjectCount, &entry.Occurrences,
			&entry.ProjectNames, &entry.LastUpdatedAt); err != nil {
			return nil, 0, err
		}
		sort.Strings(entry.ProjectNames)
		out = append(out, entry)
	}
	return out, total, rows.Err()
}
