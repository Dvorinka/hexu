package store

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/deps"
	"github.com/google/uuid"
)

// DependencyPackage is the canonical package identity for one PURL inside an org.
type DependencyPackage struct {
	ID        uuid.UUID `json:"id"`
	OrgID     uuid.UUID `json:"org_id"`
	Ecosystem string    `json:"ecosystem"`
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	PURL      string    `json:"purl"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// DependencyOccurrenceInput is the validated parser output for one occurrence.
type DependencyOccurrenceInput struct {
	Ecosystem       string
	Namespace       string
	Name            string
	Version         string
	PURL            string
	Relationship    string
	Scope           string
	Requirement     string
	ResolvedVersion string
	Integrity       string
	Locator         string
	ParentLocator   string
	Depth           *int
	Parser          string
	Evidence        map[string]string
}

// DependencyOccurrence is one dependency observation tied to immutable file evidence.
type DependencyOccurrence struct {
	ID                  uuid.UUID         `json:"id"`
	OrgID               uuid.UUID         `json:"org_id"`
	ProjectID           uuid.UUID         `json:"project_id"`
	SnapshotID          uuid.UUID         `json:"snapshot_id"`
	FileEntryID         uuid.UUID         `json:"file_entry_id"`
	ManifestIngestionID uuid.UUID         `json:"manifest_ingestion_id"`
	DependencyPackageID uuid.UUID         `json:"dependency_package_id"`
	Relationship        string            `json:"relationship"`
	Scope               string            `json:"scope"`
	Requirement         string            `json:"requirement"`
	ResolvedVersion     string            `json:"resolved_version"`
	Integrity           string            `json:"integrity"`
	Locator             string            `json:"locator"`
	ParentLocator       string            `json:"parent_locator"`
	Depth               *int              `json:"depth"`
	Parser              string            `json:"parser"`
	Evidence            json.RawMessage   `json:"evidence"`
	Package             DependencyPackage `json:"package"`
	CreatedAt           time.Time         `json:"created_at"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

const dependencyOccurrenceCols = `o.id, o.org_id, o.project_id, o.snapshot_id, o.file_entry_id,
	o.manifest_ingestion_id, o.dependency_package_id, o.relationship, o.scope, o.requirement,
	o.resolved_version, o.integrity, o.locator, o.parent_locator, o.depth, o.parser, o.evidence,
	o.created_at, o.updated_at`

// ReplaceDependencyOccurrences atomically replaces all parser output for one
// ingestion. Replacement is idempotent, so a retried job cannot duplicate rows.
//
// Persistence is set-based regardless of batch size: inputs are staged with
// pgx.CopyFrom into transaction-local temporary tables, then merged with two
// set-wise upserts, so the statement count stays constant (delete, project
// lookup, two staging creates, two copies, two merges) even for tens of
// thousands of packages.
func (s *Store) ReplaceDependencyOccurrences(ctx context.Context, ingestion ManifestFileIngestion, inputs []DependencyOccurrenceInput) error {
	for i, input := range inputs {
		if input.PURL == "" || input.Locator == "" || input.Parser == "" {
			return fmt.Errorf("dependency occurrence %d is missing purl, locator, or parser", i)
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM dependency_occurrences WHERE manifest_ingestion_id=$1`, ingestion.ID); err != nil {
		return fmt.Errorf("clear prior dependency occurrences: %w", err)
	}
	var projectID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT project_id FROM repository_snapshots WHERE id=$1 AND org_id=$2`, ingestion.SnapshotID, ingestion.OrgID).Scan(&projectID); err != nil {
		return fmt.Errorf("resolve dependency ingestion project: %w", err)
	}
	if len(inputs) == 0 {
		return tx.Commit(ctx)
	}

	// Duplicate locators keep the last declaration, matching the previous
	// row-by-row upsert order, and avoid a single statement affecting the
	// same conflict target twice.
	lastByLocator := map[string]int{}
	for i, input := range inputs {
		lastByLocator[input.Locator] = i
	}
	if len(lastByLocator) != len(inputs) {
		deduped := make([]DependencyOccurrenceInput, 0, len(lastByLocator))
		for i, input := range inputs {
			if lastByLocator[input.Locator] == i {
				deduped = append(deduped, input)
			}
		}
		inputs = deduped
	}

	// Deduplicate canonical packages by PURL, keeping the first declaration.
	packageInputs := make([]DependencyOccurrenceInput, 0, len(inputs))
	seenPURL := map[string]struct{}{}
	for _, input := range inputs {
		if _, ok := seenPURL[input.PURL]; ok {
			continue
		}
		seenPURL[input.PURL] = struct{}{}
		packageInputs = append(packageInputs, input)
	}
	// Evidence belongs to occurrences; marshaling it up front keeps the
	// CopyFrom row builder infallible.
	evidenceJSON := make([]string, len(inputs))
	for i, input := range inputs {
		if len(input.Evidence) == 0 {
			evidenceJSON[i] = `{}`
			continue
		}
		encoded, err := json.Marshal(input.Evidence)
		if err != nil {
			return fmt.Errorf("marshal dependency evidence %d: %w", i, err)
		}
		evidenceJSON[i] = string(encoded)
	}

	if _, err := tx.Exec(ctx, `
		CREATE TEMPORARY TABLE hexu_dep_packages_stage (
			ecosystem text NOT NULL,
			namespace text NOT NULL,
			name text NOT NULL,
			version text NOT NULL,
			purl text NOT NULL
		) ON COMMIT DROP`); err != nil {
		return fmt.Errorf("create dependency package staging table: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"hexu_dep_packages_stage"},
		[]string{"ecosystem", "namespace", "name", "version", "purl"},
		pgx.CopyFromSlice(len(packageInputs), func(i int) ([]any, error) {
			in := packageInputs[i]
			return []any{in.Ecosystem, in.Namespace, in.Name, in.Version, in.PURL}, nil
		})); err != nil {
		return fmt.Errorf("stage dependency packages: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO dependency_packages (org_id, ecosystem, namespace, name, version, purl)
		SELECT $1, ecosystem, namespace, name, version, purl
		FROM hexu_dep_packages_stage
		ON CONFLICT (org_id, purl) DO UPDATE SET updated_at=now()`, ingestion.OrgID); err != nil {
		return fmt.Errorf("merge dependency packages: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		CREATE TEMPORARY TABLE hexu_dep_occurrences_stage (
			purl text NOT NULL,
			relationship text NOT NULL,
			scope text NOT NULL,
			requirement text NOT NULL,
			resolved_version text NOT NULL,
			integrity text NOT NULL,
			locator text NOT NULL,
			parent_locator text NOT NULL,
			depth integer,
			parser text NOT NULL,
			evidence jsonb NOT NULL
		) ON COMMIT DROP`); err != nil {
		return fmt.Errorf("create dependency occurrence staging table: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"hexu_dep_occurrences_stage"},
		[]string{"purl", "relationship", "scope", "requirement", "resolved_version", "integrity", "locator", "parent_locator", "depth", "parser", "evidence"},
		pgx.CopyFromSlice(len(inputs), func(i int) ([]any, error) {
			in := inputs[i]
			return []any{
				in.PURL, in.Relationship, in.Scope, in.Requirement, in.ResolvedVersion,
				in.Integrity, in.Locator, in.ParentLocator, nullableIntDepth(in.Depth), in.Parser, evidenceJSON[i],
			}, nil
		})); err != nil {
		return fmt.Errorf("stage dependency occurrences: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO dependency_occurrences (org_id, project_id, snapshot_id, file_entry_id,
			manifest_ingestion_id, dependency_package_id, relationship, scope, requirement,
			resolved_version, integrity, locator, parent_locator, depth, parser, evidence)
		SELECT $1, $2, $3, $4, $5, p.id, s.relationship, s.scope, s.requirement,
			s.resolved_version, s.integrity, s.locator, s.parent_locator, s.depth, s.parser, s.evidence
		FROM hexu_dep_occurrences_stage s
		JOIN dependency_packages p ON p.org_id=$1 AND p.purl=s.purl
		ON CONFLICT (manifest_ingestion_id, locator) DO UPDATE SET
			dependency_package_id=EXCLUDED.dependency_package_id,
			relationship=EXCLUDED.relationship,
			scope=EXCLUDED.scope,
			requirement=EXCLUDED.requirement,
			resolved_version=EXCLUDED.resolved_version,
			integrity=EXCLUDED.integrity,
			parent_locator=EXCLUDED.parent_locator,
			depth=EXCLUDED.depth,
			parser=EXCLUDED.parser,
			evidence=EXCLUDED.evidence,
			updated_at=now()`,
		ingestion.OrgID, projectID, ingestion.SnapshotID, ingestion.FileEntryID, ingestion.ID); err != nil {
		return fmt.Errorf("merge dependency occurrences: %w", err)
	}
	return tx.Commit(ctx)
}

func nullableIntDepth(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}

// SnapshotDependenciesFilter configures server-side filtering and pagination of a
// project snapshot's dependency occurrences.
type SnapshotDependenciesFilter struct {
	Query        string
	Ecosystem    string
	Relationship string
	FileEntryID  *uuid.UUID
	Limit        int
	Offset       int
}

// DependenciesForSnapshot lists normalized occurrences for one snapshot with a bounded page.
func (s *Store) DependenciesForSnapshot(ctx context.Context, orgID, projectID, snapshotID uuid.UUID, limit, offset int) ([]DependencyOccurrence, int, error) {
	return s.DependenciesForSnapshotFiltered(ctx, orgID, projectID, snapshotID, SnapshotDependenciesFilter{
		Limit:  limit,
		Offset: offset,
	})
}

// DependenciesForSnapshotFiltered lists filtered normalized occurrences for one snapshot with a bounded page.
func (s *Store) DependenciesForSnapshotFiltered(ctx context.Context, orgID, projectID, snapshotID uuid.UUID, filter SnapshotDependenciesFilter) ([]DependencyOccurrence, int, error) {
	relationship := strings.ToLower(strings.TrimSpace(filter.Relationship))
	switch relationship {
	case "", "direct", "transitive", "unknown":
	default:
		return nil, 0, fmt.Errorf("unsupported relationship %q", filter.Relationship)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	args := []any{orgID, projectID, snapshotID}
	conds := []string{"o.org_id=$1", "o.project_id=$2", "o.snapshot_id=$3"}
	if filter.FileEntryID != nil {
		args = append(args, *filter.FileEntryID)
		conds = append(conds, fmt.Sprintf("o.file_entry_id=$%d", len(args)))
	}
	if relationship != "" {
		args = append(args, relationship)
		conds = append(conds, fmt.Sprintf("o.relationship=$%d", len(args)))
	}
	if eco := normalizePortfolioEcosystemFilter(filter.Ecosystem); eco != "" {
		args = append(args, eco)
		conds = append(conds, fmt.Sprintf("%s=$%d", normalizedEcosystemSQLExpr("p.ecosystem"), len(args)))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		conds = append(conds, fmt.Sprintf("(lower(p.name) LIKE $%d OR lower(p.namespace) LIKE $%d OR lower(p.purl) LIKE $%d OR lower(o.resolved_version) LIKE $%d)", pos, pos, pos, pos))
	}
	whereSQL := strings.Join(conds, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)
		FROM dependency_occurrences o
		JOIN dependency_packages p ON p.id = o.dependency_package_id
		WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(pageArgs) - 1
	offsetPos := len(pageArgs)
	rows, err := s.pool.Query(ctx, `
		SELECT `+dependencyOccurrenceCols+`,
			p.id, p.org_id, p.ecosystem, p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at
		FROM dependency_occurrences o
		JOIN dependency_packages p ON p.id = o.dependency_package_id
		WHERE `+whereSQL+`
		ORDER BY p.ecosystem, p.namespace, p.name, p.version, o.locator, o.id
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []DependencyOccurrence{}
	for rows.Next() {
		var occurrence DependencyOccurrence
		if err := rows.Scan(&occurrence.ID, &occurrence.OrgID, &occurrence.ProjectID, &occurrence.SnapshotID,
			&occurrence.FileEntryID, &occurrence.ManifestIngestionID, &occurrence.DependencyPackageID,
			&occurrence.Relationship, &occurrence.Scope, &occurrence.Requirement, &occurrence.ResolvedVersion,
			&occurrence.Integrity, &occurrence.Locator, &occurrence.ParentLocator, &occurrence.Depth,
			&occurrence.Parser, &occurrence.Evidence, &occurrence.CreatedAt, &occurrence.UpdatedAt,
			&occurrence.Package.ID, &occurrence.Package.OrgID, &occurrence.Package.Ecosystem,
			&occurrence.Package.Namespace, &occurrence.Package.Name, &occurrence.Package.Version,
			&occurrence.Package.PURL, &occurrence.Package.CreatedAt, &occurrence.Package.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, occurrence)
	}
	return out, total, rows.Err()
}

// DependencySummary aggregates dependency counts for one snapshot.
func (s *Store) DependencySummary(ctx context.Context, orgID, projectID, snapshotID uuid.UUID) (map[string]int, error) {
	out := map[string]int{
		"total": 0, "direct": 0, "transitive": 0, "unknown": 0,
		"npm": 0, "golang": 0, "pypi": 0, "cargo": 0,
		"maven": 0, "gem": 0, "composer": 0,
	}
	rows, err := s.pool.Query(ctx, `
		SELECT p.ecosystem, o.relationship, count(*)
		FROM dependency_occurrences o
		JOIN dependency_packages p ON p.id = o.dependency_package_id
		WHERE o.org_id=$1 AND o.project_id=$2 AND o.snapshot_id=$3
		GROUP BY p.ecosystem, o.relationship`, orgID, projectID, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ecosystem, relationship string
		var count int
		if err := rows.Scan(&ecosystem, &relationship, &count); err != nil {
			return nil, err
		}
		out["total"] += count
		out[ecosystem] += count
		out[relationship] += count
	}
	return out, rows.Err()
}

// DependencyCountByIngestion returns normalized-row counts keyed by ingestion id.
func (s *Store) DependencyCountByIngestion(ctx context.Context, orgID, snapshotID uuid.UUID) (map[uuid.UUID]int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT manifest_ingestion_id, count(*) FROM dependency_occurrences
		WHERE org_id=$1 AND snapshot_id=$2
		GROUP BY manifest_ingestion_id`, orgID, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]int{}
	for rows.Next() {
		var id uuid.UUID
		var count int
		if err := rows.Scan(&id, &count); err != nil {
			return nil, err
		}
		out[id] = count
	}
	return out, rows.Err()
}

// DependencyGraphNode represents one package occurrence node in a repository snapshot graph.
type DependencyGraphNode struct {
	ID                  uuid.UUID `json:"id"`
	ManifestIngestionID uuid.UUID `json:"manifest_ingestion_id"`
	Ecosystem           string    `json:"ecosystem"`
	Namespace           string    `json:"namespace"`
	Name                string    `json:"name"`
	Version             string    `json:"version"`
	ResolvedVersion     string    `json:"resolved_version"`
	PURL                string    `json:"purl"`
	Relationship        string    `json:"relationship"`
	Scope               string    `json:"scope"`
	Locator             string    `json:"locator"`
	ParentLocator       string    `json:"parent_locator"`
	Depth               *int      `json:"depth"`
	License             string    `json:"license,omitempty"`
}

// DependencyGraphEdge links a parent node to a child node within the same manifest ingestion.
type DependencyGraphEdge struct {
	SourceID            uuid.UUID `json:"source_id"`
	TargetID            uuid.UUID `json:"target_id"`
	ManifestIngestionID uuid.UUID `json:"manifest_ingestion_id"`
}

// DependencyGraphData returns bounded graph nodes, verified edges, and exact snapshot counts.
type DependencyGraphData struct {
	Nodes           []DependencyGraphNode `json:"nodes"`
	Edges           []DependencyGraphEdge `json:"edges"`
	LicenseCounts   map[string]int        `json:"license_counts"`
	TotalNodes      int                   `json:"total_nodes"`
	DirectCount     int                   `json:"direct_count"`
	TransitiveCount int                   `json:"transitive_count"`
	Truncated       bool                  `json:"truncated"`
}

// DependencyGraphForSnapshot builds a verified dependency graph and exact license breakdown
// from persisted occurrences for one org/project snapshot without fabricating edges or licenses.
func (s *Store) DependencyGraphForSnapshot(ctx context.Context, orgID, projectID, snapshotID uuid.UUID, limit int) (DependencyGraphData, error) {
	if limit <= 0 || limit > 2000 {
		limit = 2000
	}
	out := DependencyGraphData{
		Nodes:         []DependencyGraphNode{},
		Edges:         []DependencyGraphEdge{},
		LicenseCounts: map[string]int{},
	}

	if err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE relationship = 'direct')::int,
			COUNT(*) FILTER (WHERE relationship = 'transitive')::int
		FROM dependency_occurrences
		WHERE org_id=$1 AND project_id=$2 AND snapshot_id=$3`,
		orgID, projectID, snapshotID).Scan(&out.TotalNodes, &out.DirectCount, &out.TransitiveCount); err != nil {
		return out, err
	}
	if out.TotalNodes == 0 {
		return out, nil
	}

	licRows, err := s.pool.Query(ctx, `
		SELECT COALESCE(NULLIF(TRIM(evidence->>'license'), ''), 'unreported'), COUNT(*)::int
		FROM dependency_occurrences
		WHERE org_id=$1 AND project_id=$2 AND snapshot_id=$3
		GROUP BY 1`, orgID, projectID, snapshotID)
	if err != nil {
		return out, err
	}
	defer licRows.Close()
	for licRows.Next() {
		var license string
		var count int
		if err := licRows.Scan(&license, &count); err != nil {
			return out, err
		}
		out.LicenseCounts[license] = count
	}
	if err := licRows.Err(); err != nil {
		return out, err
	}

	nodeRows, err := s.pool.Query(ctx, `
		SELECT
			o.id, o.manifest_ingestion_id, p.ecosystem, p.namespace, p.name, p.version,
			o.resolved_version, p.purl, o.relationship, o.scope, o.locator, o.parent_locator,
			o.depth, COALESCE(NULLIF(TRIM(o.evidence->>'license'), ''), '')
		FROM dependency_occurrences o
		JOIN dependency_packages p ON p.id = o.dependency_package_id
		WHERE o.org_id=$1 AND o.project_id=$2 AND o.snapshot_id=$3
		ORDER BY COALESCE(o.depth, 999999) ASC, p.name ASC, o.id ASC
		LIMIT $4`, orgID, projectID, snapshotID, limit)
	if err != nil {
		return out, err
	}
	defer nodeRows.Close()

	type locatorKey struct {
		ingestionID uuid.UUID
		locator     string
	}
	index := map[locatorKey]uuid.UUID{}
	for nodeRows.Next() {
		var node DependencyGraphNode
		if err := nodeRows.Scan(
			&node.ID, &node.ManifestIngestionID, &node.Ecosystem, &node.Namespace, &node.Name, &node.Version,
			&node.ResolvedVersion, &node.PURL, &node.Relationship, &node.Scope, &node.Locator, &node.ParentLocator,
			&node.Depth, &node.License,
		); err != nil {
			return out, err
		}
		out.Nodes = append(out.Nodes, node)
		index[locatorKey{ingestionID: node.ManifestIngestionID, locator: node.Locator}] = node.ID
	}
	if err := nodeRows.Err(); err != nil {
		return out, err
	}

	for _, node := range out.Nodes {
		if node.ParentLocator == "" {
			continue
		}
		parentID, ok := index[locatorKey{ingestionID: node.ManifestIngestionID, locator: node.ParentLocator}]
		if !ok || parentID == node.ID {
			continue
		}
		out.Edges = append(out.Edges, DependencyGraphEdge{
			SourceID:            parentID,
			TargetID:            node.ID,
			ManifestIngestionID: node.ManifestIngestionID,
		})
	}
	out.Truncated = out.TotalNodes > len(out.Nodes)
	return out, nil
}

// SnapshotPackageRef is one resolved PURL-backed dependency occurrence paired with its file path.
type SnapshotPackageRef struct {
	Ecosystem        string
	Name             string
	Version          string
	PURL             string
	SourcePath       string
	SourceType       string
	DependencyGroups []string
}

// SnapshotPackagesWithPaths loads up to 20,000 deduplicated PURL-backed packages
// with exact versions and source paths for one project snapshot.
func (s *Store) SnapshotPackagesWithPaths(ctx context.Context, orgID, projectID, snapshotID uuid.UUID) ([]SnapshotPackageRef, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (p.purl, rfe.path)
			p.ecosystem,
			CASE WHEN p.namespace <> '' THEN p.namespace || '/' || p.name ELSE p.name END,
			COALESCE(NULLIF(TRIM(o.resolved_version), ''), p.version),
			p.purl,
			rfe.path,
			CASE WHEN rfe.file_kind IN ('lockfile', 'manifest') THEN rfe.file_kind ELSE 'lockfile' END,
			o.scope
		FROM dependency_occurrences o
		JOIN dependency_packages p ON p.id = o.dependency_package_id
		JOIN repository_file_entries rfe ON rfe.id = o.file_entry_id
		WHERE o.org_id=$1 AND o.project_id=$2 AND o.snapshot_id=$3
			AND p.purl <> ''
			AND COALESCE(NULLIF(TRIM(o.resolved_version), ''), p.version) <> ''
		ORDER BY p.purl, rfe.path, o.id
		LIMIT 20000`, orgID, projectID, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SnapshotPackageRef{}
	for rows.Next() {
		var item SnapshotPackageRef
		var scope string
		if err := rows.Scan(&item.Ecosystem, &item.Name, &item.Version, &item.PURL, &item.SourcePath, &item.SourceType, &scope); err != nil {
			return nil, err
		}
		if scope != "" {
			item.DependencyGroups = []string{scope}
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	scopes, err := s.graphScopesForSnapshot(ctx, orgID, snapshotID, out)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if scope, ok := scopes[out[i].SourcePath][out[i].Name+"@"+out[i].Version]; ok {
			out[i].DependencyGroups = []string{scope}
		}
	}
	preferredByDir, err := s.jsLockfilePreferencesForSnapshot(ctx, orgID, snapshotID, out)
	if err != nil {
		return nil, err
	}
	return deps.FilterAuthoritativeBySourcePathWithPreferences(out, func(r SnapshotPackageRef) string { return r.SourcePath }, preferredByDir), nil
}

// graphScopesForSnapshot derives dependency scopes for the snapshot's yarn.lock
// and Cargo.lock files, which record none, from each lockfile's dependency
// graph and the package.json or Cargo.toml files that declare its roots. It
// reads only when refs include such a lockfile.
func (s *Store) graphScopesForSnapshot(ctx context.Context, orgID, snapshotID uuid.UUID, refs []SnapshotPackageRef) (map[string]map[string]string, error) {
	needed := false
	for _, ref := range refs {
		if deps.IsGraphScopedLockfile(ref.SourcePath) {
			needed = true
			break
		}
	}
	if !needed {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT e.path
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id = e.snapshot_id
		WHERE e.snapshot_id=$1 AND sn.org_id=$2 AND e.file_kind <> 'other'`, snapshotID, orgID)
	if err != nil {
		return nil, err
	}
	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return nil, err
		}
		paths = append(paths, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	inputs := deps.GraphScopeInputs(paths)
	if len(inputs) == 0 {
		return nil, nil
	}
	blobRows, err := s.pool.Query(ctx, `
		SELECT e.path, b.content
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id = e.snapshot_id
		JOIN manifest_file_ingestions i ON i.file_entry_id = e.id
		JOIN repository_blobs b ON b.id = i.repository_blob_id
		WHERE e.snapshot_id=$1 AND sn.org_id=$2 AND e.path = ANY($3) AND i.status='fetched'`,
		snapshotID, orgID, inputs)
	if err != nil {
		return nil, err
	}
	defer blobRows.Close()
	files := make(map[string][]byte, len(inputs))
	for blobRows.Next() {
		var p string
		var content []byte
		if err := blobRows.Scan(&p, &content); err != nil {
			return nil, err
		}
		files[p] = content
	}
	if err := blobRows.Err(); err != nil {
		return nil, err
	}
	return deps.GraphScopes(paths, files), nil
}

func (s *Store) jsLockfilePreferencesForSnapshot(ctx context.Context, orgID, snapshotID uuid.UUID, refs []SnapshotPackageRef) (map[string]string, error) {
	jsLocksByDir := map[string]map[string]bool{}
	for _, ref := range refs {
		if !deps.IsJSLockfile(ref.SourcePath) {
			continue
		}
		dir := deps.CleanSourceDir(ref.SourcePath)
		base := strings.ToLower(path.Base(strings.TrimSpace(ref.SourcePath)))
		if jsLocksByDir[dir] == nil {
			jsLocksByDir[dir] = map[string]bool{}
		}
		jsLocksByDir[dir][base] = true
	}
	var targetManifests []string
	for dir, locks := range jsLocksByDir {
		if len(locks) <= 1 {
			continue
		}
		if dir == "." {
			targetManifests = append(targetManifests, "package.json")
		} else {
			targetManifests = append(targetManifests, dir+"/package.json")
		}
	}
	if len(targetManifests) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT e.path, b.content
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id = e.snapshot_id
		JOIN manifest_file_ingestions i ON i.file_entry_id = e.id
		JOIN repository_blobs b ON b.id = i.repository_blob_id
		WHERE e.snapshot_id=$1 AND sn.org_id=$2 AND e.path = ANY($3) AND i.status='fetched'`,
		snapshotID, orgID, targetManifests)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	prefs := make(map[string]string, len(targetManifests))
	for rows.Next() {
		var filePath string
		var content []byte
		if err := rows.Scan(&filePath, &content); err != nil {
			return nil, err
		}
		if pref := deps.PreferredLockfileFromPackageJSON(content); pref != "" {
			prefs[deps.CleanSourceDir(filePath)] = pref
		}
	}
	return prefs, rows.Err()
}

// FilterAuthoritativeSnapshotPackages drops redundant go.sum and manifest entries
// when an authoritative sibling go.mod or lockfile in the same directory already parsed packages.
func FilterAuthoritativeSnapshotPackages(refs []SnapshotPackageRef) []SnapshotPackageRef {
	return deps.FilterAuthoritativeBySourcePath(refs, func(r SnapshotPackageRef) string { return r.SourcePath })
}
