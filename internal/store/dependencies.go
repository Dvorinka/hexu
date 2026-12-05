package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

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

const dependencyPackageCols = `id, org_id, ecosystem, namespace, name, version, purl, created_at, updated_at`

func scanDependencyPackage(row interface{ Scan(...any) error }) (DependencyPackage, error) {
	var p DependencyPackage
	err := row.Scan(&p.ID, &p.OrgID, &p.Ecosystem, &p.Namespace, &p.Name, &p.Version, &p.PURL, &p.CreatedAt, &p.UpdatedAt)
	return p, err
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
func (s *Store) ReplaceDependencyOccurrences(ctx context.Context, ingestion ManifestFileIngestion, inputs []DependencyOccurrenceInput) error {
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
	packageIDs := map[string]uuid.UUID{}
	for i, input := range inputs {
		if input.PURL == "" || input.Locator == "" || input.Parser == "" {
			return fmt.Errorf("dependency occurrence %d is missing purl, locator, or parser", i)
		}
		packageID, ok := packageIDs[input.PURL]
		if !ok {
			pkg, err := scanDependencyPackage(tx.QueryRow(ctx, `
				INSERT INTO dependency_packages (org_id, ecosystem, namespace, name, version, purl)
				VALUES ($1,$2,$3,$4,$5,$6)
				ON CONFLICT (org_id, purl) DO UPDATE SET updated_at=now()
				RETURNING `+dependencyPackageCols,
				ingestion.OrgID, input.Ecosystem, input.Namespace, input.Name, input.Version, input.PURL))
			if err != nil {
				return fmt.Errorf("upsert dependency package %s: %w", input.PURL, err)
			}
			packageID = pkg.ID
			packageIDs[input.PURL] = packageID
		}
		evidence := []byte(`{}`)
		if len(input.Evidence) > 0 {
			evidence, err = json.Marshal(input.Evidence)
			if err != nil {
				return fmt.Errorf("marshal dependency evidence %d: %w", i, err)
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO dependency_occurrences (org_id, project_id, snapshot_id, file_entry_id,
				manifest_ingestion_id, dependency_package_id, relationship, scope, requirement,
				resolved_version, integrity, locator, parent_locator, depth, parser, evidence)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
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
			ingestion.OrgID, projectID, ingestion.SnapshotID, ingestion.FileEntryID,
			ingestion.ID, packageID, input.Relationship, input.Scope, input.Requirement,
			input.ResolvedVersion, input.Integrity, input.Locator, input.ParentLocator, nullableIntDepth(input.Depth), input.Parser, string(evidence)); err != nil {
			return fmt.Errorf("insert dependency occurrence %d %s: %w", i, input.Locator, err)
		}
	}
	return tx.Commit(ctx)
}

func nullableIntDepth(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}

// DependenciesForSnapshot lists normalized occurrences for one snapshot with a bounded page.
func (s *Store) DependenciesForSnapshot(ctx context.Context, orgID, projectID, snapshotID uuid.UUID, limit, offset int) ([]DependencyOccurrence, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM dependency_occurrences
		WHERE org_id=$1 AND project_id=$2 AND snapshot_id=$3`, orgID, projectID, snapshotID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+dependencyOccurrenceCols+`,
			p.id, p.org_id, p.ecosystem, p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at
		FROM dependency_occurrences o
		JOIN dependency_packages p ON p.id = o.dependency_package_id
		WHERE o.org_id=$1 AND o.project_id=$2 AND o.snapshot_id=$3
		ORDER BY p.ecosystem, p.namespace, p.name, p.version, o.locator, o.id
		LIMIT $4 OFFSET $5`, orgID, projectID, snapshotID, limit, offset)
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
	out := map[string]int{"total": 0, "direct": 0, "transitive": 0, "unknown": 0, "npm": 0, "golang": 0, "pypi": 0, "cargo": 0}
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
