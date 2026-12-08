package store

import (
	"context"
	"fmt"
	"reflect"
	"sort"

	"github.com/google/uuid"
)

const DependencySnapshotRowLimit = 10000

// DependencySnapshotPackage is the aggregated dependency evidence for one
// package name in one source file within one immutable inventory snapshot.
type DependencySnapshotPackage struct {
	Ecosystem     string   `json:"ecosystem"`
	Namespace     string   `json:"namespace"`
	Name          string   `json:"name"`
	SourcePath    string   `json:"source_path"`
	Versions      []string `json:"versions"`
	PURLs         []string `json:"purls"`
	Relationships []string `json:"relationships"`
	Scopes        []string `json:"scopes"`
	Occurrences   int      `json:"occurrences"`
}

// DependencyDiffEntry pairs evidence for the same package name and source file
// across two snapshots. Version edits are changes, not unrelated add/remove pairs.
type DependencyDiffEntry struct {
	Ecosystem         string   `json:"ecosystem"`
	Namespace         string   `json:"namespace"`
	Name              string   `json:"name"`
	SourcePath        string   `json:"source_path"`
	BaseVersions      []string `json:"base_versions"`
	HeadVersions      []string `json:"head_versions"`
	BasePURLs         []string `json:"base_purls"`
	HeadPURLs         []string `json:"head_purls"`
	BaseRelationships []string `json:"base_relationships"`
	HeadRelationships []string `json:"head_relationships"`
	BaseScopes        []string `json:"base_scopes"`
	HeadScopes        []string `json:"head_scopes"`
	BaseOccurrences   int      `json:"base_occurrences"`
	HeadOccurrences   int      `json:"head_occurrences"`
}

// DependencyDiff is the exact comparison result plus bounded display rows.
type DependencyDiff struct {
	Added          []DependencySnapshotPackage `json:"added"`
	Removed        []DependencySnapshotPackage `json:"removed"`
	Changed        []DependencyDiffEntry       `json:"changed"`
	AddedTotal     int                         `json:"added_total"`
	RemovedTotal   int                         `json:"removed_total"`
	ChangedTotal   int                         `json:"changed_total"`
	UnchangedTotal int                         `json:"unchanged_total"`
	ListLimit      int                         `json:"list_limit"`
}

// DependencySnapshotPackages aggregates parser occurrences by package/source
// so diff logic does not depend on row insertion order or locator duplication.
func (s *Store) DependencySnapshotPackages(ctx context.Context, orgID, projectID, snapshotID uuid.UUID) ([]DependencySnapshotPackage, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT p.ecosystem, p.namespace, p.name, e.path,
			array_agg(DISTINCT p.version), array_agg(DISTINCT p.purl),
			array_agg(DISTINCT o.relationship), array_agg(DISTINCT o.scope), count(*)::int
		FROM dependency_occurrences o
		JOIN dependency_packages p ON p.id=o.dependency_package_id
		JOIN repository_file_entries e ON e.id=o.file_entry_id
		WHERE o.org_id=$1 AND o.project_id=$2 AND o.snapshot_id=$3
		GROUP BY p.ecosystem, p.namespace, p.name, e.path
		ORDER BY p.ecosystem, p.namespace, p.name, e.path
		LIMIT $4`, orgID, projectID, snapshotID, DependencySnapshotRowLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DependencySnapshotPackage{}
	for rows.Next() {
		var row DependencySnapshotPackage
		if err := rows.Scan(&row.Ecosystem, &row.Namespace, &row.Name, &row.SourcePath,
			&row.Versions, &row.PURLs, &row.Relationships, &row.Scopes, &row.Occurrences); err != nil {
			return nil, err
		}
		row.Versions = nonNilStrings(row.Versions)
		row.PURLs = nonNilStrings(row.PURLs)
		row.Relationships = nonNilStrings(row.Relationships)
		row.Scopes = nonNilStrings(row.Scopes)
		sort.Strings(row.Versions)
		sort.Strings(row.PURLs)
		sort.Strings(row.Relationships)
		sort.Strings(row.Scopes)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > DependencySnapshotRowLimit {
		return nil, fmt.Errorf("dependency snapshot exceeds comparison limit of %d package/source rows", DependencySnapshotRowLimit)
	}
	return out, nil
}

func nonNilStrings(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func dependencyEvidenceKey(row DependencySnapshotPackage) string {
	return row.Ecosystem + "\x00" + row.Namespace + "\x00" + row.Name + "\x00" + row.SourcePath
}

func sameDependencyEvidence(a, b DependencySnapshotPackage) bool {
	return reflect.DeepEqual(a.Versions, b.Versions) && reflect.DeepEqual(a.PURLs, b.PURLs) &&
		reflect.DeepEqual(a.Relationships, b.Relationships) && reflect.DeepEqual(a.Scopes, b.Scopes) &&
		a.Occurrences == b.Occurrences
}

func sortDependencyEvidence(rows []DependencySnapshotPackage) {
	sort.Slice(rows, func(i, j int) bool { return dependencyEvidenceKey(rows[i]) < dependencyEvidenceKey(rows[j]) })
}

// DiffDependencySnapshotPackages compares already aggregated immutable rows.
// The pure function is unit-tested independently of PostgreSQL.
func DiffDependencySnapshotPackages(baseRows, headRows []DependencySnapshotPackage, listLimit int) DependencyDiff {
	if listLimit <= 0 {
		listLimit = 200
	}
	base := map[string]DependencySnapshotPackage{}
	head := map[string]DependencySnapshotPackage{}
	for _, row := range baseRows {
		base[dependencyEvidenceKey(row)] = row
	}
	for _, row := range headRows {
		head[dependencyEvidenceKey(row)] = row
	}
	result := DependencyDiff{
		Added:     []DependencySnapshotPackage{},
		Removed:   []DependencySnapshotPackage{},
		Changed:   []DependencyDiffEntry{},
		ListLimit: listLimit,
	}
	keys := map[string]bool{}
	for key := range base {
		keys[key] = true
	}
	for key := range head {
		keys[key] = true
	}
	for key := range keys {
		b, inBase := base[key]
		h, inHead := head[key]
		switch {
		case !inBase:
			result.RemovedTotal += 0 // added rows are appended below after deterministic ordering
			h.Versions = nonNilStrings(h.Versions)
			h.PURLs = nonNilStrings(h.PURLs)
			h.Relationships = nonNilStrings(h.Relationships)
			h.Scopes = nonNilStrings(h.Scopes)
			result.Added = append(result.Added, h)
		case !inHead:
			b.Versions = nonNilStrings(b.Versions)
			b.PURLs = nonNilStrings(b.PURLs)
			b.Relationships = nonNilStrings(b.Relationships)
			b.Scopes = nonNilStrings(b.Scopes)
			result.Removed = append(result.Removed, b)
		case sameDependencyEvidence(b, h):
			result.UnchangedTotal++
		default:
			result.Changed = append(result.Changed, DependencyDiffEntry{
				Ecosystem: h.Ecosystem, Namespace: h.Namespace, Name: h.Name, SourcePath: h.SourcePath,
				BaseVersions: nonNilStrings(b.Versions), HeadVersions: nonNilStrings(h.Versions),
				BasePURLs: nonNilStrings(b.PURLs), HeadPURLs: nonNilStrings(h.PURLs),
				BaseRelationships: nonNilStrings(b.Relationships), HeadRelationships: nonNilStrings(h.Relationships),
				BaseScopes: nonNilStrings(b.Scopes), HeadScopes: nonNilStrings(h.Scopes),
				BaseOccurrences: b.Occurrences, HeadOccurrences: h.Occurrences,
			})
		}
	}
	sortDependencyEvidence(result.Added)
	sortDependencyEvidence(result.Removed)
	sort.Slice(result.Changed, func(i, j int) bool {
		return dependencyEvidenceKey(DependencySnapshotPackage{
			Ecosystem: result.Changed[i].Ecosystem, Namespace: result.Changed[i].Namespace,
			Name: result.Changed[i].Name, SourcePath: result.Changed[i].SourcePath,
		}) < dependencyEvidenceKey(DependencySnapshotPackage{
			Ecosystem: result.Changed[j].Ecosystem, Namespace: result.Changed[j].Namespace,
			Name: result.Changed[j].Name, SourcePath: result.Changed[j].SourcePath,
		})
	})
	result.AddedTotal = len(result.Added)
	result.RemovedTotal = len(result.Removed)
	result.ChangedTotal = len(result.Changed)
	if len(result.Added) > listLimit {
		result.Added = result.Added[:listLimit]
	}
	if len(result.Removed) > listLimit {
		result.Removed = result.Removed[:listLimit]
	}
	if len(result.Changed) > listLimit {
		result.Changed = result.Changed[:listLimit]
	}
	return result
}
