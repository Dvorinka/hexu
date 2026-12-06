package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

// ScanEvidenceInput is the validated content of one normalized-output artifact.
// It is persisted atomically with the terminal result of the run it came from.
type ScanEvidenceInput struct {
	ScanType         string
	Schema           string
	InputScope       string
	NormalizedSHA256 string
	Truncated        bool
	Warnings         []string
	Packages         []ScanPackage
	Findings         []ScanFinding
	Observations     []ScanObservation
}

type ScanPackage struct {
	Ecosystem        string   `json:"ecosystem"`
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	PURL             string   `json:"purl"`
	SourcePath       string   `json:"source_path"`
	SourceType       string   `json:"source_type"`
	DependencyGroups []string `json:"dependency_groups"`
}

type ScanObservation struct {
	ObservationID string `json:"observation_id"`
	Kind          string `json:"kind"`
	Category      string `json:"category"`
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	SourcePath    string `json:"source_path"`
	StartLine     int    `json:"start_line"`
	EndLine       int    `json:"end_line"`
	MatchOffset   int64  `json:"match_offset"`
	RedactedMatch string `json:"redacted_match"`
}

type ScanFinding struct {
	VulnerabilityID string                   `json:"vulnerability_id"`
	Aliases         []string                 `json:"aliases"`
	Summary         string                   `json:"summary"`
	Severity        string                   `json:"severity"`
	Published       string                   `json:"published"`
	Modified        string                   `json:"modified"`
	FixedVersions   []string                 `json:"fixed_versions"`
	GroupIDs        []string                 `json:"group_ids"`
	Called          *bool                    `json:"called"`
	AffectedRanges  []evidence.AffectedRange `json:"affected_ranges"`
	RangeEvaluation string                   `json:"range_evaluation"`
	PackagePURL     string                   `json:"package_purl"`
	PackageName     string                   `json:"package_name"`
	PackageVersion  string                   `json:"package_version"`
	Ecosystem       string                   `json:"ecosystem"`
	SourcePath      string                   `json:"source_path"`
	Assessment      *FindingAssessment       `json:"assessment,omitempty"`
}

// ScanEvidence is the per-run ingestion record. Counts equal the persisted rows.
type ScanEvidence struct {
	ScanRunID        uuid.UUID `json:"scan_run_id"`
	ScanRequestID    uuid.UUID `json:"scan_request_id"`
	ProjectID        uuid.UUID `json:"project_id"`
	ScanType         string    `json:"scan_type"`
	Schema           string    `json:"schema"`
	InputScope       string    `json:"input_scope"`
	NormalizedSHA256 string    `json:"normalized_sha256"`
	PackageCount     int       `json:"package_count"`
	FindingCount     int       `json:"finding_count"`
	Truncated        bool      `json:"truncated"`
	Warnings         []string  `json:"warnings"`
	FinishedAt       time.Time `json:"finished_at"`
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func nonNilRanges(v []evidence.AffectedRange) []evidence.AffectedRange {
	if v == nil {
		return []evidence.AffectedRange{}
	}
	return v
}

func scanFinding(row pgx.Row) (ScanFinding, error) {
	var f ScanFinding
	var ranges []byte
	if err := row.Scan(&f.VulnerabilityID, &f.Aliases, &f.Summary, &f.Severity, &f.Published, &f.Modified, &f.FixedVersions, &f.GroupIDs, &f.Called,
		&ranges, &f.RangeEvaluation, &f.PackagePURL, &f.PackageName, &f.PackageVersion, &f.Ecosystem, &f.SourcePath); err != nil {
		return ScanFinding{}, err
	}
	if len(ranges) == 0 {
		f.AffectedRanges = []evidence.AffectedRange{}
	} else if err := json.Unmarshal(ranges, &f.AffectedRanges); err != nil {
		return ScanFinding{}, fmt.Errorf("decode affected ranges: %w", err)
	}
	return f, nil
}

const scanFindingCols = `vulnerability_id, aliases, summary, severity, published, modified, fixed_versions, group_ids, called,
	affected_ranges, range_evaluation, package_purl, package_name, package_version, ecosystem, source_path`

const prefixedScanFindingCols = `f.vulnerability_id, f.aliases, f.summary, f.severity, f.published, f.modified, f.fixed_versions, f.group_ids, f.called,
	f.affected_ranges, f.range_evaluation, f.package_purl, f.package_name, f.package_version, f.ecosystem, f.source_path`

// DeduplicateScanPackages merges duplicate (purl, source_path) entries so
// repeated nested lockfile dependencies persist cleanly against the unique key.
func DeduplicateScanPackages(pkgs []ScanPackage) []ScanPackage {
	if len(pkgs) <= 1 {
		return pkgs
	}
	type pkgKey struct {
		purl, sourcePath string
	}
	index := make(map[pkgKey]int, len(pkgs))
	out := make([]ScanPackage, 0, len(pkgs))
	for _, p := range pkgs {
		k := pkgKey{purl: p.PURL, sourcePath: p.SourcePath}
		if existingIdx, ok := index[k]; ok {
			out[existingIdx].DependencyGroups = mergeSortedStrings(out[existingIdx].DependencyGroups, p.DependencyGroups)
			continue
		}
		index[k] = len(out)
		p.DependencyGroups = mergeSortedStrings(nil, p.DependencyGroups)
		out = append(out, p)
	}
	return out
}

// DeduplicateScanFindings removes duplicate (package_purl, vulnerability_id, source_path) entries.
func DeduplicateScanFindings(findings []ScanFinding) []ScanFinding {
	if len(findings) <= 1 {
		return findings
	}
	type findingKey struct {
		purl, vulnID, sourcePath string
	}
	seen := make(map[findingKey]bool, len(findings))
	out := make([]ScanFinding, 0, len(findings))
	for _, f := range findings {
		k := findingKey{purl: f.PackagePURL, vulnID: f.VulnerabilityID, sourcePath: f.SourcePath}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// DeduplicateScanObservations removes duplicate (observation_id, source_path, start_line, end_line, match_offset) entries.
func DeduplicateScanObservations(items []ScanObservation) []ScanObservation {
	if len(items) <= 1 {
		return items
	}
	type obsKey struct {
		id, sourcePath     string
		startLine, endLine int
		offset             int64
	}
	seen := make(map[obsKey]bool, len(items))
	out := make([]ScanObservation, 0, len(items))
	for _, o := range items {
		k := obsKey{id: o.ObservationID, sourcePath: o.SourcePath, startLine: o.StartLine, endLine: o.EndLine, offset: o.MatchOffset}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, o)
	}
	return out
}

func mergeSortedStrings(base, extra []string) []string {
	if len(base) == 0 && len(extra) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(base)+len(extra))
	merged := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if trimmed := strings.TrimSpace(s); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			merged = append(merged, trimmed)
		}
	}
	for _, s := range extra {
		if trimmed := strings.TrimSpace(s); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			merged = append(merged, trimmed)
		}
	}
	sort.Strings(merged)
	return merged
}

func insertScanEvidence(ctx context.Context, tx pgx.Tx, run ScanRun, finishedAt time.Time, in ScanEvidenceInput) error {
	in.Packages = DeduplicateScanPackages(in.Packages)
	in.Findings = DeduplicateScanFindings(in.Findings)
	in.Observations = DeduplicateScanObservations(in.Observations)
	warnings, err := json.Marshal(nonNil(in.Warnings))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, input_scope, normalized_sha256,
			package_count, finding_count, truncated, warnings, finished_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		run.ID, run.OrgID, run.ProjectID, run.ScanRequestID, in.ScanType, in.Schema, in.InputScope, in.NormalizedSHA256,
		len(in.Packages), len(in.Findings)+len(in.Observations), in.Truncated, string(warnings), finishedAt); err != nil {
		return err
	}
	pkgRows := make([][]any, 0, len(in.Packages))
	for _, p := range in.Packages {
		pkgRows = append(pkgRows, []any{run.ID, run.OrgID, p.Ecosystem, p.Name, p.Version, p.PURL, p.SourcePath, p.SourceType, nonNil(p.DependencyGroups)})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"scan_packages"},
		[]string{"scan_run_id", "org_id", "ecosystem", "name", "version", "purl", "source_path", "source_type", "dependency_groups"},
		pgx.CopyFromRows(pkgRows)); err != nil {
		return err
	}
	findingRows := make([][]any, 0, len(in.Findings))
	for _, f := range in.Findings {
		ranges, err := json.Marshal(nonNilRanges(f.AffectedRanges))
		if err != nil {
			return fmt.Errorf("marshal affected ranges: %w", err)
		}
		findingRows = append(findingRows, []any{run.ID, run.OrgID, f.VulnerabilityID, nonNil(f.Aliases), f.Summary, f.Severity, f.Published, f.Modified,
			nonNil(f.FixedVersions), nonNil(f.GroupIDs), f.Called, string(ranges), f.RangeEvaluation, f.PackagePURL, f.PackageName, f.PackageVersion, f.Ecosystem, f.SourcePath})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"scan_findings"},
		[]string{"scan_run_id", "org_id", "vulnerability_id", "aliases", "summary", "severity", "published", "modified",
			"fixed_versions", "group_ids", "called", "affected_ranges", "range_evaluation", "package_purl", "package_name", "package_version", "ecosystem", "source_path"},
		pgx.CopyFromRows(findingRows)); err != nil {
		return err
	}
	observationRows := make([][]any, 0, len(in.Observations))
	for _, o := range in.Observations {
		observationRows = append(observationRows, []any{run.ID, run.OrgID, o.ObservationID, o.Kind, o.Category, o.Title, o.Severity, o.SourcePath, o.StartLine, o.EndLine, o.MatchOffset, o.RedactedMatch})
	}
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"scan_observations"},
		[]string{"scan_run_id", "org_id", "observation_id", "kind", "category", "title", "severity", "source_path", "start_line", "end_line", "match_offset", "redacted_match"},
		pgx.CopyFromRows(observationRows))
	return err
}

const scanEvidenceCols = `scan_run_id, scan_request_id, project_id, scan_type, schema, input_scope, normalized_sha256,
	package_count, finding_count, truncated, warnings, finished_at`

func scanEvidence(row pgx.Row) (ScanEvidence, error) {
	var e ScanEvidence
	var warnings []byte
	if err := row.Scan(&e.ScanRunID, &e.ScanRequestID, &e.ProjectID, &e.ScanType, &e.Schema, &e.InputScope, &e.NormalizedSHA256,
		&e.PackageCount, &e.FindingCount, &e.Truncated, &warnings, &e.FinishedAt); err != nil {
		return ScanEvidence{}, err
	}
	if err := json.Unmarshal(warnings, &e.Warnings); err != nil {
		return ScanEvidence{}, err
	}
	return e, nil
}

// ScanEvidenceForRequest returns the ingestion record of the succeeded run of a request.
func (s *Store) ScanEvidenceForRequest(ctx context.Context, orgID, requestID uuid.UUID) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence WHERE org_id=$1 AND scan_request_id=$2 ORDER BY finished_at DESC LIMIT 1`, orgID, requestID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanEvidence{}, ErrNotFound
	}
	return e, err
}

// LatestScanEvidence returns the most recently finished persisted evidence for a project and scan type.
func (s *Store) LatestScanEvidence(ctx context.Context, orgID, projectID uuid.UUID, scanType string) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 ORDER BY finished_at DESC, created_at DESC LIMIT 1`, orgID, projectID, scanType))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanEvidence{}, ErrNotFound
	}
	return e, err
}

func (s *Store) ScanFindings(ctx context.Context, orgID, runID uuid.UUID, limit, offset int) ([]ScanFinding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+scanFindingCols+`
		FROM scan_findings WHERE org_id=$1 AND scan_run_id=$2
		ORDER BY vulnerability_id, package_purl, source_path LIMIT $3 OFFSET $4`, orgID, runID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanFinding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

const scanObservationCols = `observation_id, kind, category, title, severity, source_path, start_line, end_line, match_offset, redacted_match`

func scanObservation(row pgx.Row) (ScanObservation, error) {
	var o ScanObservation
	err := row.Scan(&o.ObservationID, &o.Kind, &o.Category, &o.Title, &o.Severity, &o.SourcePath, &o.StartLine, &o.EndLine, &o.MatchOffset, &o.RedactedMatch)
	return o, err
}

func (s *Store) ScanObservations(ctx context.Context, orgID, runID uuid.UUID, limit, offset int) ([]ScanObservation, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+scanObservationCols+`
		FROM scan_observations WHERE org_id=$1 AND scan_run_id=$2
		ORDER BY source_path, start_line, match_offset, observation_id LIMIT $3 OFFSET $4`, orgID, runID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanObservation{}
	for rows.Next() {
		o, err := scanObservation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// SBOMCatalogEntry summarizes one exportable persisted scan evidence record.
type SBOMCatalogEntry struct {
	ScanRequestID    uuid.UUID `json:"scan_request_id"`
	ScanRunID        uuid.UUID `json:"scan_run_id"`
	ProjectID        uuid.UUID `json:"project_id"`
	ProjectName      string    `json:"project_name"`
	ScanType         string    `json:"scan_type"`
	EngineName       string    `json:"engine_name"`
	EngineVersion    string    `json:"engine_version"`
	CommitSHA        string    `json:"commit_sha"`
	NormalizedSHA256 string    `json:"normalized_sha256"`
	PackageCount     int       `json:"package_count"`
	FindingCount     int       `json:"finding_count"`
	Truncated        bool      `json:"truncated"`
	FinishedAt       time.Time `json:"finished_at"`
}

const scanPackageCols = `ecosystem, name, version, purl, source_path, source_type, dependency_groups`
const prefixedScanPackageCols = `p.ecosystem, p.name, p.version, p.purl, p.source_path, p.source_type, p.dependency_groups`

func scanPackage(row pgx.Row) (ScanPackage, error) {
	var p ScanPackage
	err := row.Scan(&p.Ecosystem, &p.Name, &p.Version, &p.PURL, &p.SourcePath, &p.SourceType, &p.DependencyGroups)
	return p, err
}

func (s *Store) ScanPackages(ctx context.Context, orgID, runID uuid.UUID, limit, offset int) ([]ScanPackage, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+scanPackageCols+`
		FROM scan_packages WHERE org_id=$1 AND scan_run_id=$2
		ORDER BY purl, source_path LIMIT $3 OFFSET $4`, orgID, runID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanPackage{}
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SBOMCatalog lists persisted scan evidence eligible for CycloneDX/SPDX SBOM export.
func (s *Store) SBOMCatalog(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, scanType string, limit, offset int) ([]SBOMCatalogEntry, int, error) {
	if scanType != "" && scanType != "sbom-analysis" && scanType != "dependency-vulnerabilities" {
		return nil, 0, fmt.Errorf("unsupported sbom scan_type %q", scanType)
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	args := []any{orgID}
	where := "e.org_id=$1 AND e.scan_type IN ('sbom-analysis', 'dependency-vulnerabilities')"
	if projectID != nil {
		args = append(args, *projectID)
		where += fmt.Sprintf(" AND e.project_id=$%d", len(args))
	}
	if scanType != "" {
		args = append(args, scanType)
		where += fmt.Sprintf(" AND e.scan_type=$%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "e.project_id", where, args)
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM scan_evidence e WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, `
		SELECT e.scan_request_id, e.scan_run_id, e.project_id, p.repo_full_name, e.scan_type,
			COALESCE(r.engine->>'name', ''), COALESCE(r.engine->>'version', ''),
			COALESCE(r.target->>'reference', ''), e.normalized_sha256, e.package_count,
			e.finding_count, e.truncated, e.finished_at
		FROM scan_evidence e
		JOIN scan_requests r ON r.id = e.scan_request_id
		JOIN projects p ON p.id = e.project_id
		WHERE `+where+`
		ORDER BY e.finished_at DESC, e.created_at DESC
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []SBOMCatalogEntry{}
	for rows.Next() {
		var row SBOMCatalogEntry
		if err := rows.Scan(&row.ScanRequestID, &row.ScanRunID, &row.ProjectID, &row.ProjectName, &row.ScanType,
			&row.EngineName, &row.EngineVersion, &row.CommitSHA, &row.NormalizedSHA256, &row.PackageCount,
			&row.FindingCount, &row.Truncated, &row.FinishedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

// ScanPackagesOnlyIn returns packages present in run `in` but absent from run
// `notIn`, keyed by (purl, source path) with an exact total count.
func (s *Store) ScanPackagesOnlyIn(ctx context.Context, orgID, inRunID, notInRunID uuid.UUID, limit int) ([]ScanPackage, int, error) {
	const from = `FROM scan_packages p WHERE p.org_id=$1 AND p.scan_run_id=$2 AND NOT EXISTS (
		SELECT 1 FROM scan_packages b WHERE b.org_id=$1 AND b.scan_run_id=$3
		AND b.purl=p.purl AND b.source_path=p.source_path)`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) `+from, orgID, inRunID, notInRunID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+prefixedScanPackageCols+` `+from+`
		ORDER BY p.purl, p.source_path LIMIT $4`, orgID, inRunID, notInRunID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ScanPackage{}
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// PreviousScanEvidence returns the latest persisted evidence of the same
// project and scan type that finished strictly before head.
func (s *Store) PreviousScanEvidence(ctx context.Context, orgID uuid.UUID, head ScanEvidence) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence
		WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 AND scan_run_id<>$4 AND finished_at<=$5
		ORDER BY finished_at DESC, created_at DESC LIMIT 1`, orgID, head.ProjectID, head.ScanType, head.ScanRunID, head.FinishedAt))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanEvidence{}, ErrNotFound
	}
	return e, err
}

// ScanFindingsOnlyIn returns findings present in run `in` but absent from run
// `notIn`, keyed by (package purl, vulnerability id, source path) — the same
// uniqueness the persisted rows enforce — plus the exact total.
func (s *Store) ScanFindingsOnlyIn(ctx context.Context, orgID, in, notIn uuid.UUID, limit int) ([]ScanFinding, int, error) {
	const from = `FROM scan_findings f WHERE f.org_id=$1 AND f.scan_run_id=$2 AND NOT EXISTS (
		SELECT 1 FROM scan_findings b WHERE b.org_id=$1 AND b.scan_run_id=$3
		AND b.package_purl=f.package_purl AND b.vulnerability_id=f.vulnerability_id AND b.source_path=f.source_path)`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) `+from, orgID, in, notIn).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+prefixedScanFindingCols+` `+from+`
		ORDER BY f.vulnerability_id, f.package_purl, f.source_path LIMIT $4`, orgID, in, notIn, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ScanFinding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}
