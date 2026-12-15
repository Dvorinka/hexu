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

	"github.com/dvorinka/hexu/internal/remediation"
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
	// CommitSHA is the 40-hex git commit the evidence describes, or empty.
	CommitSHA string
	Branch    string
	// OffDefaultBranch keeps pull-request and feature-branch evidence out of
	// project posture; the zero value counts toward the latest scan.
	OffDefaultBranch bool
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
	VulnerabilityID    string                   `json:"vulnerability_id"`
	Aliases            []string                 `json:"aliases"`
	Summary            string                   `json:"summary"`
	Severity           string                   `json:"severity"`
	SeveritySource     string                   `json:"severity_source"`
	Published          string                   `json:"published"`
	Modified           string                   `json:"modified"`
	FixedVersions      []string                 `json:"fixed_versions"`
	GroupIDs           []string                 `json:"group_ids"`
	Called             *bool                    `json:"called"`
	Reachability       string                   `json:"reachability"`
	ReachabilitySource string                   `json:"reachability_source"`
	AffectedRanges     []evidence.AffectedRange `json:"affected_ranges"`
	RangeEvaluation    string                   `json:"range_evaluation"`
	PackagePURL        string                   `json:"package_purl"`
	PackageName        string                   `json:"package_name"`
	PackageVersion     string                   `json:"package_version"`
	Ecosystem          string                   `json:"ecosystem"`
	SourcePath         string                   `json:"source_path"`
	Assessment         *FindingAssessment       `json:"assessment,omitempty"`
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
	CommitSHA        string    `json:"commit_sha"`
	Branch           string    `json:"branch"`
	OnDefaultBranch  bool      `json:"on_default_branch"`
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
		&ranges, &f.RangeEvaluation, &f.PackagePURL, &f.PackageName, &f.PackageVersion, &f.Ecosystem, &f.SourcePath, &f.SeveritySource, &f.Reachability, &f.ReachabilitySource); err != nil {
		return ScanFinding{}, err
	}
	if len(ranges) == 0 {
		f.AffectedRanges = []evidence.AffectedRange{}
	} else if err := json.Unmarshal(ranges, &f.AffectedRanges); err != nil {
		return ScanFinding{}, fmt.Errorf("decode affected ranges: %w", err)
	}
	return f, nil
}

// NormalizeScanFindingReachability resolves the stored reachability pair for
// a ScanFinding. Invalid values fall back to the Called signal or unknown;
// the source is preserved only when reachability was explicitly supplied.
func NormalizeScanFindingReachability(f ScanFinding) (string, string) {
	reach := strings.ToLower(strings.TrimSpace(f.Reachability))
	src := strings.TrimSpace(f.ReachabilitySource)
	if !evidence.ValidReachability(reach) || reach == "" {
		reach = evidence.NormalizeReachability("", f.Called)
		if f.Called != nil && src == "" {
			src = "callgraph"
		}
	}
	if len(src) > 64 {
		src = src[:64]
	}
	return reach, src
}

const scanFindingCols = `vulnerability_id, aliases, summary, severity, published, modified, fixed_versions, group_ids, called,
	affected_ranges, range_evaluation, package_purl, package_name, package_version, ecosystem, source_path, severity_source, reachability, reachability_source`

const prefixedScanFindingCols = `f.vulnerability_id, f.aliases, f.summary, f.severity, f.published, f.modified, f.fixed_versions, f.group_ids, f.called,
	f.affected_ranges, f.range_evaluation, f.package_purl, f.package_name, f.package_version, f.ecosystem, f.source_path, f.severity_source, f.reachability, f.reachability_source`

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

// ValidCommitSHA reports whether value is a lowercase 40-hex git commit id.
// HEXU's providers serve SHA-1 repositories; other digests are not commits.
func ValidCommitSHA(value string) bool {
	if len(value) != 40 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func insertScanEvidence(ctx context.Context, tx pgx.Tx, run ScanRun, finishedAt time.Time, in ScanEvidenceInput) error {
	if in.CommitSHA != "" && !ValidCommitSHA(in.CommitSHA) {
		return fmt.Errorf("scan evidence commit %q is not a 40-hex git commit", in.CommitSHA)
	}
	if in.CommitSHA == "" {
		// Snapshot targets name the inventoried default-branch commit.
		var kind, reference, branch string
		err := tx.QueryRow(ctx, `
			SELECT COALESCE(r.target->>'kind', ''), COALESCE(r.target->>'reference', ''), COALESCE(s.default_branch, '')
			FROM scan_requests r
			LEFT JOIN repository_snapshots s ON s.id::text = r.target->>'snapshot_id'
			WHERE r.id = $1`, run.ScanRequestID).Scan(&kind, &reference, &branch)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if kind == "repository-snapshot" && ValidCommitSHA(reference) {
			in.CommitSHA = reference
			if in.Branch == "" {
				in.Branch = branch
			}
		}
	}
	in.Packages = DeduplicateScanPackages(in.Packages)
	in.Findings = DeduplicateScanFindings(in.Findings)
	in.Observations = DeduplicateScanObservations(in.Observations)
	warnings, err := json.Marshal(nonNil(in.Warnings))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, input_scope, normalized_sha256,
			package_count, finding_count, truncated, warnings, finished_at, commit_sha, branch, on_default_branch)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		run.ID, run.OrgID, run.ProjectID, run.ScanRequestID, in.ScanType, in.Schema, in.InputScope, in.NormalizedSHA256,
		len(in.Packages), len(in.Findings)+len(in.Observations), in.Truncated, string(warnings), finishedAt,
		in.CommitSHA, in.Branch, !in.OffDefaultBranch); err != nil {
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
		reach, reachSrc := NormalizeScanFindingReachability(f)
		findingRows = append(findingRows, []any{run.ID, run.OrgID, f.VulnerabilityID, nonNil(f.Aliases), f.Summary, f.Severity, f.Published, f.Modified,
			nonNil(f.FixedVersions), nonNil(f.GroupIDs), f.Called, string(ranges), f.RangeEvaluation, f.PackagePURL, f.PackageName, f.PackageVersion, f.Ecosystem, f.SourcePath, f.SeveritySource, reach, reachSrc})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"scan_findings"},
		[]string{"scan_run_id", "org_id", "vulnerability_id", "aliases", "summary", "severity", "published", "modified",
			"fixed_versions", "group_ids", "called", "affected_ranges", "range_evaluation", "package_purl", "package_name", "package_version", "ecosystem", "source_path", "severity_source", "reachability", "reachability_source"},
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
	package_count, finding_count, truncated, warnings, finished_at, commit_sha, branch, on_default_branch`

func scanEvidence(row pgx.Row) (ScanEvidence, error) {
	var e ScanEvidence
	var warnings []byte
	if err := row.Scan(&e.ScanRunID, &e.ScanRequestID, &e.ProjectID, &e.ScanType, &e.Schema, &e.InputScope, &e.NormalizedSHA256,
		&e.PackageCount, &e.FindingCount, &e.Truncated, &warnings, &e.FinishedAt, &e.CommitSHA, &e.Branch, &e.OnDefaultBranch); err != nil {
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

// LatestScanEvidence returns the most recently finished default-branch
// evidence for a project and scan type.
func (s *Store) LatestScanEvidence(ctx context.Context, orgID, projectID uuid.UUID, scanType string) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 AND on_default_branch ORDER BY finished_at DESC, created_at DESC LIMIT 1`, orgID, projectID, scanType))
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

// SBOMCatalogSummary summarizes persisted SBOM-exportable scan evidence across all matched records.
type SBOMCatalogSummary struct {
	Total               int `json:"total"`
	SyftCount           int `json:"syft_count"`
	DependencyScanCount int `json:"dependency_scan_count"`
	ProjectsCovered     int `json:"projects_covered"`
}

// SBOMCatalogFilter configures filtering and deduplication for SBOMCatalogFiltered.
type SBOMCatalogFilter struct {
	ProjectID  *uuid.UUID
	ScanType   string
	Query      string
	LatestOnly bool
	Limit      int
	Offset     int
}

// SBOMCatalog lists persisted scan evidence eligible for CycloneDX/SPDX SBOM export.
func (s *Store) SBOMCatalog(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, scanType string, limit, offset int) ([]SBOMCatalogEntry, int, error) {
	rows, _, total, err := s.SBOMCatalogFiltered(ctx, orgID, SBOMCatalogFilter{
		ProjectID: projectID,
		ScanType:  scanType,
		Limit:     limit,
		Offset:    offset,
	})
	return rows, total, err
}

// SBOMCatalogFiltered lists persisted SBOM-exportable scan evidence with optional
// search, latest-per-repo grouping, and full-catalog summary counts.
func (s *Store) SBOMCatalogFiltered(ctx context.Context, orgID uuid.UUID, filter SBOMCatalogFilter) ([]SBOMCatalogEntry, SBOMCatalogSummary, int, error) {
	scanType := strings.TrimSpace(filter.ScanType)
	if scanType != "" && scanType != "sbom-analysis" && scanType != "dependency-vulnerabilities" {
		return nil, SBOMCatalogSummary{}, 0, fmt.Errorf("unsupported sbom scan_type %q", filter.ScanType)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	args := []any{orgID}
	where := "e.org_id=$1 AND e.scan_type IN ('sbom-analysis', 'dependency-vulnerabilities')"
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		where += fmt.Sprintf(" AND e.project_id=$%d", len(args))
	}
	if scanType != "" {
		args = append(args, scanType)
		where += fmt.Sprintf(" AND e.scan_type=$%d", len(args))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		where += fmt.Sprintf(" AND (lower(p.repo_full_name) LIKE $%d OR lower(COALESCE(r.engine->>'name', '')) LIKE $%d OR lower(COALESCE(r.target->>'reference', '')) LIKE $%d OR e.commit_sha LIKE $%d)", pos, pos, pos, pos)
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "e.project_id", where, args)

	baseCTE := `
		WITH matched AS (
			SELECT e.scan_request_id, e.scan_run_id, e.project_id, p.repo_full_name AS project_name, e.scan_type,
				COALESCE(r.engine->>'name', '') AS engine_name,
				COALESCE(r.engine->>'version', '') AS engine_version,
				e.commit_sha, e.on_default_branch,
				e.normalized_sha256, e.package_count, e.finding_count, e.truncated, e.finished_at, e.created_at
			FROM scan_evidence e
			JOIN scan_requests r ON r.id = e.scan_request_id
			JOIN projects p ON p.id = e.project_id
			WHERE ` + where + `
		), scoped AS (`
	if filter.LatestOnly {
		baseCTE += `
			SELECT DISTINCT ON (project_id) *
			FROM matched
			WHERE on_default_branch
			ORDER BY project_id, (scan_type = 'sbom-analysis') DESC, finished_at DESC, created_at DESC`
	} else {
		baseCTE += `
			SELECT * FROM matched`
	}
	baseCTE += `
		)`

	var summary SBOMCatalogSummary
	if err := s.pool.QueryRow(ctx, baseCTE+`
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE scan_type = 'sbom-analysis')::int,
			COUNT(*) FILTER (WHERE scan_type = 'dependency-vulnerabilities')::int,
			COUNT(DISTINCT project_id)::int
		FROM scoped`, args...).Scan(
		&summary.Total, &summary.SyftCount, &summary.DependencyScanCount, &summary.ProjectsCovered,
	); err != nil {
		return nil, SBOMCatalogSummary{}, 0, err
	}

	queryArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, baseCTE+`
		SELECT scan_request_id, scan_run_id, project_id, project_name, scan_type,
			engine_name, engine_version, commit_sha, normalized_sha256, package_count,
			finding_count, truncated, finished_at
		FROM scoped
		ORDER BY finished_at DESC, created_at DESC
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, SBOMCatalogSummary{}, 0, err
	}
	defer rows.Close()
	out := []SBOMCatalogEntry{}
	for rows.Next() {
		var row SBOMCatalogEntry
		if err := rows.Scan(&row.ScanRequestID, &row.ScanRunID, &row.ProjectID, &row.ProjectName, &row.ScanType,
			&row.EngineName, &row.EngineVersion, &row.CommitSHA, &row.NormalizedSHA256, &row.PackageCount,
			&row.FindingCount, &row.Truncated, &row.FinishedAt); err != nil {
			return nil, SBOMCatalogSummary{}, 0, err
		}
		out = append(out, row)
	}
	return out, summary, summary.Total, rows.Err()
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

// PreviousScanEvidence returns the latest default-branch evidence of the same
// project and scan type that finished before head, so pull-request scans diff
// against the default-branch baseline.
func (s *Store) PreviousScanEvidence(ctx context.Context, orgID uuid.UUID, head ScanEvidence) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence
		WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 AND scan_run_id<>$4 AND finished_at<=$5 AND on_default_branch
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

// PortfolioFinding enriches a latest-scan dependency finding with project metadata,
// KEV/EPSS intelligence, active VEX assessment, and linked GitHub automation state.
type PortfolioFinding struct {
	ID                 uuid.UUID `json:"id"`
	ProjectID          uuid.UUID `json:"project_id"`
	ProjectName        string    `json:"project_name"`
	ScanRunID          uuid.UUID `json:"scan_run_id"`
	Fingerprint        string    `json:"fingerprint"`
	VulnerabilityID    string    `json:"vulnerability_id"`
	Aliases            []string  `json:"aliases"`
	Summary            string    `json:"summary"`
	Severity           string    `json:"severity"`
	SeveritySource     string    `json:"severity_source"`
	EffectiveSeverity  string    `json:"effective_severity"`
	FixedVersions      []string  `json:"fixed_versions"`
	RangeEvaluation    string    `json:"range_evaluation"`
	Reachability       string    `json:"reachability"`
	ReachabilitySource string    `json:"reachability_source"`
	PackagePURL        string    `json:"package_purl"`
	PackageName        string    `json:"package_name"`
	PackageVersion     string    `json:"package_version"`
	Ecosystem          string    `json:"ecosystem"`
	SourcePath         string    `json:"source_path"`
	DependencyGroups   []string  `json:"dependency_groups"`
	Exposure           string    `json:"exposure"`
	FinishedAt         time.Time `json:"finished_at"`
	KEVExploited       bool      `json:"kev_exploited"`
	MaxEPSS            *float64  `json:"max_epss"`
	SourceKeys         []string  `json:"source_keys"`
	AssessmentState    string    `json:"assessment_state"`
	// AssessmentExpiresAt is set when the active assessment is time-boxed,
	// e.g. an `@hexu ignore` deferral.
	AssessmentExpiresAt *time.Time `json:"assessment_expires_at,omitempty"`
	OpenPRURL           string     `json:"open_pr_url"`
	OpenPRNumber        int        `json:"open_pr_number"`
	OpenIssueURL        string     `json:"open_issue_url"`
	OpenIssueNumber     int        `json:"open_issue_number"`
}

// PortfolioFindingsSummary aggregates severity and actionability counts across matched findings.
type PortfolioFindingsSummary struct {
	Total      int `json:"total"`
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Unknown    int `json:"unknown"`
	Fixable    int `json:"fixable"`
	KEV        int `json:"kev"`
	Unassessed int `json:"unassessed"`
	// Exposure counts split matched findings by how the vulnerable package is
	// used: shipped at runtime, only in development/test/build, or unknown.
	ExposureRuntime     int `json:"exposure_runtime"`
	ExposureDevelopment int `json:"exposure_development"`
	ExposureUnknown     int `json:"exposure_unknown"`
	// Reachability counts split matched findings by callgraph/import evidence.
	ReachabilityReachable   int `json:"reachability_reachable"`
	ReachabilityImported    int `json:"reachability_imported"`
	ReachabilityUnreachable int `json:"reachability_unreachable"`
	ReachabilityUnknown     int `json:"reachability_unknown"`
}

// PortfolioFindingsFilter configures server-side filtering and pagination across org findings.
type PortfolioFindingsFilter struct {
	ProjectID      *uuid.UUID
	Severities     []string
	Ecosystem      string
	FixableOnly    bool
	KEVOnly        bool
	UnassessedOnly bool
	HasPR          *bool
	Source         string
	PackageName    string
	SourcePath     string
	Exposure       string
	Reachability   string
	Sort           string
	Query          string
	Limit          int
	Offset         int
}

// PortfolioEcosystemStat summarizes latest-scan findings and vulnerable packages for one ecosystem.
type PortfolioEcosystemStat struct {
	Ecosystem string `json:"ecosystem"`
	Findings  int    `json:"findings"`
	Packages  int    `json:"packages"`
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	Fixable   int    `json:"fixable"`
}

// PortfolioPackagesSummary aggregates facet and ecosystem counts across matched package targets.
type PortfolioPackagesSummary struct {
	Total           int                      `json:"total"`
	Critical        int                      `json:"critical"`
	High            int                      `json:"high"`
	Medium          int                      `json:"medium"`
	Low             int                      `json:"low"`
	Unknown         int                      `json:"unknown"`
	Fixable         int                      `json:"fixable"`
	KEV             int                      `json:"kev"`
	Unassessed      int                      `json:"unassessed"`
	TotalPackages   int                      `json:"total_packages"`
	FixablePackages int                      `json:"fixable_packages"`
	Ecosystems      []PortfolioEcosystemStat `json:"ecosystems"`

	ExposureRuntime         int `json:"exposure_runtime"`
	ExposureDevelopment     int `json:"exposure_development"`
	ExposureUnknown         int `json:"exposure_unknown"`
	ReachabilityReachable   int `json:"reachability_reachable"`
	ReachabilityImported    int `json:"reachability_imported"`
	ReachabilityUnreachable int `json:"reachability_unreachable"`
	ReachabilityUnknown     int `json:"reachability_unknown"`
}

// PortfolioPackageGroup represents one vulnerable package instance in a repository manifest,
// aggregated server-side across all latest-scan advisories so pagination scales cleanly.
type PortfolioPackageGroup struct {
	Key                string    `json:"key"`
	ProjectID          uuid.UUID `json:"project_id"`
	ProjectName        string    `json:"project_name"`
	Ecosystem          string    `json:"ecosystem"`
	PackageName        string    `json:"package_name"`
	PackageVersion     string    `json:"package_version"`
	PackagePURL        string    `json:"package_purl"`
	SourcePath         string    `json:"source_path"`
	Exposure           string    `json:"exposure"`
	Reachability       string    `json:"reachability"`
	ReachabilitySource string    `json:"reachability_source"`
	FindingCount       int       `json:"finding_count"`
	Critical           int       `json:"critical"`
	High               int       `json:"high"`
	Medium             int       `json:"medium"`
	Low                int       `json:"low"`
	Unknown            int       `json:"unknown"`
	FixableCount       int       `json:"fixable_count"`
	UnassessedCount    int       `json:"unassessed_count"`
	MaxSeverity        string    `json:"max_severity"`
	EffectiveSeverity  string    `json:"effective_severity"`
	KEVExploited       bool      `json:"kev_exploited"`
	MaxEPSS            *float64  `json:"max_epss"`
	VulnerabilityIDs   []string  `json:"vulnerability_ids"`
	SourceKeys         []string  `json:"source_keys"`
	SuggestedVersion   string    `json:"suggested_version"`
	// CanTryPR is a scan-based candidate, not a guarantee of a valid patch.
	CanTryPR        bool      `json:"can_try_pr"`
	PRBlocker       string    `json:"pr_blocker"`
	CanTrackIssue   bool      `json:"can_track_issue"`
	CanPlanUpdate   bool      `json:"can_plan_update"`
	OpenPRURL       string    `json:"open_pr_url"`
	OpenPRNumber    int       `json:"open_pr_number"`
	OpenIssueURL    string    `json:"open_issue_url"`
	OpenIssueNumber int       `json:"open_issue_number"`
	FinishedAt      time.Time `json:"finished_at"`
}

// PortfolioAdvisoryGroup aggregates one vulnerability advisory across all affected
// repositories and packages in the organization.
type PortfolioAdvisoryGroup struct {
	VulnerabilityID   string      `json:"vulnerability_id"`
	Aliases           []string    `json:"aliases"`
	Summary           string      `json:"summary"`
	Severity          string      `json:"severity"`
	EffectiveSeverity string      `json:"effective_severity"`
	KEVExploited      bool        `json:"kev_exploited"`
	MaxEPSS           *float64    `json:"max_epss"`
	FindingCount      int         `json:"finding_count"`
	FixableCount      int         `json:"fixable_count"`
	UnassessedCount   int         `json:"unassessed_count"`
	ProjectCount      int         `json:"project_count"`
	PackageCount      int         `json:"package_count"`
	ProjectIDs        []uuid.UUID `json:"project_ids"`
	ProjectNames      []string    `json:"project_names"`
	PackageNames      []string    `json:"package_names"`
	Ecosystems        []string    `json:"ecosystems"`
	SourceKeys        []string    `json:"source_keys"`
	OpenPRCount       int         `json:"open_pr_count"`
	OpenIssueCount    int         `json:"open_issue_count"`
	FinishedAt        time.Time   `json:"finished_at"`
}

func normalizedEcosystemSQLExpr(col string) string {
	return fmt.Sprintf(`CASE lower(trim(COALESCE(%s, ''))) WHEN 'go' THEN 'golang' WHEN 'rubygems' THEN 'gem' WHEN 'crates.io' THEN 'cargo' WHEN 'packagist' THEN 'composer' WHEN '' THEN 'unknown' ELSE lower(trim(%s)) END`, col, col)
}

func severityFromRank(rank int) string {
	switch rank {
	case 5:
		return "CRITICAL"
	case 4:
		return "HIGH"
	case 3:
		return "MEDIUM"
	case 2:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

type portfolioCTEQuery struct {
	cte  string
	args []any
}

// Exposure classes for a finding's vulnerable package.
const (
	ExposureRuntime     = "runtime"
	ExposureDevelopment = "development"
	ExposureUnknown     = "unknown"
)

// exposureSQLExpr classifies the dependency groups of a finding's scan package
// (alias sp). Optional and peer dependencies install alongside runtime code, so
// they count as runtime. A package is development only when every group it
// carries is development, test, or build. No groups, or an "unknown" group,
// stays unknown rather than being guessed either way.
const exposureSQLExpr = `CASE
					WHEN COALESCE(sp.dependency_groups, '{}'::text[]) && ARRAY['runtime','prod','optional','peer']::text[] THEN 'runtime'
					WHEN cardinality(COALESCE(sp.dependency_groups, '{}'::text[])) > 0
						AND sp.dependency_groups <@ ARRAY['development','dev','test','build']::text[] THEN 'development'
					ELSE 'unknown'
				END`

// Informational notices stay visible, but cannot define a security upgrade.
const fixAvailableSQL = `severity_source <> '` + evidence.SeverityInformational + `' AND cardinality(fixed_versions) > 0`

func (s *Store) buildPortfolioFindingsCTE(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter, includeEco, includeSev bool) portfolioCTEQuery {
	where := "f.org_id=$1"
	args := []any{orgID}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "l.project_id", where, args)
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		where += fmt.Sprintf(" AND l.project_id=$%d", len(args))
	}

	contextConds := []string{"1=1"}
	if filter.FixableOnly {
		contextConds = append(contextConds, fixAvailableSQL)
	}
	if filter.KEVOnly {
		contextConds = append(contextConds, "base.kev_exploited")
	}
	if filter.UnassessedOnly {
		contextConds = append(contextConds, "base.assessment_state = ''")
	}
	if filter.HasPR != nil {
		if *filter.HasPR {
			contextConds = append(contextConds, "base.open_pr_url <> ''")
		} else {
			contextConds = append(contextConds, "base.open_pr_url = ''")
		}
	}
	if srcKey := strings.TrimSpace(filter.Source); srcKey != "" {
		args = append(args, srcKey)
		contextConds = append(contextConds, fmt.Sprintf("$%d = ANY(base.source_keys)", len(args)))
	}
	if pkg := strings.TrimSpace(filter.PackageName); pkg != "" {
		args = append(args, pkg)
		contextConds = append(contextConds, fmt.Sprintf("base.package_name=$%d", len(args)))
	}
	if sp := strings.TrimSpace(filter.SourcePath); sp != "" {
		args = append(args, sp)
		contextConds = append(contextConds, fmt.Sprintf("base.source_path=$%d", len(args)))
	}
	if exposure := strings.TrimSpace(filter.Exposure); exposure != "" {
		args = append(args, exposure)
		contextConds = append(contextConds, fmt.Sprintf("base.exposure=$%d", len(args)))
	}
	if reach := strings.ToLower(strings.TrimSpace(filter.Reachability)); reach != "" {
		args = append(args, reach)
		contextConds = append(contextConds, fmt.Sprintf("base.reachability=$%d", len(args)))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		contextConds = append(contextConds, fmt.Sprintf(
			"(lower(base.vulnerability_id) LIKE $%d OR EXISTS (SELECT 1 FROM unnest(base.aliases) al WHERE lower(al) LIKE $%d) OR lower(base.package_name) LIKE $%d OR lower(base.repo_full_name) LIKE $%d OR lower(base.source_path) LIKE $%d OR lower(base.summary) LIKE $%d)",
			pos, pos, pos, pos, pos, pos))
	}

	ecoConds := []string{"1=1"}
	if includeEco {
		if eco := normalizePortfolioEcosystemFilter(filter.Ecosystem); eco != "" {
			args = append(args, eco)
			ecoConds = append(ecoConds, fmt.Sprintf("%s=$%d", normalizedEcosystemSQLExpr("ecosystem"), len(args)))
		}
	}

	sevConds := []string{"1=1"}
	if includeSev && len(filter.Severities) > 0 {
		norms := make([]string, 0, len(filter.Severities))
		for _, sev := range filter.Severities {
			upper := strings.ToUpper(strings.TrimSpace(sev))
			if upper == "MODERATE" {
				upper = "MEDIUM"
			}
			if upper != "" {
				norms = append(norms, upper)
			}
		}
		if len(norms) > 0 {
			args = append(args, norms)
			sevConds = append(sevConds, fmt.Sprintf("CASE WHEN upper(severity)='MODERATE' THEN 'MEDIUM' WHEN upper(severity) IN ('CRITICAL','HIGH','MEDIUM','LOW') THEN upper(severity) ELSE 'UNKNOWN' END = ANY($%d)", len(args)))
		}
	}

	cte := `
		WITH latest AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id, e.finished_at
			FROM scan_evidence e
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		),
		intel_agg AS (
			SELECT m.scan_finding_id,
				bool_or(i.kev_exploited) AS kev_exploited,
				max(i.epss_score) AS max_epss,
				COALESCE(array_agg(DISTINCT src.key ORDER BY src.key), '{}'::text[]) AS source_keys
			FROM intelligence_matches m
			JOIN intelligence_items i ON i.id=m.intelligence_item_id
			JOIN intelligence_sources src ON src.id=i.source_id
			WHERE m.org_id=$1
			GROUP BY m.scan_finding_id
		),
		base AS (
			SELECT f.id, l.project_id, p.repo_full_name, f.scan_run_id,
				f.vulnerability_id, f.aliases, f.summary, upper(f.severity) AS severity, f.severity_source, f.reachability, f.reachability_source,
				f.fixed_versions, f.range_evaluation, f.package_purl, f.package_name,
				f.package_version, ` + normalizedEcosystemSQLExpr("f.ecosystem") + ` AS ecosystem, f.source_path, l.finished_at,
				(p.provider = 'github' AND NOT p.archived AND p.status = 'active') AS github_automation_available,
				(COALESCE(gap.disclosure, 'auto') = 'public' OR
					(p.private AND COALESCE(gap.disclosure, 'auto') = 'auto')) AS public_disclosure,
				COALESCE(sp.dependency_groups, '{}'::text[]) AS dependency_groups,
				` + exposureSQLExpr + ` AS exposure,
				COALESCE(ia.kev_exploited, false) AS kev_exploited,
				ia.max_epss,
				COALESCE(ia.source_keys, '{}'::text[]) AS source_keys,
				COALESCE(fa.state, '') AS assessment_state,
				fa.expires_at AS assessment_expires_at,
				COALESCE(pr.external_url, '') AS open_pr_url,
				COALESCE(pr.external_number, 0) AS open_pr_number,
				COALESCE(iss.external_url, '') AS open_issue_url,
				COALESCE(iss.external_number, 0) AS open_issue_number
			FROM scan_findings f
			JOIN latest l ON l.scan_run_id = f.scan_run_id
			JOIN projects p ON p.id = l.project_id
			LEFT JOIN github_automation_policies gap ON gap.org_id = p.org_id AND gap.project_id = p.id
			LEFT JOIN scan_packages sp ON sp.scan_run_id = f.scan_run_id AND sp.purl = f.package_purl AND sp.source_path = f.source_path
			LEFT JOIN intel_agg ia ON ia.scan_finding_id = f.id
			LEFT JOIN LATERAL (
				SELECT a.state, a.expires_at FROM finding_assessments a
				WHERE a.org_id = f.org_id AND a.project_id = l.project_id
					AND a.vulnerability_id = f.vulnerability_id
					AND a.package_purl = f.package_purl
					AND a.source_path = f.source_path
					AND (a.expires_at IS NULL OR a.expires_at > now())
				LIMIT 1
			) fa ON true
			LEFT JOIN LATERAL (
				SELECT ai.external_url, ai.external_number FROM github_automation_items ai
				WHERE ai.project_id = l.project_id AND ai.kind = 'pull_request' AND ai.status = 'open'
					AND ((ai.package_name = f.package_name AND ai.source_path = f.source_path) OR f.vulnerability_id = ANY(ai.vulnerability_ids))
				ORDER BY ai.updated_at DESC LIMIT 1
			) pr ON true
			LEFT JOIN LATERAL (
				SELECT ai.external_url, ai.external_number FROM github_automation_items ai
				WHERE ai.project_id = l.project_id AND ai.kind = 'issue' AND ai.status = 'open'
					AND ((ai.package_name = f.package_name AND (ai.source_path = '' OR ai.source_path = f.source_path)) OR f.vulnerability_id = ANY(ai.vulnerability_ids))
				ORDER BY ai.updated_at DESC LIMIT 1
			) iss ON true
			WHERE ` + where + `
		),
		scoped AS (
			SELECT * FROM base WHERE ` + strings.Join(contextConds, " AND ") + `
		),
		eco_scoped AS (
			SELECT * FROM scoped WHERE ` + strings.Join(ecoConds, " AND ") + `
		),
		filtered AS (
			SELECT * FROM eco_scoped WHERE ` + strings.Join(sevConds, " AND ") + `
		)`

	return portfolioCTEQuery{cte: cte, args: args}
}

func flattenUniqueStrings(raw json.RawMessage) []string {
	var nested [][]string
	if len(raw) == 0 || json.Unmarshal(raw, &nested) != nil {
		return []string{}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, list := range nested {
		for _, v := range list {
			if v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (s *Store) portfolioPackagesSummary(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter) (PortfolioPackagesSummary, error) {
	sumBuilt := s.buildPortfolioFindingsCTE(ctx, orgID, filter, true, false)
	summary := PortfolioPackagesSummary{Ecosystems: []PortfolioEcosystemStat{}}
	if err := s.pool.QueryRow(ctx, sumBuilt.cte+`
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE upper(severity)='CRITICAL')::int,
			COUNT(*) FILTER (WHERE upper(severity)='HIGH')::int,
			COUNT(*) FILTER (WHERE upper(severity) IN ('MEDIUM','MODERATE'))::int,
			COUNT(*) FILTER (WHERE upper(severity)='LOW')::int,
			COUNT(*) FILTER (WHERE upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW'))::int,
			COUNT(*) FILTER (WHERE `+fixAvailableSQL+`)::int,
			COUNT(*) FILTER (WHERE kev_exploited)::int,
			COUNT(*) FILTER (WHERE assessment_state = '')::int,
			COUNT(DISTINCT (project_id, ecosystem, package_name, package_version, package_purl, source_path))::int,
			COUNT(DISTINCT (project_id, ecosystem, package_name, package_version, package_purl, source_path)) FILTER (WHERE `+fixAvailableSQL+`)::int,
			COUNT(*) FILTER (WHERE exposure='runtime')::int,
			COUNT(*) FILTER (WHERE exposure='development')::int,
			COUNT(*) FILTER (WHERE exposure='unknown')::int,
			COUNT(*) FILTER (WHERE reachability='reachable')::int,
			COUNT(*) FILTER (WHERE reachability='imported')::int,
			COUNT(*) FILTER (WHERE reachability='unreachable')::int,
			COUNT(*) FILTER (WHERE reachability NOT IN ('reachable','imported','unreachable'))::int
		FROM eco_scoped`, sumBuilt.args...).Scan(
		&summary.Total, &summary.Critical, &summary.High, &summary.Medium,
		&summary.Low, &summary.Unknown, &summary.Fixable, &summary.KEV, &summary.Unassessed,
		&summary.TotalPackages, &summary.FixablePackages,
		&summary.ExposureRuntime, &summary.ExposureDevelopment, &summary.ExposureUnknown,
		&summary.ReachabilityReachable, &summary.ReachabilityImported, &summary.ReachabilityUnreachable, &summary.ReachabilityUnknown); err != nil {
		return PortfolioPackagesSummary{}, err
	}

	ecoBuilt := s.buildPortfolioFindingsCTE(ctx, orgID, filter, false, true)
	ecoRows, err := s.pool.Query(ctx, ecoBuilt.cte+`
		SELECT ecosystem,
			COUNT(*)::int AS findings,
			COUNT(DISTINCT (project_id, ecosystem, package_name, package_version, package_purl, source_path))::int AS packages,
			COUNT(*) FILTER (WHERE upper(severity)='CRITICAL')::int AS critical,
			COUNT(*) FILTER (WHERE upper(severity)='HIGH')::int AS high,
			COUNT(*) FILTER (WHERE `+fixAvailableSQL+`)::int AS fixable
		FROM filtered
		GROUP BY ecosystem
		ORDER BY findings DESC, ecosystem ASC`, ecoBuilt.args...)
	if err != nil {
		return PortfolioPackagesSummary{}, err
	}
	for ecoRows.Next() {
		var es PortfolioEcosystemStat
		if err := ecoRows.Scan(&es.Ecosystem, &es.Findings, &es.Packages, &es.Critical, &es.High, &es.Fixable); err != nil {
			ecoRows.Close()
			return PortfolioPackagesSummary{}, err
		}
		summary.Ecosystems = append(summary.Ecosystems, es)
	}
	if err := ecoRows.Err(); err != nil {
		ecoRows.Close()
		return PortfolioPackagesSummary{}, err
	}
	ecoRows.Close()
	return summary, nil
}

// PortfolioFindings queries latest-scan dependency findings across all visible projects
// ordered by exploitation signal (KEV), severity rank, EPSS, and fixability.
func (s *Store) PortfolioFindings(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter) ([]PortfolioFinding, PortfolioFindingsSummary, int, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	} else if limit > 5000 {
		limit = 5000
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	const sevRankExpr = `CASE upper(severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END`
	var orderExpr string
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "", "risk":
		orderExpr = "kev_exploited DESC, " + sevRankExpr + " DESC, max_epss DESC NULLS LAST, (" + fixAvailableSQL + ") DESC, repo_full_name ASC, package_name ASC, vulnerability_id ASC"
	case "epss":
		orderExpr = "max_epss DESC NULLS LAST, kev_exploited DESC, " + sevRankExpr + " DESC, repo_full_name ASC, package_name ASC, vulnerability_id ASC"
	case "severity":
		orderExpr = sevRankExpr + " DESC, kev_exploited DESC, max_epss DESC NULLS LAST, repo_full_name ASC, package_name ASC, vulnerability_id ASC"
	case "package":
		orderExpr = "package_name ASC, repo_full_name ASC, vulnerability_id ASC"
	case "repo":
		orderExpr = "repo_full_name ASC, " + sevRankExpr + " DESC, package_name ASC, vulnerability_id ASC"
	default:
		return nil, PortfolioFindingsSummary{}, 0, fmt.Errorf("unsupported sort %q", filter.Sort)
	}

	built := s.buildPortfolioFindingsCTE(ctx, orgID, filter, true, true)
	var summary PortfolioFindingsSummary
	if err := s.pool.QueryRow(ctx, built.cte+`
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE upper(severity)='CRITICAL')::int,
			COUNT(*) FILTER (WHERE upper(severity)='HIGH')::int,
			COUNT(*) FILTER (WHERE upper(severity) IN ('MEDIUM','MODERATE'))::int,
			COUNT(*) FILTER (WHERE upper(severity)='LOW')::int,
			COUNT(*) FILTER (WHERE upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW'))::int,
			COUNT(*) FILTER (WHERE `+fixAvailableSQL+`)::int,
			COUNT(*) FILTER (WHERE kev_exploited)::int,
			COUNT(*) FILTER (WHERE assessment_state = '')::int,
			COUNT(*) FILTER (WHERE exposure='runtime')::int,
			COUNT(*) FILTER (WHERE exposure='development')::int,
			COUNT(*) FILTER (WHERE exposure='unknown')::int,
			COUNT(*) FILTER (WHERE reachability='reachable')::int,
			COUNT(*) FILTER (WHERE reachability='imported')::int,
			COUNT(*) FILTER (WHERE reachability='unreachable')::int,
			COUNT(*) FILTER (WHERE reachability NOT IN ('reachable','imported','unreachable'))::int
		FROM filtered`, built.args...).Scan(
		&summary.Total, &summary.Critical, &summary.High, &summary.Medium,
		&summary.Low, &summary.Unknown, &summary.Fixable, &summary.KEV, &summary.Unassessed,
		&summary.ExposureRuntime, &summary.ExposureDevelopment, &summary.ExposureUnknown,
		&summary.ReachabilityReachable, &summary.ReachabilityImported, &summary.ReachabilityUnreachable, &summary.ReachabilityUnknown); err != nil {
		return nil, PortfolioFindingsSummary{}, 0, err
	}

	queryArgs := append(append([]any(nil), built.args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, built.cte+`
		SELECT id, project_id, repo_full_name, scan_run_id, vulnerability_id, aliases, summary, severity, severity_source,
			fixed_versions, range_evaluation, reachability, reachability_source, package_purl, package_name, package_version, ecosystem, source_path,
			dependency_groups, exposure,
			finished_at, kev_exploited, max_epss, source_keys, assessment_state, assessment_expires_at, open_pr_url, open_pr_number, open_issue_url, open_issue_number
		FROM filtered
		ORDER BY `+orderExpr+`
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, PortfolioFindingsSummary{}, 0, err
	}
	defer rows.Close()

	out := []PortfolioFinding{}
	for rows.Next() {
		var row PortfolioFinding
		if err := rows.Scan(
			&row.ID, &row.ProjectID, &row.ProjectName, &row.ScanRunID,
			&row.VulnerabilityID, &row.Aliases, &row.Summary, &row.Severity, &row.SeveritySource,
			&row.FixedVersions, &row.RangeEvaluation, &row.Reachability, &row.ReachabilitySource, &row.PackagePURL,
			&row.PackageName, &row.PackageVersion, &row.Ecosystem, &row.SourcePath,
			&row.DependencyGroups, &row.Exposure,
			&row.FinishedAt, &row.KEVExploited, &row.MaxEPSS, &row.SourceKeys, &row.AssessmentState, &row.AssessmentExpiresAt,
			&row.OpenPRURL, &row.OpenPRNumber, &row.OpenIssueURL, &row.OpenIssueNumber,
		); err != nil {
			return nil, PortfolioFindingsSummary{}, 0, err
		}
		row.Aliases = nonNil(row.Aliases)
		row.FixedVersions = nonNil(row.FixedVersions)
		row.SourceKeys = nonNil(row.SourceKeys)
		row.DependencyGroups = nonNil(row.DependencyGroups)
		row.Fingerprint = FindingFingerprint(row.PackagePURL, row.VulnerabilityID, row.SourcePath)
		out = append(out, row)
	}
	return out, summary, summary.Total, rows.Err()
}

// PortfolioPackages aggregates latest-scan findings per vulnerable package manifest
// instance server-side and computes non-downgrading upgrade targets across all advisories.
func (s *Store) PortfolioPackages(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter) ([]PortfolioPackageGroup, PortfolioPackagesSummary, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var orderExpr string
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "", "risk":
		orderExpr = "kev_exploited DESC, max_rank DESC, max_epss DESC NULLS LAST, finding_count DESC, repo_full_name ASC, package_name ASC, source_path ASC"
	case "impact":
		orderExpr = "finding_count DESC, max_rank DESC, max_epss DESC NULLS LAST, repo_full_name ASC, package_name ASC, source_path ASC"
	case "epss":
		orderExpr = "max_epss DESC NULLS LAST, kev_exploited DESC, max_rank DESC, finding_count DESC, repo_full_name ASC, package_name ASC"
	case "package":
		orderExpr = "package_name ASC, repo_full_name ASC, source_path ASC"
	default:
		return nil, PortfolioPackagesSummary{}, 0, fmt.Errorf("unsupported sort %q", filter.Sort)
	}

	summary, err := s.portfolioPackagesSummary(ctx, orgID, filter)
	if err != nil {
		return nil, PortfolioPackagesSummary{}, 0, err
	}

	built := s.buildPortfolioFindingsCTE(ctx, orgID, filter, true, true)

	groupedCTE := built.cte + `,
		pkg_groups AS (
			SELECT
				project_id,
				repo_full_name,
				ecosystem,
				package_name,
				package_version,
				package_purl,
				source_path,
				COUNT(*)::int AS finding_count,
				COUNT(*) FILTER (WHERE upper(severity)='CRITICAL')::int AS critical,
				COUNT(*) FILTER (WHERE upper(severity)='HIGH')::int AS high,
				COUNT(*) FILTER (WHERE upper(severity) IN ('MEDIUM','MODERATE'))::int AS medium,
				COUNT(*) FILTER (WHERE upper(severity)='LOW')::int AS low,
				COUNT(*) FILTER (WHERE upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW'))::int AS unknown,
				COUNT(*) FILTER (WHERE ` + fixAvailableSQL + `)::int AS fixable_count,
				COUNT(*) FILTER (WHERE assessment_state = '')::int AS unassessed_count,
				max(CASE upper(severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)::int AS max_rank,
				bool_or(kev_exploited) AS kev_exploited,
				max(max_epss) AS max_epss,
				array_agg(DISTINCT vulnerability_id ORDER BY vulnerability_id) AS vulnerability_ids,
				jsonb_agg(to_jsonb(fixed_versions)) FILTER (WHERE ` + fixAvailableSQL + `) AS fixed_per_finding,
				bool_or(github_automation_available) AS github_automation_available,
				bool_or(github_automation_available AND public_disclosure) AS can_track_issue,
				jsonb_agg(to_jsonb(source_keys)) AS sources_raw,
				max(open_pr_url) AS open_pr_url,
				max(open_pr_number)::int AS open_pr_number,
				max(open_issue_url) AS open_issue_url,
				max(open_issue_number)::int AS open_issue_number,
				max(finished_at) AS finished_at,
				max(exposure) AS exposure,
				CASE WHEN bool_or(reachability='reachable') THEN 'reachable' WHEN bool_or(reachability='imported') THEN 'imported' WHEN bool_and(reachability='unreachable') THEN 'unreachable' ELSE 'unknown' END AS reachability,
				COALESCE(max(reachability_source) FILTER (WHERE reachability_source <> ''), '') AS reachability_source
			FROM filtered
			GROUP BY project_id, repo_full_name, ecosystem, package_name, package_version, package_purl, source_path
		)`

	var totalGroups int
	if err := s.pool.QueryRow(ctx, groupedCTE+` SELECT COUNT(*)::int FROM pkg_groups`, built.args...).Scan(&totalGroups); err != nil {
		return nil, PortfolioPackagesSummary{}, 0, err
	}

	queryArgs := append(append([]any(nil), built.args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, groupedCTE+`
		SELECT project_id, repo_full_name, ecosystem, package_name, package_version, package_purl, source_path,
			finding_count, critical, high, medium, low, unknown, fixable_count, unassessed_count,
			max_rank, kev_exploited, max_epss, vulnerability_ids, fixed_per_finding, sources_raw,
			github_automation_available, can_track_issue,
			open_pr_url, open_pr_number, open_issue_url, open_issue_number, finished_at, exposure, reachability, reachability_source
		FROM pkg_groups
		ORDER BY `+orderExpr+`
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, PortfolioPackagesSummary{}, 0, err
	}
	defer rows.Close()

	out := []PortfolioPackageGroup{}
	for rows.Next() {
		var row PortfolioPackageGroup
		var maxRank int
		var githubAutomationAvailable bool
		var fixedRaw, sourcesRaw json.RawMessage
		if err := rows.Scan(
			&row.ProjectID, &row.ProjectName, &row.Ecosystem, &row.PackageName, &row.PackageVersion, &row.PackagePURL, &row.SourcePath,
			&row.FindingCount, &row.Critical, &row.High, &row.Medium, &row.Low, &row.Unknown, &row.FixableCount, &row.UnassessedCount,
			&maxRank, &row.KEVExploited, &row.MaxEPSS, &row.VulnerabilityIDs, &fixedRaw, &sourcesRaw,
			&githubAutomationAvailable, &row.CanTrackIssue,
			&row.OpenPRURL, &row.OpenPRNumber, &row.OpenIssueURL, &row.OpenIssueNumber, &row.FinishedAt, &row.Exposure, &row.Reachability, &row.ReachabilitySource,
		); err != nil {
			return nil, PortfolioPackagesSummary{}, 0, err
		}
		row.VulnerabilityIDs = nonNil(row.VulnerabilityIDs)
		row.SourceKeys = flattenUniqueStrings(sourcesRaw)
		row.MaxSeverity = severityFromRank(maxRank)
		row.Key = fmt.Sprintf("%s|%s|%s|%s|%s", row.ProjectID.String(), row.Ecosystem, row.PackageName, row.PackageVersion, row.SourcePath)
		var perFinding [][]string
		if len(fixedRaw) > 0 && json.Unmarshal(fixedRaw, &perFinding) == nil {
			row.SuggestedVersion = remediation.SelectSafeFixedVersionForGroup(row.PackageVersion, perFinding)
		}
		switch {
		case !githubAutomationAvailable:
			row.PRBlocker = "GitHub automation is unavailable for this repository"
		case row.SuggestedVersion == "":
			row.PRBlocker = "No security upgrade reported"
		case remediation.IsGoModuleSource(row.SourcePath) && row.PackageName == "stdlib":
			row.PRBlocker = "Upgrade the Go toolchain, including CI and build images"
		default:
			row.PRBlocker = remediation.PRBlocker(row.SourcePath)
		}
		row.CanTryPR = row.PRBlocker == ""
		// Any blocked fix with a reported upgrade can go through the update
		// worker's Renovate plan, which regenerates lockfiles itself.
		row.CanPlanUpdate = githubAutomationAvailable && row.SuggestedVersion != "" &&
			row.PRBlocker != "" && (!remediation.IsGoModuleSource(row.SourcePath) || row.PackageName != "stdlib")
		out = append(out, row)
	}
	return out, summary, totalGroups, rows.Err()
}

// PortfolioAdvisories aggregates latest-scan findings by advisory identifier across
// all visible repositories so cross-repo vulnerability campaigns are actionable.
func (s *Store) PortfolioAdvisories(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter) ([]PortfolioAdvisoryGroup, PortfolioPackagesSummary, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var orderExpr string
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "", "risk":
		orderExpr = "kev_exploited DESC, max_rank DESC, max_epss DESC NULLS LAST, project_count DESC, finding_count DESC, vulnerability_id ASC"
	case "repos":
		orderExpr = "project_count DESC, kev_exploited DESC, max_rank DESC, finding_count DESC, vulnerability_id ASC"
	case "packages":
		orderExpr = "package_count DESC, project_count DESC, max_rank DESC, vulnerability_id ASC"
	case "epss":
		orderExpr = "max_epss DESC NULLS LAST, kev_exploited DESC, max_rank DESC, project_count DESC, vulnerability_id ASC"
	case "advisory":
		orderExpr = "vulnerability_id ASC"
	default:
		return nil, PortfolioPackagesSummary{}, 0, fmt.Errorf("unsupported sort %q", filter.Sort)
	}

	summary, err := s.portfolioPackagesSummary(ctx, orgID, filter)
	if err != nil {
		return nil, PortfolioPackagesSummary{}, 0, err
	}

	built := s.buildPortfolioFindingsCTE(ctx, orgID, filter, true, true)
	groupedCTE := built.cte + `,
		adv_groups AS (
			SELECT
				vulnerability_id,
				COALESCE(max(summary) FILTER (WHERE summary <> ''), '') AS summary,
				max(CASE upper(severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)::int AS max_rank,
				bool_or(kev_exploited) AS kev_exploited,
				max(max_epss) AS max_epss,
				COUNT(*)::int AS finding_count,
				COUNT(*) FILTER (WHERE ` + fixAvailableSQL + `)::int AS fixable_count,
				COUNT(*) FILTER (WHERE assessment_state = '')::int AS unassessed_count,
				COUNT(DISTINCT project_id)::int AS project_count,
				COUNT(DISTINCT (ecosystem, package_name))::int AS package_count,
				jsonb_agg(DISTINCT jsonb_build_object('id', project_id, 'name', repo_full_name)) AS projects_json,
				array_agg(DISTINCT package_name ORDER BY package_name) AS package_names,
				array_agg(DISTINCT ecosystem ORDER BY ecosystem) AS ecosystems,
				jsonb_agg(to_jsonb(aliases)) AS aliases_raw,
				jsonb_agg(to_jsonb(source_keys)) AS sources_raw,
				COUNT(*) FILTER (WHERE open_pr_url <> '')::int AS open_pr_count,
				COUNT(*) FILTER (WHERE open_issue_url <> '')::int AS open_issue_count,
				max(finished_at) AS finished_at
			FROM filtered
			GROUP BY vulnerability_id
		)`

	var totalGroups int
	if err := s.pool.QueryRow(ctx, groupedCTE+` SELECT COUNT(*)::int FROM adv_groups`, built.args...).Scan(&totalGroups); err != nil {
		return nil, PortfolioPackagesSummary{}, 0, err
	}

	queryArgs := append(append([]any(nil), built.args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, groupedCTE+`
		SELECT vulnerability_id, summary, max_rank, kev_exploited, max_epss,
			finding_count, fixable_count, unassessed_count, project_count, package_count,
			projects_json, package_names, ecosystems, aliases_raw, sources_raw,
			open_pr_count, open_issue_count, finished_at
		FROM adv_groups
		ORDER BY `+orderExpr+`
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, PortfolioPackagesSummary{}, 0, err
	}
	defer rows.Close()

	out := []PortfolioAdvisoryGroup{}
	for rows.Next() {
		var row PortfolioAdvisoryGroup
		var maxRank int
		var projectsRaw, aliasesRaw, sourcesRaw json.RawMessage
		if err := rows.Scan(
			&row.VulnerabilityID, &row.Summary, &maxRank, &row.KEVExploited, &row.MaxEPSS,
			&row.FindingCount, &row.FixableCount, &row.UnassessedCount, &row.ProjectCount, &row.PackageCount,
			&projectsRaw, &row.PackageNames, &row.Ecosystems, &aliasesRaw, &sourcesRaw,
			&row.OpenPRCount, &row.OpenIssueCount, &row.FinishedAt,
		); err != nil {
			return nil, PortfolioPackagesSummary{}, 0, err
		}
		row.Severity = severityFromRank(maxRank)
		row.ProjectIDs, row.ProjectNames = decodeProjectRefs(projectsRaw)
		row.PackageNames = nonNil(row.PackageNames)
		row.Ecosystems = nonNil(row.Ecosystems)
		row.Aliases = flattenUniqueStrings(aliasesRaw)
		row.SourceKeys = flattenUniqueStrings(sourcesRaw)
		out = append(out, row)
	}
	return out, summary, totalGroups, rows.Err()
}

func normalizePortfolioEcosystemFilter(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "go":
		return "golang"
	case "rubygems":
		return "gem"
	case "crates.io":
		return "cargo"
	case "packagist":
		return "composer"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}
