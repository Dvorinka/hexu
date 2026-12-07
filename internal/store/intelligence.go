package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IntelligenceSource is the provenance and synchronization state of one
// customer-local upstream mirror.
type IntelligenceSource struct {
	ID                   uuid.UUID  `json:"id"`
	OrgID                uuid.UUID  `json:"org_id"`
	Key                  string     `json:"key"`
	Name                 string     `json:"name"`
	UpstreamURL          string     `json:"upstream_url"`
	License              string     `json:"license"`
	Attribution          string     `json:"attribution"`
	RedistributionClass  string     `json:"redistribution_class"`
	Transformer          string     `json:"transformer"`
	NormalizationVersion int        `json:"normalization_version"`
	Status               string     `json:"status"`
	ItemCount            int        `json:"item_count"`
	RawSHA256            string     `json:"raw_sha256"`
	UpstreamRevision     string     `json:"upstream_revision"`
	LastError            string     `json:"last_error"`
	LastStartedAt        *time.Time `json:"last_started_at"`
	LastFinishedAt       *time.Time `json:"last_finished_at"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

const intelligenceSourceCols = `id, org_id, key, name, upstream_url, license, attribution, redistribution_class,
	transformer, normalization_version, status, item_count, raw_sha256, upstream_revision, last_error,
	last_started_at, last_finished_at, created_at, updated_at`

func scanIntelligenceSource(row interface{ Scan(...any) error }) (IntelligenceSource, error) {
	var s IntelligenceSource
	err := row.Scan(&s.ID, &s.OrgID, &s.Key, &s.Name, &s.UpstreamURL, &s.License, &s.Attribution,
		&s.RedistributionClass, &s.Transformer, &s.NormalizationVersion, &s.Status, &s.ItemCount,
		&s.RawSHA256, &s.UpstreamRevision, &s.LastError, &s.LastStartedAt, &s.LastFinishedAt, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

func (s *Store) EnsureIntelligenceSource(ctx context.Context, src IntelligenceSource) (IntelligenceSource, error) {
	stored, err := scanIntelligenceSource(s.pool.QueryRow(ctx, `
		INSERT INTO intelligence_sources (org_id, key, name, upstream_url, license, attribution, redistribution_class, transformer, normalization_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (org_id, key) DO UPDATE SET
			name=EXCLUDED.name, upstream_url=EXCLUDED.upstream_url, license=EXCLUDED.license,
			attribution=EXCLUDED.attribution, redistribution_class=EXCLUDED.redistribution_class,
			transformer=EXCLUDED.transformer, normalization_version=EXCLUDED.normalization_version
		RETURNING `+intelligenceSourceCols,
		src.OrgID, src.Key, src.Name, src.UpstreamURL, src.License, src.Attribution,
		src.RedistributionClass, src.Transformer, src.NormalizationVersion))
	return stored, err
}

func (s *Store) IntelligenceSources(ctx context.Context, orgID uuid.UUID) ([]IntelligenceSource, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+intelligenceSourceCols+` FROM intelligence_sources WHERE org_id=$1 ORDER BY key`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelligenceSource{}
	for rows.Next() {
		src, err := scanIntelligenceSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

func (s *Store) IntelligenceSourceByKey(ctx context.Context, orgID uuid.UUID, key string) (IntelligenceSource, error) {
	src, err := scanIntelligenceSource(s.pool.QueryRow(ctx, `SELECT `+intelligenceSourceCols+` FROM intelligence_sources WHERE org_id=$1 AND key=$2`, orgID, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return IntelligenceSource{}, ErrNotFound
	}
	return src, err
}

func (s *Store) MarkIntelligenceSourceQueued(ctx context.Context, orgID uuid.UUID, key string) error {
	_, err := s.pool.Exec(ctx, `UPDATE intelligence_sources SET status='queued', updated_at=now() WHERE org_id=$1 AND key=$2`, orgID, key)
	return err
}

func (s *Store) MarkIntelligenceSourceRunning(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE intelligence_sources SET status='running', last_started_at=now(), last_error='', updated_at=now() WHERE id=$1`, id)
	return err
}

func (s *Store) MarkIntelligenceSourceSucceeded(ctx context.Context, id uuid.UUID, count int, rawSHA256, revision string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE intelligence_sources SET status='succeeded', item_count=$2, raw_sha256=$3, upstream_revision=$4,
			last_error='', last_finished_at=now(), updated_at=now() WHERE id=$1`, id, count, rawSHA256, revision)
	return err
}

func (s *Store) MarkIntelligenceSourceFailed(ctx context.Context, id uuid.UUID, syncErr error) error {
	message := strings.ToValidUTF8(syncErr.Error(), "")
	if len(message) > 2000 {
		end := 2000
		for end > 0 && !utf8.ValidString(message[:end]) {
			end--
		}
		message = message[:end]
	}
	_, err := s.pool.Exec(ctx, `UPDATE intelligence_sources SET status='failed', last_error=$2, last_finished_at=now(), updated_at=now() WHERE id=$1`, id, message)
	return err
}

// IntelligenceItemInput is the normalized upstream row copied into PostgreSQL.
type IntelligenceItemInput struct {
	ExternalID         string
	Aliases            []string
	EPSSScore          *float64
	EPSSPercentile     *float64
	KEVExploited       bool
	VendorProject      string
	Product            string
	VulnerabilityName  string
	RequiredAction     string
	Notes              string
	EvidenceURL        string
	ReferenceURLs      []string
	DateAdded          *time.Time
	DueDate            *time.Time
	Raw                json.RawMessage
	RawSHA256          string
	UpstreamModifiedAt *time.Time
}

// ReplaceIntelligenceItems atomically replaces one source mirror. Matches are
// rebuilt afterwards because item ids intentionally change on replacement.
func (s *Store) ReplaceIntelligenceItems(ctx context.Context, orgID, sourceID uuid.UUID, items []IntelligenceItemInput) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('hexu:intel:' || $1::text)::bigint)`, orgID); err != nil {
		return fmt.Errorf("lock org intelligence state: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM intelligence_items WHERE source_id=$1`, sourceID); err != nil {
		return fmt.Errorf("clear prior intelligence mirror: %w", err)
	}
	rows := make([][]any, 0, len(items))
	for i, item := range items {
		if item.ExternalID == "" || len(item.Raw) == 0 || len(item.RawSHA256) != 64 {
			return fmt.Errorf("intelligence item %d is missing identity, raw evidence, or digest", i)
		}
		if item.Aliases == nil {
			item.Aliases = []string{}
		}
		if item.ReferenceURLs == nil {
			item.ReferenceURLs = []string{}
		}
		rows = append(rows, []any{orgID, sourceID, item.ExternalID, item.Aliases, item.EPSSScore, item.EPSSPercentile,
			item.KEVExploited, item.VendorProject, item.Product, item.VulnerabilityName, item.RequiredAction, item.Notes,
			item.EvidenceURL, item.ReferenceURLs, item.DateAdded, item.DueDate, string(item.Raw), item.RawSHA256, item.UpstreamModifiedAt})
	}
	if len(rows) > 0 {
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"intelligence_items"}, []string{
			"org_id", "source_id", "external_id", "aliases", "epss_score", "epss_percentile", "kev_exploited",
			"vendor_project", "product", "vulnerability_name", "required_action", "notes", "evidence_url", "reference_urls",
			"date_added", "due_date", "raw", "raw_sha256", "upstream_modified_at",
		}, pgx.CopyFromRows(rows))
		if err != nil {
			return fmt.Errorf("copy intelligence mirror rows: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// RebuildIntelligenceMatches deterministically recomputes all exact CVE direct
// and alias matches for an organization. This is intentionally complete rather
// than incremental: correctness beats clever invalidation at current scale.
func (s *Store) RebuildIntelligenceMatches(ctx context.Context, orgID uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('hexu:intel:' || $1::text)::bigint)`, orgID); err != nil {
		return fmt.Errorf("lock org intelligence state: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM intelligence_matches WHERE org_id=$1`, orgID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		WITH finding_ids AS (
			SELECT f.org_id, e.project_id, f.id AS scan_finding_id,
				f.vulnerability_id AS lookup_id, true AS is_direct
			FROM scan_findings f
			JOIN scan_evidence e ON e.scan_run_id = f.scan_run_id
			WHERE f.org_id = $1
			UNION ALL
			SELECT f.org_id, e.project_id, f.id AS scan_finding_id,
				al AS lookup_id, false AS is_direct
			FROM scan_findings f
			JOIN scan_evidence e ON e.scan_run_id = f.scan_run_id
			CROSS JOIN LATERAL unnest(f.aliases) AS al
			WHERE f.org_id = $1 AND cardinality(f.aliases) > 0
		),
		matches AS (
			SELECT fi.org_id, fi.project_id, fi.scan_finding_id, i.id AS intelligence_item_id,
				bool_or(fi.is_direct) AS is_direct
			FROM finding_ids fi
			JOIN intelligence_items i ON i.org_id = fi.org_id AND i.external_id = fi.lookup_id
			GROUP BY fi.org_id, fi.project_id, fi.scan_finding_id, i.id
			UNION ALL
			SELECT f.org_id, e.project_id, f.id AS scan_finding_id, i.id AS intelligence_item_id,
				false AS is_direct
			FROM scan_findings f
			JOIN scan_evidence e ON e.scan_run_id = f.scan_run_id
			JOIN intelligence_items i ON i.org_id = f.org_id
				AND cardinality(i.aliases) > 0
				AND i.aliases && (ARRAY[f.vulnerability_id] || f.aliases)
			WHERE f.org_id = $1
		)
		INSERT INTO intelligence_matches (org_id, project_id, scan_finding_id, intelligence_item_id, match_type, confidence)
		SELECT org_id, project_id, scan_finding_id, intelligence_item_id,
			CASE WHEN bool_or(is_direct) THEN 'direct_id' ELSE 'alias' END,
			CASE WHEN bool_or(is_direct) THEN 'exact_scan_vulnerability_id' ELSE 'exact_alias' END
		FROM matches
		GROUP BY org_id, project_id, scan_finding_id, intelligence_item_id
		ON CONFLICT DO NOTHING`, orgID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// IntelligenceSignal is one source-specific signal attached to a finding.
type IntelligenceSignal struct {
	SourceKey        string     `json:"source_key"`
	SourceName       string     `json:"source_name"`
	ExternalID       string     `json:"external_id"`
	MatchType        string     `json:"match_type"`
	Confidence       string     `json:"confidence"`
	EPSSScore        *float64   `json:"epss_score"`
	EPSSPercentile   *float64   `json:"epss_percentile"`
	KEVExploited     bool       `json:"kev_exploited"`
	Vulnerability    string     `json:"vulnerability_name"`
	VendorProject    string     `json:"vendor_project"`
	Product          string     `json:"product"`
	RequiredAction   string     `json:"required_action"`
	EvidenceURL      string     `json:"evidence_url"`
	ReferenceURLs    []string   `json:"reference_urls"`
	DateAdded        *time.Time `json:"date_added"`
	DueDate          *time.Time `json:"due_date"`
	UpstreamRevision string     `json:"upstream_revision"`
}

// IntelligenceMatch is one latest-scan finding plus aggregated source signals.
type IntelligenceMatch struct {
	ScanFindingID     uuid.UUID       `json:"scan_finding_id"`
	ProjectID         uuid.UUID       `json:"project_id"`
	ProjectName       string          `json:"project_name"`
	ScanRequestID     uuid.UUID       `json:"scan_request_id"`
	ScanRunID         uuid.UUID       `json:"scan_run_id"`
	VulnerabilityID   string          `json:"vulnerability_id"`
	Summary           string          `json:"summary"`
	Severity          string          `json:"severity"`
	PackagePURL       string          `json:"package_purl"`
	PackageName       string          `json:"package_name"`
	PackageVersion    string          `json:"package_version"`
	Ecosystem         string          `json:"ecosystem"`
	SourcePath        string          `json:"source_path"`
	Signals           json.RawMessage `json:"signals"`
	MaxEPSS           *float64        `json:"max_epss"`
	MaxEPSSPercentile *float64        `json:"max_epss_percentile"`
	KEVExploited      bool            `json:"kev_exploited"`
	FinishedAt        time.Time       `json:"finished_at"`
}

// IntelligenceMatchFilter configures server-side filtering and pagination of matched findings.
type IntelligenceMatchFilter struct {
	ProjectID         *uuid.UUID
	Signal            string
	Query             string
	EPSSHighThreshold float64
	Limit             int
	Offset            int
}

// IntelligenceMatchSummary reports full-index risk signal counts across the scoped matches.
type IntelligenceMatchSummary struct {
	Total      int `json:"total"`
	KEV        int `json:"kev"`
	HighEPSS   int `json:"high_epss"`
	CritHigh   int `json:"crit_high"`
	EPSSScored int `json:"epss_scored"`
}

// IntelligenceMatches returns a bounded page of latest-scan findings with
// aggregated source signals, ordered by observed exploitation then EPSS.
func (s *Store) IntelligenceMatches(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, limit, offset int) ([]IntelligenceMatch, int, error) {
	rows, _, total, err := s.IntelligenceMatchesFiltered(ctx, orgID, IntelligenceMatchFilter{
		ProjectID:         projectID,
		EPSSHighThreshold: 0.5,
		Limit:             limit,
		Offset:            offset,
	})
	return rows, total, err
}

// IntelligenceMatchesFiltered returns paginated intelligence matches alongside exact
// full-index signal facet counts evaluated on the search/project-scoped dataset.
func (s *Store) IntelligenceMatchesFiltered(ctx context.Context, orgID uuid.UUID, filter IntelligenceMatchFilter) ([]IntelligenceMatch, IntelligenceMatchSummary, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	threshold := filter.EPSSHighThreshold
	if threshold <= 0 || threshold > 1 {
		threshold = 0.5
	}
	signal := strings.ToLower(strings.TrimSpace(filter.Signal))
	switch signal {
	case "", "all", "kev", "high_epss", "crit_high":
	default:
		return nil, IntelligenceMatchSummary{}, 0, fmt.Errorf("unsupported intelligence signal filter %q", filter.Signal)
	}

	where := "m.org_id=$1"
	args := []any{orgID}
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		where += fmt.Sprintf(" AND m.project_id=$%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "m.project_id", where, args)

	searchCond := "1=1"
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		searchCond = fmt.Sprintf(
			`(lower(f.vulnerability_id) LIKE $%d OR EXISTS (SELECT 1 FROM unnest(f.aliases) al WHERE lower(al) LIKE $%d) OR lower(f.package_name) LIKE $%d OR lower(p.repo_full_name) LIKE $%d OR lower(f.summary) LIKE $%d)`,
			pos, pos, pos, pos, pos)
	}

	baseCTE := `
		WITH latest AS (
			SELECT DISTINCT ON (project_id) project_id, scan_run_id, finished_at
			FROM scan_evidence WHERE org_id=$1 AND scan_type='dependency-vulnerabilities'
			ORDER BY project_id, finished_at DESC, created_at DESC
		), matched AS (
			SELECT m.* FROM intelligence_matches m
			JOIN scan_findings sf ON sf.id=m.scan_finding_id
			JOIN latest l ON l.scan_run_id=sf.scan_run_id AND l.project_id=m.project_id
			WHERE ` + where + `
		), grouped AS (
			SELECT f.id, latest.project_id, p.repo_full_name, e.scan_request_id, f.scan_run_id,
				f.vulnerability_id, f.summary, f.severity, f.package_purl, f.package_name, f.package_version,
				f.ecosystem, f.source_path,
				jsonb_agg(jsonb_build_object(
					'source_key', src.key, 'source_name', src.name, 'external_id', i.external_id,
					'match_type', m.match_type, 'confidence', m.confidence,
					'epss_score', i.epss_score, 'epss_percentile', i.epss_percentile,
					'kev_exploited', i.kev_exploited, 'vulnerability_name', i.vulnerability_name,
					'vendor_project', i.vendor_project, 'product', i.product, 'required_action', i.required_action,
					'evidence_url', i.evidence_url, 'reference_urls', to_jsonb(i.reference_urls),
					'date_added', i.date_added, 'due_date', i.due_date, 'upstream_revision', src.upstream_revision
				) ORDER BY i.kev_exploited DESC, i.epss_score DESC NULLS LAST, src.key) AS signals,
				max(i.epss_score) AS max_epss, max(i.epss_percentile) AS max_epss_percentile,
				bool_or(i.kev_exploited) AS kev_exploited, latest.finished_at
			FROM matched m
			JOIN scan_findings f ON f.id=m.scan_finding_id
			JOIN scan_evidence e ON e.scan_run_id=f.scan_run_id
			JOIN latest ON latest.scan_run_id=f.scan_run_id AND latest.project_id=m.project_id
			JOIN projects p ON p.id=m.project_id
			JOIN intelligence_items i ON i.id=m.intelligence_item_id
			JOIN intelligence_sources src ON src.id=i.source_id
			WHERE ` + searchCond + `
			GROUP BY f.id, latest.project_id, p.repo_full_name, e.scan_request_id, f.scan_run_id,
				f.vulnerability_id, f.summary, f.severity, f.package_purl, f.package_name, f.package_version,
				f.ecosystem, f.source_path, latest.finished_at
		)`

	sumArgs := append(append([]any(nil), args...), threshold)
	threshPos := len(sumArgs)
	var summary IntelligenceMatchSummary
	if err := s.pool.QueryRow(ctx, fmt.Sprintf(`%s
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE kev_exploited)::int,
			COUNT(*) FILTER (WHERE max_epss IS NOT NULL AND max_epss >= $%d::double precision)::int,
			COUNT(*) FILTER (WHERE upper(severity) IN ('CRITICAL', 'HIGH') OR kev_exploited OR (max_epss IS NOT NULL AND max_epss >= $%d::double precision))::int,
			COUNT(*) FILTER (WHERE max_epss IS NOT NULL)::int
		FROM grouped`, baseCTE, threshPos, threshPos), sumArgs...).Scan(
		&summary.Total, &summary.KEV, &summary.HighEPSS, &summary.CritHigh, &summary.EPSSScored); err != nil {
		return nil, IntelligenceMatchSummary{}, 0, err
	}

	queryArgs := append([]any(nil), args...)
	signalCond := "1=1"
	switch signal {
	case "kev":
		signalCond = "kev_exploited"
	case "high_epss":
		queryArgs = append(queryArgs, threshold)
		signalCond = fmt.Sprintf("max_epss IS NOT NULL AND max_epss >= $%d::double precision", len(queryArgs))
	case "crit_high":
		queryArgs = append(queryArgs, threshold)
		signalCond = fmt.Sprintf("(upper(severity) IN ('CRITICAL', 'HIGH') OR kev_exploited OR (max_epss IS NOT NULL AND max_epss >= $%d::double precision))", len(queryArgs))
	}

	var total int
	switch signal {
	case "", "all":
		total = summary.Total
	case "kev":
		total = summary.KEV
	case "high_epss":
		total = summary.HighEPSS
	case "crit_high":
		total = summary.CritHigh
	}

	queryArgs = append(queryArgs, limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, baseCTE+`
		SELECT id, project_id, repo_full_name, scan_request_id, scan_run_id,
			vulnerability_id, summary, severity, package_purl, package_name, package_version,
			ecosystem, source_path, signals, max_epss, max_epss_percentile, kev_exploited, finished_at
		FROM grouped
		WHERE `+signalCond+`
		ORDER BY kev_exploited DESC, max_epss DESC NULLS LAST,
			CASE upper(severity) WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC,
			vulnerability_id, package_purl
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, IntelligenceMatchSummary{}, 0, err
	}
	defer rows.Close()
	out := []IntelligenceMatch{}
	for rows.Next() {
		var row IntelligenceMatch
		if err := rows.Scan(&row.ScanFindingID, &row.ProjectID, &row.ProjectName, &row.ScanRequestID, &row.ScanRunID,
			&row.VulnerabilityID, &row.Summary, &row.Severity, &row.PackagePURL, &row.PackageName, &row.PackageVersion,
			&row.Ecosystem, &row.SourcePath, &row.Signals, &row.MaxEPSS, &row.MaxEPSSPercentile, &row.KEVExploited, &row.FinishedAt); err != nil {
			return nil, IntelligenceMatchSummary{}, 0, err
		}
		out = append(out, row)
	}
	return out, summary, total, rows.Err()
}

// DueIntelligenceSources returns intelligence mirror rows matching any of keys
// that are idle/stale (not queued or running, and last finished before staleBefore).
func (s *Store) DueIntelligenceSources(ctx context.Context, keys []string, staleBefore time.Time, limit int) ([]IntelligenceSource, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 20 {
		limit = 2
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+intelligenceSourceCols+`
		FROM intelligence_sources
		WHERE key = ANY($1)
			AND status NOT IN ('queued', 'running')
			AND (last_finished_at IS NULL OR last_finished_at < $2)
		ORDER BY COALESCE(last_finished_at, to_timestamp(0)) ASC, key ASC
		LIMIT $3`, keys, staleBefore, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelligenceSource{}
	for rows.Next() {
		src, err := scanIntelligenceSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

var intelNoteCVSSRe = regexp.MustCompile(`(?i)\bCVSS\s+[0-9.]+\s+(CRITICAL|HIGH|MEDIUM|MODERATE|LOW)\b`)
var intelNoteSeverityRe = regexp.MustCompile(`(?i)\bSeverity:\s*(CRITICAL|HIGH|MEDIUM|MODERATE|LOW)\b`)

func normalizeIntelSeverityLabel(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MODERATE":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return ""
	}
}

func intelSeverityRank(sev string) int {
	switch sev {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func extractIntelSeverity(notes string, raw json.RawMessage) string {
	if len(raw) > 0 {
		var obj struct {
			Severity string `json:"severity"`
			CVSS     string `json:"cvss"`
		}
		if json.Unmarshal(raw, &obj) == nil {
			if sev := normalizeIntelSeverityLabel(obj.Severity); sev != "" {
				return sev
			}
			if m := intelNoteCVSSRe.FindStringSubmatch(obj.CVSS); len(m) == 2 {
				if sev := normalizeIntelSeverityLabel(m[1]); sev != "" {
					return sev
				}
			}
		}
	}
	if m := intelNoteSeverityRe.FindStringSubmatch(notes); len(m) == 2 {
		if sev := normalizeIntelSeverityLabel(m[1]); sev != "" {
			return sev
		}
	}
	if m := intelNoteCVSSRe.FindStringSubmatch(notes); len(m) == 2 {
		if sev := normalizeIntelSeverityLabel(m[1]); sev != "" {
			return sev
		}
	}
	return ""
}

// ResolveAdvisorySeverities returns the highest mirrored severity (CRITICAL/HIGH/MEDIUM/LOW)
// observed in NVD/GHSA/OSV intelligence items matching any of the provided advisory IDs or aliases.
func (s *Store) ResolveAdvisorySeverities(ctx context.Context, orgID uuid.UUID, ids []string) (map[string]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(ids))
	clean := make([]string, 0, len(ids))
	for _, id := range ids {
		trimmed := strings.TrimSpace(id)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			clean = append(clean, trimmed)
		}
	}
	if len(clean) == 0 {
		return nil, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT external_id, aliases, notes, raw
		FROM intelligence_items
		WHERE org_id=$1 AND external_id = ANY($2)
		UNION
		SELECT external_id, aliases, notes, raw
		FROM intelligence_items
		WHERE org_id=$1 AND cardinality(aliases) > 0 AND aliases && $2`, orgID, clean)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]string{}
	record := func(id, sev string) {
		if sev == "" || !seen[id] {
			return
		}
		if intelSeverityRank(sev) > intelSeverityRank(out[id]) {
			out[id] = sev
		}
	}

	for rows.Next() {
		var extID, notes string
		var aliases []string
		var raw json.RawMessage
		if err := rows.Scan(&extID, &aliases, &notes, &raw); err != nil {
			return nil, err
		}
		sev := extractIntelSeverity(notes, raw)
		if sev == "" {
			continue
		}
		record(extID, sev)
		for _, al := range aliases {
			record(al, sev)
		}
	}
	return out, rows.Err()
}
