package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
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
	MatchedFindings      int        `json:"matched_findings"`
	MatchedProjects      int        `json:"matched_projects"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

func intelligenceSourceSelectCols(alias string) string {
	p := alias + "."
	return p + `id, ` + p + `org_id, ` + p + `key, ` + p + `name, ` + p + `upstream_url, ` + p + `license, ` + p + `attribution, ` + p + `redistribution_class,
	` + p + `transformer, ` + p + `normalization_version, ` + p + `status, ` + p + `item_count, ` + p + `raw_sha256, ` + p + `upstream_revision, ` + p + `last_error,
	` + p + `last_started_at, ` + p + `last_finished_at, ` + p + `created_at, ` + p + `updated_at`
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
	visWhere := "m.org_id=$1"
	args := []any{orgID}
	visWhere, args = appendProjectVisibilityFilter(ctx, "$1", "m.project_id", visWhere, args)
	rows, err := s.pool.Query(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (project_id) project_id, scan_run_id
			FROM scan_evidence WHERE org_id=$1 AND scan_type='dependency-vulnerabilities' AND on_default_branch
			ORDER BY project_id, finished_at DESC, created_at DESC
		), source_impact AS (
			SELECT i.source_id,
				COUNT(DISTINCT sf.id)::int AS matched_findings,
				COUNT(DISTINCT m.project_id)::int AS matched_projects
			FROM intelligence_matches m
			JOIN scan_findings sf ON sf.id = m.scan_finding_id
			JOIN latest l ON l.scan_run_id = sf.scan_run_id AND l.project_id = m.project_id
			JOIN intelligence_items i ON i.id = m.intelligence_item_id
			WHERE `+visWhere+`
			GROUP BY i.source_id
		)
		SELECT `+intelligenceSourceSelectCols("s")+`,
			COALESCE(si.matched_findings, 0)::int, COALESCE(si.matched_projects, 0)::int
		FROM intelligence_sources s
		LEFT JOIN source_impact si ON si.source_id = s.id
		WHERE s.org_id=$1
		ORDER BY s.key`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelligenceSource{}
	for rows.Next() {
		var src IntelligenceSource
		if err := rows.Scan(&src.ID, &src.OrgID, &src.Key, &src.Name, &src.UpstreamURL, &src.License, &src.Attribution,
			&src.RedistributionClass, &src.Transformer, &src.NormalizationVersion, &src.Status, &src.ItemCount,
			&src.RawSHA256, &src.UpstreamRevision, &src.LastError, &src.LastStartedAt, &src.LastFinishedAt,
			&src.CreatedAt, &src.UpdatedAt, &src.MatchedFindings, &src.MatchedProjects); err != nil {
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

// IntelligenceItemIterator yields normalized mirror rows one at a time so a
// large feed never needs a second in-memory copy of every parsed item.
type IntelligenceItemIterator interface {
	Next() (IntelligenceItemInput, bool, error)
}

type sliceIntelligenceItemIterator struct {
	items []IntelligenceItemInput
	idx   int
}

func (it *sliceIntelligenceItemIterator) Next() (IntelligenceItemInput, bool, error) {
	if it.idx >= len(it.items) {
		return IntelligenceItemInput{}, false, nil
	}
	item := it.items[it.idx]
	it.idx++
	return item, true, nil
}

type intelligenceItemCopySource struct {
	it    IntelligenceItemIterator
	orgID uuid.UUID
	srcID uuid.UUID
	idx   int
	count int
	err   error
	val   []any
}

func (c *intelligenceItemCopySource) Next() bool {
	if c.err != nil {
		return false
	}
	item, ok, err := c.it.Next()
	if err != nil {
		c.err = err
		return false
	}
	if !ok {
		return false
	}
	if item.ExternalID == "" || len(item.Raw) == 0 || len(item.RawSHA256) != 64 {
		c.err = fmt.Errorf("intelligence item %d is missing identity, raw evidence, or digest", c.idx)
		return false
	}
	c.idx++
	c.count++
	aliases := item.Aliases
	if aliases == nil {
		aliases = []string{}
	}
	refs := item.ReferenceURLs
	if refs == nil {
		refs = []string{}
	}
	c.val = []any{c.orgID, c.srcID, item.ExternalID, aliases, item.EPSSScore, item.EPSSPercentile,
		item.KEVExploited, item.VendorProject, item.Product, item.VulnerabilityName, item.RequiredAction, item.Notes,
		item.EvidenceURL, refs, item.DateAdded, item.DueDate, string(item.Raw), item.RawSHA256, item.UpstreamModifiedAt}
	return true
}

func (c *intelligenceItemCopySource) Values() ([]any, error) { return c.val, c.err }
func (c *intelligenceItemCopySource) Err() error             { return c.err }

var intelligenceItemColumns = []string{
	"org_id", "source_id", "external_id", "aliases", "epss_score", "epss_percentile", "kev_exploited",
	"vendor_project", "product", "vulnerability_name", "required_action", "notes", "evidence_url", "reference_urls",
	"date_added", "due_date", "raw", "raw_sha256", "upstream_modified_at",
}

// ReplaceIntelligenceItems atomically replaces one source mirror. Matches are
// rebuilt afterwards because item ids intentionally change on replacement.
func (s *Store) ReplaceIntelligenceItems(ctx context.Context, orgID, sourceID uuid.UUID, items []IntelligenceItemInput) error {
	_, err := s.ReplaceIntelligenceItemsStream(ctx, orgID, sourceID, &sliceIntelligenceItemIterator{items: items})
	return err
}

// ReplaceIntelligenceItemsStream atomically replaces one source mirror by
// pulling rows from it one at a time inside the transaction. Deleting the
// prior items cascades their intelligence_matches (ON DELETE CASCADE on
// intelligence_item_id), so callers rebuild only this source right after.
func (s *Store) ReplaceIntelligenceItemsStream(ctx context.Context, orgID, sourceID uuid.UUID, it IntelligenceItemIterator) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('hexu:intel:' || $1::text)::bigint)`, orgID); err != nil {
		return 0, fmt.Errorf("lock org intelligence state: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM intelligence_items WHERE source_id=$1`, sourceID); err != nil {
		return 0, fmt.Errorf("clear prior intelligence mirror: %w", err)
	}
	src := &intelligenceItemCopySource{it: it, orgID: orgID, srcID: sourceID}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"intelligence_items"}, intelligenceItemColumns, src); err != nil {
		return 0, fmt.Errorf("copy intelligence mirror rows: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return src.count, nil
}

// intelligenceMatchInsertSQL builds the shared direct+alias match insert.
// findingCond filters scan_findings f (org is always $1); itemCondDirect and
// itemCondAlias append extra conditions on intelligence_items i. Extra args
// follow orgID in order and must match the $2.. placeholders used.
func intelligenceMatchInsertSQL(findingCond, itemCondDirect, itemCondAlias string) string {
	return `
		WITH finding_ids AS (
			SELECT f.org_id, e.project_id, f.id AS scan_finding_id,
				f.vulnerability_id AS lookup_id, true AS is_direct
			FROM scan_findings f
			JOIN scan_evidence e ON e.scan_run_id = f.scan_run_id
			WHERE f.org_id = $1` + findingCond + `
			UNION ALL
			SELECT f.org_id, e.project_id, f.id AS scan_finding_id,
				al AS lookup_id, false AS is_direct
			FROM scan_findings f
			JOIN scan_evidence e ON e.scan_run_id = f.scan_run_id
			CROSS JOIN LATERAL unnest(f.aliases) AS al
			WHERE f.org_id = $1 AND cardinality(f.aliases) > 0` + findingCond + `
		),
		matches AS (
			SELECT fi.org_id, fi.project_id, fi.scan_finding_id, i.id AS intelligence_item_id,
				bool_or(fi.is_direct) AS is_direct
			FROM finding_ids fi
			JOIN intelligence_items i ON i.org_id = fi.org_id AND i.external_id = fi.lookup_id` + itemCondDirect + `
			GROUP BY fi.org_id, fi.project_id, fi.scan_finding_id, i.id
			UNION ALL
			SELECT f.org_id, e.project_id, f.id AS scan_finding_id, i.id AS intelligence_item_id,
				false AS is_direct
			FROM scan_findings f
			JOIN scan_evidence e ON e.scan_run_id = f.scan_run_id
			JOIN intelligence_items i ON i.org_id = f.org_id
				AND cardinality(i.aliases) > 0
				AND i.aliases && (ARRAY[f.vulnerability_id] || f.aliases)` + itemCondAlias + `
			WHERE f.org_id = $1` + findingCond + `
		)
		INSERT INTO intelligence_matches (org_id, project_id, scan_finding_id, intelligence_item_id, match_type, confidence)
		SELECT org_id, project_id, scan_finding_id, intelligence_item_id,
			CASE WHEN bool_or(is_direct) THEN 'direct_id' ELSE 'alias' END,
			CASE WHEN bool_or(is_direct) THEN 'exact_scan_vulnerability_id' ELSE 'exact_alias' END
		FROM matches
		GROUP BY org_id, project_id, scan_finding_id, intelligence_item_id
		ON CONFLICT DO NOTHING`
}

// rebuildIntelligenceMatchesLocked deletes the matches selected by deleteSQL
// and re-inserts them with insertSQL under the org advisory lock.
func (s *Store) rebuildIntelligenceMatchesLocked(ctx context.Context, orgID uuid.UUID, deleteSQL string, deleteArgs []any, insertSQL string, insertArgs []any) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('hexu:intel:' || $1::text)::bigint)`, orgID); err != nil {
		return fmt.Errorf("lock org intelligence state: %w", err)
	}
	if _, err := tx.Exec(ctx, deleteSQL, deleteArgs...); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, insertSQL, insertArgs...); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RebuildIntelligenceMatches deterministically recomputes all exact CVE direct
// and alias matches for an organization. Kept as the repair path; ordinary
// scan and sync flows use the scoped variants below so one project's scan
// never deletes and recreates the whole org's matches.
func (s *Store) RebuildIntelligenceMatches(ctx context.Context, orgID uuid.UUID) error {
	return s.rebuildIntelligenceMatchesLocked(ctx, orgID,
		`DELETE FROM intelligence_matches WHERE org_id=$1`, []any{orgID},
		intelligenceMatchInsertSQL("", "", ""), []any{orgID})
}

// RebuildIntelligenceMatchesForScanRun recomputes matches only for the
// findings of one scan run. Matches belonging to other runs, projects, and
// sources keep their rows (and ids) untouched.
func (s *Store) RebuildIntelligenceMatchesForScanRun(ctx context.Context, orgID, projectID, scanRunID uuid.UUID) error {
	if scanRunID == uuid.Nil {
		return fmt.Errorf("scan run id is required for scoped intelligence rebuild")
	}
	findingCond := ` AND f.scan_run_id=$2`
	args := []any{orgID, scanRunID}
	if projectID != uuid.Nil {
		findingCond += ` AND e.project_id=$3`
		args = append(args, projectID)
	}
	return s.rebuildIntelligenceMatchesLocked(ctx, orgID,
		`DELETE FROM intelligence_matches WHERE scan_finding_id IN (SELECT id FROM scan_findings WHERE org_id=$1 AND scan_run_id=$2)`,
		[]any{orgID, scanRunID},
		intelligenceMatchInsertSQL(findingCond, "", ""), args)
}

// RebuildIntelligenceMatchesForSource recomputes matches only for items of
// one intelligence source, against the latest persisted findings of the org.
// Matches of other sources keep their rows untouched. Callers run this right
// after ReplaceIntelligenceItems, whose item delete already cascaded the old
// source's matches away; the explicit delete also covers a standalone call.
func (s *Store) RebuildIntelligenceMatchesForSource(ctx context.Context, orgID, sourceID uuid.UUID) error {
	if sourceID == uuid.Nil {
		return fmt.Errorf("source id is required for scoped intelligence rebuild")
	}
	return s.rebuildIntelligenceMatchesLocked(ctx, orgID,
		`DELETE FROM intelligence_matches WHERE intelligence_item_id IN (SELECT id FROM intelligence_items WHERE org_id=$1 AND source_id=$2)`,
		[]any{orgID, sourceID},
		intelligenceMatchInsertSQL("", ` AND i.source_id=$2`, ` AND i.source_id=$2`), []any{orgID, sourceID})
}

// IntelligenceSignalsForScanRun returns the matched findings of one persisted
// scan run with their aggregated source signals. Unlike IntelligenceMatches
// it is not limited to the latest default-branch view, so CI gate evaluation
// can score exactly the uploaded run.
func (s *Store) IntelligenceSignalsForScanRun(ctx context.Context, orgID, scanRunID uuid.UUID) ([]IntelligenceMatch, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.id, e.project_id, p.repo_full_name, e.scan_request_id, f.scan_run_id,
			f.vulnerability_id, f.summary, f.severity, f.package_purl, f.package_name, f.package_version,
			`+normalizedEcosystemSQLExpr("f.ecosystem")+` AS ecosystem, f.source_path,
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
			bool_or(i.kev_exploited) AS kev_exploited, e.finished_at
		FROM intelligence_matches m
		JOIN scan_findings f ON f.id = m.scan_finding_id
		JOIN scan_evidence e ON e.scan_run_id = f.scan_run_id
		JOIN projects p ON p.id = e.project_id
		JOIN intelligence_items i ON i.id = m.intelligence_item_id
		JOIN intelligence_sources src ON src.id = i.source_id
		WHERE m.org_id = $1 AND f.scan_run_id = $2
		GROUP BY f.id, e.project_id, p.repo_full_name, e.scan_request_id, f.scan_run_id,
			f.vulnerability_id, f.summary, f.severity, f.package_purl, f.package_name, f.package_version,
			`+normalizedEcosystemSQLExpr("f.ecosystem")+`, f.source_path, e.finished_at`, orgID, scanRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelligenceMatch{}
	for rows.Next() {
		var row IntelligenceMatch
		if err := rows.Scan(&row.ScanFindingID, &row.ProjectID, &row.ProjectName, &row.ScanRequestID, &row.ScanRunID,
			&row.VulnerabilityID, &row.Summary, &row.Severity, &row.PackagePURL, &row.PackageName, &row.PackageVersion,
			&row.Ecosystem, &row.SourcePath, &row.Signals, &row.MaxEPSS, &row.MaxEPSSPercentile, &row.KEVExploited, &row.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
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
	Source            string
	Ecosystem         string
	Sort              string
	Query             string
	EPSSHighThreshold float64
	Limit             int
	Offset            int
}

// IntelligenceMatchSummary reports full-index risk signal counts across the scoped matches.
type IntelligenceMatchSummary struct {
	Total      int      `json:"total"`
	KEV        int      `json:"kev"`
	HighEPSS   int      `json:"high_epss"`
	CritHigh   int      `json:"crit_high"`
	EPSSScored int      `json:"epss_scored"`
	Ecosystems []string `json:"ecosystems"`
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

	const sevRankExpr = `CASE upper(severity) WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END`
	var orderSQL string
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "", "priority":
		orderSQL = "kev_exploited DESC, max_epss DESC NULLS LAST, " + sevRankExpr + " DESC, vulnerability_id, package_purl"
	case "epss":
		orderSQL = "max_epss DESC NULLS LAST, kev_exploited DESC, " + sevRankExpr + " DESC, vulnerability_id, package_purl"
	case "severity":
		orderSQL = sevRankExpr + " DESC, kev_exploited DESC, max_epss DESC NULLS LAST, vulnerability_id, package_purl"
	case "recent":
		orderSQL = "finished_at DESC, kev_exploited DESC, max_epss DESC NULLS LAST, vulnerability_id, package_purl"
	default:
		return nil, IntelligenceMatchSummary{}, 0, fmt.Errorf("unsupported intelligence sort %q", filter.Sort)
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

	sourceCond := "1=1"
	if srcKey := strings.TrimSpace(filter.Source); srcKey != "" {
		args = append(args, srcKey)
		sourceCond = fmt.Sprintf("$%d = ANY(source_keys)", len(args))
	}
	ecoCond := "1=1"
	if eco := normalizePortfolioEcosystemFilter(filter.Ecosystem); eco != "" {
		args = append(args, eco)
		ecoCond = fmt.Sprintf("ecosystem=$%d", len(args))
	}

	baseCTE := `
		WITH latest AS (
			SELECT DISTINCT ON (project_id) project_id, scan_run_id, finished_at
			FROM scan_evidence WHERE org_id=$1 AND scan_type='dependency-vulnerabilities' AND on_default_branch
			ORDER BY project_id, finished_at DESC, created_at DESC
		), matched AS (
			SELECT m.* FROM intelligence_matches m
			JOIN scan_findings sf ON sf.id=m.scan_finding_id
			JOIN latest l ON l.scan_run_id=sf.scan_run_id AND l.project_id=m.project_id
			WHERE ` + where + `
		), grouped AS (
			SELECT f.id, latest.project_id, p.repo_full_name, e.scan_request_id, f.scan_run_id,
				f.vulnerability_id, f.summary, f.severity, f.package_purl, f.package_name, f.package_version,
				` + normalizedEcosystemSQLExpr("f.ecosystem") + ` AS ecosystem, f.source_path,
				array_agg(DISTINCT src.key ORDER BY src.key) AS source_keys,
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
				` + normalizedEcosystemSQLExpr("f.ecosystem") + `, f.source_path, latest.finished_at
		), source_scoped AS (
			SELECT * FROM grouped WHERE ` + sourceCond + `
		), scoped AS (
			SELECT * FROM source_scoped WHERE ` + ecoCond + `
		)`

	sumArgs := append(append([]any(nil), args...), threshold)
	threshPos := len(sumArgs)
	summary := IntelligenceMatchSummary{Ecosystems: []string{}}
	if err := s.pool.QueryRow(ctx, fmt.Sprintf(`%s
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE kev_exploited)::int,
			COUNT(*) FILTER (WHERE max_epss IS NOT NULL AND max_epss >= $%d::double precision)::int,
			COUNT(*) FILTER (WHERE upper(severity) IN ('CRITICAL', 'HIGH') OR kev_exploited OR (max_epss IS NOT NULL AND max_epss >= $%d::double precision))::int,
			COUNT(*) FILTER (WHERE max_epss IS NOT NULL)::int
		FROM scoped`, baseCTE, threshPos, threshPos), sumArgs...).Scan(
		&summary.Total, &summary.KEV, &summary.HighEPSS, &summary.CritHigh, &summary.EPSSScored); err != nil {
		return nil, IntelligenceMatchSummary{}, 0, err
	}
	ecoRows, err := s.pool.Query(ctx, baseCTE+` SELECT DISTINCT ecosystem FROM source_scoped ORDER BY ecosystem ASC`, args...)
	if err != nil {
		return nil, IntelligenceMatchSummary{}, 0, err
	}
	for ecoRows.Next() {
		var eco string
		if err := ecoRows.Scan(&eco); err != nil {
			ecoRows.Close()
			return nil, IntelligenceMatchSummary{}, 0, err
		}
		if eco != "" {
			summary.Ecosystems = append(summary.Ecosystems, eco)
		}
	}
	if err := ecoRows.Err(); err != nil {
		ecoRows.Close()
		return nil, IntelligenceMatchSummary{}, 0, err
	}
	ecoRows.Close()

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
		FROM scoped
		WHERE `+signalCond+`
		ORDER BY `+orderSQL+`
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

// IntelligenceSourceFacet summarizes indexed volume and latest-scan match impact per mirror.
type IntelligenceSourceFacet struct {
	Key             string `json:"key"`
	Name            string `json:"name"`
	ItemCount       int    `json:"item_count"`
	MatchedFindings int    `json:"matched_findings"`
	Status          string `json:"status"`
}

// IntelligenceItemsSummary reports inventory and active-match facet counts across customer-local mirrors.
type IntelligenceItemsSummary struct {
	TotalAdvisories int                       `json:"total_advisories"`
	TotalKEV        int                       `json:"total_kev"`
	TotalMalware    int                       `json:"total_malware"`
	TotalScores     int                       `json:"total_scores"`
	MatchedItems    int                       `json:"matched_items"`
	Sources         []IntelligenceSourceFacet `json:"sources"`
}

// IntelligenceItemsFilter configures server-side browsing across customer-local intelligence items.
type IntelligenceItemsFilter struct {
	Source      string
	Kind        string
	MatchedOnly bool
	Query       string
	Sort        string
	Limit       int
	Offset      int
}

// IntelligenceItemRecord is one normalized upstream advisory or intelligence record with full source provenance.
type IntelligenceItemRecord struct {
	ID                  uuid.UUID   `json:"id"`
	OrgID               uuid.UUID   `json:"org_id"`
	SourceID            uuid.UUID   `json:"source_id"`
	SourceKey           string      `json:"source_key"`
	SourceName          string      `json:"source_name"`
	SourceUpstreamURL   string      `json:"source_upstream_url"`
	SourceLicense       string      `json:"source_license"`
	SourceAttribution   string      `json:"source_attribution"`
	RedistributionClass string      `json:"redistribution_class"`
	UpstreamRevision    string      `json:"upstream_revision"`
	RawSHA256           string      `json:"raw_sha256"`
	ExternalID          string      `json:"external_id"`
	Aliases             []string    `json:"aliases"`
	Severity            string      `json:"severity"`
	KEVExploited        bool        `json:"kev_exploited"`
	EPSSScore           *float64    `json:"epss_score"`
	EPSSPercentile      *float64    `json:"epss_percentile"`
	VendorProject       string      `json:"vendor_project"`
	Product             string      `json:"product"`
	VulnerabilityName   string      `json:"vulnerability_name"`
	RequiredAction      string      `json:"required_action"`
	Notes               string      `json:"notes"`
	EvidenceURL         string      `json:"evidence_url"`
	ReferenceURLs       []string    `json:"reference_urls"`
	DateAdded           *time.Time  `json:"date_added"`
	DueDate             *time.Time  `json:"due_date"`
	UpstreamModifiedAt  *time.Time  `json:"upstream_modified_at"`
	MatchedFindings     int         `json:"matched_findings"`
	MatchedProjects     int         `json:"matched_projects"`
	MatchedProjectIDs   []uuid.UUID `json:"matched_project_ids"`
	MatchedProjectNames []string    `json:"matched_project_names"`
}

func decodeProjectRefs(raw json.RawMessage) ([]uuid.UUID, []string) {
	var refs []struct {
		ID   uuid.UUID `json:"id"`
		Name string    `json:"name"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &refs) != nil || len(refs) == 0 {
		return []uuid.UUID{}, []string{}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Name != refs[j].Name {
			return refs[i].Name < refs[j].Name
		}
		return refs[i].ID.String() < refs[j].ID.String()
	})
	ids := make([]uuid.UUID, 0, len(refs))
	names := make([]string, 0, len(refs))
	for _, r := range refs {
		ids = append(ids, r.ID)
		names = append(names, r.Name)
	}
	return ids, names
}

func buildIntelligenceItemConds(orgID uuid.UUID, filter IntelligenceItemsFilter) (string, []any) {
	args := []any{orgID}
	conds := []string{"i.org_id=$1"}
	srcKey := strings.TrimSpace(filter.Source)
	if srcKey != "" {
		args = append(args, srcKey)
		conds = append(conds, fmt.Sprintf("src.key=$%d", len(args)))
	}
	kind := strings.ToLower(strings.TrimSpace(filter.Kind))
	switch kind {
	case "kev":
		conds = append(conds, "i.kev_exploited = true")
	case "malware":
		conds = append(conds, "src.key = 'openssf-malicious'")
	case "scores":
		conds = append(conds, "src.key = 'first-epss'")
	case "", "advisories":
		if srcKey == "" {
			conds = append(conds, "src.key <> 'first-epss'")
		}
	case "all":
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		conds = append(conds, fmt.Sprintf(
			`(lower(i.external_id) LIKE $%d OR EXISTS (SELECT 1 FROM unnest(i.aliases) al WHERE lower(al) LIKE $%d) OR lower(i.vulnerability_name) LIKE $%d OR lower(i.vendor_project) LIKE $%d OR lower(i.product) LIKE $%d OR lower(i.notes) LIKE $%d)`,
			pos, pos, pos, pos, pos, pos))
	}
	return strings.Join(conds, " AND "), args
}

// IntelligenceItemsFiltered returns paginated intelligence feed items with full
// upstream source provenance, portfolio impact, and global facet counts.
func (s *Store) IntelligenceItemsFiltered(ctx context.Context, orgID uuid.UUID, filter IntelligenceItemsFilter) ([]IntelligenceItemRecord, IntelligenceItemsSummary, int, error) {
	kind := strings.ToLower(strings.TrimSpace(filter.Kind))
	switch kind {
	case "", "advisories", "all", "kev", "malware", "scores":
	default:
		return nil, IntelligenceItemsSummary{}, 0, fmt.Errorf("unsupported intelligence kind %q", filter.Kind)
	}
	sortBy := strings.ToLower(strings.TrimSpace(filter.Sort))
	var orderSQL string
	switch sortBy {
	case "", "recent":
		orderSQL = "COALESCE(i.upstream_modified_at, (i.date_added::timestamp AT TIME ZONE 'UTC'), i.created_at) DESC, i.kev_exploited DESC, i.external_id ASC"
	case "impact":
		orderSQL = "COALESCE(imp.matched_projects, 0) DESC, COALESCE(imp.matched_findings, 0) DESC, i.kev_exploited DESC, i.epss_score DESC NULLS LAST, i.external_id ASC"
	case "due_date":
		orderSQL = "i.due_date ASC NULLS LAST, i.kev_exploited DESC, i.external_id ASC"
	case "epss":
		orderSQL = "i.epss_score DESC NULLS LAST, i.kev_exploited DESC, i.external_id ASC"
	case "id":
		orderSQL = "i.external_id ASC, src.key ASC"
	default:
		return nil, IntelligenceItemsSummary{}, 0, fmt.Errorf("unsupported intelligence sort %q", filter.Sort)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	sources, err := s.IntelligenceSources(ctx, orgID)
	if err != nil {
		return nil, IntelligenceItemsSummary{}, 0, err
	}
	summary := IntelligenceItemsSummary{
		Sources: make([]IntelligenceSourceFacet, 0, len(sources)),
	}
	for _, src := range sources {
		summary.Sources = append(summary.Sources, IntelligenceSourceFacet{
			Key:             src.Key,
			Name:            src.Name,
			ItemCount:       src.ItemCount,
			MatchedFindings: src.MatchedFindings,
			Status:          src.Status,
		})
		if src.Key == "first-epss" {
			summary.TotalScores += src.ItemCount
		} else {
			summary.TotalAdvisories += src.ItemCount
		}
		if src.Key == "openssf-malicious" {
			summary.TotalMalware += src.ItemCount
		}
	}
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*)::int FROM intelligence_items WHERE org_id=$1 AND kev_exploited = true`, orgID).Scan(&summary.TotalKEV); err != nil {
		return nil, IntelligenceItemsSummary{}, 0, err
	}
	visWhere := "m.org_id=$1"
	visArgs := []any{orgID}
	visWhere, visArgs = appendProjectVisibilityFilter(ctx, "$1", "m.project_id", visWhere, visArgs)
	if err := s.pool.QueryRow(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (project_id) project_id, scan_run_id
			FROM scan_evidence WHERE org_id=$1 AND scan_type='dependency-vulnerabilities' AND on_default_branch
			ORDER BY project_id, finished_at DESC, created_at DESC
		)
		SELECT COUNT(DISTINCT m.intelligence_item_id)::int
		FROM intelligence_matches m
		JOIN scan_findings sf ON sf.id = m.scan_finding_id
		JOIN latest l ON l.scan_run_id = sf.scan_run_id AND l.project_id = m.project_id
		WHERE `+visWhere, visArgs...).Scan(&summary.MatchedItems); err != nil {
		return nil, IntelligenceItemsSummary{}, 0, err
	}

	itemWhere, itemArgs := buildIntelligenceItemConds(orgID, filter)
	impactCTE := `
		latest AS (
			SELECT DISTINCT ON (project_id) project_id, scan_run_id
			FROM scan_evidence WHERE org_id=$1 AND scan_type='dependency-vulnerabilities' AND on_default_branch
			ORDER BY project_id, finished_at DESC, created_at DESC
		), item_impact AS (
			SELECT m.intelligence_item_id,
				COUNT(DISTINCT sf.id)::int AS matched_findings,
				COUNT(DISTINCT m.project_id)::int AS matched_projects,
				COALESCE(jsonb_agg(DISTINCT jsonb_build_object('id', p.id, 'name', p.repo_full_name)), '[]'::jsonb) AS matched_projects_json
			FROM intelligence_matches m
			JOIN scan_findings sf ON sf.id = m.scan_finding_id
			JOIN latest l ON l.scan_run_id = sf.scan_run_id AND l.project_id = m.project_id
			JOIN projects p ON p.id = m.project_id
			WHERE ` + visWhere + `
			GROUP BY m.intelligence_item_id
		)`

	// Remap itemWhere arg indices only if visArgs appended extra visibility parameters ($2..).
	if len(visArgs) > 1 {
		itemArgs = append([]any{}, visArgs...)
		shift := len(visArgs) - 1
		rawWhere, rawArgs := buildIntelligenceItemConds(orgID, filter)
		itemWhere = rawWhere
		for pos := len(rawArgs); pos >= 2; pos-- {
			itemWhere = strings.ReplaceAll(itemWhere, fmt.Sprintf("$%d", pos), fmt.Sprintf("$%d", pos+shift))
		}
		itemArgs = append(itemArgs, rawArgs[1:]...)
	}

	var total int
	var querySQL string
	var queryArgs []any

	if filter.MatchedOnly || sortBy == "impact" {
		joinKind := "LEFT JOIN"
		if filter.MatchedOnly {
			joinKind = "JOIN"
			if err := s.pool.QueryRow(ctx, `WITH `+impactCTE+`
				SELECT COUNT(*)::int
				FROM intelligence_items i
				JOIN intelligence_sources src ON src.id = i.source_id
				JOIN item_impact imp ON imp.intelligence_item_id = i.id
				WHERE `+itemWhere, itemArgs...).Scan(&total); err != nil {
				return nil, IntelligenceItemsSummary{}, 0, err
			}
		} else {
			_, countArgs := buildIntelligenceItemConds(orgID, filter)
			countWhere, _ := buildIntelligenceItemConds(orgID, filter)
			if err := s.pool.QueryRow(ctx, `
				SELECT COUNT(*)::int
				FROM intelligence_items i
				JOIN intelligence_sources src ON src.id = i.source_id
				WHERE `+countWhere, countArgs...).Scan(&total); err != nil {
				return nil, IntelligenceItemsSummary{}, 0, err
			}
		}
		queryArgs = append(append([]any(nil), itemArgs...), limit, offset)
		limitPos := len(queryArgs) - 1
		offsetPos := len(queryArgs)
		querySQL = `WITH ` + impactCTE + `
			SELECT i.id, i.org_id, i.source_id, src.key, src.name, src.upstream_url,
				src.license, src.attribution, src.redistribution_class, src.upstream_revision,
				i.raw_sha256, i.external_id, i.aliases, i.notes, i.raw, i.kev_exploited,
				i.epss_score, i.epss_percentile, i.vendor_project, i.product, i.vulnerability_name,
				i.required_action, i.evidence_url, i.reference_urls, i.date_added, i.due_date, i.upstream_modified_at,
				COALESCE(imp.matched_findings, 0)::int, COALESCE(imp.matched_projects, 0)::int,
				COALESCE(imp.matched_projects_json, '[]'::jsonb)
			FROM intelligence_items i
			JOIN intelligence_sources src ON src.id = i.source_id
			` + joinKind + ` item_impact imp ON imp.intelligence_item_id = i.id
			WHERE ` + itemWhere + `
			ORDER BY ` + orderSQL + `
			LIMIT $` + fmt.Sprint(limitPos) + ` OFFSET $` + fmt.Sprint(offsetPos)
	} else {
		countWhere, countArgs := buildIntelligenceItemConds(orgID, filter)
		if err := s.pool.QueryRow(ctx, `
			SELECT COUNT(*)::int
			FROM intelligence_items i
			JOIN intelligence_sources src ON src.id = i.source_id
			WHERE `+countWhere, countArgs...).Scan(&total); err != nil {
			return nil, IntelligenceItemsSummary{}, 0, err
		}
		queryArgs = append(append([]any(nil), itemArgs...), limit, offset)
		limitPos := len(queryArgs) - 1
		offsetPos := len(queryArgs)
		querySQL = `
			WITH page_items AS (
				SELECT i.id, i.org_id, i.source_id, src.key AS source_key, src.name AS source_name,
					src.upstream_url AS source_upstream_url, src.license AS source_license,
					src.attribution AS source_attribution, src.redistribution_class, src.upstream_revision,
					i.raw_sha256, i.external_id, i.aliases, i.notes, i.raw, i.kev_exploited,
					i.epss_score, i.epss_percentile, i.vendor_project, i.product, i.vulnerability_name,
					i.required_action, i.evidence_url, i.reference_urls, i.date_added, i.due_date, i.upstream_modified_at,
					ROW_NUMBER() OVER () AS rn
				FROM intelligence_items i
				JOIN intelligence_sources src ON src.id = i.source_id
				WHERE ` + itemWhere + `
				ORDER BY ` + orderSQL + `
				LIMIT $` + fmt.Sprint(limitPos) + ` OFFSET $` + fmt.Sprint(offsetPos) + `
			), latest AS (
				SELECT DISTINCT ON (project_id) project_id, scan_run_id
				FROM scan_evidence WHERE org_id=$1 AND scan_type='dependency-vulnerabilities' AND on_default_branch
				ORDER BY project_id, finished_at DESC, created_at DESC
			), item_impact AS (
				SELECT m.intelligence_item_id,
					COUNT(DISTINCT sf.id)::int AS matched_findings,
					COUNT(DISTINCT m.project_id)::int AS matched_projects,
					COALESCE(jsonb_agg(DISTINCT jsonb_build_object('id', p.id, 'name', p.repo_full_name)), '[]'::jsonb) AS matched_projects_json
				FROM intelligence_matches m
				JOIN page_items pi ON pi.id = m.intelligence_item_id
				JOIN scan_findings sf ON sf.id = m.scan_finding_id
				JOIN latest l ON l.scan_run_id = sf.scan_run_id AND l.project_id = m.project_id
				JOIN projects p ON p.id = m.project_id
				WHERE ` + visWhere + `
				GROUP BY m.intelligence_item_id
			)
			SELECT pi.id, pi.org_id, pi.source_id, pi.source_key, pi.source_name, pi.source_upstream_url,
				pi.source_license, pi.source_attribution, pi.redistribution_class, pi.upstream_revision,
				pi.raw_sha256, pi.external_id, pi.aliases, pi.notes, pi.raw, pi.kev_exploited,
				pi.epss_score, pi.epss_percentile, pi.vendor_project, pi.product, pi.vulnerability_name,
				pi.required_action, pi.evidence_url, pi.reference_urls, pi.date_added, pi.due_date, pi.upstream_modified_at,
				COALESCE(imp.matched_findings, 0)::int, COALESCE(imp.matched_projects, 0)::int,
				COALESCE(imp.matched_projects_json, '[]'::jsonb)
			FROM page_items pi
			LEFT JOIN item_impact imp ON imp.intelligence_item_id = pi.id
			ORDER BY pi.rn ASC`
	}

	rows, err := s.pool.Query(ctx, querySQL, queryArgs...)
	if err != nil {
		return nil, IntelligenceItemsSummary{}, 0, err
	}
	defer rows.Close()

	out := []IntelligenceItemRecord{}
	for rows.Next() {
		var rec IntelligenceItemRecord
		var raw json.RawMessage
		var projectsRaw json.RawMessage
		if err := rows.Scan(
			&rec.ID, &rec.OrgID, &rec.SourceID, &rec.SourceKey, &rec.SourceName, &rec.SourceUpstreamURL,
			&rec.SourceLicense, &rec.SourceAttribution, &rec.RedistributionClass, &rec.UpstreamRevision,
			&rec.RawSHA256, &rec.ExternalID, &rec.Aliases, &rec.Notes, &raw, &rec.KEVExploited,
			&rec.EPSSScore, &rec.EPSSPercentile, &rec.VendorProject, &rec.Product, &rec.VulnerabilityName,
			&rec.RequiredAction, &rec.EvidenceURL, &rec.ReferenceURLs, &rec.DateAdded, &rec.DueDate, &rec.UpstreamModifiedAt,
			&rec.MatchedFindings, &rec.MatchedProjects, &projectsRaw,
		); err != nil {
			return nil, IntelligenceItemsSummary{}, 0, err
		}
		rec.Aliases = nonNil(rec.Aliases)
		rec.ReferenceURLs = nonNil(rec.ReferenceURLs)
		rec.Severity = extractIntelSeverity(rec.Notes, raw)
		rec.MatchedProjectIDs, rec.MatchedProjectNames = decodeProjectRefs(projectsRaw)
		out = append(out, rec)
	}
	return out, summary, total, rows.Err()
}
