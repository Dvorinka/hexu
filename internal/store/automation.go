package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// GitHubAutomationPolicy controls automated security PR & Issue creation per project.
type GitHubAutomationPolicy struct {
	ID               uuid.UUID  `json:"id"`
	OrgID            uuid.UUID  `json:"org_id"`
	ProjectID        uuid.UUID  `json:"project_id"`
	AutoPREnabled    bool       `json:"auto_pr_enabled"`
	AutoIssueEnabled bool       `json:"auto_issue_enabled"`
	MinSeverity      string     `json:"min_severity"`
	KEVOnly          bool       `json:"kev_only"`
	Grouping         string     `json:"grouping"`
	MaxOpenPRs       int        `json:"max_open_prs"`
	Labels           []string   `json:"labels"`
	Disclosure       string     `json:"disclosure"`
	UpdatedBy        *uuid.UUID `json:"updated_by"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// DefaultGitHubAutomationPolicy returns safe opt-in defaults for a repository.
func DefaultGitHubAutomationPolicy(orgID, projectID uuid.UUID) GitHubAutomationPolicy {
	return GitHubAutomationPolicy{
		OrgID:       orgID,
		ProjectID:   projectID,
		MinSeverity: "high",
		Grouping:    "package",
		MaxOpenPRs:  5,
		Labels:      []string{"hexu", "security", "dependencies"},
		Disclosure:  DisclosureAuto,
	}
}

// Disclosure modes for GitHub automation. DisclosureAuto resolves per
// repository: private repositories get full detail, public ones confidential.
const (
	DisclosureAuto         = "auto"
	DisclosurePublic       = "public"
	DisclosureConfidential = "confidential"
)

const ghAutomationPolicyCols = `id, org_id, project_id, auto_pr_enabled, auto_issue_enabled, min_severity, kev_only, grouping, max_open_prs, labels, disclosure, updated_by, created_at, updated_at`

func scanGitHubAutomationPolicy(row interface{ Scan(...any) error }) (GitHubAutomationPolicy, error) {
	var p GitHubAutomationPolicy
	err := row.Scan(&p.ID, &p.OrgID, &p.ProjectID, &p.AutoPREnabled, &p.AutoIssueEnabled, &p.MinSeverity,
		&p.KEVOnly, &p.Grouping, &p.MaxOpenPRs, &p.Labels, &p.Disclosure, &p.UpdatedBy, &p.CreatedAt, &p.UpdatedAt)
	p.Labels = nonNil(p.Labels)
	return p, err
}

// GitHubAutomationPolicy loads one project's automation policy, returning defaults if none exists.
func (s *Store) GitHubAutomationPolicy(ctx context.Context, orgID, projectID uuid.UUID) (GitHubAutomationPolicy, error) {
	p, err := scanGitHubAutomationPolicy(s.pool.QueryRow(ctx, `
		SELECT `+ghAutomationPolicyCols+` FROM github_automation_policies
		WHERE org_id=$1 AND project_id=$2`, orgID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultGitHubAutomationPolicy(orgID, projectID), nil
	}
	return p, err
}

// UpsertGitHubAutomationPolicy creates or updates one project's GitHub automation policy.
func (s *Store) UpsertGitHubAutomationPolicy(ctx context.Context, p GitHubAutomationPolicy) (GitHubAutomationPolicy, error) {
	if len(p.Labels) == 0 {
		p.Labels = []string{"hexu", "security", "dependencies"}
	}
	if p.MinSeverity == "" {
		p.MinSeverity = "high"
	}
	if p.Grouping == "" {
		p.Grouping = "package"
	}
	if p.MaxOpenPRs <= 0 {
		p.MaxOpenPRs = 5
	}
	if p.Disclosure == "" {
		p.Disclosure = DisclosureAuto
	}
	return scanGitHubAutomationPolicy(s.pool.QueryRow(ctx, `
		INSERT INTO github_automation_policies (org_id, project_id, auto_pr_enabled, auto_issue_enabled, min_severity, kev_only, grouping, max_open_prs, labels, disclosure, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (project_id) DO UPDATE SET
			auto_pr_enabled = EXCLUDED.auto_pr_enabled,
			auto_issue_enabled = EXCLUDED.auto_issue_enabled,
			min_severity = EXCLUDED.min_severity,
			kev_only = EXCLUDED.kev_only,
			grouping = EXCLUDED.grouping,
			max_open_prs = EXCLUDED.max_open_prs,
			labels = EXCLUDED.labels,
			disclosure = EXCLUDED.disclosure,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()
		RETURNING `+ghAutomationPolicyCols,
		p.OrgID, p.ProjectID, p.AutoPREnabled, p.AutoIssueEnabled, p.MinSeverity,
		p.KEVOnly, p.Grouping, p.MaxOpenPRs, p.Labels, p.Disclosure, p.UpdatedBy))
}

// GitHubAutomationItem tracks one opened security PR or issue tied to deduplicated findings.
type GitHubAutomationItem struct {
	ID                  uuid.UUID  `json:"id"`
	OrgID               uuid.UUID  `json:"org_id"`
	ProjectID           uuid.UUID  `json:"project_id"`
	ProjectName         string     `json:"project_name,omitempty"`
	Kind                string     `json:"kind"`
	DedupKey            string     `json:"dedup_key"`
	Status              string     `json:"status"`
	Title               string     `json:"title"`
	ExternalNumber      int        `json:"external_number"`
	ExternalURL         string     `json:"external_url"`
	BranchName          string     `json:"branch_name"`
	BaseBranch          string     `json:"base_branch"`
	CommitSHA           string     `json:"commit_sha"`
	PackageName         string     `json:"package_name"`
	Ecosystem           string     `json:"ecosystem"`
	SourcePath          string     `json:"source_path"`
	TargetVersion       string     `json:"target_version"`
	MaxSeverity         string     `json:"max_severity"`
	FindingCount        int        `json:"finding_count"`
	VulnerabilityIDs    []string   `json:"vulnerability_ids"`
	FindingFingerprints []string   `json:"finding_fingerprints"`
	Error               string     `json:"error"`
	CreatedBy           *uuid.UUID `json:"created_by"`
	LastSyncedAt        *time.Time `json:"last_synced_at"`
	ClosedAt            *time.Time `json:"closed_at"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

const ghAutomationItemCols = `ai.id, ai.org_id, ai.project_id, COALESCE(p.repo_full_name, ''), ai.kind, ai.dedup_key,
	ai.status, ai.title, ai.external_number, ai.external_url, ai.branch_name, ai.base_branch, ai.commit_sha,
	ai.package_name, ai.ecosystem, ai.source_path, ai.target_version, ai.max_severity, ai.finding_count,
	ai.vulnerability_ids, ai.finding_fingerprints, ai.error, ai.created_by, ai.last_synced_at, ai.closed_at,
	ai.created_at, ai.updated_at`

func scanGitHubAutomationItem(row interface{ Scan(...any) error }) (GitHubAutomationItem, error) {
	var it GitHubAutomationItem
	err := row.Scan(&it.ID, &it.OrgID, &it.ProjectID, &it.ProjectName, &it.Kind, &it.DedupKey,
		&it.Status, &it.Title, &it.ExternalNumber, &it.ExternalURL, &it.BranchName, &it.BaseBranch, &it.CommitSHA,
		&it.PackageName, &it.Ecosystem, &it.SourcePath, &it.TargetVersion, &it.MaxSeverity, &it.FindingCount,
		&it.VulnerabilityIDs, &it.FindingFingerprints, &it.Error, &it.CreatedBy, &it.LastSyncedAt, &it.ClosedAt,
		&it.CreatedAt, &it.UpdatedAt)
	it.VulnerabilityIDs = nonNil(it.VulnerabilityIDs)
	it.FindingFingerprints = nonNil(it.FindingFingerprints)
	return it, err
}

// UpsertGitHubAutomationItem creates or refreshes a tracked security PR or Issue record.
func (s *Store) UpsertGitHubAutomationItem(ctx context.Context, it GitHubAutomationItem) (GitHubAutomationItem, error) {
	if it.Status == "" {
		it.Status = "open"
	}
	stored, err := scanGitHubAutomationItem(s.pool.QueryRow(ctx, `
		WITH upserted AS (
			INSERT INTO github_automation_items (
				org_id, project_id, kind, dedup_key, status, title, external_number, external_url,
				branch_name, base_branch, commit_sha, package_name, ecosystem, source_path,
				target_version, max_severity, finding_count, vulnerability_ids, finding_fingerprints,
				error, created_by, last_synced_at, closed_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
			ON CONFLICT (project_id, kind, dedup_key) DO UPDATE SET
				status = EXCLUDED.status,
				title = EXCLUDED.title,
				external_number = EXCLUDED.external_number,
				external_url = EXCLUDED.external_url,
				branch_name = EXCLUDED.branch_name,
				base_branch = EXCLUDED.base_branch,
				commit_sha = EXCLUDED.commit_sha,
				package_name = EXCLUDED.package_name,
				ecosystem = EXCLUDED.ecosystem,
				source_path = EXCLUDED.source_path,
				target_version = EXCLUDED.target_version,
				max_severity = EXCLUDED.max_severity,
				finding_count = EXCLUDED.finding_count,
				vulnerability_ids = EXCLUDED.vulnerability_ids,
				finding_fingerprints = EXCLUDED.finding_fingerprints,
				error = EXCLUDED.error,
				last_synced_at = EXCLUDED.last_synced_at,
				closed_at = EXCLUDED.closed_at,
				updated_at = now()
			RETURNING *
		)
		SELECT `+ghAutomationItemCols+`
		FROM upserted ai
		LEFT JOIN projects p ON p.id = ai.project_id`,
		it.OrgID, it.ProjectID, it.Kind, it.DedupKey, it.Status, it.Title, it.ExternalNumber, it.ExternalURL,
		it.BranchName, it.BaseBranch, it.CommitSHA, it.PackageName, it.Ecosystem, it.SourcePath,
		it.TargetVersion, it.MaxSeverity, it.FindingCount, nonNil(it.VulnerabilityIDs), nonNil(it.FindingFingerprints),
		it.Error, it.CreatedBy, it.LastSyncedAt, it.ClosedAt))
	return stored, err
}

// GitHubAutomationItemByDedupKey loads a tracked item by its deduplication identity.
func (s *Store) GitHubAutomationItemByDedupKey(ctx context.Context, orgID, projectID uuid.UUID, kind, dedupKey string) (GitHubAutomationItem, error) {
	it, err := scanGitHubAutomationItem(s.pool.QueryRow(ctx, `
		SELECT `+ghAutomationItemCols+`
		FROM github_automation_items ai
		LEFT JOIN projects p ON p.id = ai.project_id
		WHERE ai.org_id=$1 AND ai.project_id=$2 AND ai.kind=$3 AND ai.dedup_key=$4`,
		orgID, projectID, kind, dedupKey))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubAutomationItem{}, ErrNotFound
	}
	return it, err
}

// ListGitHubAutomationItems returns tracked PRs and Issues ordered most recently updated first.
func (s *Store) ListGitHubAutomationItems(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, kind, status string, limit int) ([]GitHubAutomationItem, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	where := "ai.org_id=$1"
	args := []any{orgID}
	if projectID != nil {
		args = append(args, *projectID)
		where += fmt.Sprintf(" AND ai.project_id=$%d", len(args))
	}
	if trimmedKind := strings.TrimSpace(kind); trimmedKind != "" {
		args = append(args, trimmedKind)
		where += fmt.Sprintf(" AND ai.kind=$%d", len(args))
	}
	if trimmedStatus := strings.TrimSpace(status); trimmedStatus != "" {
		args = append(args, trimmedStatus)
		where += fmt.Sprintf(" AND ai.status=$%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "ai.project_id", where, args)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, `
		SELECT `+ghAutomationItemCols+`
		FROM github_automation_items ai
		LEFT JOIN projects p ON p.id = ai.project_id
		WHERE `+where+`
		ORDER BY ai.updated_at DESC LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitHubAutomationItem{}
	for rows.Next() {
		it, err := scanGitHubAutomationItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// OpenGitHubAutomationItems loads open tracked automation items for sync or auto-close checks.
func (s *Store) OpenGitHubAutomationItems(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, kind string) ([]GitHubAutomationItem, error) {
	return s.ListGitHubAutomationItems(ctx, orgID, projectID, kind, "open", 200)
}

// GitHubAutomationItemByExternalNumber finds the latest tracked PR or Issue for a project by GitHub number.
func (s *Store) GitHubAutomationItemByExternalNumber(ctx context.Context, orgID, projectID uuid.UUID, kind string, number int) (GitHubAutomationItem, error) {
	it, err := scanGitHubAutomationItem(s.pool.QueryRow(ctx, `
		SELECT `+ghAutomationItemCols+`
		FROM github_automation_items ai
		LEFT JOIN projects p ON p.id = ai.project_id
		WHERE ai.org_id=$1 AND ai.project_id=$2 AND ai.kind=$3 AND ai.external_number=$4
		ORDER BY ai.updated_at DESC LIMIT 1`,
		orgID, projectID, kind, number))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubAutomationItem{}, ErrNotFound
	}
	return it, err
}

// ListGitHubAutomationPolicies returns persisted automation policies across visible projects in the org.
func (s *Store) ListGitHubAutomationPolicies(ctx context.Context, orgID uuid.UUID) ([]GitHubAutomationPolicy, error) {
	where := "p.org_id=$1"
	args := []any{orgID}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "p.project_id", where, args)
	rows, err := s.pool.Query(ctx, `
		SELECT p.id, p.org_id, p.project_id, p.auto_pr_enabled, p.auto_issue_enabled,
			p.min_severity, p.kev_only, p.grouping, p.max_open_prs, p.labels,
			p.disclosure, p.updated_by, p.created_at, p.updated_at
		FROM github_automation_policies p
		WHERE `+where+`
		ORDER BY p.updated_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitHubAutomationPolicy{}
	for rows.Next() {
		pol, err := scanGitHubAutomationPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pol)
	}
	return out, rows.Err()
}

// ProjectsNeedingAutomationQuickScan returns active non-archived GitHub projects with
// auto PR/issue enabled that have a clean snapshot and need a fresh daily OSV quick scan.
func (s *Store) ProjectsNeedingAutomationQuickScan(ctx context.Context, olderThan time.Time, limit int) ([]GitHubAutomationPolicy, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `
		SELECT p.id, p.org_id, p.project_id, p.auto_pr_enabled, p.auto_issue_enabled,
			p.min_severity, p.kev_only, p.grouping, p.max_open_prs, p.labels,
			p.disclosure, p.updated_by, p.created_at, p.updated_at
		FROM github_automation_policies p
		JOIN projects pr ON pr.id = p.project_id AND pr.org_id = p.org_id
		WHERE (p.auto_pr_enabled OR p.auto_issue_enabled)
			AND pr.provider = 'github'
			AND pr.status = 'active'
			AND NOT pr.archived
			AND EXISTS (
				SELECT 1 FROM repository_snapshots sn
				WHERE sn.org_id = p.org_id AND sn.project_id = p.project_id
					AND NOT sn.truncated AND sn.error = ''
			)
			AND COALESCE((
				SELECT max(e.finished_at)
				FROM scan_evidence e
				WHERE e.org_id = p.org_id AND e.project_id = p.project_id
					AND e.scan_type = 'dependency-vulnerabilities' AND e.on_default_branch
			), '1970-01-01T00:00:00Z'::timestamptz) < $1
		ORDER BY p.updated_at ASC
		LIMIT $2`, olderThan, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitHubAutomationPolicy{}
	for rows.Next() {
		pol, err := scanGitHubAutomationPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pol)
	}
	return out, rows.Err()
}

// OrgsWithOpenGitHubAutomationItems returns distinct organizations holding open tracked PRs/issues.
func (s *Store) OrgsWithOpenGitHubAutomationItems(ctx context.Context, limit int) ([]uuid.UUID, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT org_id
		FROM github_automation_items
		WHERE status = 'open'
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// UpdateGitHubAutomationItemStatus records synced state changes on a tracked item.
// Unchanged polls advance last_synced_at while preserving updated_at so resolved
// PR auto-close comparisons against newer scan finished_at remain accurate.
func (s *Store) UpdateGitHubAutomationItemStatus(ctx context.Context, orgID, id uuid.UUID, status string, closedAt *time.Time, errText string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE github_automation_items SET
			status=$3::text,
			closed_at=$4::timestamptz,
			error=$5::text,
			last_synced_at=now(),
			updated_at=CASE
				WHEN status IS DISTINCT FROM $3::text
					OR closed_at IS DISTINCT FROM $4::timestamptz
					OR error IS DISTINCT FROM $5::text
				THEN now()
				ELSE updated_at
			END
		WHERE org_id=$1 AND id=$2`, orgID, id, status, closedAt, errText)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// PruneResolvedAutomationItems removes old merged or closed GitHub automation
// tracking rows in bounded batches. Open items are never pruned.
func (s *Store) PruneResolvedAutomationItems(ctx context.Context, orgID *uuid.UUID, closedCutoff time.Time, batchLimit int) (int64, error) {
	return pruneInBatches(batchLimit, func(limit int) (int64, error) {
		tag, err := s.pool.Exec(ctx, `
			DELETE FROM github_automation_items
			WHERE ctid IN (
				SELECT ctid FROM github_automation_items
				WHERE ($1::uuid IS NULL OR org_id=$1::uuid)
					AND status IN ('merged','closed')
					AND COALESCE(closed_at, updated_at) < $2::timestamptz
				LIMIT $3
			)`, orgID, closedCutoff.UTC(), limit)
		if err != nil {
			return 0, err
		}
		return tag.RowsAffected(), nil
	})
}
