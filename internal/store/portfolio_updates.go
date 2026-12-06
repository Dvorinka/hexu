package store

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

// WorkspaceSummary describes one monorepo directory containing dependency files
// and whether its manifest/lockfile blobs changed since the last completed plan.
type WorkspaceSummary struct {
	Path                 string   `json:"path"`
	ManifestCount        int      `json:"manifest_count"`
	Manifests            []string `json:"manifests"`
	Ecosystems           []string `json:"ecosystems"`
	ChangedSinceLastPlan bool     `json:"changed_since_last_plan"`
}

// PortfolioUpdateCampaign records one cross-repository incremental planning sweep.
type PortfolioUpdateCampaign struct {
	ID                     uuid.UUID       `json:"id"`
	OrgID                  uuid.UUID       `json:"org_id"`
	Name                   string          `json:"name"`
	Grouping               string          `json:"grouping"`
	Incremental            bool            `json:"incremental"`
	MaxProjects            int             `json:"max_projects"`
	EngineVersion          string          `json:"engine_version"`
	Policy                 json.RawMessage `json:"policy"`
	TotalProjects          int             `json:"total_projects"`
	QueuedCount            int             `json:"queued_count"`
	SkippedUnchangedCount  int             `json:"skipped_unchanged_count"`
	SkippedActiveCount     int             `json:"skipped_active_count"`
	SkippedIneligibleCount int             `json:"skipped_ineligible_count"`
	CreatedBy              *uuid.UUID      `json:"created_by"`
	CreatedAt              time.Time       `json:"created_at"`
}

// PortfolioUpdateCampaignView includes live rolled-up status counts for linked requests.
type PortfolioUpdateCampaignView struct {
	PortfolioUpdateCampaign
	ActiveRequests   int `json:"active_requests"`
	ProposedRequests int `json:"proposed_requests"`
	ApprovedRequests int `json:"approved_requests"`
	PROpenedRequests int `json:"pr_opened_requests"`
	FailedRequests   int `json:"failed_requests"`
}

const portfolioCampaignCols = `id, org_id, name, grouping, incremental, max_projects, engine_version,
	policy, total_projects, queued_count, skipped_unchanged_count, skipped_active_count,
	skipped_ineligible_count, created_by, created_at`

func scanPortfolioCampaign(row interface{ Scan(...any) error }) (PortfolioUpdateCampaign, error) {
	var c PortfolioUpdateCampaign
	err := row.Scan(
		&c.ID, &c.OrgID, &c.Name, &c.Grouping, &c.Incremental, &c.MaxProjects, &c.EngineVersion,
		&c.Policy, &c.TotalProjects, &c.QueuedCount, &c.SkippedUnchangedCount, &c.SkippedActiveCount,
		&c.SkippedIneligibleCount, &c.CreatedBy, &c.CreatedAt,
	)
	return c, err
}

// ProjectWorkspaces groups dependency entries of a project's latest snapshot into
// workspace directories and detects manifest/lockfile changes relative to the last
// proposed/approved/opened update plan.
func (s *Store) ProjectWorkspaces(ctx context.Context, orgID, projectID uuid.UUID) (*RepositorySnapshot, *uuid.UUID, []WorkspaceSummary, error) {
	latest, err := s.LatestRepositorySnapshot(ctx, orgID, projectID)
	if err != nil {
		return nil, nil, nil, err
	}
	latestEntries, err := s.RepositoryDependencyEntries(ctx, orgID, latest.ID)
	if err != nil {
		return nil, nil, nil, err
	}

	var baselineID uuid.UUID
	var baselinePtr *uuid.UUID
	row := s.pool.QueryRow(ctx, `
		SELECT snapshot_id
		FROM update_requests
		WHERE org_id=$1 AND project_id=$2 AND snapshot_id IS NOT NULL
			AND status IN ('proposed','approved','pr_opened')
		ORDER BY created_at DESC
		LIMIT 1`, orgID, projectID)
	if scanErr := row.Scan(&baselineID); scanErr == nil && baselineID != uuid.Nil {
		baselinePtr = &baselineID
	} else if scanErr != nil && !errors.Is(scanErr, pgx.ErrNoRows) {
		return nil, nil, nil, scanErr
	}

	baselineByDir := map[string]map[string]string{}
	if baselinePtr != nil && *baselinePtr != latest.ID {
		prevEntries, err := s.RepositoryDependencyEntries(ctx, orgID, *baselinePtr)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, e := range prevEntries {
			if e.FileKind != "manifest" && e.FileKind != "lockfile" {
				continue
			}
			dir := updatecontract.WorkspaceDirForPath(e.Path)
			if baselineByDir[dir] == nil {
				baselineByDir[dir] = map[string]string{}
			}
			baselineByDir[dir][e.Path] = e.BlobSHA
		}
	}

	type acc struct {
		manifests  []string
		ecosystems map[string]bool
		blobs      map[string]string
	}
	byDir := map[string]*acc{}
	for _, e := range latestEntries {
		if e.FileKind != "manifest" && e.FileKind != "lockfile" {
			continue
		}
		dir := updatecontract.WorkspaceDirForPath(e.Path)
		group := byDir[dir]
		if group == nil {
			group = &acc{
				ecosystems: map[string]bool{},
				blobs:      map[string]string{},
			}
			byDir[dir] = group
		}
		group.manifests = append(group.manifests, e.Path)
		group.blobs[e.Path] = e.BlobSHA
		if e.Ecosystem != "" && e.Ecosystem != "generic" {
			group.ecosystems[e.Ecosystem] = true
		}
	}

	dirs := make([]string, 0, len(byDir))
	for dir := range byDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	workspaces := make([]WorkspaceSummary, 0, len(dirs))
	for _, dir := range dirs {
		group := byDir[dir]
		sort.Strings(group.manifests)
		ecos := make([]string, 0, len(group.ecosystems))
		for eco := range group.ecosystems {
			ecos = append(ecos, eco)
		}
		sort.Strings(ecos)

		changed := false
		switch {
		case baselinePtr == nil:
			changed = true
		case *baselinePtr == latest.ID:
			changed = false
		default:
			prev := baselineByDir[dir]
			if len(prev) != len(group.blobs) {
				changed = true
			} else {
				for p, sha := range group.blobs {
					if prev[p] != sha {
						changed = true
						break
					}
				}
			}
		}

		workspaces = append(workspaces, WorkspaceSummary{
			Path:                 dir,
			ManifestCount:        len(group.manifests),
			Manifests:            group.manifests,
			Ecosystems:           ecos,
			ChangedSinceLastPlan: changed,
		})
	}
	return &latest, baselinePtr, workspaces, nil
}

// CreatePortfolioUpdateCampaign inserts a portfolio campaign header row.
func (s *Store) CreatePortfolioUpdateCampaign(ctx context.Context, c PortfolioUpdateCampaign) (PortfolioUpdateCampaign, error) {
	if len(c.Policy) == 0 {
		c.Policy = json.RawMessage(`{}`)
	}
	return scanPortfolioCampaign(s.pool.QueryRow(ctx, `
		INSERT INTO portfolio_update_campaigns (org_id, name, grouping, incremental, max_projects, engine_version, policy, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		RETURNING `+portfolioCampaignCols,
		c.OrgID, c.Name, c.Grouping, c.Incremental, c.MaxProjects, c.EngineVersion, string(c.Policy), c.CreatedBy))
}

// UpdatePortfolioCampaignCounts persists campaign planning rollup statistics.
func (s *Store) UpdatePortfolioCampaignCounts(ctx context.Context, orgID, id uuid.UUID, total, queued, unchanged, active, ineligible int) (PortfolioUpdateCampaign, error) {
	c, err := scanPortfolioCampaign(s.pool.QueryRow(ctx, `
		UPDATE portfolio_update_campaigns SET
			total_projects=$3,
			queued_count=$4,
			skipped_unchanged_count=$5,
			skipped_active_count=$6,
			skipped_ineligible_count=$7
		WHERE org_id=$1 AND id=$2
		RETURNING `+portfolioCampaignCols,
		orgID, id, total, queued, unchanged, active, ineligible))
	if errors.Is(err, pgx.ErrNoRows) {
		return PortfolioUpdateCampaign{}, ErrNotFound
	}
	return c, err
}

// PortfolioUpdateCampaigns returns recent campaigns enriched with live request status rollups.
func (s *Store) PortfolioUpdateCampaigns(ctx context.Context, orgID uuid.UUID, limit int) ([]PortfolioUpdateCampaignView, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+portfolioCampaignCols+`
		FROM portfolio_update_campaigns
		WHERE org_id=$1
		ORDER BY created_at DESC
		LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	views := []PortfolioUpdateCampaignView{}
	idxByID := map[uuid.UUID]int{}
	ids := []uuid.UUID{}
	for rows.Next() {
		c, scanErr := scanPortfolioCampaign(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		idxByID[c.ID] = len(views)
		ids = append(ids, c.ID)
		views = append(views, PortfolioUpdateCampaignView{PortfolioUpdateCampaign: c})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return views, nil
	}

	aggWhere, aggArgs := appendProjectVisibilityFilter(
		ctx,
		"$1",
		"update_requests.project_id",
		"org_id=$1 AND portfolio_campaign_id = ANY($2)",
		[]any{orgID, ids},
	)
	aggRows, err := s.pool.Query(ctx, `
		SELECT portfolio_campaign_id,
			count(*) FILTER (WHERE status IN ('queued','running'))::int,
			count(*) FILTER (WHERE status='proposed')::int,
			count(*) FILTER (WHERE status='approved')::int,
			count(*) FILTER (WHERE status='pr_opened')::int,
			count(*) FILTER (WHERE status='failed')::int
		FROM update_requests
		WHERE `+aggWhere+`
		GROUP BY portfolio_campaign_id`, aggArgs...)
	if err != nil {
		return nil, err
	}
	defer aggRows.Close()
	for aggRows.Next() {
		var cid uuid.UUID
		var active, proposed, approved, prOpened, failed int
		if scanErr := aggRows.Scan(&cid, &active, &proposed, &approved, &prOpened, &failed); scanErr != nil {
			return nil, scanErr
		}
		if idx, ok := idxByID[cid]; ok {
			views[idx].ActiveRequests = active
			views[idx].ProposedRequests = proposed
			views[idx].ApprovedRequests = approved
			views[idx].PROpenedRequests = prOpened
			views[idx].FailedRequests = failed
		}
	}
	return views, aggRows.Err()
}
