-- +goose Up
-- Indexes supporting high-volume intelligence browsing, EPSS/KEV slicing, and
-- server-side filtered pagination across scan requests and background jobs.
CREATE INDEX IF NOT EXISTS intelligence_items_org_source_recent_idx
    ON intelligence_items (org_id, source_id, upstream_modified_at DESC NULLS LAST, date_added DESC NULLS LAST, created_at DESC);

CREATE INDEX IF NOT EXISTS intelligence_items_org_epss_idx
    ON intelligence_items (org_id, epss_score DESC)
    WHERE epss_score IS NOT NULL;

CREATE INDEX IF NOT EXISTS intelligence_items_org_kev_idx
    ON intelligence_items (org_id, date_added DESC NULLS LAST, due_date ASC NULLS LAST)
    WHERE kev_exploited = true;

CREATE INDEX IF NOT EXISTS intelligence_matches_item_idx
    ON intelligence_matches (org_id, intelligence_item_id, project_id);

CREATE INDEX IF NOT EXISTS scan_requests_org_created_idx
    ON scan_requests (org_id, created_at DESC);

CREATE INDEX IF NOT EXISTS jobs_org_status_type_idx
    ON jobs (org_id, status, type, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS jobs_org_status_type_idx;
DROP INDEX IF EXISTS scan_requests_org_created_idx;
DROP INDEX IF EXISTS intelligence_matches_item_idx;
DROP INDEX IF EXISTS intelligence_items_org_kev_idx;
DROP INDEX IF EXISTS intelligence_items_org_epss_idx;
DROP INDEX IF EXISTS intelligence_items_org_source_recent_idx;
