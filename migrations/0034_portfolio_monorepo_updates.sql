-- +goose Up
-- Portfolio-scale update campaigns and workspace-scoped incremental monorepo planning.
CREATE TABLE portfolio_update_campaigns (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name text NOT NULL DEFAULT '',
    grouping text NOT NULL DEFAULT 'none' CHECK (grouping IN ('none','ecosystem','all')),
    incremental boolean NOT NULL DEFAULT true,
    max_projects integer NOT NULL DEFAULT 50 CHECK (max_projects BETWEEN 1 AND 100),
    engine_version text NOT NULL DEFAULT '39.0.0',
    policy jsonb NOT NULL DEFAULT '{}'::jsonb,
    total_projects integer NOT NULL DEFAULT 0,
    queued_count integer NOT NULL DEFAULT 0,
    skipped_unchanged_count integer NOT NULL DEFAULT 0,
    skipped_active_count integer NOT NULL DEFAULT 0,
    skipped_ineligible_count integer NOT NULL DEFAULT 0,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX portfolio_update_campaigns_org_idx ON portfolio_update_campaigns(org_id, created_at DESC);

ALTER TABLE update_requests
    ADD COLUMN target_paths text[] NOT NULL DEFAULT '{}'::text[],
    ADD COLUMN incremental boolean NOT NULL DEFAULT false,
    ADD COLUMN portfolio_campaign_id uuid REFERENCES portfolio_update_campaigns(id) ON DELETE SET NULL;
CREATE INDEX update_requests_campaign_idx ON update_requests(portfolio_campaign_id) WHERE portfolio_campaign_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS update_requests_campaign_idx;
ALTER TABLE update_requests
    DROP COLUMN IF EXISTS portfolio_campaign_id,
    DROP COLUMN IF EXISTS incremental,
    DROP COLUMN IF EXISTS target_paths;
DROP TABLE IF EXISTS portfolio_update_campaigns;
