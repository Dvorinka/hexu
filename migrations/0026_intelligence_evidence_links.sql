-- +goose Up
-- Preserve canonical upstream evidence URLs and curated reference URLs on every
-- normalized intelligence record so operators can inspect original advisories.
ALTER TABLE intelligence_items
    ADD COLUMN evidence_url text NOT NULL DEFAULT '',
    ADD COLUMN reference_urls text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE intelligence_items
    DROP COLUMN IF EXISTS reference_urls,
    DROP COLUMN IF EXISTS evidence_url;
