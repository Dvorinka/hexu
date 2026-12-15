-- +goose Up
-- MIT lockfile-regen engine evidence on update requests: engine selection,
-- explicit target patches, and the unified plan diff shown before approval.
ALTER TABLE update_requests
    ADD COLUMN engine_name text NOT NULL DEFAULT 'renovate' CHECK (engine_name IN ('renovate', 'lockfile-regen')),
    ADD COLUMN target_patches jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN plan_diff text NOT NULL DEFAULT '' CHECK (char_length(plan_diff) <= 262144);
-- Backfill engine_name from the stored engine JSON for existing rows.
UPDATE update_requests SET engine_name = COALESCE(NULLIF(engine->>'name', ''), 'renovate')
    WHERE engine_name = 'renovate' AND COALESCE(engine->>'name', '') = 'lockfile-regen';
CREATE INDEX update_requests_engine_idx ON update_requests(engine_name, created_at DESC) WHERE engine_name = 'lockfile-regen';

-- +goose Down
DROP INDEX IF EXISTS update_requests_engine_idx;
ALTER TABLE update_requests
    DROP COLUMN IF EXISTS plan_diff,
    DROP COLUMN IF EXISTS target_patches,
    DROP COLUMN IF EXISTS engine_name;
