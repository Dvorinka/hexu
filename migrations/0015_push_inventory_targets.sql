-- +goose Up
-- Inventory jobs may target an immutable commit carried in their payload. The
-- active-job dedupe key must include that target: a push arriving while an
-- older inventory is running is distinct work, not a duplicate. Manual and
-- repository-sync inventory jobs share the empty target key and still coalesce.
DROP INDEX IF EXISTS jobs_project_inventory_active_unique;
CREATE UNIQUE INDEX jobs_project_inventory_active_unique
    ON jobs(project_id, (COALESCE(payload->>'target_commit_sha', '')))
    WHERE type = 'project.inventory' AND status IN ('queued','running');

-- +goose Down
DROP INDEX IF EXISTS jobs_project_inventory_active_unique;
CREATE UNIQUE INDEX jobs_project_inventory_active_unique
    ON jobs(project_id)
    WHERE type = 'project.inventory' AND status IN ('queued','running');
