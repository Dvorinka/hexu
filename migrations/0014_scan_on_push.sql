-- +goose Up
-- Push-triggered scans are an independent operator policy on the existing
-- per-project dependency scan policy row. Recurring enablement remains separate.
ALTER TABLE scan_schedules
    ADD COLUMN scan_on_push boolean NOT NULL DEFAULT false;

-- Inventory completion enqueues trusted control-plane orchestration only. This
-- partial unique index deduplicates active evaluation for one immutable snapshot.
CREATE UNIQUE INDEX jobs_project_push_scan_active_unique
    ON jobs(project_id, ((payload->>'snapshot_id')))
    WHERE type = 'project.scan.push' AND status IN ('queued','running');

-- +goose Down
DROP INDEX IF EXISTS jobs_project_push_scan_active_unique;
ALTER TABLE scan_schedules
    DROP COLUMN IF EXISTS scan_on_push;
