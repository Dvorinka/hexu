-- +goose Up
-- Operator-owned recurring update policy. Schedule rows are control state only;
-- immutable execution evidence remains update_requests/update_runs and grouping
-- semantics stay inside the versioned hexu.update.v1 worker contract.
CREATE TABLE update_schedules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT true,
    interval_seconds integer NOT NULL CHECK (interval_seconds BETWEEN 300 AND 604800),
    engine_version text NOT NULL CHECK (length(engine_version) BETWEEN 1 AND 64),
    policy jsonb NOT NULL DEFAULT '{}'::jsonb,
    grouping text NOT NULL DEFAULT 'none' CHECK (grouping IN ('none','ecosystem','all')),
    next_run_at timestamptz NOT NULL,
    last_enqueued_at timestamptz,
    last_update_request_id uuid REFERENCES update_requests(id) ON DELETE SET NULL,
    last_error text NOT NULL DEFAULT '',
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id)
);
CREATE INDEX update_schedules_org_idx ON update_schedules(org_id, project_id);
CREATE INDEX update_schedules_due_idx ON update_schedules(next_run_at) WHERE enabled;

ALTER TABLE update_requests
    ADD COLUMN grouping text NOT NULL DEFAULT 'none' CHECK (grouping IN ('none','ecosystem','all')),
    ADD COLUMN update_schedule_id uuid REFERENCES update_schedules(id) ON DELETE SET NULL;
CREATE INDEX update_requests_schedule_idx ON update_requests(update_schedule_id, created_at DESC) WHERE update_schedule_id IS NOT NULL;

-- +goose Down
ALTER TABLE update_requests DROP COLUMN IF EXISTS update_schedule_id;
ALTER TABLE update_requests DROP COLUMN IF EXISTS grouping;
DROP TABLE IF EXISTS update_schedules;
