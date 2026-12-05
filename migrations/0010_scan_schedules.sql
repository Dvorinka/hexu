-- +goose Up
-- Operator-owned recurring scan policy. Attempt execution remains in
-- scan_requests/scan_runs; this table is schedule state only, never scan evidence.
CREATE TABLE scan_schedules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_type text NOT NULL CHECK (scan_type = 'dependency-vulnerabilities'),
    enabled boolean NOT NULL DEFAULT true,
    interval_seconds integer NOT NULL CHECK (interval_seconds BETWEEN 300 AND 604800),
    next_run_at timestamptz NOT NULL,
    last_enqueued_at timestamptz,
    last_scan_request_id uuid REFERENCES scan_requests(id) ON DELETE SET NULL,
    last_error text NOT NULL DEFAULT '',
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, scan_type)
);
CREATE INDEX scan_schedules_org_idx ON scan_schedules(org_id, project_id);
CREATE INDEX scan_schedules_due_idx ON scan_schedules(next_run_at) WHERE enabled;

-- +goose Down
DROP TABLE IF EXISTS scan_schedules;
