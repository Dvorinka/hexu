-- +goose Up
-- Historical organization posture snapshots for trend reporting and
-- executive summaries. Each row is a point-in-time rollup computed from
-- the latest default-branch scan evidence; no historical scan is ever
-- re-aggregated as if it were current.

CREATE TABLE org_posture_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    snapshot_date date NOT NULL,
    total_projects integer NOT NULL DEFAULT 0,
    scanned_projects integer NOT NULL DEFAULT 0,
    total_findings integer NOT NULL DEFAULT 0,
    critical integer NOT NULL DEFAULT 0,
    high integer NOT NULL DEFAULT 0,
    medium integer NOT NULL DEFAULT 0,
    low integer NOT NULL DEFAULT 0,
    kev_count integer NOT NULL DEFAULT 0,
    reachable_count integer NOT NULL DEFAULT 0,
    imported_count integer NOT NULL DEFAULT 0,
    fixable_count integer NOT NULL DEFAULT 0,
    policy_pass_projects integer NOT NULL DEFAULT 0,
    policy_total_projects integer NOT NULL DEFAULT 0,
    remediated_7d integer NOT NULL DEFAULT 0,
    avg_remediation_hours double precision,
    captured_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, snapshot_date)
);
CREATE INDEX org_posture_snapshots_org_date_idx
    ON org_posture_snapshots (org_id, snapshot_date DESC);

-- +goose Down
DROP INDEX IF EXISTS org_posture_snapshots_org_date_idx;
DROP TABLE IF EXISTS org_posture_snapshots;
