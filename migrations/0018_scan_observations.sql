-- +goose Up
-- Queryable non-package scan observations. Secret detections have rule and
-- location identity but no package version or vulnerability range semantics;
-- they are therefore indexed separately from scan_findings rather than forced
-- into that shape. Redacted matches are evidence display strings, never raw
-- secret values.
CREATE TABLE scan_observations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_run_id uuid NOT NULL REFERENCES scan_evidence(scan_run_id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    observation_id text NOT NULL,
    kind text NOT NULL,
    category text NOT NULL DEFAULT '',
    title text NOT NULL DEFAULT '',
    severity text NOT NULL DEFAULT '',
    source_path text NOT NULL,
    start_line integer NOT NULL CHECK (start_line >= 0),
    end_line integer NOT NULL CHECK (end_line >= 0),
    match_offset bigint NOT NULL DEFAULT 0,
    redacted_match text NOT NULL DEFAULT '',
    UNIQUE (scan_run_id, observation_id, source_path, start_line, end_line, match_offset)
);
CREATE INDEX scan_observations_run_idx ON scan_observations(scan_run_id, source_path, start_line, observation_id);

-- +goose Down
DROP TABLE IF EXISTS scan_observations;
