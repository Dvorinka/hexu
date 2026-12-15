-- +goose Up
ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS reachability text NOT NULL DEFAULT 'unknown' CHECK (reachability IN ('reachable','imported','unreachable','unknown')), ADD COLUMN IF NOT EXISTS reachability_source text NOT NULL DEFAULT '';
UPDATE scan_findings SET reachability='reachable', reachability_source='callgraph' WHERE called = true;
UPDATE scan_findings SET reachability='unreachable', reachability_source='callgraph' WHERE called = false;
CREATE INDEX IF NOT EXISTS scan_findings_reachability_idx ON scan_findings (org_id, reachability) WHERE reachability IN ('reachable','imported');
ALTER TABLE org_policies ADD COLUMN IF NOT EXISTS warn_eol_runtimes boolean NOT NULL DEFAULT false, ADD COLUMN IF NOT EXISTS block_eol_runtimes boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS project_supply_chain_signals (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    signal_kind text NOT NULL CHECK (signal_kind IN ('eol_runtime','install_script','typosquat_suspect','scorecard')),
    package_purl text NOT NULL DEFAULT '',
    package_name text NOT NULL DEFAULT '',
    ecosystem text NOT NULL DEFAULT '',
    severity text NOT NULL DEFAULT 'info' CHECK (severity IN ('critical','high','medium','low','info')),
    title text NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    source text NOT NULL DEFAULT '',
    observed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS project_supply_chain_signals_idx ON project_supply_chain_signals (org_id, project_id, signal_kind, observed_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS project_supply_chain_signals_unique_idx ON project_supply_chain_signals (org_id, project_id, signal_kind, package_name, title);

-- +goose Down
DROP INDEX IF EXISTS project_supply_chain_signals_unique_idx;
DROP INDEX IF EXISTS project_supply_chain_signals_idx;
DROP TABLE IF EXISTS project_supply_chain_signals;
ALTER TABLE org_policies DROP COLUMN IF EXISTS block_eol_runtimes, DROP COLUMN IF EXISTS warn_eol_runtimes;
DROP INDEX IF EXISTS scan_findings_reachability_idx;
ALTER TABLE scan_findings DROP COLUMN IF EXISTS reachability_source, DROP COLUMN IF EXISTS reachability;
