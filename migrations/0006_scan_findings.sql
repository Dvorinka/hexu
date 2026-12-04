-- +goose Up
-- Persisted normalized scan evidence. Rows are copied from the digest-verified,
-- immutable normalized-output artifact of one succeeded scan run in the same
-- transaction that records the terminal result. Raw and normalized artifacts
-- remain the source of truth; these tables are a queryable index of them.
CREATE TABLE scan_evidence (
    scan_run_id uuid PRIMARY KEY REFERENCES scan_runs(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_request_id uuid NOT NULL REFERENCES scan_requests(id) ON DELETE CASCADE,
    scan_type text NOT NULL,
    schema text NOT NULL,
    normalized_sha256 text NOT NULL CHECK (normalized_sha256 ~ '^[0-9a-f]{64}$'),
    package_count integer NOT NULL CHECK (package_count >= 0),
    finding_count integer NOT NULL CHECK (finding_count >= 0),
    truncated boolean NOT NULL,
    warnings jsonb NOT NULL DEFAULT '[]'::jsonb,
    finished_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scan_evidence_project_idx ON scan_evidence(project_id, scan_type, finished_at DESC);
CREATE INDEX scan_evidence_request_idx ON scan_evidence(scan_request_id);

CREATE TABLE scan_packages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_run_id uuid NOT NULL REFERENCES scan_evidence(scan_run_id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    ecosystem text NOT NULL,
    name text NOT NULL,
    version text NOT NULL,
    purl text NOT NULL,
    source_path text NOT NULL,
    source_type text NOT NULL,
    dependency_groups text[] NOT NULL DEFAULT '{}',
    UNIQUE (scan_run_id, purl, source_path)
);

CREATE TABLE scan_findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_run_id uuid NOT NULL REFERENCES scan_evidence(scan_run_id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    vulnerability_id text NOT NULL,
    aliases text[] NOT NULL DEFAULT '{}',
    summary text NOT NULL DEFAULT '',
    severity text NOT NULL DEFAULT '',
    published text NOT NULL DEFAULT '',
    modified text NOT NULL DEFAULT '',
    fixed_versions text[] NOT NULL DEFAULT '{}',
    group_ids text[] NOT NULL DEFAULT '{}',
    called boolean,
    package_purl text NOT NULL,
    package_name text NOT NULL,
    package_version text NOT NULL,
    ecosystem text NOT NULL,
    source_path text NOT NULL,
    UNIQUE (scan_run_id, package_purl, vulnerability_id, source_path)
);
CREATE INDEX scan_findings_run_idx ON scan_findings(scan_run_id, vulnerability_id, package_purl, source_path);
CREATE INDEX scan_packages_run_idx ON scan_packages(scan_run_id, purl, source_path);

-- +goose Down
DROP TABLE IF EXISTS scan_findings;
DROP TABLE IF EXISTS scan_packages;
DROP TABLE IF EXISTS scan_evidence;
