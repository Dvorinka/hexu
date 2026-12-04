-- +goose Up
-- Scan runtime control plane. These tables orchestrate isolated workers only:
-- no scanner binaries execute in torq-api, no object bytes are stored here, and
-- no provider credentials are embedded in scan payloads.
CREATE TABLE scan_workers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name text NOT NULL,
    status text NOT NULL DEFAULT 'offline' CHECK (status IN ('offline','online','disabled')),
    token_hash text NOT NULL UNIQUE,
    token_prefix text NOT NULL,
    capabilities jsonb NOT NULL DEFAULT '{}'::jsonb,
    trust_tier text NOT NULL DEFAULT 'isolated' CHECK (trust_tier IN ('isolated')),
    last_seen_at timestamptz,
    registered_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);
CREATE INDEX scan_workers_org_idx ON scan_workers(org_id, created_at DESC);

CREATE TABLE scan_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_type text NOT NULL CHECK (scan_type IN (
        'dependency-vulnerabilities','container-vulnerabilities','filesystem-vulnerabilities',
        'sbom-analysis','license-risks','secret-detection','misconfiguration-detection',
        'repository-security-posture','package-supply-chain-risks','malicious-package-intelligence'
    )),
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','cancelling','succeeded','failed','cancelled')),
    target jsonb NOT NULL,
    engine jsonb NOT NULL,
    isolation jsonb NOT NULL,
    input_digest text NOT NULL CHECK (input_digest ~ '^[0-9a-f]{64}$'),
    idempotency_key text NOT NULL,
    priority integer NOT NULL CHECK (priority BETWEEN 1 AND 1000),
    timeout_seconds integer NOT NULL CHECK (timeout_seconds BETWEEN 30 AND 7200),
    cancellation_reason text NOT NULL DEFAULT '',
    requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, idempotency_key)
);
CREATE INDEX scan_requests_org_idx ON scan_requests(org_id, created_at DESC);
CREATE INDEX scan_requests_project_idx ON scan_requests(project_id, created_at DESC);
CREATE INDEX scan_requests_claim_idx ON scan_requests(priority, created_at) WHERE status = 'queued';

CREATE TABLE scan_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scan_request_id uuid NOT NULL REFERENCES scan_requests(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    worker_id uuid NOT NULL REFERENCES scan_workers(id) ON DELETE RESTRICT,
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 10),
    status text NOT NULL DEFAULT 'running' CHECK (status IN ('running','succeeded','failed','cancelled')),
    input_digest text NOT NULL CHECK (input_digest ~ '^[0-9a-f]{64}$'),
    lease_id uuid NOT NULL UNIQUE,
    lease_expires_at timestamptz NOT NULL,
    heartbeat_at timestamptz,
    work_envelope jsonb NOT NULL,
    result_envelope jsonb,
    cancellation_reason text NOT NULL DEFAULT '',
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_request_id, attempt)
);
CREATE UNIQUE INDEX scan_runs_active_request_unique ON scan_runs(scan_request_id) WHERE status = 'running';
CREATE INDEX scan_runs_worker_idx ON scan_runs(worker_id, created_at DESC);
CREATE INDEX scan_runs_org_idx ON scan_runs(org_id, created_at DESC);
CREATE INDEX scan_runs_lease_idx ON scan_runs(status, lease_expires_at) WHERE status = 'running';

CREATE TABLE scan_artifacts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scan_request_id uuid NOT NULL REFERENCES scan_requests(id) ON DELETE CASCADE,
    scan_run_id uuid REFERENCES scan_runs(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('input','input-sbom','raw-output','normalized-output','execution-log','error-output')),
    storage text NOT NULL CHECK (storage IN ('control-plane','object-store')),
    key text NOT NULL,
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0 AND size_bytes <= 536870912),
    media_type text NOT NULL,
    schema text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX scan_artifacts_input_unique ON scan_artifacts(scan_request_id, kind, key, sha256) WHERE scan_run_id IS NULL;
CREATE UNIQUE INDEX scan_artifacts_output_unique ON scan_artifacts(scan_request_id, scan_run_id, kind, key, sha256) WHERE scan_run_id IS NOT NULL;

CREATE INDEX scan_artifacts_request_idx ON scan_artifacts(scan_request_id, created_at);
CREATE INDEX scan_artifacts_run_idx ON scan_artifacts(scan_run_id, created_at);

-- +goose Down
DROP TABLE IF EXISTS scan_artifacts;
DROP TABLE IF EXISTS scan_runs;
DROP TABLE IF EXISTS scan_requests;
DROP TABLE IF EXISTS scan_workers;
