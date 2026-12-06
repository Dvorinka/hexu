-- +goose Up
-- Approval-gated isolated Renovate update orchestration tables (hexu.update.v1, ADR 0002).
-- Workers run outside hexu-api with zero database credentials; apply phases strictly
-- require an operator-approved plan_digest before any brokered PR write attempt claims work.
CREATE TABLE update_workers (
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
CREATE INDEX update_workers_org_idx ON update_workers(org_id, created_at DESC);

CREATE TABLE update_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    snapshot_id uuid REFERENCES repository_snapshots(id) ON DELETE SET NULL,
    commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    phase text NOT NULL CHECK (phase IN ('plan','apply')),
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','proposed','approved','rejected','pr_opened','failed','cancelled')),
    engine jsonb NOT NULL,
    policy jsonb NOT NULL DEFAULT '{}'::jsonb,
    isolation jsonb NOT NULL,
    input_digest text NOT NULL CHECK (input_digest ~ '^[0-9a-f]{64}$'),
    idempotency_key text NOT NULL,
    plan_digest text NOT NULL DEFAULT '' CHECK (plan_digest = '' OR plan_digest ~ '^[0-9a-f]{64}$'),
    plan_payload jsonb,
    approved_plan_digest text NOT NULL DEFAULT '' CHECK (approved_plan_digest = '' OR approved_plan_digest ~ '^[0-9a-f]{64}$'),
    approved_by uuid REFERENCES users(id) ON DELETE SET NULL,
    approved_at timestamptz,
    decision_note text NOT NULL DEFAULT '',
    pr_number integer,
    pr_url text NOT NULL DEFAULT '',
    pr_branch text NOT NULL DEFAULT '',
    pr_head_sha text NOT NULL DEFAULT '' CHECK (pr_head_sha = '' OR pr_head_sha ~ '^[0-9a-f]{40}$'),
    cancellation_reason text NOT NULL DEFAULT '',
    requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, idempotency_key)
);
CREATE INDEX update_requests_org_idx ON update_requests(org_id, created_at DESC);
CREATE INDEX update_requests_project_idx ON update_requests(project_id, created_at DESC);
CREATE INDEX update_requests_claim_idx ON update_requests(created_at) WHERE (phase = 'plan' AND status = 'queued') OR (phase = 'apply' AND status = 'approved');

CREATE TABLE update_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    update_request_id uuid NOT NULL REFERENCES update_requests(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    worker_id uuid NOT NULL REFERENCES update_workers(id) ON DELETE RESTRICT,
    phase text NOT NULL CHECK (phase IN ('plan','apply')),
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 10),
    status text NOT NULL DEFAULT 'running' CHECK (status IN ('running','succeeded','failed','cancelled')),
    input_digest text NOT NULL CHECK (input_digest ~ '^[0-9a-f]{64}$'),
    approved_plan_digest text NOT NULL DEFAULT '' CHECK (approved_plan_digest = '' OR approved_plan_digest ~ '^[0-9a-f]{64}$'),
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
    UNIQUE (update_request_id, phase, attempt)
);
CREATE UNIQUE INDEX update_runs_active_request_unique ON update_runs(update_request_id) WHERE status = 'running';
CREATE INDEX update_runs_worker_idx ON update_runs(worker_id, created_at DESC);
CREATE INDEX update_runs_lease_idx ON update_runs(status, lease_expires_at) WHERE status = 'running';

-- +goose Down
DROP TABLE IF EXISTS update_runs;
DROP TABLE IF EXISTS update_requests;
DROP TABLE IF EXISTS update_workers;
