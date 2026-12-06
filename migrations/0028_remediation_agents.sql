-- +goose Up
-- Approval-gated isolated remediation agents (`hexu.agent.v1`) and task-specific
-- credential grant auditing. Propose phases execute without credentials; apply
-- phases require an exact operator-approved proposal_digest before claiming or
-- minting short-lived single-repository PR credentials.

ALTER TABLE credential_grants DROP CONSTRAINT IF EXISTS credential_grants_worker_kind_check;
ALTER TABLE credential_grants
    ADD CONSTRAINT credential_grants_worker_kind_check CHECK (worker_kind IN ('scan','update','agent'));

CREATE TABLE agent_workers (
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
CREATE INDEX agent_workers_org_idx ON agent_workers(org_id, created_at DESC);

CREATE TABLE agent_tasks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    remediation_plan_id uuid REFERENCES remediation_plans(id) ON DELETE SET NULL,
    snapshot_id uuid REFERENCES repository_snapshots(id) ON DELETE SET NULL,
    commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    provider text NOT NULL CHECK (provider IN ('command','claude-code','codex')),
    phase text NOT NULL CHECK (phase IN ('propose','apply')),
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','proposed','approved','rejected','pr_opened','failed','cancelled')),
    title text NOT NULL CHECK (length(title) BETWEEN 3 AND 140),
    objective text NOT NULL CHECK (length(objective) BETWEEN 10 AND 4000),
    target_paths jsonb NOT NULL DEFAULT '[]'::jsonb,
    policy jsonb NOT NULL DEFAULT '{}'::jsonb,
    isolation jsonb NOT NULL,
    input_digest text NOT NULL CHECK (input_digest ~ '^[0-9a-f]{64}$'),
    idempotency_key text NOT NULL,
    proposal_digest text NOT NULL DEFAULT '' CHECK (proposal_digest = '' OR proposal_digest ~ '^[0-9a-f]{64}$'),
    proposal_payload jsonb,
    approved_proposal_digest text NOT NULL DEFAULT '' CHECK (approved_proposal_digest = '' OR approved_proposal_digest ~ '^[0-9a-f]{64}$'),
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
CREATE INDEX agent_tasks_org_idx ON agent_tasks(org_id, created_at DESC);
CREATE INDEX agent_tasks_project_idx ON agent_tasks(project_id, created_at DESC);
CREATE INDEX agent_tasks_claim_idx ON agent_tasks(created_at) WHERE (phase = 'propose' AND status = 'queued') OR (phase = 'apply' AND status = 'approved');

CREATE TABLE agent_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    agent_task_id uuid NOT NULL REFERENCES agent_tasks(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    worker_id uuid NOT NULL REFERENCES agent_workers(id) ON DELETE RESTRICT,
    phase text NOT NULL CHECK (phase IN ('propose','apply')),
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 10),
    status text NOT NULL DEFAULT 'running' CHECK (status IN ('running','succeeded','failed','cancelled')),
    input_digest text NOT NULL CHECK (input_digest ~ '^[0-9a-f]{64}$'),
    approved_proposal_digest text NOT NULL DEFAULT '' CHECK (approved_proposal_digest = '' OR approved_proposal_digest ~ '^[0-9a-f]{64}$'),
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
    UNIQUE (agent_task_id, phase, attempt)
);
CREATE UNIQUE INDEX agent_runs_active_task_unique ON agent_runs(agent_task_id) WHERE status = 'running';
CREATE INDEX agent_runs_worker_idx ON agent_runs(worker_id, created_at DESC);
CREATE INDEX agent_runs_lease_idx ON agent_runs(status, lease_expires_at) WHERE status = 'running';

-- +goose Down
DROP TABLE IF EXISTS agent_runs;
DROP TABLE IF EXISTS agent_tasks;
DROP TABLE IF EXISTS agent_workers;
ALTER TABLE credential_grants DROP CONSTRAINT IF EXISTS credential_grants_worker_kind_check;
ALTER TABLE credential_grants
    ADD CONSTRAINT credential_grants_worker_kind_check CHECK (worker_kind IN ('scan','update'));
