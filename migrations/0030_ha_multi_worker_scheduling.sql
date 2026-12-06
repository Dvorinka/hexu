-- +goose Up
-- HA control-plane coordination, job lease fencing, and multi-worker pool
-- scheduling across PostgreSQL-backed replicas and external workers.

CREATE TABLE control_plane_leases (
    lease_name text PRIMARY KEY,
    holder_id text NOT NULL,
    region text NOT NULL DEFAULT '',
    lease_expires_at timestamptz NOT NULL,
    acquired_at timestamptz NOT NULL DEFAULT now(),
    renewed_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE jobs
    ADD COLUMN lease_owner text NOT NULL DEFAULT '',
    ADD COLUMN lease_expires_at timestamptz;
CREATE INDEX jobs_running_lease_idx ON jobs(lease_expires_at) WHERE status = 'running';

ALTER TABLE scan_workers DROP CONSTRAINT IF EXISTS scan_workers_status_check;
ALTER TABLE scan_workers
    ADD CONSTRAINT scan_workers_status_check CHECK (status IN ('offline','online','draining','disabled')),
    ADD COLUMN pool text NOT NULL DEFAULT 'default',
    ADD COLUMN region text NOT NULL DEFAULT '',
    ADD COLUMN max_concurrency integer NOT NULL DEFAULT 1 CHECK (max_concurrency BETWEEN 1 AND 16);
CREATE INDEX scan_workers_pool_idx ON scan_workers(org_id, pool, status);

ALTER TABLE scan_requests
    ADD COLUMN worker_pool text NOT NULL DEFAULT 'default';
CREATE INDEX scan_requests_pool_claim_idx
    ON scan_requests(org_id, worker_pool, priority, created_at)
    WHERE status = 'queued';

ALTER TABLE update_workers
    ADD COLUMN pool text NOT NULL DEFAULT 'default',
    ADD COLUMN region text NOT NULL DEFAULT '',
    ADD COLUMN max_concurrency integer NOT NULL DEFAULT 1 CHECK (max_concurrency BETWEEN 1 AND 16);

ALTER TABLE agent_workers
    ADD COLUMN pool text NOT NULL DEFAULT 'default',
    ADD COLUMN region text NOT NULL DEFAULT '',
    ADD COLUMN max_concurrency integer NOT NULL DEFAULT 1 CHECK (max_concurrency BETWEEN 1 AND 16);

-- +goose Down
ALTER TABLE agent_workers
    DROP COLUMN IF EXISTS max_concurrency,
    DROP COLUMN IF EXISTS region,
    DROP COLUMN IF EXISTS pool;

ALTER TABLE update_workers
    DROP COLUMN IF EXISTS max_concurrency,
    DROP COLUMN IF EXISTS region,
    DROP COLUMN IF EXISTS pool;

DROP INDEX IF EXISTS scan_requests_pool_claim_idx;
ALTER TABLE scan_requests
    DROP COLUMN IF EXISTS worker_pool;

DROP INDEX IF EXISTS scan_workers_pool_idx;
UPDATE scan_workers SET status = 'offline' WHERE status = 'draining';
ALTER TABLE scan_workers DROP CONSTRAINT IF EXISTS scan_workers_status_check;
ALTER TABLE scan_workers
    ADD CONSTRAINT scan_workers_status_check CHECK (status IN ('offline','online','disabled')),
    DROP COLUMN IF EXISTS max_concurrency,
    DROP COLUMN IF EXISTS region,
    DROP COLUMN IF EXISTS pool;

DROP INDEX IF EXISTS jobs_running_lease_idx;
ALTER TABLE jobs
    DROP COLUMN IF EXISTS lease_expires_at,
    DROP COLUMN IF EXISTS lease_owner;

DROP TABLE IF EXISTS control_plane_leases;
