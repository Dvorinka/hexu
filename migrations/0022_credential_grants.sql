-- +goose Up
-- Per-attempt short-lived brokered repository credential grants for isolated
-- scan and update workers. Sealed tokens are wiped immediately upon revocation
-- and never serialized in API responses or work envelopes.
CREATE TABLE credential_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    worker_kind text NOT NULL CHECK (worker_kind IN ('scan','update')),
    worker_id uuid NOT NULL,
    run_id uuid NOT NULL,
    credential_mode text NOT NULL CHECK (credential_mode IN ('brokered-read-only','brokered-pr-write')),
    provider text NOT NULL CHECK (provider IN ('github')),
    repository text NOT NULL CHECK (length(repository) BETWEEN 3 AND 256),
    permissions jsonb NOT NULL DEFAULT '{}'::jsonb,
    token_sha256 text NOT NULL CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    token_ciphertext bytea NOT NULL DEFAULT ''::bytea,
    token_nonce bytea NOT NULL DEFAULT ''::bytea,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX credential_grants_active_run_unique ON credential_grants(worker_kind, run_id) WHERE revoked_at IS NULL;
CREATE INDEX credential_grants_org_idx ON credential_grants(org_id, created_at DESC);
CREATE INDEX credential_grants_run_idx ON credential_grants(worker_kind, run_id, created_at DESC);
CREATE INDEX credential_grants_expired_idx ON credential_grants(expires_at) WHERE revoked_at IS NULL;

-- +goose Down
DROP TABLE IF EXISTS credential_grants;
