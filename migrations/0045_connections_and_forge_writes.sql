-- +goose Up
-- Extend the provider check constraints for the Wave 3A forges.
ALTER TABLE connections DROP CONSTRAINT IF EXISTS connections_provider_check;
ALTER TABLE connections ADD CONSTRAINT connections_provider_check
    CHECK (provider IN ('github','github-pat','gitlab','gitea','forgejo','bitbucket','azuredevops','git'));

ALTER TABLE credential_grants DROP CONSTRAINT IF EXISTS credential_grants_provider_check;
ALTER TABLE credential_grants ADD CONSTRAINT credential_grants_provider_check
    CHECK (provider IN ('github','github-pat','gitlab','gitea','forgejo','bitbucket','azuredevops','git'));

-- OCI container registry connections for immutable digest-addressed image scans.
CREATE TABLE IF NOT EXISTS registry_connections (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name text NOT NULL DEFAULT '',
    registry_url text NOT NULL,
    username text NOT NULL DEFAULT '',
    secret_ciphertext bytea NOT NULL DEFAULT ''::bytea,
    secret_nonce bytea NOT NULL DEFAULT ''::bytea,
    insecure_skip_verify boolean NOT NULL DEFAULT false,
    status text NOT NULL DEFAULT 'connected',
    last_error text NOT NULL DEFAULT '',
    last_checked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS registry_connections_org_idx
    ON registry_connections (org_id, created_at);

-- No Down migration is provided for this additive table; dropping it would
-- discard stored registry credentials and their audit history.
