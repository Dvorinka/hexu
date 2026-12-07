-- +goose Up
-- Store GitHub App OAuth client credentials and shared multi-tenant installation isolation.
ALTER TABLE github_apps
    ADD COLUMN client_id text NOT NULL DEFAULT '',
    ADD COLUMN client_secret_ciphertext bytea NOT NULL DEFAULT ''::bytea,
    ADD COLUMN client_secret_nonce bytea NOT NULL DEFAULT ''::bytea,
    ADD COLUMN is_shared boolean NOT NULL DEFAULT false,
    ADD COLUMN public boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS github_apps_shared_idx ON github_apps(is_shared) WHERE is_shared = true;

-- Ensure one active installation on a given GitHub App cannot be bound to two organizations.
CREATE UNIQUE INDEX IF NOT EXISTS connections_github_app_installation_active_idx
    ON connections(github_app_id, installation_id)
    WHERE provider = 'github' AND github_app_id IS NOT NULL AND installation_id IS NOT NULL AND status <> 'disconnected';

-- +goose Down
DROP INDEX IF EXISTS connections_github_app_installation_active_idx;
DROP INDEX IF EXISTS github_apps_shared_idx;
ALTER TABLE github_apps
    DROP COLUMN IF EXISTS public,
    DROP COLUMN IF EXISTS is_shared,
    DROP COLUMN IF EXISTS client_secret_nonce,
    DROP COLUMN IF EXISTS client_secret_ciphertext,
    DROP COLUMN IF EXISTS client_id;
