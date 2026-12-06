-- +goose Up
-- Extend provider constraints and connection credential columns for native
-- GitLab, Gitea, and Forgejo adapters alongside GitHub Apps.
-- +goose StatementBegin
DO $$
DECLARE
    c_name text;
BEGIN
    FOR c_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'connections'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%provider%'
    LOOP
        EXECUTE format('ALTER TABLE connections DROP CONSTRAINT IF EXISTS %I', c_name);
    END LOOP;
    FOR c_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'credential_grants'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%provider%'
    LOOP
        EXECUTE format('ALTER TABLE credential_grants DROP CONSTRAINT IF EXISTS %I', c_name);
    END LOOP;
END $$;
-- +goose StatementEnd

ALTER TABLE connections
    ADD COLUMN base_url text NOT NULL DEFAULT '',
    ADD COLUMN external_namespace text NOT NULL DEFAULT '',
    ADD COLUMN token_ciphertext bytea NOT NULL DEFAULT ''::bytea,
    ADD COLUMN token_nonce bytea NOT NULL DEFAULT ''::bytea,
    ADD COLUMN webhook_secret_ciphertext bytea NOT NULL DEFAULT ''::bytea,
    ADD COLUMN webhook_secret_nonce bytea NOT NULL DEFAULT ''::bytea,
    ADD CONSTRAINT connections_provider_check CHECK (provider IN ('github','gitlab','gitea','forgejo'));

ALTER TABLE credential_grants
    ADD CONSTRAINT credential_grants_provider_check CHECK (provider IN ('github','gitlab','gitea','forgejo'));

CREATE UNIQUE INDEX connections_provider_account_unique
    ON connections(org_id, provider, base_url, account_login, external_namespace)
    WHERE provider <> 'github';

-- +goose Down
DROP INDEX IF EXISTS connections_provider_account_unique;

ALTER TABLE credential_grants
    DROP CONSTRAINT IF EXISTS credential_grants_provider_check;
ALTER TABLE credential_grants
    ADD CHECK (provider IN ('github'));

ALTER TABLE connections
    DROP CONSTRAINT IF EXISTS connections_provider_check,
    DROP COLUMN IF EXISTS webhook_secret_nonce,
    DROP COLUMN IF EXISTS webhook_secret_ciphertext,
    DROP COLUMN IF EXISTS token_nonce,
    DROP COLUMN IF EXISTS token_ciphertext,
    DROP COLUMN IF EXISTS external_namespace,
    DROP COLUMN IF EXISTS base_url;

ALTER TABLE connections
    ADD CHECK (provider IN ('github'));
