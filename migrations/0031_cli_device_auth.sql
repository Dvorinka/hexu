-- +goose Up
-- Browser-mediated device authorization codes for connecting CLI/CI clients
-- (`hexu connect`) without pasting raw passwords into terminals.
CREATE TABLE cli_device_codes (
    device_code_hash text PRIMARY KEY,
    user_code text NOT NULL UNIQUE,
    client_name text NOT NULL DEFAULT 'hexu-cli',
    requested_scopes jsonb NOT NULL DEFAULT '["read","write"]'::jsonb,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied','consumed','expired')),
    org_id uuid REFERENCES orgs(id) ON DELETE CASCADE,
    user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    token_ciphertext bytea,
    token_nonce bytea,
    token_id uuid REFERENCES api_tokens(id) ON DELETE SET NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cli_device_codes_expires_idx ON cli_device_codes(expires_at) WHERE status = 'pending';

-- +goose Down
DROP INDEX IF EXISTS cli_device_codes_expires_idx;
DROP TABLE IF EXISTS cli_device_codes;
