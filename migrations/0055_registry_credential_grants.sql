-- +goose Up
-- Short-lived registry credential grants for digest-pinned remote
-- container-image pulls. The control plane decrypts the stored registry
-- secret only at broker-issue time and returns it to the claiming scan
-- worker over its authenticated channel; grants record who received which
-- registry's credentials for which run (never the secret itself) so
-- issuance is auditable and revocable, mirroring credential_grants.

CREATE TABLE registry_credential_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    registry_connection_id uuid NOT NULL REFERENCES registry_connections(id) ON DELETE CASCADE,
    worker_id uuid NOT NULL,
    scan_run_id uuid NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    registry_host text NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX registry_credential_grants_org_idx
    ON registry_credential_grants (org_id, created_at DESC);
CREATE INDEX registry_credential_grants_run_idx
    ON registry_credential_grants (scan_run_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS registry_credential_grants;
