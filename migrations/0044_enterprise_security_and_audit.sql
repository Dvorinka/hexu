-- +goose Up
-- Repository identity: distinguish repositories that share an owner/name path
-- across self-hosted forge instances, and preserve a project across renames
-- by keeping its stable external repository id.
ALTER TABLE projects ADD COLUMN IF NOT EXISTS instance_key text NOT NULL DEFAULT '';
ALTER TABLE projects ADD COLUMN IF NOT EXISTS external_repo_id text NOT NULL DEFAULT '';

UPDATE projects p
SET instance_key = COALESCE(
    NULLIF(split_part(split_part(c.base_url, '://', 2), '/', 1), ''),
    CASE p.provider
        WHEN 'github' THEN 'github.com'
        WHEN 'gitlab' THEN 'gitlab.com'
        ELSE COALESCE(NULLIF(p.provider, ''), 'unknown')
    END)
FROM connections c
WHERE c.id = p.connection_id;

UPDATE projects
SET instance_key = CASE provider
        WHEN 'github' THEN 'github.com'
        WHEN 'gitlab' THEN 'gitlab.com'
        ELSE COALESCE(NULLIF(provider, ''), 'unknown')
    END
WHERE instance_key = '';

-- The legacy (org_id, provider, repo_full_name) uniqueness collapsed distinct
-- instances into one project. Replace it with instance-scoped uniqueness.
-- +goose StatementBegin
DO $$
DECLARE
    con_name text;
BEGIN
    SELECT conname INTO con_name
    FROM pg_constraint
    WHERE conrelid = 'projects'::regclass
      AND contype = 'u'
      AND (SELECT array_agg(attname::text ORDER BY attname::text)
           FROM pg_attribute
           WHERE attrelid = 'projects'::regclass AND attnum = ANY(conkey)) = ARRAY['org_id','provider','repo_full_name'];
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE projects DROP CONSTRAINT %I', con_name);
    END IF;
END $$;
-- +goose StatementEnd

CREATE UNIQUE INDEX IF NOT EXISTS projects_org_provider_instance_repo_idx
    ON projects (org_id, provider, instance_key, repo_full_name);
CREATE UNIQUE INDEX IF NOT EXISTS projects_org_provider_instance_ext_idx
    ON projects (org_id, provider, instance_key, external_repo_id)
    WHERE external_repo_id <> '';

-- Webhook deliveries: scope the delivery-id dedupe to the tenant/app/instance
-- that produced it so one forge cannot suppress another's delivery.
ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS scope_key text NOT NULL DEFAULT '';
UPDATE webhook_deliveries
SET scope_key = org_id::text
WHERE org_id IS NOT NULL AND scope_key = '';

-- +goose StatementBegin
DO $$
DECLARE
    idx_name text;
    con_name text;
BEGIN
    SELECT conname INTO con_name
    FROM pg_constraint
    WHERE conrelid = 'webhook_deliveries'::regclass
      AND contype = 'u'
      AND (SELECT array_agg(attname::text ORDER BY attname::text)
           FROM pg_attribute
           WHERE attrelid = 'webhook_deliveries'::regclass AND attnum = ANY(conkey)) = ARRAY['delivery_id','provider'];
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE webhook_deliveries DROP CONSTRAINT %I', con_name);
    END IF;
    SELECT indexname INTO idx_name
    FROM pg_indexes
    WHERE tablename = 'webhook_deliveries'
      AND indexdef LIKE '%UNIQUE%(%provider%,%delivery_id%)%'
      AND indexdef NOT LIKE '%scope_key%';
    IF idx_name IS NOT NULL THEN
        EXECUTE format('DROP INDEX %I', idx_name);
    END IF;
END $$;
-- +goose StatementEnd

CREATE UNIQUE INDEX IF NOT EXISTS webhook_deliveries_provider_scope_delivery_idx
    ON webhook_deliveries (provider, scope_key, delivery_id);

-- Credential grants: track upstream revocation honestly. Ciphertext is only
-- wiped once upstream revocation is confirmed or the token has expired.
ALTER TABLE credential_grants ADD COLUMN IF NOT EXISTS revocation_status text NOT NULL DEFAULT 'none';
ALTER TABLE credential_grants ADD COLUMN IF NOT EXISTS upstream_expires_at timestamptz;
ALTER TABLE credential_grants ADD COLUMN IF NOT EXISTS revocation_attempts integer NOT NULL DEFAULT 0;
ALTER TABLE credential_grants ADD COLUMN IF NOT EXISTS last_revocation_error text NOT NULL DEFAULT '';
UPDATE credential_grants
SET upstream_expires_at = expires_at
WHERE upstream_expires_at IS NULL;
UPDATE credential_grants
SET revocation_status = 'confirmed'
WHERE revoked_at IS NOT NULL AND revocation_status = 'none';

CREATE INDEX IF NOT EXISTS credential_grants_pending_revocation_idx
    ON credential_grants (revocation_status, upstream_expires_at)
    WHERE revoked_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS credential_grants_pending_revocation_idx;
ALTER TABLE credential_grants DROP COLUMN IF EXISTS last_revocation_error;
ALTER TABLE credential_grants DROP COLUMN IF EXISTS revocation_attempts;
ALTER TABLE credential_grants DROP COLUMN IF EXISTS upstream_expires_at;
ALTER TABLE credential_grants DROP COLUMN IF EXISTS revocation_status;

DROP INDEX IF EXISTS webhook_deliveries_provider_scope_delivery_idx;
ALTER TABLE webhook_deliveries DROP COLUMN IF EXISTS scope_key;
CREATE UNIQUE INDEX IF NOT EXISTS webhook_deliveries_provider_delivery_key
    ON webhook_deliveries (provider, delivery_id);

DROP INDEX IF EXISTS projects_org_provider_instance_ext_idx;
DROP INDEX IF EXISTS projects_org_provider_instance_repo_idx;
ALTER TABLE projects ADD CONSTRAINT projects_org_provider_repo_full_name_key
    UNIQUE (org_id, provider, repo_full_name);
ALTER TABLE projects DROP COLUMN IF EXISTS external_repo_id;
ALTER TABLE projects DROP COLUMN IF EXISTS instance_key;
