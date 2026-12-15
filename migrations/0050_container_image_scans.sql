-- +goose Up
-- Digest-pinned container image tracking for registry connections: every
-- resolved tag -> sha256 digest is recorded so scans always target immutable
-- digests, never floating tags.
CREATE TABLE registry_image_digests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    registry_connection_id uuid NOT NULL REFERENCES registry_connections(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE SET NULL,
    repository text NOT NULL,
    tag text NOT NULL DEFAULT '',
    digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    last_scan_request_id uuid REFERENCES scan_requests(id) ON DELETE SET NULL,
    resolved_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT registry_image_digests_unique UNIQUE (registry_connection_id, repository, tag, digest)
);
CREATE INDEX registry_image_digests_org_conn_idx
    ON registry_image_digests (org_id, registry_connection_id, resolved_at DESC);

-- +goose Down
DROP INDEX IF EXISTS registry_image_digests_org_conn_idx;
DROP TABLE IF EXISTS registry_image_digests;
