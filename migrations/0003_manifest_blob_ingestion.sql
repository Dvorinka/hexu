-- +goose Up
-- Dependency manifest and lockfile blob ingestion. Successfully validated blob
-- bytes are immutable content-addressed objects; per-file fetch decisions and
-- errors remain on manifest_file_ingestions so transient/skipped states never
-- overwrite good content or become part of the object identity.
CREATE TABLE repository_blobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    provider text NOT NULL,
    blob_sha text NOT NULL,
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    content bytea NOT NULL CHECK (octet_length(content) = size_bytes),
    content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    encoding text NOT NULL DEFAULT '',
    fetched_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider, blob_sha)
);
CREATE INDEX repository_blobs_org_idx ON repository_blobs(org_id, fetched_at DESC);

CREATE TABLE manifest_file_ingestions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    snapshot_id uuid NOT NULL REFERENCES repository_snapshots(id) ON DELETE CASCADE,
    file_entry_id uuid NOT NULL REFERENCES repository_file_entries(id) ON DELETE CASCADE,
    repository_blob_id uuid REFERENCES repository_blobs(id) ON DELETE SET NULL,
    status text NOT NULL CHECK (status IN ('fetched','skipped','error')),
    error text NOT NULL DEFAULT '',
    max_bytes bigint NOT NULL CHECK (max_bytes > 0),
    parse_job_id uuid REFERENCES jobs(id) ON DELETE SET NULL,
    parser_status text NOT NULL DEFAULT 'not_requested'
        CHECK (parser_status IN ('not_requested','queued','deferred','parsed','unsupported','error')),
    parser_error text NOT NULL DEFAULT '',
    parser_completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (file_entry_id)
);
CREATE INDEX manifest_file_ingestions_snapshot_idx
    ON manifest_file_ingestions(snapshot_id, status);
CREATE INDEX manifest_file_ingestions_org_idx
    ON manifest_file_ingestions(org_id, created_at DESC);

-- Jobs are always queued at insertion. The foundation schema omitted this default,
-- which made every control-plane enqueue fail before work could start.
ALTER TABLE jobs ALTER COLUMN status SET DEFAULT 'queued';

-- Parse work is deduplicated while active. The immutable ingestion id inside
-- the JSON payload is part of the queue contract, so repeated inventory retries
-- cannot pile up duplicate parser executions for the same file evidence.
CREATE UNIQUE INDEX jobs_dependency_parse_active_unique
    ON jobs(project_id, ((payload->>'manifest_ingestion_id')))
    WHERE type = 'project.dependency.parse' AND status IN ('queued','running');

-- +goose Down
ALTER TABLE jobs ALTER COLUMN status DROP DEFAULT;
DROP INDEX IF EXISTS jobs_dependency_parse_active_unique;
DROP TABLE IF EXISTS manifest_file_ingestions;
DROP TABLE IF EXISTS repository_blobs;
