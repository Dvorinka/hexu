-- +goose Up
-- Repository inventory snapshots are content-addressed by project, commit and
-- tree. Entries are immutable per snapshot and are replaced atomically when an
-- inventory job refreshes an already-known tree.
CREATE TABLE repository_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    provider text NOT NULL,
    default_branch text NOT NULL DEFAULT '',
    commit_sha text NOT NULL,
    tree_sha text NOT NULL,
    truncated boolean NOT NULL DEFAULT false,
    error text NOT NULL DEFAULT '',
    entry_count integer NOT NULL DEFAULT 0 CHECK (entry_count >= 0),
    manifest_count integer NOT NULL DEFAULT 0 CHECK (manifest_count >= 0),
    lockfile_count integer NOT NULL DEFAULT 0 CHECK (lockfile_count >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, commit_sha, tree_sha)
);
CREATE INDEX repository_snapshots_project_latest_idx
    ON repository_snapshots(project_id, updated_at DESC);
CREATE INDEX repository_snapshots_org_idx
    ON repository_snapshots(org_id, created_at DESC);

CREATE TABLE repository_file_entries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id uuid NOT NULL REFERENCES repository_snapshots(id) ON DELETE CASCADE,
    path text NOT NULL CHECK (path <> ''),
    entry_type text NOT NULL CHECK (entry_type IN ('blob','tree','commit')),
    mode text NOT NULL DEFAULT '',
    size_bytes bigint CHECK (size_bytes >= 0),
    blob_sha text NOT NULL DEFAULT '',
    ecosystem text NOT NULL DEFAULT '',
    file_kind text NOT NULL DEFAULT 'other' CHECK (file_kind IN ('other','manifest','lockfile','both')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (snapshot_id, path)
);
CREATE INDEX repository_file_entries_manifest_idx
    ON repository_file_entries(snapshot_id, path)
    WHERE file_kind <> 'other';

-- A repeated connection sync must not pile up duplicate inventory work. The
-- partial unique index is the race-safe dedupe mechanism for active jobs.
CREATE UNIQUE INDEX jobs_project_inventory_active_unique
    ON jobs(project_id)
    WHERE type = 'project.inventory' AND status IN ('queued','running');

-- +goose Down
DROP INDEX IF EXISTS jobs_project_inventory_active_unique;
DROP TABLE IF EXISTS repository_file_entries;
DROP TABLE IF EXISTS repository_snapshots;
