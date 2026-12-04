-- +goose Up
-- Normalized dependency inventory. Package identities are content-addressed by
-- their canonical Package URL within an organization, while occurrences remain
-- tied to the immutable snapshot file evidence that produced them.
CREATE TABLE dependency_packages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    ecosystem text NOT NULL CHECK (ecosystem IN ('npm','golang','pypi','cargo')),
    namespace text NOT NULL DEFAULT '',
    name text NOT NULL CHECK (name <> ''),
    version text NOT NULL DEFAULT '',
    purl text NOT NULL CHECK (purl LIKE 'pkg:%'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, purl)
);
CREATE INDEX dependency_packages_org_name_idx
    ON dependency_packages(org_id, ecosystem, name, version);

CREATE TABLE dependency_occurrences (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    snapshot_id uuid NOT NULL REFERENCES repository_snapshots(id) ON DELETE CASCADE,
    file_entry_id uuid NOT NULL REFERENCES repository_file_entries(id) ON DELETE CASCADE,
    manifest_ingestion_id uuid NOT NULL REFERENCES manifest_file_ingestions(id) ON DELETE CASCADE,
    dependency_package_id uuid NOT NULL REFERENCES dependency_packages(id) ON DELETE CASCADE,
    relationship text NOT NULL CHECK (relationship IN ('direct','transitive','unknown')),
    scope text NOT NULL CHECK (scope IN ('runtime','development','test','build','optional','peer','unknown')),
    requirement text NOT NULL DEFAULT '',
    resolved_version text NOT NULL DEFAULT '',
    integrity text NOT NULL DEFAULT '',
    locator text NOT NULL CHECK (locator <> ''),
    parent_locator text NOT NULL DEFAULT '',
    depth integer CHECK (depth >= 0),
    parser text NOT NULL,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (manifest_ingestion_id, locator)
);
CREATE INDEX dependency_occurrences_project_snapshot_idx
    ON dependency_occurrences(project_id, snapshot_id);
CREATE INDEX dependency_occurrences_package_idx
    ON dependency_occurrences(dependency_package_id);
CREATE INDEX dependency_occurrences_org_idx
    ON dependency_occurrences(org_id, created_at DESC);

-- Parser warnings/details are operational evidence, not terminal errors. Keep
-- them separate so parser_error remains reserved for actual failures.
ALTER TABLE manifest_file_ingestions
    ADD COLUMN parser_detail text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE manifest_file_ingestions DROP COLUMN IF EXISTS parser_detail;
DROP TABLE IF EXISTS dependency_occurrences;
DROP TABLE IF EXISTS dependency_packages;
