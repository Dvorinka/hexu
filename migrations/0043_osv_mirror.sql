-- +goose Up
-- Local OSV mirror, opt-in through HEXU_OSV_MIRROR_ECOSYSTEMS. Advisory
-- records are public data shared by every organisation, so these tables
-- carry no org_id. One row per mirrored ecosystem records its sync state.
CREATE TABLE osv_mirror_ecosystems (
    ecosystem text PRIMARY KEY CHECK (char_length(ecosystem) BETWEEN 1 AND 64),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','ready','failed')),
    record_count integer NOT NULL DEFAULT 0,
    skipped_count integer NOT NULL DEFAULT 0,
    cursor_modified timestamptz,
    bootstrapped_at timestamptz,
    last_started_at timestamptz,
    last_synced_at timestamptz,
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 2000),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Full OSV records as published, keyed by OSV id.
CREATE TABLE osv_records (
    id text PRIMARY KEY CHECK (char_length(id) BETWEEN 1 AND 128),
    modified timestamptz NOT NULL,
    withdrawn timestamptz,
    record jsonb NOT NULL,
    record_sha256 text NOT NULL CHECK (char_length(record_sha256) = 64),
    synced_at timestamptz NOT NULL DEFAULT now()
);

-- Package index: which records name a package, by OSV ecosystem and the
-- normalised package name. seen_at marks the sync that last saw the pair,
-- so a full refresh can drop pairs the upstream archive no longer has.
CREATE TABLE osv_record_packages (
    ecosystem text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 512),
    record_id text NOT NULL REFERENCES osv_records(id) ON DELETE CASCADE,
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (ecosystem, name, record_id)
);
CREATE INDEX osv_record_packages_record_idx ON osv_record_packages (record_id);

-- +goose Down
DROP TABLE IF EXISTS osv_record_packages;
DROP TABLE IF EXISTS osv_records;
DROP TABLE IF EXISTS osv_mirror_ecosystems;
