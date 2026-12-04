-- +goose Up
-- Customer-local vulnerability intelligence mirrors and deterministic match
-- evidence. Source rows preserve license/provenance; nothing is bundled or
-- redistributed by schema creation alone.
CREATE TABLE intelligence_sources (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    key text NOT NULL,
    name text NOT NULL,
    upstream_url text NOT NULL,
    license text NOT NULL,
    attribution text NOT NULL,
    redistribution_class text NOT NULL CHECK (redistribution_class IN ('green','attribution','restricted_review')),
    transformer text NOT NULL,
    normalization_version integer NOT NULL CHECK (normalization_version >= 1),
    status text NOT NULL DEFAULT 'idle' CHECK (status IN ('idle','queued','running','succeeded','failed')),
    item_count integer NOT NULL DEFAULT 0 CHECK (item_count >= 0),
    raw_sha256 text NOT NULL DEFAULT '' CHECK (raw_sha256 = '' OR raw_sha256 ~ '^[0-9a-f]{64}$'),
    upstream_revision text NOT NULL DEFAULT '',
    last_error text NOT NULL DEFAULT '',
    last_started_at timestamptz,
    last_finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, key)
);
CREATE INDEX intelligence_sources_org_idx ON intelligence_sources(org_id, key);

CREATE TABLE intelligence_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    source_id uuid NOT NULL REFERENCES intelligence_sources(id) ON DELETE CASCADE,
    external_id text NOT NULL,
    aliases text[] NOT NULL DEFAULT '{}',
    epss_score double precision CHECK (epss_score IS NULL OR epss_score BETWEEN 0 AND 1),
    epss_percentile double precision CHECK (epss_percentile IS NULL OR epss_percentile BETWEEN 0 AND 1),
    kev_exploited boolean NOT NULL DEFAULT false,
    vendor_project text NOT NULL DEFAULT '',
    product text NOT NULL DEFAULT '',
    vulnerability_name text NOT NULL DEFAULT '',
    required_action text NOT NULL DEFAULT '',
    notes text NOT NULL DEFAULT '',
    date_added date,
    due_date date,
    raw jsonb NOT NULL,
    raw_sha256 text NOT NULL CHECK (raw_sha256 ~ '^[0-9a-f]{64}$'),
    upstream_modified_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source_id, external_id)
);
CREATE INDEX intelligence_items_org_external_idx ON intelligence_items(org_id, external_id);
CREATE INDEX intelligence_items_source_idx ON intelligence_items(source_id, external_id);

CREATE TABLE intelligence_matches (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_finding_id uuid NOT NULL REFERENCES scan_findings(id) ON DELETE CASCADE,
    intelligence_item_id uuid NOT NULL REFERENCES intelligence_items(id) ON DELETE CASCADE,
    match_type text NOT NULL CHECK (match_type IN ('direct_id','alias')),
    confidence text NOT NULL CHECK (confidence IN ('exact_scan_vulnerability_id','exact_alias')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_finding_id, intelligence_item_id)
);
CREATE INDEX intelligence_matches_project_idx ON intelligence_matches(project_id, created_at DESC);
CREATE INDEX intelligence_matches_org_idx ON intelligence_matches(org_id, scan_finding_id);

-- +goose Down
DROP TABLE IF EXISTS intelligence_matches;
DROP TABLE IF EXISTS intelligence_items;
DROP TABLE IF EXISTS intelligence_sources;
