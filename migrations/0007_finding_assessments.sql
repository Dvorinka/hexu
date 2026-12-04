-- +goose Up
-- Organization-owned VEX/triage assessments. They key immutable finding identity
-- rather than one scan row, so an assessment survives unchanged evidence across
-- rescanning while scan findings themselves remain immutable.
CREATE TABLE finding_assessments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    vulnerability_id text NOT NULL,
    package_purl text NOT NULL,
    source_path text NOT NULL,
    state text NOT NULL CHECK (state IN ('under_investigation','affected','fixed','not_affected')),
    justification text NOT NULL DEFAULT '' CHECK (justification IN ('','component_not_present','vulnerable_code_not_present','vulnerable_code_not_in_execute_path','vulnerable_code_cannot_be_controlled_by_adversary','inline_mitigations_already_exist')),
    detail text NOT NULL DEFAULT '',
    impact_statement text NOT NULL DEFAULT '',
    action_statement text NOT NULL DEFAULT '',
    expires_at timestamptz,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, project_id, fingerprint)
);
CREATE INDEX finding_assessments_project_idx ON finding_assessments(project_id, state, updated_at DESC);
CREATE INDEX finding_assessments_expiry_idx ON finding_assessments(expires_at) WHERE expires_at IS NOT NULL;

-- +goose Down
DROP TABLE IF EXISTS finding_assessments;
