-- +goose Up
-- Governed multi-finding risk-acceptance, false-positive suppression, and bulk
-- triage requests. Proposals remain pending until an admin approves them;
-- approval materializes linked finding_assessments rows and revocation expires
-- assessments still bound to the approved request.
CREATE TABLE risk_acceptance_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('risk_acceptance','false_positive','bulk_triage')),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','cancelled','revoked')),
    state text NOT NULL CHECK (state IN ('under_investigation','affected','fixed','not_affected')),
    justification text NOT NULL DEFAULT '' CHECK (justification IN ('','component_not_present','vulnerable_code_not_present','vulnerable_code_not_in_execute_path','vulnerable_code_cannot_be_controlled_by_adversary','inline_mitigations_already_exist')),
    reason text NOT NULL,
    impact_statement text NOT NULL DEFAULT '',
    action_statement text NOT NULL DEFAULT '',
    expires_at timestamptz,
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    item_count integer NOT NULL CHECK (item_count > 0),
    requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
    decided_by uuid REFERENCES users(id) ON DELETE SET NULL,
    decided_at timestamptz,
    decision_note text NOT NULL DEFAULT '',
    revoked_by uuid REFERENCES users(id) ON DELETE SET NULL,
    revoked_at timestamptz,
    revocation_note text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX risk_acceptance_requests_org_status_idx ON risk_acceptance_requests(org_id, status, created_at DESC);
CREATE INDEX risk_acceptance_requests_project_idx ON risk_acceptance_requests(project_id, status, created_at DESC);

ALTER TABLE finding_assessments
    ADD COLUMN risk_acceptance_id uuid REFERENCES risk_acceptance_requests(id) ON DELETE SET NULL;
CREATE INDEX finding_assessments_risk_acceptance_idx ON finding_assessments(risk_acceptance_id) WHERE risk_acceptance_id IS NOT NULL;

CREATE TABLE risk_acceptance_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id uuid NOT NULL REFERENCES risk_acceptance_requests(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    vulnerability_id text NOT NULL,
    package_purl text NOT NULL,
    source_path text NOT NULL,
    applied_assessment_id uuid REFERENCES finding_assessments(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (request_id, fingerprint)
);
CREATE INDEX risk_acceptance_items_request_idx ON risk_acceptance_items(request_id);

-- +goose Down
DROP TABLE IF EXISTS risk_acceptance_items;
DROP INDEX IF EXISTS finding_assessments_risk_acceptance_idx;
ALTER TABLE finding_assessments DROP COLUMN IF EXISTS risk_acceptance_id;
DROP TABLE IF EXISTS risk_acceptance_requests;
