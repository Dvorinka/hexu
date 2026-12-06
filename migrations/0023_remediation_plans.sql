-- +goose Up
-- Governed remediation plans and automated verification scan reconciliation.
-- Plans bind baseline dependency-vulnerability findings to targeted package
-- remediations, optionally link to an update_request, and reconcile automatically
-- when an associated dependency-vulnerabilities verification scan completes.
CREATE TABLE remediation_plans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title text NOT NULL,
    summary text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','in_progress','verifying','verified','failed','cancelled')),
    baseline_scan_request_id uuid NOT NULL REFERENCES scan_requests(id) ON DELETE RESTRICT,
    baseline_scan_run_id uuid NOT NULL REFERENCES scan_runs(id) ON DELETE RESTRICT,
    update_request_id uuid REFERENCES update_requests(id) ON DELETE SET NULL,
    verification_scan_request_id uuid REFERENCES scan_requests(id) ON DELETE SET NULL,
    verification_scan_run_id uuid REFERENCES scan_runs(id) ON DELETE SET NULL,
    verification_status text NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending','running','passed','failed','inconclusive')),
    verification_summary text NOT NULL DEFAULT '',
    verified_at timestamptz,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX remediation_plans_org_idx ON remediation_plans(org_id, created_at DESC);
CREATE INDEX remediation_plans_project_idx ON remediation_plans(project_id, status, created_at DESC);
CREATE INDEX remediation_plans_verification_scan_idx ON remediation_plans(verification_scan_request_id) WHERE verification_scan_request_id IS NOT NULL;

CREATE TABLE remediation_plan_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    plan_id uuid NOT NULL REFERENCES remediation_plans(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    vulnerability_id text NOT NULL,
    package_purl text NOT NULL,
    package_name text NOT NULL,
    package_version text NOT NULL,
    ecosystem text NOT NULL,
    source_path text NOT NULL,
    target_version text NOT NULL DEFAULT '',
    baseline_severity text NOT NULL DEFAULT '',
    verification_outcome text NOT NULL DEFAULT 'pending' CHECK (verification_outcome IN ('pending','resolved','persisted','inconclusive')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (plan_id, fingerprint)
);
CREATE INDEX remediation_plan_items_outcome_idx ON remediation_plan_items(plan_id, verification_outcome);

-- +goose Down
DROP TABLE IF EXISTS remediation_plan_items;
DROP TABLE IF EXISTS remediation_plans;
