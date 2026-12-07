-- +goose Up
CREATE TABLE IF NOT EXISTS github_automation_policies (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL UNIQUE REFERENCES projects(id) ON DELETE CASCADE,
    auto_pr_enabled boolean NOT NULL DEFAULT false,
    auto_issue_enabled boolean NOT NULL DEFAULT false,
    min_severity text NOT NULL DEFAULT 'high',
    kev_only boolean NOT NULL DEFAULT false,
    grouping text NOT NULL DEFAULT 'package',
    max_open_prs integer NOT NULL DEFAULT 5,
    labels text[] NOT NULL DEFAULT ARRAY['hexu','security','dependencies'],
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS github_automation_policies_org_idx
    ON github_automation_policies (org_id);

CREATE TABLE IF NOT EXISTS github_automation_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind text NOT NULL,
    dedup_key text NOT NULL,
    status text NOT NULL DEFAULT 'open',
    title text NOT NULL,
    external_number integer NOT NULL DEFAULT 0,
    external_url text NOT NULL DEFAULT '',
    branch_name text NOT NULL DEFAULT '',
    base_branch text NOT NULL DEFAULT '',
    commit_sha text NOT NULL DEFAULT '',
    package_name text NOT NULL DEFAULT '',
    ecosystem text NOT NULL DEFAULT '',
    source_path text NOT NULL DEFAULT '',
    target_version text NOT NULL DEFAULT '',
    max_severity text NOT NULL DEFAULT '',
    finding_count integer NOT NULL DEFAULT 0,
    vulnerability_ids text[] NOT NULL DEFAULT '{}',
    finding_fingerprints text[] NOT NULL DEFAULT '{}',
    error text NOT NULL DEFAULT '',
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    last_synced_at timestamptz,
    closed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, kind, dedup_key)
);

CREATE INDEX IF NOT EXISTS github_automation_items_org_idx
    ON github_automation_items (org_id, kind, status, updated_at DESC);

CREATE INDEX IF NOT EXISTS github_automation_items_project_idx
    ON github_automation_items (project_id, kind, status);

-- +goose Down
DROP TABLE IF EXISTS github_automation_items;
DROP TABLE IF EXISTS github_automation_policies;
