-- +goose Up
-- Enterprise OIDC SSO, session inventory, and central organisation policies.
-- Client secrets are AES-256-GCM ciphertext only. Policy evaluations are
-- persisted snapshots of the deterministic evaluator at scan completion.

CREATE TABLE oidc_providers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    slug text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    display_name text NOT NULL DEFAULT '',
    issuer_url text NOT NULL,
    client_id text NOT NULL,
    client_secret_ct bytea NOT NULL DEFAULT ''::bytea,
    client_secret_nonce bytea NOT NULL DEFAULT ''::bytea,
    scopes text[] NOT NULL DEFAULT ARRAY['openid','profile','email'],
    jit_enabled boolean NOT NULL DEFAULT false,
    default_role text NOT NULL DEFAULT 'member' CHECK (default_role IN ('member','admin')),
    group_claim text NOT NULL DEFAULT 'groups',
    group_team_map jsonb NOT NULL DEFAULT '{}'::jsonb,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug)
);
CREATE INDEX oidc_providers_org_idx ON oidc_providers(org_id, enabled, slug);

CREATE TABLE user_external_identities (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id uuid NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    subject text NOT NULL,
    email text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider_id, subject)
);
CREATE INDEX user_external_identities_user_idx ON user_external_identities(org_id, user_id);

CREATE TABLE oidc_auth_states (
    state text PRIMARY KEY,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    provider_id uuid NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    code_verifier text NOT NULL,
    nonce text NOT NULL,
    redirect_to text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX oidc_auth_states_expiry_idx ON oidc_auth_states(expires_at);

-- Session inventory on the existing sessions table (see 0001_init.sql):
-- stable id for revocation, plus client metadata. last_seen_at already exists.
ALTER TABLE sessions
    ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN user_agent text NOT NULL DEFAULT '',
    ADD COLUMN ip_address text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX sessions_id_uidx ON sessions(id);

CREATE TABLE org_policies (
    org_id uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    allowed_licenses text[] NOT NULL DEFAULT '{}',
    denied_licenses text[] NOT NULL DEFAULT '{}',
    warn_unknown_licenses boolean NOT NULL DEFAULT false,
    block_malicious boolean NOT NULL DEFAULT true,
    warn_unpinned_actions boolean NOT NULL DEFAULT false,
    warn_floating_images boolean NOT NULL DEFAULT false,
    sla_days jsonb NOT NULL DEFAULT '{}'::jsonb,
    fail_on_severity text NOT NULL DEFAULT '' CHECK (fail_on_severity IN ('','critical','high','medium','low')),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE policy_evaluations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_run_id uuid REFERENCES scan_runs(id) ON DELETE SET NULL,
    commit_sha text NOT NULL DEFAULT '',
    policy_revision integer NOT NULL DEFAULT 1,
    verdict text NOT NULL CHECK (verdict IN ('pass','warn','fail')),
    violation_count integer NOT NULL DEFAULT 0 CHECK (violation_count >= 0),
    warning_count integer NOT NULL DEFAULT 0 CHECK (warning_count >= 0),
    violations jsonb NOT NULL DEFAULT '[]'::jsonb,
    evaluated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX policy_evaluations_project_idx ON policy_evaluations(org_id, project_id, evaluated_at DESC);
CREATE INDEX policy_evaluations_run_idx ON policy_evaluations(scan_run_id) WHERE scan_run_id IS NOT NULL;

-- +goose Down
DROP TABLE IF EXISTS policy_evaluations;
DROP TABLE IF EXISTS org_policies;
DROP INDEX IF EXISTS sessions_id_uidx;
ALTER TABLE sessions DROP COLUMN IF EXISTS ip_address, DROP COLUMN IF EXISTS user_agent, DROP COLUMN IF EXISTS id;
DROP TABLE IF EXISTS oidc_auth_states;
DROP TABLE IF EXISTS user_external_identities;
DROP TABLE IF EXISTS oidc_providers;
