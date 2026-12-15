-- +goose Up
-- Wave 8A (Phase 10 / v1.0.0): SAML 2.0 SP, SCIM 2.0 provisioning, SIEM audit streaming.

CREATE TABLE saml_providers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    slug text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    display_name text NOT NULL DEFAULT '',
    idp_entity_id text NOT NULL,
    idp_sso_url text NOT NULL,
    idp_certificate_pem text NOT NULL,
    sp_entity_id text NOT NULL DEFAULT '',
    name_id_format text NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    attribute_email text NOT NULL DEFAULT 'email',
    attribute_name text NOT NULL DEFAULT 'name',
    attribute_groups text NOT NULL DEFAULT 'groups',
    group_team_map jsonb NOT NULL DEFAULT '{}'::jsonb,
    jit_enabled boolean NOT NULL DEFAULT false,
    default_role text NOT NULL DEFAULT 'member' CHECK (default_role IN ('member','admin')),
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug)
);
CREATE INDEX saml_providers_org_idx ON saml_providers(org_id, enabled, slug);

CREATE TABLE saml_external_identities (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id uuid NOT NULL REFERENCES saml_providers(id) ON DELETE CASCADE,
    subject text NOT NULL,
    email text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider_id, subject)
);
CREATE INDEX saml_external_identities_user_idx ON saml_external_identities(org_id, user_id);

CREATE TABLE saml_auth_states (
    request_id text PRIMARY KEY,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    provider_id uuid NOT NULL REFERENCES saml_providers(id) ON DELETE CASCADE,
    redirect_to text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX saml_auth_states_expiry_idx ON saml_auth_states(expires_at);

CREATE TABLE scim_tokens (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    token_prefix text NOT NULL,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scim_tokens_org_idx ON scim_tokens(org_id, created_at DESC);

ALTER TABLE users ADD COLUMN IF NOT EXISTS deactivated_at timestamptz;

CREATE TABLE siem_sinks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('webhook','syslog_tls','otlp_logs')),
    endpoint text NOT NULL,
    secret_ciphertext bytea NOT NULL DEFAULT ''::bytea,
    secret_nonce bytea NOT NULL DEFAULT ''::bytea,
    headers_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    enabled boolean NOT NULL DEFAULT true,
    cursor_created_at timestamptz,
    cursor_event_id uuid,
    last_delivered_at timestamptz,
    last_error text NOT NULL DEFAULT '',
    delivered_count bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX siem_sinks_org_idx ON siem_sinks(org_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS siem_sinks;
ALTER TABLE users DROP COLUMN IF EXISTS deactivated_at;
DROP TABLE IF EXISTS scim_tokens;
DROP TABLE IF EXISTS saml_auth_states;
DROP TABLE IF EXISTS saml_external_identities;
DROP TABLE IF EXISTS saml_providers;
