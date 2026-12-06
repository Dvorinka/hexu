-- +goose Up
-- Organization teams, team membership, and repository-level ACL grants.
-- Projects without any rows in team_project_grants remain accessible to org
-- members under existing defaults; once one or more grants exist on a project,
-- non-admin members require membership in a team holding read/triage/maintain.
CREATE TABLE teams (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    slug text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug)
);
CREATE INDEX teams_org_idx ON teams(org_id, name);

CREATE TABLE team_members (
    team_id uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role text NOT NULL DEFAULT 'member' CHECK (role IN ('maintainer','member')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);
CREATE INDEX team_members_org_user_idx ON team_members(org_id, user_id);

CREATE TABLE team_project_grants (
    team_id uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    permission text NOT NULL CHECK (permission IN ('read','triage','maintain')),
    granted_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, project_id)
);
CREATE INDEX team_project_grants_project_idx ON team_project_grants(org_id, project_id);

-- +goose Down
DROP TABLE IF EXISTS team_project_grants;
DROP TABLE IF EXISTS team_members;
DROP TABLE IF EXISTS teams;
