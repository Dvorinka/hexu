package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// OrgMember describes one user's organization-wide membership and role.
type OrgMember struct {
	UserID    uuid.UUID `json:"user_id"`
	OrgID     uuid.UUID `json:"org_id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

// Team represents an access-control group scoped to one organization.
type Team struct {
	ID           uuid.UUID  `json:"id"`
	OrgID        uuid.UUID  `json:"org_id"`
	Slug         string     `json:"slug"`
	Name         string     `json:"name"`
	Description  string     `json:"description"`
	MemberCount  int        `json:"member_count"`
	ProjectCount int        `json:"project_count"`
	CreatedBy    *uuid.UUID `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// TeamMember binds an organization member to a team with team-level role.
type TeamMember struct {
	TeamID    uuid.UUID `json:"team_id"`
	UserID    uuid.UUID `json:"user_id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	OrgRole   string    `json:"org_role"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

// TeamProjectGrant assigns a team read/triage/maintain ACL on one project.
type TeamProjectGrant struct {
	TeamID       uuid.UUID  `json:"team_id"`
	ProjectID    uuid.UUID  `json:"project_id"`
	RepoFullName string     `json:"repo_full_name"`
	Permission   string     `json:"permission"`
	GrantedBy    *uuid.UUID `json:"granted_by"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

const teamSelect = `
	SELECT t.id, t.org_id, t.slug, t.name, t.description,
		COALESCE((SELECT count(*)::int FROM team_members tm WHERE tm.team_id = t.id), 0),
		COALESCE((SELECT count(*)::int FROM team_project_grants tg WHERE tg.team_id = t.id), 0),
		t.created_by, t.created_at, t.updated_at
	FROM teams t`

func scanTeam(row interface{ Scan(...any) error }) (Team, error) {
	var t Team
	err := row.Scan(
		&t.ID, &t.OrgID, &t.Slug, &t.Name, &t.Description,
		&t.MemberCount, &t.ProjectCount, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
	)
	return t, err
}

// ProjectPermissionRank maps repository ACL names to ordered numeric ranks.
func ProjectPermissionRank(perm string) int {
	switch perm {
	case "admin":
		return 4
	case "maintain":
		return 3
	case "triage":
		return 2
	case "read":
		return 1
	default:
		return 0
	}
}

// OrgMembers lists all members in an organization ordered by privilege then email.
func (s *Store) OrgMembers(ctx context.Context, orgID uuid.UUID) ([]OrgMember, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT m.user_id, m.org_id, u.email, u.name, m.role, m.created_at
		FROM org_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1
		ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, u.email ASC`,
		orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []OrgMember{}
	for rows.Next() {
		var m OrgMember
		if scanErr := rows.Scan(&m.UserID, &m.OrgID, &m.Email, &m.Name, &m.Role, &m.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// CreateOrgMember creates a new user account and attaches them to the organization.
func (s *Store) CreateOrgMember(ctx context.Context, orgID uuid.UUID, email, name, passwordHash, role string) (OrgMember, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return OrgMember{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID uuid.UUID
	var createdAt time.Time
	err = tx.QueryRow(ctx, `
		INSERT INTO users (email, name, password_hash)
		VALUES ($1,$2,$3)
		RETURNING id, created_at`,
		normEmail, name, passwordHash).Scan(&userID, &createdAt)
	if err != nil {
		if isUniqueViolation(err) {
			return OrgMember{}, ErrExists
		}
		return OrgMember{}, err
	}

	var memberCreated time.Time
	if err := tx.QueryRow(ctx, `
		INSERT INTO org_members (org_id, user_id, role)
		VALUES ($1,$2,$3)
		RETURNING created_at`,
		orgID, userID, role).Scan(&memberCreated); err != nil {
		if isUniqueViolation(err) {
			return OrgMember{}, ErrExists
		}
		return OrgMember{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return OrgMember{}, err
	}
	return OrgMember{
		UserID:    userID,
		OrgID:     orgID,
		Email:     normEmail,
		Name:      name,
		Role:      role,
		CreatedAt: memberCreated,
	}, nil
}

// UpdateOrgMemberRole changes an organization member's role while protecting the
// owner tier from privilege escalation or losing the last owner.
func (s *Store) UpdateOrgMemberRole(ctx context.Context, orgID, targetUserID uuid.UUID, callerRole, nextRole string) (OrgMember, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return OrgMember{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var currentRole string
	err = tx.QueryRow(ctx, `
		SELECT role FROM org_members WHERE org_id=$1 AND user_id=$2 FOR UPDATE`,
		orgID, targetUserID).Scan(&currentRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return OrgMember{}, ErrNotFound
	}
	if err != nil {
		return OrgMember{}, err
	}

	if currentRole == "owner" && callerRole != "owner" {
		return OrgMember{}, fmt.Errorf("%w: only an owner can change an owner's role", ErrForbidden)
	}
	if nextRole == "owner" && callerRole != "owner" {
		return OrgMember{}, fmt.Errorf("%w: only an owner can promote a member to owner", ErrForbidden)
	}
	if currentRole == "owner" && nextRole != "owner" {
		var ownerCount int
		if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM org_members WHERE org_id=$1 AND role='owner'`, orgID).Scan(&ownerCount); err != nil {
			return OrgMember{}, err
		}
		if ownerCount <= 1 {
			return OrgMember{}, fmt.Errorf("%w: cannot demote the last organization owner", ErrConflict)
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE org_members SET role=$3 WHERE org_id=$1 AND user_id=$2`, orgID, targetUserID, nextRole); err != nil {
		return OrgMember{}, err
	}

	var updated OrgMember
	err = tx.QueryRow(ctx, `
		SELECT m.user_id, m.org_id, u.email, u.name, m.role, m.created_at
		FROM org_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.org_id=$1 AND m.user_id=$2`, orgID, targetUserID).
		Scan(&updated.UserID, &updated.OrgID, &updated.Email, &updated.Name, &updated.Role, &updated.CreatedAt)
	if err != nil {
		return OrgMember{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return OrgMember{}, err
	}
	return updated, nil
}

// Teams returns all teams in an organization with live member and grant counts.
func (s *Store) Teams(ctx context.Context, orgID uuid.UUID) ([]Team, error) {
	rows, err := s.pool.Query(ctx, teamSelect+` WHERE t.org_id=$1 ORDER BY t.name ASC, t.slug ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Team{}
	for rows.Next() {
		team, scanErr := scanTeam(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, team)
	}
	return out, rows.Err()
}

// CreateTeam creates a named access-control team inside an organization.
func (s *Store) CreateTeam(ctx context.Context, orgID uuid.UUID, slug, name, description string, createdBy *uuid.UUID) (Team, error) {
	team, err := scanTeam(s.pool.QueryRow(ctx, `
		WITH ins AS (
			INSERT INTO teams (org_id, slug, name, description, created_by)
			VALUES ($1,$2,$3,$4,$5)
			RETURNING id, org_id, slug, name, description, created_by, created_at, updated_at
		)
		SELECT id, org_id, slug, name, description, 0::int, 0::int, created_by, created_at, updated_at
		FROM ins`,
		orgID, slug, name, description, createdBy))
	if err != nil {
		if isUniqueViolation(err) {
			return Team{}, ErrExists
		}
		return Team{}, err
	}
	return team, nil
}

// TeamByID loads one team alongside its members and repository ACL grants.
func (s *Store) TeamByID(ctx context.Context, orgID, teamID uuid.UUID) (Team, []TeamMember, []TeamProjectGrant, error) {
	team, err := scanTeam(s.pool.QueryRow(ctx, teamSelect+` WHERE t.org_id=$1 AND t.id=$2`, orgID, teamID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Team{}, nil, nil, ErrNotFound
	}
	if err != nil {
		return Team{}, nil, nil, err
	}

	mRows, err := s.pool.Query(ctx, `
		SELECT tm.team_id, tm.user_id, u.email, u.name, om.role, tm.role, tm.created_at
		FROM team_members tm
		JOIN users u ON u.id = tm.user_id
		JOIN org_members om ON om.org_id = tm.org_id AND om.user_id = tm.user_id
		WHERE tm.org_id=$1 AND tm.team_id=$2
		ORDER BY u.email ASC`,
		orgID, teamID)
	if err != nil {
		return Team{}, nil, nil, err
	}
	defer mRows.Close()

	members := []TeamMember{}
	for mRows.Next() {
		var m TeamMember
		if scanErr := mRows.Scan(&m.TeamID, &m.UserID, &m.Email, &m.Name, &m.OrgRole, &m.Role, &m.CreatedAt); scanErr != nil {
			return Team{}, nil, nil, scanErr
		}
		members = append(members, m)
	}
	if err := mRows.Err(); err != nil {
		return Team{}, nil, nil, err
	}

	gRows, err := s.pool.Query(ctx, `
		SELECT tg.team_id, tg.project_id, p.repo_full_name, tg.permission, tg.granted_by, tg.created_at, tg.updated_at
		FROM team_project_grants tg
		JOIN projects p ON p.id = tg.project_id AND p.org_id = tg.org_id
		WHERE tg.org_id=$1 AND tg.team_id=$2
		ORDER BY p.repo_full_name ASC`,
		orgID, teamID)
	if err != nil {
		return Team{}, nil, nil, err
	}
	defer gRows.Close()

	grants := []TeamProjectGrant{}
	for gRows.Next() {
		var g TeamProjectGrant
		if scanErr := gRows.Scan(&g.TeamID, &g.ProjectID, &g.RepoFullName, &g.Permission, &g.GrantedBy, &g.CreatedAt, &g.UpdatedAt); scanErr != nil {
			return Team{}, nil, nil, scanErr
		}
		grants = append(grants, g)
	}
	if err := gRows.Err(); err != nil {
		return Team{}, nil, nil, err
	}
	return team, members, grants, nil
}

// DeleteTeam deletes an organization team and cascades its memberships and ACL grants.
func (s *Store) DeleteTeam(ctx context.Context, orgID, teamID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM teams WHERE org_id=$1 AND id=$2`, orgID, teamID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// UpsertTeamMember adds or updates an existing org member inside one team.
func (s *Store) UpsertTeamMember(ctx context.Context, orgID, teamID, userID uuid.UUID, role string) (TeamMember, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return TeamMember{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existsTeam bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM teams WHERE org_id=$1 AND id=$2)`, orgID, teamID).Scan(&existsTeam); err != nil {
		return TeamMember{}, err
	}
	if !existsTeam {
		return TeamMember{}, fmt.Errorf("%w: team not found", ErrNotFound)
	}

	var existsMember bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id=$1 AND user_id=$2)`, orgID, userID).Scan(&existsMember); err != nil {
		return TeamMember{}, err
	}
	if !existsMember {
		return TeamMember{}, fmt.Errorf("%w: user is not an organization member", ErrNotFound)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO team_members (team_id, org_id, user_id, role)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (team_id, user_id) DO UPDATE SET role=EXCLUDED.role`,
		teamID, orgID, userID, role); err != nil {
		return TeamMember{}, err
	}

	var m TeamMember
	err = tx.QueryRow(ctx, `
		SELECT tm.team_id, tm.user_id, u.email, u.name, om.role, tm.role, tm.created_at
		FROM team_members tm
		JOIN users u ON u.id = tm.user_id
		JOIN org_members om ON om.org_id = tm.org_id AND om.user_id = tm.user_id
		WHERE tm.org_id=$1 AND tm.team_id=$2 AND tm.user_id=$3`,
		orgID, teamID, userID).
		Scan(&m.TeamID, &m.UserID, &m.Email, &m.Name, &m.OrgRole, &m.Role, &m.CreatedAt)
	if err != nil {
		return TeamMember{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TeamMember{}, err
	}
	return m, nil
}

// RemoveTeamMember removes a user from one team.
func (s *Store) RemoveTeamMember(ctx context.Context, orgID, teamID, userID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM team_members WHERE org_id=$1 AND team_id=$2 AND user_id=$3`, orgID, teamID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// UpsertTeamProjectGrant assigns or updates a team's ACL permission on a repository.
func (s *Store) UpsertTeamProjectGrant(ctx context.Context, orgID, teamID, projectID uuid.UUID, permission string, grantedBy *uuid.UUID) (TeamProjectGrant, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return TeamProjectGrant{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existsTeam bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM teams WHERE org_id=$1 AND id=$2)`, orgID, teamID).Scan(&existsTeam); err != nil {
		return TeamProjectGrant{}, err
	}
	if !existsTeam {
		return TeamProjectGrant{}, fmt.Errorf("%w: team not found", ErrNotFound)
	}

	var existsProject bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE org_id=$1 AND id=$2)`, orgID, projectID).Scan(&existsProject); err != nil {
		return TeamProjectGrant{}, err
	}
	if !existsProject {
		return TeamProjectGrant{}, fmt.Errorf("%w: project not found", ErrNotFound)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO team_project_grants (team_id, org_id, project_id, permission, granted_by)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (team_id, project_id) DO UPDATE SET
			permission=EXCLUDED.permission,
			granted_by=EXCLUDED.granted_by,
			updated_at=now()`,
		teamID, orgID, projectID, permission, grantedBy); err != nil {
		return TeamProjectGrant{}, err
	}

	var g TeamProjectGrant
	err = tx.QueryRow(ctx, `
		SELECT tg.team_id, tg.project_id, p.repo_full_name, tg.permission, tg.granted_by, tg.created_at, tg.updated_at
		FROM team_project_grants tg
		JOIN projects p ON p.id = tg.project_id AND p.org_id = tg.org_id
		WHERE tg.org_id=$1 AND tg.team_id=$2 AND tg.project_id=$3`,
		orgID, teamID, projectID).
		Scan(&g.TeamID, &g.ProjectID, &g.RepoFullName, &g.Permission, &g.GrantedBy, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return TeamProjectGrant{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TeamProjectGrant{}, err
	}
	return g, nil
}

// DeleteTeamProjectGrant revokes a team's explicit ACL entry on one repository.
func (s *Store) DeleteTeamProjectGrant(ctx context.Context, orgID, teamID, projectID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM team_project_grants WHERE org_id=$1 AND team_id=$2 AND project_id=$3`,
		orgID, teamID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// EffectiveProjectPermission computes a non-admin member's highest ACL
// permission on one repository (`read`, `triage`, `maintain`, or `none`).
// Projects with zero rows in team_project_grants default to `triage` so orgs
// without repository ACL restrictions retain standard read/proposal access.
func (s *Store) EffectiveProjectPermission(ctx context.Context, orgID, userID, projectID uuid.UUID) (string, bool, error) {
	var projectExists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE org_id=$1 AND id=$2)`, orgID, projectID).Scan(&projectExists); err != nil {
		return "", false, err
	}
	if !projectExists {
		return "", false, nil
	}

	var restricted bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM team_project_grants WHERE org_id=$1 AND project_id=$2)`, orgID, projectID).Scan(&restricted); err != nil {
		return "", true, err
	}
	if !restricted {
		return "triage", true, nil
	}

	var maxRank int
	err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(max(
			CASE g.permission
				WHEN 'maintain' THEN 3
				WHEN 'triage' THEN 2
				WHEN 'read' THEN 1
				ELSE 0
			END
		), 0)::int
		FROM team_project_grants g
		JOIN team_members tm ON tm.team_id = g.team_id AND tm.org_id = g.org_id
		WHERE g.org_id=$1 AND g.project_id=$2 AND tm.user_id=$3`,
		orgID, projectID, userID).Scan(&maxRank)
	if err != nil {
		return "", true, err
	}

	switch maxRank {
	case 3:
		return "maintain", true, nil
	case 2:
		return "triage", true, nil
	case 1:
		return "read", true, nil
	default:
		return "none", true, nil
	}
}

// VisibleProjectsForUser lists active projects in an organization that are either
// unrestricted or explicitly granted to a team containing userID.
func (s *Store) VisibleProjectsForUser(ctx context.Context, orgID, userID uuid.UUID) ([]Project, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+projectCols+`
		FROM projects
		WHERE org_id = $1 AND status = 'active'
		  AND (
			NOT EXISTS (SELECT 1 FROM team_project_grants g WHERE g.org_id = $1 AND g.project_id = projects.id)
			OR EXISTS (
				SELECT 1 FROM team_project_grants g
				JOIN team_members tm ON tm.team_id = g.team_id AND tm.org_id = g.org_id
				WHERE g.org_id = $1 AND g.project_id = projects.id AND tm.user_id = $2
			)
		  )
		ORDER BY repo_full_name`,
		orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Project{}
	for rows.Next() {
		p, scanErr := scanProject(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

type viewerContextKey struct{}

// WithProjectViewer attaches a non-admin user ID to ctx so org-wide store list
// and rollup queries restrict rows to repositories visible to that member.
func WithProjectViewer(ctx context.Context, userID uuid.UUID) context.Context {
	if userID == uuid.Nil {
		return ctx
	}
	return context.WithValue(ctx, viewerContextKey{}, userID)
}

func projectViewer(ctx context.Context) (uuid.UUID, bool) {
	if ctx == nil {
		return uuid.Nil, false
	}
	uid, ok := ctx.Value(viewerContextKey{}).(uuid.UUID)
	if !ok || uid == uuid.Nil {
		return uuid.Nil, false
	}
	return uid, true
}

// appendProjectVisibilityFilter appends a repository ACL predicate to where.
// Callers must pass a table-qualified projectCol (for example, "p.id" or
// "scan_requests.project_id") so inner subqueries on team_project_grants g
// cannot shadow an unqualified project_id column.
func appendProjectVisibilityFilter(ctx context.Context, orgParam, projectCol, where string, args []any) (string, []any) {
	viewerID, ok := projectViewer(ctx)
	if !ok {
		return where, args
	}
	args = append(args, viewerID)
	userParam := fmt.Sprintf("$%d", len(args))
	clause := fmt.Sprintf(`(
		NOT EXISTS (SELECT 1 FROM team_project_grants g WHERE g.org_id = %s AND g.project_id = %s)
		OR EXISTS (
			SELECT 1 FROM team_project_grants g
			JOIN team_members tm ON tm.team_id = g.team_id AND tm.org_id = g.org_id
			WHERE g.org_id = %s AND g.project_id = %s AND tm.user_id = %s
		)
	)`, orgParam, projectCol, orgParam, projectCol, userParam)
	return where + " AND " + clause, args
}
