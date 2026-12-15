package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// --- SAML providers ---

// SAMLProvider is a tenant SAML 2.0 IdP configuration. The IdP certificate is
// a public verification key (not a secret) and is exposed to admins only.
type SAMLProvider struct {
	ID                uuid.UUID       `json:"id"`
	OrgID             uuid.UUID       `json:"org_id"`
	Slug              string          `json:"slug"`
	DisplayName       string          `json:"display_name"`
	IdPEntityID       string          `json:"idp_entity_id"`
	IdPSSOURL         string          `json:"idp_sso_url"`
	IdPCertificatePEM string          `json:"idp_certificate_pem"`
	SPEntityID        string          `json:"sp_entity_id"`
	NameIDFormat      string          `json:"name_id_format"`
	AttributeEmail    string          `json:"attribute_email"`
	AttributeName     string          `json:"attribute_name"`
	AttributeGroups   string          `json:"attribute_groups"`
	GroupTeamMap      json.RawMessage `json:"group_team_map"`
	JITEnabled        bool            `json:"jit_enabled"`
	DefaultRole       string          `json:"default_role"`
	Enabled           bool            `json:"enabled"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

// PublicSAMLProvider is the unauthenticated summary (no cert/URLs beyond slug).
type PublicSAMLProvider struct {
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
	OrgSlug     string `json:"org_slug"`
}

const samlProviderCols = `id, org_id, slug, display_name, idp_entity_id, idp_sso_url, idp_certificate_pem, sp_entity_id, name_id_format, attribute_email, attribute_name, attribute_groups, group_team_map, jit_enabled, default_role, enabled, created_at, updated_at`

func scanSAMLProvider(row interface{ Scan(...any) error }) (SAMLProvider, error) {
	var p SAMLProvider
	err := row.Scan(&p.ID, &p.OrgID, &p.Slug, &p.DisplayName, &p.IdPEntityID, &p.IdPSSOURL, &p.IdPCertificatePEM, &p.SPEntityID, &p.NameIDFormat, &p.AttributeEmail, &p.AttributeName, &p.AttributeGroups, &p.GroupTeamMap, &p.JITEnabled, &p.DefaultRole, &p.Enabled, &p.CreatedAt, &p.UpdatedAt)
	if len(p.GroupTeamMap) == 0 {
		p.GroupTeamMap = json.RawMessage(`{}`)
	}
	return p, err
}

func (s *Store) CreateSAMLProvider(ctx context.Context, p SAMLProvider) (SAMLProvider, error) {
	if p.DefaultRole == "" {
		p.DefaultRole = "member"
	}
	if p.NameIDFormat == "" {
		p.NameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	}
	if p.AttributeEmail == "" {
		p.AttributeEmail = "email"
	}
	if p.AttributeName == "" {
		p.AttributeName = "name"
	}
	if p.AttributeGroups == "" {
		p.AttributeGroups = "groups"
	}
	if len(p.GroupTeamMap) == 0 {
		p.GroupTeamMap = json.RawMessage(`{}`)
	}
	out, err := scanSAMLProvider(s.pool.QueryRow(ctx, `
		INSERT INTO saml_providers (org_id, slug, display_name, idp_entity_id, idp_sso_url, idp_certificate_pem, sp_entity_id, name_id_format, attribute_email, attribute_name, attribute_groups, group_team_map, jit_enabled, default_role, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+samlProviderCols,
		p.OrgID, p.Slug, p.DisplayName, p.IdPEntityID, p.IdPSSOURL, p.IdPCertificatePEM, p.SPEntityID, p.NameIDFormat, p.AttributeEmail, p.AttributeName, p.AttributeGroups, string(p.GroupTeamMap), p.JITEnabled, p.DefaultRole, p.Enabled))
	if isUniqueViolation(err) {
		return SAMLProvider{}, ErrExists
	}
	return out, err
}

func (s *Store) ListSAMLProviders(ctx context.Context, orgID uuid.UUID) ([]SAMLProvider, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+samlProviderCols+` FROM saml_providers WHERE org_id=$1 ORDER BY slug`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SAMLProvider{}
	for rows.Next() {
		p, err := scanSAMLProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) PublicSAMLProviders(ctx context.Context) ([]PublicSAMLProvider, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT p.slug, p.display_name, o.slug FROM saml_providers p JOIN orgs o ON o.id=p.org_id
		WHERE p.enabled ORDER BY o.slug, p.slug`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PublicSAMLProvider{}
	for rows.Next() {
		var p PublicSAMLProvider
		if err := rows.Scan(&p.Slug, &p.DisplayName, &p.OrgSlug); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) SAMLProviderBySlug(ctx context.Context, slug string) (SAMLProvider, error) {
	p, err := scanSAMLProvider(s.pool.QueryRow(ctx, `SELECT `+samlProviderCols+` FROM saml_providers WHERE slug=$1 AND enabled ORDER BY created_at LIMIT 1`, slug))
	if errors.Is(err, pgx.ErrNoRows) {
		return SAMLProvider{}, ErrNotFound
	}
	return p, err
}

func (s *Store) SAMLProviderByID(ctx context.Context, orgID, id uuid.UUID) (SAMLProvider, error) {
	p, err := scanSAMLProvider(s.pool.QueryRow(ctx, `SELECT `+samlProviderCols+` FROM saml_providers WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return SAMLProvider{}, ErrNotFound
	}
	return p, err
}

func (s *Store) DeleteSAMLProvider(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM saml_providers WHERE org_id=$1 AND id=$2`, orgID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// --- SAML auth states (single-use) ---

type SAMLAuthState struct {
	RequestID  string
	OrgID      uuid.UUID
	ProviderID uuid.UUID
	RedirectTo string
	ExpiresAt  time.Time
}

func (s *Store) CreateSAMLAuthState(ctx context.Context, requestID string, orgID, providerID uuid.UUID, redirectTo string, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO saml_auth_states (request_id, org_id, provider_id, redirect_to, expires_at) VALUES ($1,$2,$3,$4,$5)`, requestID, orgID, providerID, redirectTo, expires)
	return err
}

// ConsumeSAMLAuthState atomically reads and deletes a state (single use).
func (s *Store) ConsumeSAMLAuthState(ctx context.Context, requestID string) (SAMLAuthState, error) {
	var st SAMLAuthState
	err := s.pool.QueryRow(ctx, `DELETE FROM saml_auth_states WHERE request_id=$1 RETURNING request_id, org_id, provider_id, redirect_to, expires_at`, requestID).
		Scan(&st.RequestID, &st.OrgID, &st.ProviderID, &st.RedirectTo, &st.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SAMLAuthState{}, ErrNotFound
	}
	if err != nil {
		return SAMLAuthState{}, err
	}
	if !st.ExpiresAt.After(time.Now()) {
		return SAMLAuthState{}, ErrNotFound
	}
	return st, nil
}

// --- SAML external identities ---

type SAMLExternalIdentity struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	UserID      uuid.UUID
	ProviderID  uuid.UUID
	Subject     string
	Email       string
	CreatedAt   time.Time
	LastLoginAt time.Time
}

func (s *Store) SAMLIdentityBySubject(ctx context.Context, providerID uuid.UUID, subject string) (SAMLExternalIdentity, error) {
	var e SAMLExternalIdentity
	err := s.pool.QueryRow(ctx, `SELECT id, org_id, user_id, provider_id, subject, email, created_at, last_login_at FROM saml_external_identities WHERE provider_id=$1 AND subject=$2`, providerID, subject).
		Scan(&e.ID, &e.OrgID, &e.UserID, &e.ProviderID, &e.Subject, &e.Email, &e.CreatedAt, &e.LastLoginAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SAMLExternalIdentity{}, ErrNotFound
	}
	return e, err
}

func (s *Store) UpsertSAMLIdentity(ctx context.Context, orgID, userID, providerID uuid.UUID, subject, email string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO saml_external_identities (org_id, user_id, provider_id, subject, email, last_login_at)
		VALUES ($1,$2,$3,$4,$5, now())
		ON CONFLICT (provider_id, subject) DO UPDATE SET user_id=EXCLUDED.user_id, email=EXCLUDED.email, last_login_at=now()`,
		orgID, userID, providerID, subject, strings.ToLower(email))
	return err
}

// --- SCIM tokens ---

// SCIMToken is stored metadata; TokenHash is never JSON-exposed.
type SCIMToken struct {
	ID          uuid.UUID  `json:"id"`
	OrgID       uuid.UUID  `json:"org_id"`
	Name        string     `json:"name"`
	TokenHash   string     `json:"-"`
	TokenPrefix string     `json:"token_prefix"`
	CreatedBy   *uuid.UUID `json:"created_by,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

const scimTokenCols = `id, org_id, name, token_hash, token_prefix, created_by, last_used_at, revoked_at, created_at`

func scanSCIMToken(row interface{ Scan(...any) error }) (SCIMToken, error) {
	var t SCIMToken
	err := row.Scan(&t.ID, &t.OrgID, &t.Name, &t.TokenHash, &t.TokenPrefix, &t.CreatedBy, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt)
	return t, err
}

func (s *Store) CreateSCIMToken(ctx context.Context, orgID uuid.UUID, name, tokenHash, tokenPrefix string, createdBy *uuid.UUID) (SCIMToken, error) {
	out, err := scanSCIMToken(s.pool.QueryRow(ctx, `
		INSERT INTO scim_tokens (org_id, name, token_hash, token_prefix, created_by)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+scimTokenCols,
		orgID, name, tokenHash, tokenPrefix, createdBy))
	if isUniqueViolation(err) {
		return SCIMToken{}, ErrExists
	}
	return out, err
}

func (s *Store) ListSCIMToken(ctx context.Context, orgID uuid.UUID) ([]SCIMToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+scimTokenCols+` FROM scim_tokens WHERE org_id=$1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SCIMToken{}
	for rows.Next() {
		t, err := scanSCIMToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SCIMTokenByHash returns an unrevoked token by hash.
func (s *Store) SCIMTokenByHash(ctx context.Context, tokenHash string) (SCIMToken, error) {
	t, err := scanSCIMToken(s.pool.QueryRow(ctx, `SELECT `+scimTokenCols+` FROM scim_tokens WHERE token_hash=$1 AND revoked_at IS NULL`, tokenHash))
	if errors.Is(err, pgx.ErrNoRows) {
		return SCIMToken{}, ErrNotFound
	}
	return t, err
}

func (s *Store) TouchSCIMToken(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE scim_tokens SET last_used_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	return err
}

func (s *Store) RevokeSCIMToken(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE scim_tokens SET revoked_at=now() WHERE org_id=$1 AND id=$2 AND revoked_at IS NULL`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// Distinguish missing vs already revoked: already-revoked is still a no-op success for idempotency? Spec: revoke. Return NotFound if missing entirely.
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scim_tokens WHERE org_id=$1 AND id=$2)`, orgID, id).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
	}
	return nil
}

// --- SCIM users ---

// SCIMUserRecord is an org-scoped user for SCIM mapping.
type SCIMUserRecord struct {
	ID            uuid.UUID  `json:"id"`
	Email         string     `json:"email"`
	Name          string     `json:"name"`
	CreatedAt     time.Time  `json:"created_at"`
	DeactivatedAt *time.Time `json:"deactivated_at,omitempty"`
}

func (u SCIMUserRecord) Active() bool { return u.DeactivatedAt == nil }

const scimUserCols = `u.id, u.email, u.name, u.created_at, u.deactivated_at`

func scanSCIMUser(row interface{ Scan(...any) error }) (SCIMUserRecord, error) {
	var u SCIMUserRecord
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.CreatedAt, &u.DeactivatedAt)
	return u, err
}

// SCIMUsers lists org members (including deactivated), optionally filtered by
// exact userName==email, with SCIM 1-based pagination.
func (s *Store) SCIMUsers(ctx context.Context, orgID uuid.UUID, filterUserName string, startIndex, count int) ([]SCIMUserRecord, int, error) {
	if startIndex < 1 {
		startIndex = 1
	}
	if count <= 0 {
		count = 100
	}
	if count > 500 {
		count = 500
	}
	where := `m.org_id=$1`
	args := []any{orgID}
	if filterUserName != "" {
		args = append(args, strings.ToLower(strings.TrimSpace(filterUserName)))
		where += ` AND lower(u.email)=$2`
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM org_members m JOIN users u ON u.id=m.user_id WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, count, startIndex-1)
	rows, err := s.pool.Query(ctx, `SELECT `+scimUserCols+` FROM org_members m JOIN users u ON u.id=m.user_id WHERE `+where+` ORDER BY u.email ASC LIMIT $`+itoa(len(args)-1)+` OFFSET $`+itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []SCIMUserRecord{}
	for rows.Next() {
		u, err := scanSCIMUser(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

func itoa(n int) string {
	// tiny helper avoiding strconv import churn in SQL building above
	if n == 0 {
		return "0"
	}
	digits := "0123456789"
	var b []byte
	for n > 0 {
		b = append([]byte{digits[n%10]}, b...)
		n /= 10
	}
	return string(b)
}

func (s *Store) SCIMUserByID(ctx context.Context, orgID, userID uuid.UUID) (SCIMUserRecord, error) {
	u, err := scanSCIMUser(s.pool.QueryRow(ctx, `SELECT `+scimUserCols+` FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=$1 AND u.id=$2`, orgID, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return SCIMUserRecord{}, ErrNotFound
	}
	return u, err
}

// SCIMUserByEmail finds an org member by email (for group member refs).
func (s *Store) SCIMUserByEmail(ctx context.Context, orgID uuid.UUID, email string) (SCIMUserRecord, error) {
	u, err := scanSCIMUser(s.pool.QueryRow(ctx, `SELECT `+scimUserCols+` FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=$1 AND lower(u.email)=lower($2)`, orgID, strings.TrimSpace(email)))
	if errors.Is(err, pgx.ErrNoRows) {
		return SCIMUserRecord{}, ErrNotFound
	}
	return u, err
}

// UpdateSCIMUserProfile updates email/name for an org member.
func (s *Store) UpdateSCIMUserProfile(ctx context.Context, orgID, userID uuid.UUID, email, name string) (SCIMUserRecord, error) {
	if _, err := s.SCIMUserByID(ctx, orgID, userID); err != nil {
		return SCIMUserRecord{}, err
	}
	email = strings.ToLower(strings.TrimSpace(email))
	tag, err := s.pool.Exec(ctx, `UPDATE users SET email=COALESCE(NULLIF($3,''), email), name=COALESCE(NULLIF($4,''), name) WHERE id=$1 AND EXISTS (SELECT 1 FROM org_members WHERE org_id=$2 AND user_id=users.id)`, userID, orgID, email, name)
	if err != nil {
		if isUniqueViolation(err) {
			return SCIMUserRecord{}, ErrExists
		}
		return SCIMUserRecord{}, err
	}
	if tag.RowsAffected() == 0 {
		return SCIMUserRecord{}, ErrNotFound
	}
	return s.SCIMUserByID(ctx, orgID, userID)
}

// DeactivateSCIMUser sets deactivated_at, revokes sessions, and optionally
// removes org membership (DELETE semantics).
func (s *Store) DeactivateSCIMUser(ctx context.Context, orgID, userID uuid.UUID, removeMembership bool) error {
	if _, err := s.SCIMUserByID(ctx, orgID, userID); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE users SET deactivated_at=now() WHERE id=$1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, userID); err != nil {
		return err
	}
	if removeMembership {
		if _, err := tx.Exec(ctx, `DELETE FROM org_members WHERE org_id=$1 AND user_id=$2`, orgID, userID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ReactivateSCIMUser clears deactivated_at.
func (s *Store) ReactivateSCIMUser(ctx context.Context, orgID, userID uuid.UUID) (SCIMUserRecord, error) {
	if _, err := s.SCIMUserByID(ctx, orgID, userID); err != nil {
		return SCIMUserRecord{}, err
	}
	if _, err := s.pool.Exec(ctx, `UPDATE users SET deactivated_at=NULL WHERE id=$1`, userID); err != nil {
		return SCIMUserRecord{}, err
	}
	return s.SCIMUserByID(ctx, orgID, userID)
}

// --- SCIM groups (teams) ---

// SCIMGroupRecord wraps a team with its member user IDs.
type SCIMGroupRecord struct {
	Team      Team
	MemberIDs []uuid.UUID
}

func (s *Store) SCIMGroupByID(ctx context.Context, orgID, teamID uuid.UUID) (SCIMGroupRecord, error) {
	team, members, _, err := s.TeamByID(ctx, orgID, teamID)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	ids := make([]uuid.UUID, 0, len(members))
	for _, m := range members {
		ids = append(ids, m.UserID)
	}
	return SCIMGroupRecord{Team: team, MemberIDs: ids}, nil
}

func (s *Store) SCIMGroups(ctx context.Context, orgID uuid.UUID) ([]SCIMGroupRecord, int, error) {
	teams, err := s.Teams(ctx, orgID)
	if err != nil {
		return nil, 0, err
	}
	out := make([]SCIMGroupRecord, 0, len(teams))
	for _, t := range teams {
		g, err := s.SCIMGroupByID(ctx, orgID, t.ID)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, g)
	}
	return out, len(out), nil
}

// UpdateSCIMTokenNameDescription updates team display name/description (SCIM group).
func (s *Store) UpdateSCIMTokenName(ctx context.Context, orgID, teamID uuid.UUID, name, description string) (Team, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE teams SET name=COALESCE(NULLIF($3,''), name), description=$4, updated_at=now() WHERE org_id=$1 AND id=$2`, orgID, teamID, name, description)
	if err != nil {
		return Team{}, err
	}
	if tag.RowsAffected() == 0 {
		return Team{}, ErrNotFound
	}
	g, err := s.SCIMGroupByID(ctx, orgID, teamID)
	return g.Team, err
}

// SetSCIMGroupMembers replaces team membership with the given org member IDs.
func (s *Store) SetSCIMGroupMembers(ctx context.Context, orgID, teamID uuid.UUID, memberIDs []uuid.UUID) error {
	// Validate team exists.
	if _, err := s.SCIMGroupByID(ctx, orgID, teamID); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM team_members WHERE org_id=$1 AND team_id=$2`, orgID, teamID); err != nil {
		return err
	}
	for _, uid := range memberIDs {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id=$1 AND user_id=$2)`, orgID, uid).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO team_members (team_id, org_id, user_id, role) VALUES ($1,$2,$3,'member') ON CONFLICT (team_id, user_id) DO NOTHING`, teamID, orgID, uid); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
