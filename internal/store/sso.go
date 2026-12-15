package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// OIDCProvider is a tenant SSO provider. Secret ciphertext is never JSON-exposed.
type OIDCProvider struct {
	ID                uuid.UUID       `json:"id"`
	OrgID             uuid.UUID       `json:"org_id"`
	Slug              string          `json:"slug"`
	DisplayName       string          `json:"display_name"`
	IssuerURL         string          `json:"issuer_url"`
	ClientID          string          `json:"client_id"`
	ClientSecretCT    []byte          `json:"-"`
	ClientSecretNonce []byte          `json:"-"`
	HasSecret         bool            `json:"has_secret"`
	Scopes            []string        `json:"scopes"`
	JITEnabled        bool            `json:"jit_enabled"`
	DefaultRole       string          `json:"default_role"`
	GroupClaim        string          `json:"group_claim"`
	GroupTeamMap      json.RawMessage `json:"group_team_map"`
	Enabled           bool            `json:"enabled"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

const oidcProviderCols = `id, org_id, slug, display_name, issuer_url, client_id, client_secret_ct, client_secret_nonce, scopes, jit_enabled, default_role, group_claim, group_team_map, enabled, created_at, updated_at`

func scanOIDCProvider(row interface{ Scan(...any) error }) (OIDCProvider, error) {
	var p OIDCProvider
	err := row.Scan(&p.ID, &p.OrgID, &p.Slug, &p.DisplayName, &p.IssuerURL, &p.ClientID, &p.ClientSecretCT, &p.ClientSecretNonce, &p.Scopes, &p.JITEnabled, &p.DefaultRole, &p.GroupClaim, &p.GroupTeamMap, &p.Enabled, &p.CreatedAt, &p.UpdatedAt)
	p.HasSecret = len(p.ClientSecretCT) > 0
	if len(p.Scopes) == 0 {
		p.Scopes = []string{}
	}
	if len(p.GroupTeamMap) == 0 {
		p.GroupTeamMap = json.RawMessage(`{}`)
	}
	return p, err
}

// PublicOIDCProvider is the unauthenticated summary (no secrets).
type PublicOIDCProvider struct {
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
	OrgSlug     string `json:"org_slug"`
}

func (s *Store) CreateOIDCProvider(ctx context.Context, p OIDCProvider) (OIDCProvider, error) {
	if len(p.Scopes) == 0 {
		p.Scopes = []string{"openid", "profile", "email"}
	}
	if p.DefaultRole == "" {
		p.DefaultRole = "member"
	}
	if p.GroupClaim == "" {
		p.GroupClaim = "groups"
	}
	if len(p.GroupTeamMap) == 0 {
		p.GroupTeamMap = json.RawMessage(`{}`)
	}
	out, err := scanOIDCProvider(s.pool.QueryRow(ctx, `
		INSERT INTO oidc_providers (org_id, slug, display_name, issuer_url, client_id, client_secret_ct, client_secret_nonce, scopes, jit_enabled, default_role, group_claim, group_team_map, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING `+oidcProviderCols,
		p.OrgID, p.Slug, p.DisplayName, p.IssuerURL, p.ClientID, p.ClientSecretCT, p.ClientSecretNonce, p.Scopes, p.JITEnabled, p.DefaultRole, p.GroupClaim, string(p.GroupTeamMap), p.Enabled))
	if isUniqueViolation(err) {
		return OIDCProvider{}, ErrExists
	}
	return out, err
}

func (s *Store) ListOIDCProviders(ctx context.Context, orgID uuid.UUID) ([]OIDCProvider, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+oidcProviderCols+` FROM oidc_providers WHERE org_id=$1 ORDER BY slug`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OIDCProvider{}
	for rows.Next() {
		p, err := scanOIDCProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) PublicOIDCProviders(ctx context.Context) ([]PublicOIDCProvider, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT p.slug, p.display_name, o.slug FROM oidc_providers p JOIN orgs o ON o.id=p.org_id
		WHERE p.enabled ORDER BY o.slug, p.slug`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PublicOIDCProvider{}
	for rows.Next() {
		var p PublicOIDCProvider
		if err := rows.Scan(&p.Slug, &p.DisplayName, &p.OrgSlug); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) OIDCProviderBySlug(ctx context.Context, slug string) (OIDCProvider, error) {
	p, err := scanOIDCProvider(s.pool.QueryRow(ctx, `SELECT `+oidcProviderCols+` FROM oidc_providers WHERE slug=$1 AND enabled ORDER BY created_at LIMIT 1`, slug))
	if errors.Is(err, pgx.ErrNoRows) {
		return OIDCProvider{}, ErrNotFound
	}
	return p, err
}

func (s *Store) OIDCProviderByID(ctx context.Context, orgID, id uuid.UUID) (OIDCProvider, error) {
	p, err := scanOIDCProvider(s.pool.QueryRow(ctx, `SELECT `+oidcProviderCols+` FROM oidc_providers WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return OIDCProvider{}, ErrNotFound
	}
	return p, err
}

func (s *Store) DeleteOIDCProvider(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM oidc_providers WHERE org_id=$1 AND id=$2`, orgID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// OIDC auth state
func (s *Store) CreateOIDCAuthState(ctx context.Context, state string, orgID, providerID uuid.UUID, codeVerifier, nonce, redirectTo string, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO oidc_auth_states (state, org_id, provider_id, code_verifier, nonce, redirect_to, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`, state, orgID, providerID, codeVerifier, nonce, redirectTo, expires)
	return err
}

type OIDCAuthorizationState struct {
	State        string
	OrgID        uuid.UUID
	ProviderID   uuid.UUID
	CodeVerifier string
	Nonce        string
	RedirectTo   string
	ExpiresAt    time.Time
}

// ConsumeOIDCAuthState atomically reads and deletes a state (single use).
func (s *Store) ConsumeOIDCAuthState(ctx context.Context, state string) (OIDCAuthorizationState, error) {
	var st OIDCAuthorizationState
	err := s.pool.QueryRow(ctx, `DELETE FROM oidc_auth_states WHERE state=$1 RETURNING state, org_id, provider_id, code_verifier, nonce, redirect_to, expires_at`, state).
		Scan(&st.State, &st.OrgID, &st.ProviderID, &st.CodeVerifier, &st.Nonce, &st.RedirectTo, &st.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return OIDCAuthorizationState{}, ErrNotFound
	}
	if err != nil {
		return OIDCAuthorizationState{}, err
	}
	if !st.ExpiresAt.After(time.Now()) {
		return OIDCAuthorizationState{}, ErrNotFound
	}
	return st, nil
}

// External identities & JIT provisioning

type ExternalIdentity struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	UserID      uuid.UUID
	ProviderID  uuid.UUID
	Subject     string
	Email       string
	CreatedAt   time.Time
	LastLoginAt time.Time
}

func (s *Store) ExternalIdentityBySubject(ctx context.Context, providerID uuid.UUID, subject string) (ExternalIdentity, error) {
	var e ExternalIdentity
	err := s.pool.QueryRow(ctx, `SELECT id, org_id, user_id, provider_id, subject, email, created_at, last_login_at FROM user_external_identities WHERE provider_id=$1 AND subject=$2`, providerID, subject).
		Scan(&e.ID, &e.OrgID, &e.UserID, &e.ProviderID, &e.Subject, &e.Email, &e.CreatedAt, &e.LastLoginAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ExternalIdentity{}, ErrNotFound
	}
	return e, err
}

func (s *Store) UpsertExternalIdentity(ctx context.Context, orgID, userID, providerID uuid.UUID, subject, email string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO user_external_identities (org_id, user_id, provider_id, subject, email, last_login_at)
		VALUES ($1,$2,$3,$4,$5, now())
		ON CONFLICT (provider_id, subject) DO UPDATE SET user_id=EXCLUDED.user_id, email=EXCLUDED.email, last_login_at=now()`,
		orgID, userID, providerID, subject, strings.ToLower(email))
	return err
}

// JITProvisionUser creates (or reuses by email within org) a user and membership.
// passwordHash may be an unusable placeholder hash for SSO-only users; caller supplies a random hash.
// Returns the user with OrgID/Role populated.
func (s *Store) JITProvisionUser(ctx context.Context, orgID uuid.UUID, email, name, passwordHash, role string) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if role != "admin" && role != "member" {
		role = "member"
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var userID uuid.UUID
	var existing bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE email=$1)`, email).Scan(&existing)
	if err != nil {
		return User{}, err
	}
	if existing {
		err = tx.QueryRow(ctx, `SELECT id FROM users WHERE email=$1`, email).Scan(&userID)
		if err != nil {
			return User{}, err
		}
	} else {
		if name == "" {
			name = email
		}
		err = tx.QueryRow(ctx, `INSERT INTO users (email, name, password_hash) VALUES ($1,$2,$3) RETURNING id`, email, name, passwordHash).Scan(&userID)
		if err != nil {
			return User{}, fmt.Errorf("jit insert user: %w", err)
		}
	}
	// Membership: insert if absent; do not downgrade existing owner/admin.
	if _, err := tx.Exec(ctx, `
		INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,$3)
		ON CONFLICT (org_id, user_id) DO NOTHING`, orgID, userID, role); err != nil {
		return User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}
	// Load scoped to org if possible, else by email.
	var u User
	err = s.pool.QueryRow(ctx, `
		SELECT u.id, u.email, u.name, u.password_hash, u.created_at, m.org_id, m.role
		FROM users u JOIN org_members m ON m.user_id=u.id
		WHERE u.id=$1 AND m.org_id=$2`, userID, orgID).
		Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.CreatedAt, &u.OrgID, &u.Role)
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// SyncTeamMembershipsFromGroups adds user to teams mapped from IdP groups
// (group_team_map: {"group":"team-slug"}). It only adds; it does not remove.
func (s *Store) SyncTeamMembershipsFromGroups(ctx context.Context, orgID, userID uuid.UUID, groupTeamMap json.RawMessage, groups []string) error {
	if len(groupTeamMap) == 0 || len(groups) == 0 {
		return nil
	}
	var mapping map[string]string
	if err := json.Unmarshal(groupTeamMap, &mapping); err != nil {
		return nil
	}
	for _, g := range groups {
		slug, ok := mapping[g]
		if !ok || slug == "" {
			continue
		}
		var teamID uuid.UUID
		err := s.pool.QueryRow(ctx, `SELECT id FROM teams WHERE org_id=$1 AND slug=$2`, orgID, slug).Scan(&teamID)
		if err != nil {
			continue
		}
		_, _ = s.pool.Exec(ctx, `INSERT INTO team_members (team_id, org_id, user_id, role) VALUES ($1,$2,$3,'member') ON CONFLICT (team_id, user_id) DO NOTHING`, teamID, orgID, userID)
	}
	return nil
}

// Sessions inventory (sessions table from 0001, extended in 0046)

type SessionRecord struct {
	ID         uuid.UUID `json:"id"`
	UserID     uuid.UUID `json:"user_id"`
	TokenHash  string    `json:"-"`
	UserAgent  string    `json:"user_agent"`
	IPAddress  string    `json:"ip_address"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Current    bool      `json:"current"`
}

func (s *Store) CreateSessionWithMeta(ctx context.Context, userID uuid.UUID, tokenHash string, expires time.Time, userAgent, ip string) error {
	userAgent = truncateStr(userAgent, 512)
	ip = truncateStr(ip, 128)
	_, err := s.pool.Exec(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at, user_agent, ip_address) VALUES ($1,$2,$3,$4,$5)`, tokenHash, userID, expires, userAgent, ip)
	return err
}

func truncateStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Store) ListSessions(ctx context.Context, userID uuid.UUID, currentTokenHash string) ([]SessionRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, user_id, token_hash, user_agent, ip_address, created_at, expires_at, last_seen_at
		FROM sessions WHERE user_id=$1 AND expires_at > now() ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SessionRecord{}
	for rows.Next() {
		var r SessionRecord
		if err := rows.Scan(&r.ID, &r.UserID, &r.TokenHash, &r.UserAgent, &r.IPAddress, &r.CreatedAt, &r.ExpiresAt, &r.LastSeenAt); err != nil {
			return nil, err
		}
		r.Current = currentTokenHash != "" && r.TokenHash == currentTokenHash
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RevokeSessionByID(ctx context.Context, userID, sessionID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND id=$2`, userID, sessionID)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) RevokeAllSessionsExcept(ctx context.Context, userID uuid.UUID, currentTokenHash string) error {
	if currentTokenHash == "" {
		_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, userID)
		return err
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND token_hash <> $2`, userID, currentTokenHash)
	return err
}
