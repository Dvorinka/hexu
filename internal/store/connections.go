package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// GitHubApp is org-owned (or instance-shared) encrypted GitHub App credentials.
type GitHubApp struct {
	ID                     uuid.UUID `json:"id"`
	OrgID                  uuid.UUID `json:"org_id"`
	AppID                  int64     `json:"app_id"`
	Slug                   string    `json:"slug"`
	Name                   string    `json:"name"`
	PEMCiphertext          []byte    `json:"-"`
	PEMNonce               []byte    `json:"-"`
	SecretCiphertext       []byte    `json:"-"`
	SecretNonce            []byte    `json:"-"`
	ClientID               string    `json:"client_id"`
	ClientSecretCiphertext []byte    `json:"-"`
	ClientSecretNonce      []byte    `json:"-"`
	IsShared               bool      `json:"is_shared"`
	Public                 bool      `json:"public"`
	HTMLURL                string    `json:"html_url"`
	CreatedBy              uuid.UUID `json:"created_by"`
	CreatedAt              time.Time `json:"created_at"`
}

const ghAppCols = `id, org_id, app_id, slug, name, pem_ciphertext, pem_nonce,
	secret_ciphertext, secret_nonce, client_id, client_secret_ciphertext, client_secret_nonce,
	is_shared, public, html_url, created_by, created_at`

func scanGitHubApp(row interface{ Scan(...any) error }) (GitHubApp, error) {
	var a GitHubApp
	var createdBy *uuid.UUID
	err := row.Scan(&a.ID, &a.OrgID, &a.AppID, &a.Slug, &a.Name,
		&a.PEMCiphertext, &a.PEMNonce, &a.SecretCiphertext, &a.SecretNonce,
		&a.ClientID, &a.ClientSecretCiphertext, &a.ClientSecretNonce,
		&a.IsShared, &a.Public,
		&a.HTMLURL, &createdBy, &a.CreatedAt)
	if createdBy != nil {
		a.CreatedBy = *createdBy
	}
	return a, err
}

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// PutGitHubApp inserts or refreshes a registered or manifest-created app.
func (s *Store) PutGitHubApp(ctx context.Context, a GitHubApp) (GitHubApp, error) {
	return scanGitHubApp(s.pool.QueryRow(ctx, `
		INSERT INTO github_apps (org_id, app_id, slug, name, pem_ciphertext, pem_nonce,
			secret_ciphertext, secret_nonce, client_id, client_secret_ciphertext, client_secret_nonce,
			is_shared, public, html_url, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,COALESCE($10,''::bytea),COALESCE($11,''::bytea),$12,$13,$14,$15)
		ON CONFLICT (org_id, app_id) DO UPDATE SET
			slug = EXCLUDED.slug, name = EXCLUDED.name,
			pem_ciphertext = EXCLUDED.pem_ciphertext, pem_nonce = EXCLUDED.pem_nonce,
			secret_ciphertext = EXCLUDED.secret_ciphertext, secret_nonce = EXCLUDED.secret_nonce,
			client_id = CASE WHEN EXCLUDED.client_id <> '' THEN EXCLUDED.client_id ELSE github_apps.client_id END,
			client_secret_ciphertext = CASE WHEN octet_length(EXCLUDED.client_secret_ciphertext) > 0 THEN EXCLUDED.client_secret_ciphertext ELSE github_apps.client_secret_ciphertext END,
			client_secret_nonce = CASE WHEN octet_length(EXCLUDED.client_secret_ciphertext) > 0 THEN EXCLUDED.client_secret_nonce ELSE github_apps.client_secret_nonce END,
			is_shared = EXCLUDED.is_shared,
			public = EXCLUDED.public,
			html_url = EXCLUDED.html_url
		RETURNING `+ghAppCols,
		a.OrgID, a.AppID, a.Slug, a.Name, nonNilBytes(a.PEMCiphertext), nonNilBytes(a.PEMNonce),
		nonNilBytes(a.SecretCiphertext), nonNilBytes(a.SecretNonce), a.ClientID,
		nonNilBytes(a.ClientSecretCiphertext), nonNilBytes(a.ClientSecretNonce),
		a.IsShared, a.Public, a.HTMLURL, a.CreatedBy))
}

// GitHubApps lists apps owned by an org.
func (s *Store) GitHubApps(ctx context.Context, orgID uuid.UUID) ([]GitHubApp, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+ghAppCols+` FROM github_apps WHERE org_id = $1 ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitHubApp{}
	for rows.Next() {
		a, err := scanGitHubApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AllGitHubApps is used only for webhook-secret resolution.
func (s *Store) AllGitHubApps(ctx context.Context) ([]GitHubApp, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+ghAppCols+` FROM github_apps ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitHubApp{}
	for rows.Next() {
		a, err := scanGitHubApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GitHubAppByID loads one org-owned app.
func (s *Store) GitHubAppByID(ctx context.Context, orgID, id uuid.UUID) (GitHubApp, error) {
	a, err := scanGitHubApp(s.pool.QueryRow(ctx, `SELECT `+ghAppCols+` FROM github_apps WHERE org_id = $1 AND id = $2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubApp{}, ErrNotFound
	}
	return a, err
}

// AvailableGitHubApps lists apps owned by orgID as well as shared instance apps.
func (s *Store) AvailableGitHubApps(ctx context.Context, orgID uuid.UUID) ([]GitHubApp, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+ghAppCols+`
		FROM github_apps
		WHERE org_id = $1 OR is_shared = true
		ORDER BY (org_id = $1) DESC, is_shared DESC, created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GitHubApp{}
	for rows.Next() {
		a, err := scanGitHubApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GitHubAppForOrgAccess loads a GitHub App owned by orgID or shared across the instance.
func (s *Store) GitHubAppForOrgAccess(ctx context.Context, orgID, id uuid.UUID) (GitHubApp, error) {
	a, err := scanGitHubApp(s.pool.QueryRow(ctx, `
		SELECT `+ghAppCols+` FROM github_apps
		WHERE id = $2 AND (org_id = $1 OR is_shared = true)`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubApp{}, ErrNotFound
	}
	return a, err
}

// UpdateGitHubAppSettings updates OAuth credentials and sharing visibility for an org-owned app.
func (s *Store) UpdateGitHubAppSettings(ctx context.Context, orgID, id uuid.UUID, clientID string, clientSecretCT, clientSecretNonce []byte, isShared, public bool) (GitHubApp, error) {
	a, err := scanGitHubApp(s.pool.QueryRow(ctx, `
		UPDATE github_apps
		SET client_id = $3,
			client_secret_ciphertext = COALESCE($4,''::bytea),
			client_secret_nonce = COALESCE($5,''::bytea),
			is_shared = $6,
			public = $7
		WHERE org_id = $1 AND id = $2
		RETURNING `+ghAppCols,
		orgID, id, clientID, nonNilBytes(clientSecretCT), nonNilBytes(clientSecretNonce), isShared, public))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubApp{}, ErrNotFound
	}
	return a, err
}

// DeleteGitHubApp deletes an org-owned GitHub App registration.
func (s *Store) DeleteGitHubApp(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM github_apps WHERE org_id = $1 AND id = $2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ConnectionByAppInstallation resolves an active connection for one (github_app_id, installation_id).
func (s *Store) ConnectionByAppInstallation(ctx context.Context, githubAppID uuid.UUID, installationID int64) (Connection, error) {
	c, err := scanConnection(s.pool.QueryRow(ctx, `
		SELECT `+connectionCols+` FROM connections
		WHERE provider = 'github' AND github_app_id = $1 AND installation_id = $2 AND status <> 'disconnected'
		ORDER BY updated_at DESC LIMIT 1`, githubAppID, installationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	return c, err
}

// UpdateGitHubAppMetadata refreshes mutable display/slug metadata for one org-scoped app.
func (s *Store) UpdateGitHubAppMetadata(ctx context.Context, orgID, id uuid.UUID, slug, name, htmlURL string) (GitHubApp, error) {
	a, err := scanGitHubApp(s.pool.QueryRow(ctx, `
		UPDATE github_apps
		SET slug = $3, name = $4, html_url = $5
		WHERE org_id = $1 AND id = $2
		RETURNING `+ghAppCols,
		orgID, id, slug, name, htmlURL))
	if errors.Is(err, pgx.ErrNoRows) {
		return GitHubApp{}, ErrNotFound
	}
	return a, err
}

// Connection is a provider installation or account connection.
type Connection struct {
	ID                  uuid.UUID       `json:"id"`
	OrgID               uuid.UUID       `json:"org_id"`
	Provider            string          `json:"provider"`
	Status              string          `json:"status"`
	GitHubAppID         *uuid.UUID      `json:"github_app_id"`
	InstallationID      *int64          `json:"installation_id"`
	AccountLogin        string          `json:"account_login"`
	AccountType         string          `json:"account_type"`
	RepositorySelection string          `json:"repository_selection"`
	Capabilities        json.RawMessage `json:"capabilities"`
	Error               string          `json:"error"`
	LastSyncAt          *time.Time      `json:"last_sync_at"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
	BaseURL             string          `json:"base_url"`
	ExternalNamespace   string          `json:"external_namespace"`
	HasWebhookSecret    bool            `json:"has_webhook_secret"`
	TokenCiphertext     []byte          `json:"-"`
	TokenNonce          []byte          `json:"-"`
	WebhookSecretCT     []byte          `json:"-"`
	WebhookSecretNonce  []byte          `json:"-"`
}

const connectionCols = `id, org_id, provider, status, github_app_id, installation_id,
	account_login, account_type, repository_selection, capabilities, error,
	last_sync_at, created_at, updated_at, base_url, external_namespace,
	token_ciphertext, token_nonce, webhook_secret_ciphertext, webhook_secret_nonce`

func scanConnection(row interface{ Scan(...any) error }) (Connection, error) {
	var c Connection
	err := row.Scan(&c.ID, &c.OrgID, &c.Provider, &c.Status, &c.GitHubAppID,
		&c.InstallationID, &c.AccountLogin, &c.AccountType, &c.RepositorySelection,
		&c.Capabilities, &c.Error, &c.LastSyncAt, &c.CreatedAt, &c.UpdatedAt,
		&c.BaseURL, &c.ExternalNamespace, &c.TokenCiphertext, &c.TokenNonce,
		&c.WebhookSecretCT, &c.WebhookSecretNonce)
	c.HasWebhookSecret = len(c.WebhookSecretCT) > 0
	return c, err
}

// UpsertConnection creates or updates a connection by optional installation id.
func (s *Store) UpsertConnection(ctx context.Context, c Connection) (Connection, error) {
	return scanConnection(s.pool.QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, github_app_id, installation_id,
			account_login, account_type, repository_selection, capabilities, error)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (org_id, provider, installation_id) DO UPDATE SET
			status = EXCLUDED.status, github_app_id = EXCLUDED.github_app_id,
			account_login = EXCLUDED.account_login, account_type = EXCLUDED.account_type,
			repository_selection = EXCLUDED.repository_selection,
			capabilities = EXCLUDED.capabilities, error = EXCLUDED.error, updated_at = now()
		RETURNING `+connectionCols,
		c.OrgID, c.Provider, c.Status, c.GitHubAppID, c.InstallationID,
		c.AccountLogin, c.AccountType, c.RepositorySelection, string(c.Capabilities), c.Error))
}

// Connections lists an org's provider connections.
func (s *Store) Connections(ctx context.Context, orgID uuid.UUID) ([]Connection, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+connectionCols+` FROM connections WHERE org_id = $1 ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Connection{}
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ConnectionByID loads one org-scoped connection.
func (s *Store) ConnectionByID(ctx context.Context, orgID, id uuid.UUID) (Connection, error) {
	c, err := scanConnection(s.pool.QueryRow(ctx, `SELECT `+connectionCols+` FROM connections WHERE org_id = $1 AND id = $2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	return c, err
}

// SetConnectionState updates status, error and last sync time.
func (s *Store) SetConnectionState(ctx context.Context, id uuid.UUID, status, errText string, synced bool) error {
	if synced {
		_, err := s.pool.Exec(ctx, `UPDATE connections SET status=$2, error=$3, last_sync_at=now(), updated_at=now() WHERE id=$1`, id, status, errText)
		return err
	}
	_, err := s.pool.Exec(ctx, `UPDATE connections SET status=$2, error=$3, updated_at=now() WHERE id=$1`, id, status, errText)
	return err
}

// Project is a connected repository.
type Project struct {
	ID            uuid.UUID  `json:"id"`
	OrgID         uuid.UUID  `json:"org_id"`
	ConnectionID  *uuid.UUID `json:"connection_id"`
	Slug          string     `json:"slug"`
	Name          string     `json:"name"`
	Provider      string     `json:"provider"`
	RepoFullName  string     `json:"repo_full_name"`
	RepoURL       string     `json:"repo_url"`
	DefaultBranch string     `json:"default_branch"`
	Private       bool       `json:"private"`
	Archived      bool       `json:"archived"`
	Status        string     `json:"status"`
	LastSeenAt    time.Time  `json:"last_seen_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

const projectCols = `id, org_id, connection_id, slug, name, provider, repo_full_name,
	repo_url, default_branch, private, archived, status, last_seen_at, created_at, updated_at`

func scanProject(row interface{ Scan(...any) error }) (Project, error) {
	var p Project
	err := row.Scan(&p.ID, &p.OrgID, &p.ConnectionID, &p.Slug, &p.Name, &p.Provider,
		&p.RepoFullName, &p.RepoURL, &p.DefaultBranch, &p.Private, &p.Archived,
		&p.Status, &p.LastSeenAt, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

// UpsertProject inserts or refreshes repository metadata.
func (s *Store) UpsertProject(ctx context.Context, p Project) (Project, error) {
	return scanProject(s.pool.QueryRow(ctx, `
		INSERT INTO projects (org_id, connection_id, slug, name, provider, repo_full_name,
			repo_url, default_branch, private, archived, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,COALESCE(NULLIF($11,''),'active'))
		ON CONFLICT (org_id, provider, repo_full_name) DO UPDATE SET
			connection_id = EXCLUDED.connection_id, name = EXCLUDED.name,
			repo_url = EXCLUDED.repo_url, default_branch = EXCLUDED.default_branch,
			private = EXCLUDED.private, archived = EXCLUDED.archived,
			status = 'active', last_seen_at = now(), updated_at = now()
		RETURNING `+projectCols,
		p.OrgID, p.ConnectionID, p.Slug, p.Name, p.Provider, p.RepoFullName,
		p.RepoURL, p.DefaultBranch, p.Private, p.Archived, p.Status))
}

// Projects lists an org's active projects.
func (s *Store) Projects(ctx context.Context, orgID uuid.UUID) ([]Project, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+projectCols+` FROM projects WHERE org_id = $1 AND status = 'active' ORDER BY repo_full_name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Project{}
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Counts returns dashboard counts for one org.
func (s *Store) Counts(ctx context.Context, orgID uuid.UUID) (map[string]int, error) {
	out := map[string]int{}
	queries := map[string]string{
		"projects":          `SELECT count(*) FROM projects WHERE org_id=$1 AND status='active'`,
		"connections":       `SELECT count(*) FROM connections WHERE org_id=$1 AND status != 'disconnected'`,
		"connections_error": `SELECT count(*) FROM connections WHERE org_id=$1 AND status = 'error'`,
		"jobs_queued":       `SELECT count(*) FROM jobs WHERE org_id=$1 AND status='queued'`,
		"jobs_running":      `SELECT count(*) FROM jobs WHERE org_id=$1 AND status='running'`,
		"jobs_failed": `
			SELECT count(*)
			FROM jobs f
			WHERE f.org_id=$1
				AND f.status='failed'
				AND COALESCE(f.completed_at, f.created_at) > now() - interval '24 hours'
				AND NOT EXISTS (
					SELECT 1
					FROM jobs s
					WHERE s.org_id = f.org_id
						AND s.status = 'succeeded'
						AND s.type = f.type
						AND s.project_id IS NOT DISTINCT FROM f.project_id
						AND COALESCE(s.payload->>'source_key', '') = COALESCE(f.payload->>'source_key', '')
						AND COALESCE(s.payload->>'connection_id', '') = COALESCE(f.payload->>'connection_id', '')
						AND COALESCE(s.completed_at, s.created_at) > COALESCE(f.completed_at, f.created_at)
						AND (
							f.type <> 'project.dependency.parse'
							OR COALESCE(s.payload->>'manifest_ingestion_id', '') = COALESCE(f.payload->>'manifest_ingestion_id', '')
							OR (
								COALESCE(s.payload->>'file_entry_id', '') <> ''
								AND COALESCE(s.payload->>'file_entry_id', '') = COALESCE(f.payload->>'file_entry_id', '')
							)
							OR EXISTS (
								SELECT 1
								FROM manifest_file_ingestions fi
								JOIN repository_file_entries fe ON fe.id = fi.file_entry_id
								JOIN manifest_file_ingestions si ON si.id::text = s.payload->>'manifest_ingestion_id'
								JOIN repository_file_entries se ON se.id = si.file_entry_id
								WHERE fi.id::text = f.payload->>'manifest_ingestion_id'
									AND se.path = fe.path
							)
						)
				)`,
		"jobs_failed_total":  `SELECT count(*) FROM jobs WHERE org_id=$1 AND status='failed'`,
		"webhook_failed_24h": `SELECT count(*) FROM webhook_deliveries WHERE org_id=$1 AND status='failed' AND received_at > now() - interval '24 hours'`,
	}
	for key, q := range queries {
		var n int
		if err := s.pool.QueryRow(ctx, q, orgID).Scan(&n); err != nil {
			return nil, fmt.Errorf("count %s: %w", key, err)
		}
		out[key] = n
	}
	return out, nil
}

// PutPendingGitHubConnection records a converted app before installation. The
// github_app_id makes the operation idempotent while installation_id is unknown.
func (s *Store) PutPendingGitHubConnection(ctx context.Context, orgID, appID uuid.UUID) (Connection, error) {
	var existing Connection
	row := s.pool.QueryRow(ctx, `SELECT `+connectionCols+` FROM connections WHERE org_id=$1 AND github_app_id=$2 AND installation_id IS NULL ORDER BY created_at LIMIT 1`, orgID, appID)
	existing, err := scanConnection(row)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, err
	}
	return scanConnection(s.pool.QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, github_app_id, capabilities)
		VALUES ($1,'github','setup_pending',$2,'{}'::jsonb) RETURNING `+connectionCols, orgID, appID))
}

// UpsertInstallationConnection records a GitHub installation idempotently. A
// manifest-flow pending row is adopted instead of duplicated: the callback only
// knows the app, while the webhook is the first message carrying installation_id.
func (s *Store) UpsertInstallationConnection(ctx context.Context, orgID, appID uuid.UUID, installationID int64, login, accountType, selection string, capabilities json.RawMessage) (Connection, error) {
	if len(capabilities) == 0 {
		capabilities = json.RawMessage(`{}`)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		if isUniqueViolation(err) {
			return Connection{}, ErrConflict
		}
		return Connection{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var claimedOrg uuid.UUID
	claimErr := tx.QueryRow(ctx, `
		SELECT org_id FROM connections
		WHERE provider = 'github' AND github_app_id = $1 AND installation_id = $2
			AND status <> 'disconnected' AND org_id <> $3
		LIMIT 1 FOR UPDATE`, appID, installationID, orgID).Scan(&claimedOrg)
	if claimErr == nil {
		return Connection{}, ErrConflict
	}
	if !errors.Is(claimErr, pgx.ErrNoRows) {
		return Connection{}, claimErr
	}

	var pendingID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT id FROM connections
		WHERE org_id=$1 AND github_app_id=$2 AND installation_id IS NULL AND status='setup_pending'
		ORDER BY created_at LIMIT 1 FOR UPDATE`, orgID, appID).Scan(&pendingID)
	if err == nil {
		conn, err := scanConnection(tx.QueryRow(ctx, `
			UPDATE connections SET status='installed', installation_id=$2, account_login=$3,
				account_type=$4, repository_selection=$5, capabilities=$6::jsonb, error='', updated_at=now()
			WHERE id=$1 RETURNING `+connectionCols,
			pendingID, installationID, login, accountType, selection, string(capabilities)))
		if err != nil {
			if isUniqueViolation(err) {
				return Connection{}, ErrConflict
			}
			return Connection{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Connection{}, err
		}
		return conn, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, err
	}
	conn, err := scanConnection(tx.QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, github_app_id, installation_id,
			account_login, account_type, repository_selection, capabilities)
		VALUES ($1,'github','installed',$2,$3,$4,$5,$6,$7)
		ON CONFLICT (org_id, provider, installation_id) DO UPDATE SET
			github_app_id=EXCLUDED.github_app_id, account_login=EXCLUDED.account_login,
			account_type=EXCLUDED.account_type, repository_selection=EXCLUDED.repository_selection,
			capabilities=EXCLUDED.capabilities, status='installed', error='', updated_at=now()
		RETURNING `+connectionCols,
		orgID, appID, installationID, login, accountType, selection, string(capabilities)))
	if err != nil {
		if isUniqueViolation(err) {
			return Connection{}, ErrConflict
		}
		return Connection{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Connection{}, err
	}
	return conn, nil
}

// MarkMissingProjects marks active projects absent from latest sync as removed.
func (s *Store) MarkMissingProjects(ctx context.Context, orgID, connectionID uuid.UUID, seen []string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE projects SET status='removed', updated_at=now()
		WHERE org_id=$1 AND connection_id=$2 AND status='active' AND NOT (repo_full_name = ANY($3))`,
		orgID, connectionID, seen)
	return err
}

// MarkProjectsRemovedByName marks explicitly un-installed repositories removed.
func (s *Store) MarkProjectsRemovedByName(ctx context.Context, orgID, connectionID uuid.UUID, names []string) error {
	if len(names) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE projects SET status='removed', updated_at=now()
		WHERE org_id=$1 AND connection_id=$2 AND status='active' AND repo_full_name = ANY($3)`,
		orgID, connectionID, names)
	return err
}

// DisconnectConnection marks a connection disconnected and wipes any stored provider secrets.
func (s *Store) DisconnectConnection(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE connections
		SET status='disconnected',
			token_ciphertext=''::bytea,
			token_nonce=''::bytea,
			webhook_secret_ciphertext=''::bytea,
			webhook_secret_nonce=''::bytea,
			updated_at=now()
		WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// UpsertProviderConnection stores or refreshes a verified GitLab, Gitea, or Forgejo connection.
func (s *Store) UpsertProviderConnection(ctx context.Context, c Connection) (Connection, error) {
	if len(c.Capabilities) == 0 {
		c.Capabilities = json.RawMessage(`{}`)
	}
	if c.Status == "" {
		c.Status = "connected"
	}
	return scanConnection(s.pool.QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, account_login, account_type,
			repository_selection, capabilities, base_url, external_namespace,
			token_ciphertext, token_nonce, webhook_secret_ciphertext, webhook_secret_nonce)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (org_id, provider, base_url, account_login, external_namespace)
		WHERE provider <> 'github' DO UPDATE SET
			status = EXCLUDED.status,
			account_type = EXCLUDED.account_type,
			repository_selection = EXCLUDED.repository_selection,
			capabilities = EXCLUDED.capabilities,
			token_ciphertext = EXCLUDED.token_ciphertext,
			token_nonce = EXCLUDED.token_nonce,
			webhook_secret_ciphertext = EXCLUDED.webhook_secret_ciphertext,
			webhook_secret_nonce = EXCLUDED.webhook_secret_nonce,
			error = '',
			updated_at = now()
		RETURNING `+connectionCols,
		c.OrgID, c.Provider, c.Status, c.AccountLogin, c.AccountType,
		c.RepositorySelection, string(c.Capabilities), c.BaseURL, c.ExternalNamespace,
		c.TokenCiphertext, c.TokenNonce, c.WebhookSecretCT, c.WebhookSecretNonce))
}

// AllProviderConnections returns active webhook-enabled connections for a provider.
// Used solely for webhook authentication across tenants.
func (s *Store) AllProviderConnections(ctx context.Context, provider string) ([]Connection, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+connectionCols+`
		FROM connections
		WHERE provider=$1 AND status <> 'disconnected' AND octet_length(webhook_secret_ciphertext) > 0
		ORDER BY created_at`, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Connection{}
	for rows.Next() {
		conn, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, conn)
	}
	return out, rows.Err()
}

// ProjectByRepo loads one org-scoped project by provider repository identity.
func (s *Store) ProjectByRepo(ctx context.Context, orgID uuid.UUID, provider, repoFullName string) (Project, error) {
	p, err := scanProject(s.pool.QueryRow(ctx, `SELECT `+projectCols+` FROM projects WHERE org_id=$1 AND provider=$2 AND repo_full_name=$3`, orgID, provider, repoFullName))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}

// ProjectByID loads one org-scoped project, including removed projects for audit/history reads.
func (s *Store) ProjectByID(ctx context.Context, orgID, id uuid.UUID) (Project, error) {
	p, err := scanProject(s.pool.QueryRow(ctx, `SELECT `+projectCols+` FROM projects WHERE org_id = $1 AND id = $2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}
