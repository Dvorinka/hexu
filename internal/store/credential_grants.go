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

// CredentialGrant is the immutable audit record for one per-attempt short-lived
// brokered repository credential. Token material never serializes to JSON.
type CredentialGrant struct {
	ID              uuid.UUID       `json:"id"`
	OrgID           uuid.UUID       `json:"org_id"`
	ProjectID       uuid.UUID       `json:"project_id"`
	WorkerKind      string          `json:"worker_kind"`
	WorkerID        uuid.UUID       `json:"worker_id"`
	RunID           uuid.UUID       `json:"run_id"`
	CredentialMode  string          `json:"credential_mode"`
	Provider        string          `json:"provider"`
	Repository      string          `json:"repository"`
	Permissions     json.RawMessage `json:"permissions"`
	TokenSHA256     string          `json:"-"`
	TokenCiphertext []byte          `json:"-"`
	TokenNonce      []byte          `json:"-"`
	ExpiresAt       time.Time       `json:"expires_at"`
	RevokedAt       *time.Time      `json:"revoked_at"`
	RevokeReason    string          `json:"revoke_reason"`
	CreatedAt       time.Time       `json:"created_at"`
}

const credentialGrantCols = `id, org_id, project_id, worker_kind, worker_id, run_id, credential_mode,
	provider, repository, permissions, token_sha256, token_ciphertext, token_nonce, expires_at, revoked_at, revoke_reason, created_at`

func scanCredentialGrant(row interface{ Scan(...any) error }) (CredentialGrant, error) {
	var g CredentialGrant
	err := row.Scan(
		&g.ID, &g.OrgID, &g.ProjectID, &g.WorkerKind, &g.WorkerID, &g.RunID, &g.CredentialMode,
		&g.Provider, &g.Repository, &g.Permissions, &g.TokenSHA256, &g.TokenCiphertext, &g.TokenNonce,
		&g.ExpiresAt, &g.RevokedAt, &g.RevokeReason, &g.CreatedAt,
	)
	return g, err
}

func scanCredentialGrantRows(rows pgx.Rows) ([]CredentialGrant, error) {
	out := []CredentialGrant{}
	for rows.Next() {
		g, err := scanCredentialGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// CreateCredentialGrant records one sealed per-attempt credential grant. At most
// one active (non-revoked) grant may exist per (worker_kind, run_id).
func (s *Store) CreateCredentialGrant(ctx context.Context, g CredentialGrant) (CredentialGrant, error) {
	perms := string(g.Permissions)
	if strings.TrimSpace(perms) == "" {
		perms = `{}`
	}
	stored, err := scanCredentialGrant(s.pool.QueryRow(ctx, `
		INSERT INTO credential_grants (org_id, project_id, worker_kind, worker_id, run_id,
			credential_mode, provider, repository, permissions, token_sha256, token_ciphertext, token_nonce, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING `+credentialGrantCols,
		g.OrgID, g.ProjectID, g.WorkerKind, g.WorkerID, g.RunID,
		g.CredentialMode, g.Provider, g.Repository, perms, g.TokenSHA256, g.TokenCiphertext, g.TokenNonce, g.ExpiresAt))
	if isUniqueViolation(err) {
		return CredentialGrant{}, ErrExists
	}
	return stored, err
}

// ActiveCredentialGrantForRun loads the currently active grant for one run, or ErrNotFound.
func (s *Store) ActiveCredentialGrantForRun(ctx context.Context, workerKind string, runID uuid.UUID) (CredentialGrant, error) {
	g, err := scanCredentialGrant(s.pool.QueryRow(ctx, `
		SELECT `+credentialGrantCols+` FROM credential_grants
		WHERE worker_kind=$1 AND run_id=$2 AND revoked_at IS NULL`, workerKind, runID))
	if errors.Is(err, pgx.ErrNoRows) {
		return CredentialGrant{}, ErrNotFound
	}
	return g, err
}

// ActiveCredentialGrantsForRequest returns active grants associated with any run of a request.
func (s *Store) ActiveCredentialGrantsForRequest(ctx context.Context, workerKind string, orgID, requestID uuid.UUID) ([]CredentialGrant, error) {
	var query string
	switch workerKind {
	case "scan":
		query = `
			SELECT g.id, g.org_id, g.project_id, g.worker_kind, g.worker_id, g.run_id, g.credential_mode,
				g.provider, g.repository, g.permissions, g.token_sha256, g.token_ciphertext, g.token_nonce,
				g.expires_at, g.revoked_at, g.revoke_reason, g.created_at
			FROM credential_grants g
			JOIN scan_runs r ON r.id = g.run_id AND r.org_id = g.org_id
			WHERE g.worker_kind='scan' AND g.org_id=$1 AND r.scan_request_id=$2 AND g.revoked_at IS NULL`
	case "update":
		query = `
			SELECT g.id, g.org_id, g.project_id, g.worker_kind, g.worker_id, g.run_id, g.credential_mode,
				g.provider, g.repository, g.permissions, g.token_sha256, g.token_ciphertext, g.token_nonce,
				g.expires_at, g.revoked_at, g.revoke_reason, g.created_at
			FROM credential_grants g
			JOIN update_runs r ON r.id = g.run_id AND r.org_id = g.org_id
			WHERE g.worker_kind='update' AND g.org_id=$1 AND r.update_request_id=$2 AND g.revoked_at IS NULL`
	case "agent":
		query = `
			SELECT g.id, g.org_id, g.project_id, g.worker_kind, g.worker_id, g.run_id, g.credential_mode,
				g.provider, g.repository, g.permissions, g.token_sha256, g.token_ciphertext, g.token_nonce,
				g.expires_at, g.revoked_at, g.revoke_reason, g.created_at
			FROM credential_grants g
			JOIN agent_runs r ON r.id = g.run_id AND r.org_id = g.org_id
			WHERE g.worker_kind='agent' AND g.org_id=$1 AND r.agent_task_id=$2 AND g.revoked_at IS NULL`
	default:
		return nil, fmt.Errorf("unsupported worker kind %q", workerKind)
	}
	rows, err := s.pool.Query(ctx, query, orgID, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCredentialGrantRows(rows)
}

// ExpiredActiveCredentialGrants returns bounded non-revoked grants past expiry for reconciliation.
func (s *Store) ExpiredActiveCredentialGrants(ctx context.Context, now time.Time, limit int) ([]CredentialGrant, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+credentialGrantCols+` FROM credential_grants
		WHERE revoked_at IS NULL AND expires_at <= $1
		ORDER BY expires_at ASC LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCredentialGrantRows(rows)
}

// MarkCredentialGrantRevoked records revocation and wipes sealed token bytes at rest.
func (s *Store) MarkCredentialGrantRevoked(ctx context.Context, grantID uuid.UUID, reason string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE credential_grants SET
			revoked_at = COALESCE(revoked_at, now()),
			revoke_reason = CASE WHEN revoked_at IS NULL THEN $2 ELSE revoke_reason END,
			token_ciphertext = ''::bytea,
			token_nonce = ''::bytea
		WHERE id=$1`, grantID, reason)
	return err
}

// CredentialGrants lists org-scoped credential grant audit records with optional filters.
func (s *Store) CredentialGrants(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, workerKind string, limit int) ([]CredentialGrant, error) {
	if workerKind != "" && workerKind != "scan" && workerKind != "update" && workerKind != "agent" {
		return nil, fmt.Errorf("unsupported worker_kind %q", workerKind)
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	args := []any{orgID}
	where := "org_id=$1"
	if projectID != nil {
		args = append(args, *projectID)
		where += fmt.Sprintf(" AND project_id=$%d", len(args))
	}
	if workerKind != "" {
		args = append(args, workerKind)
		where += fmt.Sprintf(" AND worker_kind=$%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "credential_grants.project_id", where, args)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, `
		SELECT `+credentialGrantCols+` FROM credential_grants
		WHERE `+where+`
		ORDER BY created_at DESC
		LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCredentialGrantRows(rows)
}

// CredentialGrantsForAgentTask returns immutable brokered grant records for one remediation agent task.
func (s *Store) CredentialGrantsForAgentTask(ctx context.Context, orgID, taskID uuid.UUID) ([]CredentialGrant, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT g.id, g.org_id, g.project_id, g.worker_kind, g.worker_id, g.run_id, g.credential_mode,
			g.provider, g.repository, g.permissions, g.token_sha256, g.token_ciphertext, g.token_nonce,
			g.expires_at, g.revoked_at, g.revoke_reason, g.created_at
		FROM credential_grants g
		JOIN agent_runs r ON r.id = g.run_id AND r.org_id = g.org_id
		WHERE g.worker_kind='agent' AND g.org_id=$1 AND r.agent_task_id=$2
		ORDER BY g.created_at DESC`,
		orgID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCredentialGrantRows(rows)
}
