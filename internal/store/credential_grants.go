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
	ID                  uuid.UUID       `json:"id"`
	OrgID               uuid.UUID       `json:"org_id"`
	ProjectID           uuid.UUID       `json:"project_id"`
	WorkerKind          string          `json:"worker_kind"`
	WorkerID            uuid.UUID       `json:"worker_id"`
	RunID               uuid.UUID       `json:"run_id"`
	CredentialMode      string          `json:"credential_mode"`
	Provider            string          `json:"provider"`
	Repository          string          `json:"repository"`
	Permissions         json.RawMessage `json:"permissions"`
	TokenSHA256         string          `json:"-"`
	TokenCiphertext     []byte          `json:"-"`
	TokenNonce          []byte          `json:"-"`
	ExpiresAt           time.Time       `json:"expires_at"`
	RevokedAt           *time.Time      `json:"revoked_at"`
	RevokeReason        string          `json:"revoke_reason"`
	RevocationStatus    string          `json:"revocation_status"`
	UpstreamExpiresAt   *time.Time      `json:"upstream_expires_at"`
	RevocationAttempts  int             `json:"revocation_attempts"`
	LastRevocationError string          `json:"last_revocation_error"`
	CreatedAt           time.Time       `json:"created_at"`
}

const credentialGrantCols = `id, org_id, project_id, worker_kind, worker_id, run_id, credential_mode,
	provider, repository, permissions, token_sha256, token_ciphertext, token_nonce, expires_at, revoked_at, revoke_reason, revocation_status, upstream_expires_at, revocation_attempts, last_revocation_error, created_at`

func scanCredentialGrant(row interface{ Scan(...any) error }) (CredentialGrant, error) {
	var g CredentialGrant
	err := row.Scan(
		&g.ID, &g.OrgID, &g.ProjectID, &g.WorkerKind, &g.WorkerID, &g.RunID, &g.CredentialMode,
		&g.Provider, &g.Repository, &g.Permissions, &g.TokenSHA256, &g.TokenCiphertext, &g.TokenNonce,
		&g.ExpiresAt, &g.RevokedAt, &g.RevokeReason, &g.RevocationStatus, &g.UpstreamExpiresAt,
		&g.RevocationAttempts, &g.LastRevocationError, &g.CreatedAt,
	)
	if g.RevocationStatus == "" {
		g.RevocationStatus = "none"
	}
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
	var upstreamExpires *time.Time
	if g.UpstreamExpiresAt != nil {
		upstreamExpires = g.UpstreamExpiresAt
	} else {
		exp := g.ExpiresAt
		upstreamExpires = &exp
	}
	stored, err := scanCredentialGrant(s.pool.QueryRow(ctx, `
		INSERT INTO credential_grants (org_id, project_id, worker_kind, worker_id, run_id,
			credential_mode, provider, repository, permissions, token_sha256, token_ciphertext, token_nonce, expires_at, upstream_expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		RETURNING `+credentialGrantCols,
		g.OrgID, g.ProjectID, g.WorkerKind, g.WorkerID, g.RunID,
		g.CredentialMode, g.Provider, g.Repository, perms, g.TokenSHA256, g.TokenCiphertext, g.TokenNonce, g.ExpiresAt, upstreamExpires))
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
				g.expires_at, g.revoked_at, g.revoke_reason, g.revocation_status, g.upstream_expires_at, g.revocation_attempts, g.last_revocation_error, g.created_at
			FROM credential_grants g
			JOIN scan_runs r ON r.id = g.run_id AND r.org_id = g.org_id
			WHERE g.worker_kind='scan' AND g.org_id=$1 AND r.scan_request_id=$2 AND g.revoked_at IS NULL`
	case "update":
		query = `
			SELECT g.id, g.org_id, g.project_id, g.worker_kind, g.worker_id, g.run_id, g.credential_mode,
				g.provider, g.repository, g.permissions, g.token_sha256, g.token_ciphertext, g.token_nonce,
				g.expires_at, g.revoked_at, g.revoke_reason, g.revocation_status, g.upstream_expires_at, g.revocation_attempts, g.last_revocation_error, g.created_at
			FROM credential_grants g
			JOIN update_runs r ON r.id = g.run_id AND r.org_id = g.org_id
			WHERE g.worker_kind='update' AND g.org_id=$1 AND r.update_request_id=$2 AND g.revoked_at IS NULL`
	case "agent":
		query = `
			SELECT g.id, g.org_id, g.project_id, g.worker_kind, g.worker_id, g.run_id, g.credential_mode,
				g.provider, g.repository, g.permissions, g.token_sha256, g.token_ciphertext, g.token_nonce,
				g.expires_at, g.revoked_at, g.revoke_reason, g.revocation_status, g.upstream_expires_at, g.revocation_attempts, g.last_revocation_error, g.created_at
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

// MarkCredentialGrantRevoked records confirmed revocation and wipes sealed
// token bytes at rest. This is the ONLY path that wipes ciphertext besides
// upstream expiry.
func (s *Store) MarkCredentialGrantRevoked(ctx context.Context, grantID uuid.UUID, reason string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE credential_grants SET
			revoked_at = COALESCE(revoked_at, now()),
			revoke_reason = CASE WHEN revoked_at IS NULL THEN $2 ELSE revoke_reason END,
			revocation_status = 'confirmed',
			revocation_attempts = revocation_attempts + 1,
			token_ciphertext = ''::bytea,
			token_nonce = ''::bytea
		WHERE id=$1`, grantID, reason)
	return err
}

// SanitizeRevocationError strips control characters and bounds stored error text.
func SanitizeRevocationError(msg string) string {
	var b strings.Builder
	for _, r := range msg {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 500 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// MarkCredentialGrantRevocationPending records a failed upstream revocation
// attempt WITHOUT wiping ciphertext, so a retry can still revoke upstream.
func (s *Store) MarkCredentialGrantRevocationPending(ctx context.Context, grantID uuid.UUID, reason, errText string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE credential_grants SET
			revocation_status = 'pending',
			revocation_attempts = revocation_attempts + 1,
			last_revocation_error = $3,
			revoke_reason = CASE WHEN revoked_at IS NULL AND revoke_reason = '' THEN $2 ELSE revoke_reason END
		WHERE id=$1 AND revoked_at IS NULL`, grantID, reason, SanitizeRevocationError(errText))
	return err
}

// PendingRevocationCredentialGrants returns bounded grants awaiting upstream retry.
func (s *Store) PendingRevocationCredentialGrants(ctx context.Context, limit int) ([]CredentialGrant, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+credentialGrantCols+` FROM credential_grants
		WHERE revoked_at IS NULL AND revocation_status = 'pending'
		ORDER BY upstream_expires_at ASC NULLS LAST, created_at ASC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCredentialGrantRows(rows)
}

// WipeExpiredPendingCredentialGrants wipes ciphertext for pending grants whose
// upstream token has expired (revocation no longer needed to be attempted).
func (s *Store) WipeExpiredPendingCredentialGrants(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE credential_grants SET
			revoked_at = now(),
			revocation_status = 'confirmed',
			token_ciphertext = ''::bytea,
			token_nonce = ''::bytea
		WHERE revoked_at IS NULL AND revocation_status = 'pending'
			AND upstream_expires_at IS NOT NULL AND upstream_expires_at <= $1`, now)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// CredentialRunStillActive re-verifies that a run is still leased and its
// parent request has not been cancelled, before credentials are persisted.
func (s *Store) CredentialRunStillActive(ctx context.Context, workerKind string, orgID, runID uuid.UUID) (bool, error) {
	var q string
	switch workerKind {
	case "scan":
		q = `SELECT EXISTS (SELECT 1 FROM scan_runs r JOIN scan_requests q ON q.id=r.scan_request_id AND q.org_id=r.org_id
			WHERE r.org_id=$1 AND r.id=$2 AND r.status='running' AND r.lease_expires_at > now()
			AND q.status='running' AND COALESCE(q.cancellation_reason,'')='' AND COALESCE(r.cancellation_reason,'')='')`
	case "update":
		q = `SELECT EXISTS (SELECT 1 FROM update_runs r JOIN update_requests q ON q.id=r.update_request_id AND q.org_id=r.org_id
			WHERE r.org_id=$1 AND r.id=$2 AND r.status='running' AND r.lease_expires_at > now()
			AND q.status='running' AND COALESCE(q.cancellation_reason,'')='' AND COALESCE(r.cancellation_reason,'')='')`
	case "agent":
		q = `SELECT EXISTS (SELECT 1 FROM agent_runs r JOIN agent_tasks q ON q.id=r.agent_task_id AND q.org_id=r.org_id
			WHERE r.org_id=$1 AND r.id=$2 AND r.status='running' AND r.lease_expires_at > now()
			AND q.status='running' AND COALESCE(q.cancellation_reason,'')='' AND COALESCE(r.cancellation_reason,'')='')`
	default:
		return false, fmt.Errorf("unsupported worker kind %q", workerKind)
	}
	var ok bool
	err := s.pool.QueryRow(ctx, q, orgID, runID).Scan(&ok)
	return ok, err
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
			g.expires_at, g.revoked_at, g.revoke_reason, g.revocation_status, g.upstream_expires_at, g.revocation_attempts, g.last_revocation_error, g.created_at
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
