package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// RegistryCredentialGrant records one brokered issuance of registry
// credentials to a scan worker for a specific run. The secret itself is
// never stored here; it lives only in registry_connections (encrypted)
// and transits to the worker at issue time.
type RegistryCredentialGrant struct {
	ID                   uuid.UUID  `json:"id"`
	OrgID                uuid.UUID  `json:"org_id"`
	RegistryConnectionID uuid.UUID  `json:"registry_connection_id"`
	WorkerID             uuid.UUID  `json:"worker_id"`
	ScanRunID            uuid.UUID  `json:"scan_run_id"`
	RegistryHost         string     `json:"registry_host"`
	ExpiresAt            time.Time  `json:"expires_at"`
	RevokedAt            *time.Time `json:"revoked_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
}

const registryCredentialGrantCols = `id, org_id, registry_connection_id, worker_id, scan_run_id, registry_host, expires_at, revoked_at, created_at`

func scanRegistryCredentialGrant(row interface{ Scan(...any) error }) (RegistryCredentialGrant, error) {
	var g RegistryCredentialGrant
	err := row.Scan(&g.ID, &g.OrgID, &g.RegistryConnectionID, &g.WorkerID, &g.ScanRunID, &g.RegistryHost, &g.ExpiresAt, &g.RevokedAt, &g.CreatedAt)
	return g, err
}

func (s *Store) CreateRegistryCredentialGrant(ctx context.Context, g RegistryCredentialGrant) (RegistryCredentialGrant, error) {
	out, err := scanRegistryCredentialGrant(s.pool.QueryRow(ctx, `
		INSERT INTO registry_credential_grants (org_id, registry_connection_id, worker_id, scan_run_id, registry_host, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+registryCredentialGrantCols,
		g.OrgID, g.RegistryConnectionID, g.WorkerID, g.ScanRunID, g.RegistryHost, g.ExpiresAt))
	if err != nil {
		return RegistryCredentialGrant{}, fmt.Errorf("create registry credential grant: %w", err)
	}
	return out, nil
}

// RevokeRegistryCredentialGrant marks a grant revoked, scoped to the
// issuing worker and run. Returns false when no matching live grant exists.
func (s *Store) RevokeRegistryCredentialGrant(ctx context.Context, orgID, grantID, workerID, scanRunID uuid.UUID) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE registry_credential_grants SET revoked_at = now()
		WHERE id=$1 AND org_id=$2 AND worker_id=$3 AND scan_run_id=$4 AND revoked_at IS NULL`,
		grantID, orgID, workerID, scanRunID)
	if err != nil {
		return false, fmt.Errorf("revoke registry credential grant: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ExpireRegistryCredentialGrants revokes every live grant past its expiry.
func (s *Store) ExpireRegistryCredentialGrants(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE registry_credential_grants SET revoked_at = now()
		WHERE revoked_at IS NULL AND expires_at < now()`)
	if err != nil {
		return fmt.Errorf("expire registry credential grants: %w", err)
	}
	return nil
}
