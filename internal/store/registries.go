package store

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// RegistryImageDigest is one resolved repository:tag -> sha256 digest row
// for a registry connection. Scans always target the digest, never the tag.
type RegistryImageDigest struct {
	ID                   uuid.UUID  `json:"id"`
	OrgID                uuid.UUID  `json:"org_id"`
	RegistryConnectionID uuid.UUID  `json:"registry_connection_id"`
	ProjectID            *uuid.UUID `json:"project_id,omitempty"`
	Repository           string     `json:"repository"`
	Tag                  string     `json:"tag"`
	Digest               string     `json:"digest"`
	LastScanRequestID    *uuid.UUID `json:"last_scan_request_id,omitempty"`
	ScanStatus           string     `json:"scan_status,omitempty"`
	ResolvedAt           time.Time  `json:"resolved_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

const registryImageDigestCols = `d.id, d.org_id, d.registry_connection_id, d.project_id,
	d.repository, d.tag, d.digest, d.last_scan_request_id, d.resolved_at, d.updated_at`

func scanRegistryImageDigest(row interface{ Scan(...any) error }) (RegistryImageDigest, error) {
	var r RegistryImageDigest
	err := row.Scan(&r.ID, &r.OrgID, &r.RegistryConnectionID, &r.ProjectID,
		&r.Repository, &r.Tag, &r.Digest, &r.LastScanRequestID, &r.ResolvedAt, &r.UpdatedAt)
	return r, err
}

// UpsertRegistryImageDigest records a resolved digest, refreshing
// resolved_at on conflict and adopting project_id when one is supplied.
func (s *Store) UpsertRegistryImageDigest(ctx context.Context, r RegistryImageDigest) (RegistryImageDigest, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO registry_image_digests AS d (org_id, registry_connection_id, project_id, repository, tag, digest)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (registry_connection_id, repository, tag, digest) DO UPDATE SET
			project_id = COALESCE(EXCLUDED.project_id, d.project_id),
			resolved_at = now(),
			updated_at = now()
		RETURNING `+registryImageDigestCols,
		r.OrgID, r.RegistryConnectionID, r.ProjectID, r.Repository, r.Tag, r.Digest)
	out, err := scanRegistryImageDigest(row)
	if err != nil {
		return RegistryImageDigest{}, err
	}
	return out, nil
}

// SetRegistryImageDigestScan links a queued scan request (and project) to a
// resolved image digest row.
func (s *Store) SetRegistryImageDigestScan(ctx context.Context, orgID, id uuid.UUID, projectID *uuid.UUID, scanRequestID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE registry_image_digests
		SET project_id = COALESCE($4, project_id), last_scan_request_id = $3, updated_at = now()
		WHERE org_id = $1 AND id = $2`, orgID, id, scanRequestID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ListRegistryImageDigests returns one connection's digest history, newest
// first, with the joined status of the last scan when known.
func (s *Store) ListRegistryImageDigests(ctx context.Context, orgID, connectionID uuid.UUID, limit, offset int) ([]RegistryImageDigest, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM registry_image_digests WHERE org_id=$1 AND registry_connection_id=$2`,
		orgID, connectionID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+registryImageDigestCols+`, COALESCE(sr.status,'')
		FROM registry_image_digests d
		LEFT JOIN scan_requests sr ON sr.id = d.last_scan_request_id
		WHERE d.org_id=$1 AND d.registry_connection_id=$2
		ORDER BY d.resolved_at DESC, d.updated_at DESC
		LIMIT $3 OFFSET $4`, orgID, connectionID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []RegistryImageDigest{}
	for rows.Next() {
		var r RegistryImageDigest
		if err := rows.Scan(&r.ID, &r.OrgID, &r.RegistryConnectionID, &r.ProjectID,
			&r.Repository, &r.Tag, &r.Digest, &r.LastScanRequestID, &r.ResolvedAt, &r.UpdatedAt, &r.ScanStatus); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}
