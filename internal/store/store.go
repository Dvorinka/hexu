// Package store is HEXU's PostgreSQL persistence layer. Queries are explicit
// and parameterized; every column crossing the boundary is scanned deliberately.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/dvorinka/hexu/migrations"
)

var (
	// ErrNotFound marks a missing row.
	ErrNotFound = errors.New("not found")
	// ErrExists marks a uniqueness conflict.
	ErrExists = errors.New("already exists")
	// ErrConflict marks a state transition conflict.
	ErrConflict = errors.New("state conflict")
	// ErrForbidden marks an authorization rejection.
	ErrForbidden = errors.New("forbidden")
	// ErrAmbiguous marks a name-only lookup that matched multiple projects.
	ErrAmbiguous = errors.New("ambiguous repository")
	// ErrIndependentApproval marks a self-approval rejected for dual control.
	ErrIndependentApproval = errors.New("independent approver required")
)

// Store owns the PostgreSQL connection pool.
type Store struct {
	pool *pgxpool.Pool
}

// DefaultDBMaxConns is the pool size used when no explicit bound is given.
const DefaultDBMaxConns = 16

// ClampDBMaxConns bounds the pool size to 4..64 connections.
func ClampDBMaxConns(n int) int {
	if n < 4 {
		return 4
	}
	if n > 64 {
		return 64
	}
	return n
}

// Open connects and verifies PostgreSQL with the default pool bound.
func Open(ctx context.Context, dsn string) (*Store, error) {
	return OpenWithConfig(ctx, dsn, DefaultDBMaxConns)
}

// OpenWithConfig connects and verifies PostgreSQL with an explicit pool bound
// (clamped to 4..64). The control plane passes HEXU_DB_MAX_CONNS here.
func OpenWithConfig(ctx context.Context, dsn string, maxConns int) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = int32(ClampDBMaxConns(maxConns))
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 10 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// LatestSnapshotsAndActiveJobs batches the two per-project lookups a portfolio
// fan-out needs (newest snapshot per project and whether an active job of
// jobType exists) into one query each, instead of 2N round trips.
// Missing projects are simply absent from the snapshot map.
func (s *Store) LatestSnapshotsAndActiveJobs(ctx context.Context, orgID uuid.UUID, projectIDs []uuid.UUID, jobType string) (map[uuid.UUID]RepositorySnapshot, map[uuid.UUID]bool, error) {
	snapshots := map[uuid.UUID]RepositorySnapshot{}
	active := map[uuid.UUID]bool{}
	if len(projectIDs) == 0 {
		return snapshots, active, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (project_id) `+snapshotCols+`
		FROM repository_snapshots
		WHERE org_id=$1 AND project_id=ANY($2)
		ORDER BY project_id, updated_at DESC`, orgID, projectIDs)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		snap, err := scanSnapshot(rows)
		if err != nil {
			rows.Close()
			return nil, nil, err
		}
		snapshots[snap.ProjectID] = snap
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, err
	}
	rows.Close()

	jobRows, err := s.pool.Query(ctx, `
		SELECT project_id FROM jobs
		WHERE org_id=$1 AND project_id=ANY($2) AND type=$3 AND status IN ('queued','running')
		GROUP BY project_id`, orgID, projectIDs, jobType)
	if err != nil {
		return nil, nil, err
	}
	defer jobRows.Close()
	for jobRows.Next() {
		var projectID uuid.UUID
		if err := jobRows.Scan(&projectID); err != nil {
			return nil, nil, err
		}
		active[projectID] = true
	}
	return snapshots, active, jobRows.Err()
}

// Close releases the pool.
func (s *Store) Close() { s.pool.Close() }

// Pool exposes the underlying pool for health checks.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Migrate applies all pending goose migrations.
func (s *Store) Migrate(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("open migration connection: %w", err)
	}
	defer func() { _ = db.Close() }()
	goose.SetBaseFS(migrations.FS)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("set migration dialect: %w", err)
	}
	if err := goose.UpContext(ctx, db, "."); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	return nil
}

// Org is a tenant boundary.
type Org struct {
	ID        uuid.UUID `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// User is an authenticated org member.
type User struct {
	ID           uuid.UUID `json:"id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	PasswordHash string    `json:"-"`
	OrgID        uuid.UUID `json:"org_id"`
	Role         string    `json:"role"`
	CreatedAt    time.Time `json:"created_at"`
}

// APIToken is the stored metadata for an opaque API token.
type APIToken struct {
	ID         uuid.UUID       `json:"id"`
	UserID     uuid.UUID       `json:"user_id"`
	Name       string          `json:"name"`
	Prefix     string          `json:"prefix"`
	Scopes     json.RawMessage `json:"scopes"`
	ExpiresAt  *time.Time      `json:"expires_at"`
	LastUsedAt *time.Time      `json:"last_used_at"`
	CreatedAt  time.Time       `json:"created_at"`
	RevokedAt  *time.Time      `json:"revoked_at"`
}

// Audit writes one tenant-scoped audit event. Auditing must not fail the
// primary operation, so callers deliberately discard the error only at the edge.
func (s *Store) Audit(ctx context.Context, orgID uuid.UUID, userID *uuid.UUID, action, subject string) {
	s.AuditWithMeta(ctx, orgID, userID, action, subject, nil)
}

// AuditWithMeta writes one tenant-scoped audit event with structured metadata.
func (s *Store) AuditWithMeta(ctx context.Context, orgID uuid.UUID, userID *uuid.UUID, action, subject string, meta map[string]any) {
	if meta == nil {
		meta = map[string]any{}
	}
	metadata, _ := json.Marshal(meta)
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO audit_events (org_id, user_id, action, subject, metadata)
		VALUES ($1,$2,$3,$4,$5)`, orgID, userID, action, subject, string(metadata))
}
