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
)

// Store owns the PostgreSQL connection pool.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects and verifies PostgreSQL.
func Open(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = 12
	cfg.MaxConnLifetime = 30 * time.Minute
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
	metadata, _ := json.Marshal(map[string]string{})
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO audit_events (org_id, user_id, action, subject, metadata)
		VALUES ($1,$2,$3,$4,$5)`, orgID, userID, action, subject, string(metadata))
}
