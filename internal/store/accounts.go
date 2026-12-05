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

// Bootstrap creates the default org and admin user when absent.
func (s *Store) Bootstrap(ctx context.Context, orgSlug, orgName, email, name, passwordHash string) (User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var orgID uuid.UUID
	err = tx.QueryRow(ctx, `
		INSERT INTO orgs (slug, name) VALUES ($1,$2)
		ON CONFLICT (slug) DO UPDATE SET name = orgs.name
		RETURNING id`, orgSlug, orgName).Scan(&orgID)
	if err != nil {
		return User{}, fmt.Errorf("bootstrap org: %w", err)
	}
	var userID uuid.UUID
	err = tx.QueryRow(ctx, `
		INSERT INTO users (email, name, password_hash) VALUES ($1,$2,$3)
		ON CONFLICT (email) DO UPDATE SET name = users.name
		RETURNING id`, strings.ToLower(email), name, passwordHash).Scan(&userID)
	if err != nil {
		return User{}, fmt.Errorf("bootstrap user: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,'owner')
		ON CONFLICT DO NOTHING`, orgID, userID); err != nil {
		return User{}, fmt.Errorf("bootstrap membership: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}
	return s.UserByEmail(ctx, strings.ToLower(email))
}

// UserByEmail loads a user and their first org membership.
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		SELECT u.id, u.email, u.name, u.password_hash, u.created_at,
		       COALESCE(m.org_id, '00000000-0000-0000-0000-000000000000'::uuid),
		       COALESCE(m.role, 'member')
		FROM users u LEFT JOIN org_members m ON m.user_id = u.id
		WHERE u.email = $1 ORDER BY m.created_at LIMIT 1`, strings.ToLower(email)).
		Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.CreatedAt, &u.OrgID, &u.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// CreateSession stores a hashed session token.
func (s *Store) CreateSession(ctx context.Context, userID uuid.UUID, tokenHash string, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1,$2,$3)`, tokenHash, userID, expires)
	return err
}

// UserBySession resolves a live session and touches its last-seen timestamp.
func (s *Store) UserBySession(ctx context.Context, tokenHash string) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		UPDATE sessions s SET last_seen_at = now()
		FROM users u
		LEFT JOIN org_members m ON m.user_id = u.id
		WHERE s.token_hash = $1 AND s.expires_at > now() AND u.id = s.user_id
		RETURNING u.id, u.email, u.name, u.password_hash, u.created_at,
		       COALESCE(m.org_id, '00000000-0000-0000-0000-000000000000'::uuid),
		       COALESCE(m.role, 'member')`, tokenHash).
		Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.CreatedAt, &u.OrgID, &u.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// DeleteSession revokes one session by token hash.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
	return err
}

// CreateAPIToken stores token metadata. Plaintext remains only with the caller.
func (s *Store) CreateAPIToken(ctx context.Context, userID uuid.UUID, name, prefix, tokenHash string, scopes []string, expires *time.Time) (APIToken, error) {
	raw, err := json.Marshal(scopes)
	if err != nil {
		return APIToken{}, err
	}
	var t APIToken
	err = s.pool.QueryRow(ctx, `
		INSERT INTO api_tokens (user_id, name, prefix, token_hash, scopes, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING id, user_id, name, prefix, scopes, expires_at, last_used_at, created_at, revoked_at`,
		userID, name, prefix, tokenHash, string(raw), expires).
		Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.Scopes, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt, &t.RevokedAt)
	return t, err
}

// UserAndTokenByAPIToken resolves a live API token and marks it used.
func (s *Store) UserAndTokenByAPIToken(ctx context.Context, tokenHash string) (User, APIToken, error) {
	var u User
	var t APIToken
	err := s.pool.QueryRow(ctx, `
		UPDATE api_tokens tok SET last_used_at = now()
		FROM users u
		LEFT JOIN org_members m ON m.user_id = u.id
		WHERE tok.token_hash = $1 AND tok.revoked_at IS NULL
		  AND (tok.expires_at IS NULL OR tok.expires_at > now()) AND u.id = tok.user_id
		RETURNING u.id, u.email, u.name, u.password_hash, u.created_at,
		       COALESCE(m.org_id, '00000000-0000-0000-0000-000000000000'::uuid),
		       COALESCE(m.role, 'member'),
		       tok.id, tok.user_id, tok.name, tok.prefix, tok.scopes, tok.expires_at, tok.last_used_at, tok.created_at, tok.revoked_at`, tokenHash).
		Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.CreatedAt, &u.OrgID, &u.Role,
			&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.Scopes, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt, &t.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, APIToken{}, ErrNotFound
	}
	return u, t, err
}

// ListAPITokens lists the caller's token metadata.
func (s *Store) ListAPITokens(ctx context.Context, userID uuid.UUID) ([]APIToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, user_id, name, prefix, scopes, expires_at, last_used_at, created_at, revoked_at
		FROM api_tokens WHERE user_id = $1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.Scopes, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt, &t.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken marks a token revoked.
func (s *Store) RevokeAPIToken(ctx context.Context, userID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE api_tokens SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
