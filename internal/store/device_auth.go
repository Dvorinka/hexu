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

// CLIDeviceCode tracks one browser-mediated CLI/CI device authorization flow.
// Sealed token bytes remain encrypted at rest and are wiped once consumed.
type CLIDeviceCode struct {
	DeviceCodeHash  string          `json:"-"`
	UserCode        string          `json:"user_code"`
	ClientName      string          `json:"client_name"`
	RequestedScopes json.RawMessage `json:"requested_scopes"`
	Status          string          `json:"status"`
	OrgID           *uuid.UUID      `json:"org_id,omitempty"`
	UserID          *uuid.UUID      `json:"user_id,omitempty"`
	TokenCiphertext []byte          `json:"-"`
	TokenNonce      []byte          `json:"-"`
	TokenID         *uuid.UUID      `json:"token_id,omitempty"`
	ExpiresAt       time.Time       `json:"expires_at"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

const cliDeviceCols = `device_code_hash, user_code, client_name, requested_scopes, status,
	org_id, user_id, token_ciphertext, token_nonce, token_id, expires_at, created_at, updated_at`

func scanCLIDeviceCode(row interface{ Scan(...any) error }) (CLIDeviceCode, error) {
	var d CLIDeviceCode
	err := row.Scan(
		&d.DeviceCodeHash, &d.UserCode, &d.ClientName, &d.RequestedScopes, &d.Status,
		&d.OrgID, &d.UserID, &d.TokenCiphertext, &d.TokenNonce, &d.TokenID,
		&d.ExpiresAt, &d.CreatedAt, &d.UpdatedAt,
	)
	return d, err
}

// CreateCLIDeviceCode persists a fresh pending device code with bounded TTL.
func (s *Store) CreateCLIDeviceCode(ctx context.Context, deviceHash, userCode, clientName string, scopes []string, expiresAt time.Time) (CLIDeviceCode, error) {
	if strings.TrimSpace(deviceHash) == "" || strings.TrimSpace(userCode) == "" {
		return CLIDeviceCode{}, fmt.Errorf("device hash and user code are required")
	}
	if strings.TrimSpace(clientName) == "" {
		clientName = "hexu-cli"
	}
	if len(scopes) == 0 {
		scopes = []string{"read", "write"}
	}
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return CLIDeviceCode{}, err
	}
	d, err := scanCLIDeviceCode(s.pool.QueryRow(ctx, `
		INSERT INTO cli_device_codes (device_code_hash, user_code, client_name, requested_scopes, expires_at)
		VALUES ($1,$2,$3,$4,$5)
		RETURNING `+cliDeviceCols,
		deviceHash, strings.ToUpper(strings.TrimSpace(userCode)), strings.TrimSpace(clientName), string(scopesJSON), expiresAt.UTC()))
	if isUniqueViolation(err) {
		return CLIDeviceCode{}, ErrExists
	}
	return d, err
}

// CLIDeviceCodeByUserCode loads a device flow by its short user verification code,
// automatically marking expired pending rows as expired.
func (s *Store) CLIDeviceCodeByUserCode(ctx context.Context, userCode string) (CLIDeviceCode, error) {
	norm := strings.ToUpper(strings.TrimSpace(userCode))
	if norm == "" {
		return CLIDeviceCode{}, ErrNotFound
	}
	_, _ = s.pool.Exec(ctx, `UPDATE cli_device_codes SET status='expired', updated_at=now() WHERE user_code=$1 AND status='pending' AND expires_at <= now()`, norm)
	d, err := scanCLIDeviceCode(s.pool.QueryRow(ctx, `SELECT `+cliDeviceCols+` FROM cli_device_codes WHERE user_code=$1`, norm))
	if errors.Is(err, pgx.ErrNoRows) {
		return CLIDeviceCode{}, ErrNotFound
	}
	return d, err
}

// CLIDeviceCodeByHash loads a device flow by hashed device_code, expiring stale pending rows.
func (s *Store) CLIDeviceCodeByHash(ctx context.Context, deviceHash string) (CLIDeviceCode, error) {
	if strings.TrimSpace(deviceHash) == "" {
		return CLIDeviceCode{}, ErrNotFound
	}
	_, _ = s.pool.Exec(ctx, `UPDATE cli_device_codes SET status='expired', updated_at=now() WHERE device_code_hash=$1 AND status='pending' AND expires_at <= now()`, deviceHash)
	d, err := scanCLIDeviceCode(s.pool.QueryRow(ctx, `SELECT `+cliDeviceCols+` FROM cli_device_codes WHERE device_code_hash=$1`, deviceHash))
	if errors.Is(err, pgx.ErrNoRows) {
		return CLIDeviceCode{}, ErrNotFound
	}
	return d, err
}

// ApproveCLIDeviceCode atomically approves an unexpired pending device code and
// attaches an AES-GCM sealed API token waiting for one-time poll consumption.
func (s *Store) ApproveCLIDeviceCode(ctx context.Context, userCode string, orgID, userID, tokenID uuid.UUID, scopes []string, ciphertext, nonce []byte) (CLIDeviceCode, error) {
	if len(ciphertext) == 0 || len(nonce) == 0 {
		return CLIDeviceCode{}, fmt.Errorf("sealed token ciphertext and nonce are required")
	}
	norm := strings.ToUpper(strings.TrimSpace(userCode))
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return CLIDeviceCode{}, err
	}
	d, err := scanCLIDeviceCode(s.pool.QueryRow(ctx, `
		UPDATE cli_device_codes
		SET status='approved', org_id=$2, user_id=$3, token_id=$4,
			requested_scopes=$5, token_ciphertext=$6, token_nonce=$7, updated_at=now()
		WHERE user_code=$1 AND status='pending' AND expires_at > now()
		RETURNING `+cliDeviceCols,
		norm, orgID, userID, tokenID, string(scopesJSON), ciphertext, nonce))
	if errors.Is(err, pgx.ErrNoRows) {
		cur, lookupErr := s.CLIDeviceCodeByUserCode(ctx, norm)
		if lookupErr != nil {
			return CLIDeviceCode{}, lookupErr
		}
		if cur.Status == "expired" || !cur.ExpiresAt.After(time.Now().UTC()) {
			return CLIDeviceCode{}, ErrConflict
		}
		return CLIDeviceCode{}, ErrConflict
	}
	return d, err
}

// DenyCLIDeviceCode transitions an unexpired pending device code to denied.
func (s *Store) DenyCLIDeviceCode(ctx context.Context, userCode string, orgID, userID uuid.UUID) (CLIDeviceCode, error) {
	norm := strings.ToUpper(strings.TrimSpace(userCode))
	d, err := scanCLIDeviceCode(s.pool.QueryRow(ctx, `
		UPDATE cli_device_codes
		SET status='denied', org_id=$2, user_id=$3, updated_at=now()
		WHERE user_code=$1 AND status='pending' AND expires_at > now()
		RETURNING `+cliDeviceCols,
		norm, orgID, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		cur, lookupErr := s.CLIDeviceCodeByUserCode(ctx, norm)
		if lookupErr != nil {
			return CLIDeviceCode{}, lookupErr
		}
		_ = cur
		return CLIDeviceCode{}, ErrConflict
	}
	return d, err
}

// ConsumeApprovedCLIDeviceCode atomically consumes an approved device code once,
// clearing sealed token bytes in PostgreSQL so replay is impossible.
func (s *Store) ConsumeApprovedCLIDeviceCode(ctx context.Context, deviceHash string) (CLIDeviceCode, error) {
	d, err := scanCLIDeviceCode(s.pool.QueryRow(ctx, `
		WITH target AS (
			SELECT device_code_hash, token_ciphertext, token_nonce
			FROM cli_device_codes
			WHERE device_code_hash=$1 AND status='approved' AND expires_at > now()
			FOR UPDATE
		)
		UPDATE cli_device_codes c
		SET status='consumed',
			token_ciphertext=NULL,
			token_nonce=NULL,
			updated_at=now()
		FROM target t
		WHERE c.device_code_hash = t.device_code_hash
		RETURNING c.device_code_hash, c.user_code, c.client_name, c.requested_scopes, c.status,
			c.org_id, c.user_id, t.token_ciphertext, t.token_nonce,
			c.token_id, c.expires_at, c.created_at, c.updated_at`,
		deviceHash))
	if errors.Is(err, pgx.ErrNoRows) {
		return CLIDeviceCode{}, ErrNotFound
	}
	return d, err
}
