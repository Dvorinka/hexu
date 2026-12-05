package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type NotificationDestination struct {
	ID                      uuid.UUID  `json:"id"`
	OrgID                   uuid.UUID  `json:"org_id"`
	Name                    string     `json:"name"`
	URL                     string     `json:"url_display"` // redacted scheme://host only; the full URL is URLCiphertext
	URLCiphertext           []byte     `json:"-"`
	URLNonce                []byte     `json:"-"`
	PayloadMode             string     `json:"payload_mode"`
	Enabled                 bool       `json:"enabled"`
	SigningSecretCiphertext []byte     `json:"-"`
	SigningSecretNonce      []byte     `json:"-"`
	HasSigningSecret        bool       `json:"has_signing_secret"`
	CreatedBy               *uuid.UUID `json:"created_by"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

const notificationDestinationCols = `id, org_id, name, url, url_ciphertext, url_nonce, payload_mode, enabled,
	signing_secret_ciphertext, signing_secret_nonce, created_by, created_at, updated_at`

func scanNotificationDestination(row interface{ Scan(...any) error }) (NotificationDestination, error) {
	var d NotificationDestination
	err := row.Scan(&d.ID, &d.OrgID, &d.Name, &d.URL, &d.URLCiphertext, &d.URLNonce, &d.PayloadMode, &d.Enabled,
		&d.SigningSecretCiphertext, &d.SigningSecretNonce, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt)
	d.HasSigningSecret = len(d.SigningSecretCiphertext) > 0
	return d, err
}

func (s *Store) CreateNotificationDestination(ctx context.Context, d NotificationDestination) (NotificationDestination, error) {
	out, err := scanNotificationDestination(s.pool.QueryRow(ctx, `
		INSERT INTO notification_destinations (org_id, name, url, url_ciphertext, url_nonce, payload_mode, enabled,
			signing_secret_ciphertext, signing_secret_nonce, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+notificationDestinationCols,
		d.OrgID, d.Name, d.URL, d.URLCiphertext, d.URLNonce, d.PayloadMode, d.Enabled, d.SigningSecretCiphertext, d.SigningSecretNonce, d.CreatedBy))
	if isUniqueViolation(err) {
		return NotificationDestination{}, ErrExists
	}
	return out, err
}

func (s *Store) NotificationDestinations(ctx context.Context, orgID uuid.UUID) ([]NotificationDestination, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+notificationDestinationCols+` FROM notification_destinations WHERE org_id=$1 ORDER BY name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotificationDestination{}
	for rows.Next() {
		d, err := scanNotificationDestination(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) NotificationDestinationByID(ctx context.Context, orgID, id uuid.UUID) (NotificationDestination, error) {
	d, err := scanNotificationDestination(s.pool.QueryRow(ctx, `SELECT `+notificationDestinationCols+` FROM notification_destinations WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return NotificationDestination{}, ErrNotFound
	}
	return d, err
}

// UpdateNotificationDestination updates non-secret fields. When rotateSecret is
// true the supplied encrypted secret replaces the old envelope; slack mode
// requires both secret fields to be nil.
func (s *Store) UpdateNotificationDestination(ctx context.Context, d NotificationDestination, rotateSecret bool) (NotificationDestination, error) {
	secretCiphertext := any(d.SigningSecretCiphertext)
	secretNonce := any(d.SigningSecretNonce)
	if !rotateSecret {
		secretCiphertext = nil
		secretNonce = nil
	}
	out, err := scanNotificationDestination(s.pool.QueryRow(ctx, `
		UPDATE notification_destinations SET name=$3, url=$4, url_ciphertext=$5, url_nonce=$6, payload_mode=$7, enabled=$8,
			signing_secret_ciphertext=CASE WHEN $9 THEN $10 ELSE signing_secret_ciphertext END,
			signing_secret_nonce=CASE WHEN $9 THEN $11 ELSE signing_secret_nonce END,
			updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING `+notificationDestinationCols,
		d.OrgID, d.ID, d.Name, d.URL, d.URLCiphertext, d.URLNonce, d.PayloadMode, d.Enabled, rotateSecret, secretCiphertext, secretNonce))
	if errors.Is(err, pgx.ErrNoRows) {
		return NotificationDestination{}, ErrNotFound
	}
	if isUniqueViolation(err) {
		return NotificationDestination{}, ErrExists
	}
	return out, err
}

func (s *Store) DeleteNotificationDestination(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM notification_destinations WHERE org_id=$1 AND id=$2`, orgID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

type NotificationRule struct {
	ID            uuid.UUID  `json:"id"`
	OrgID         uuid.UUID  `json:"org_id"`
	DestinationID uuid.UUID  `json:"destination_id"`
	ProjectID     *uuid.UUID `json:"project_id"`
	Name          string     `json:"name"`
	Enabled       bool       `json:"enabled"`
	ScanTypes     []string   `json:"scan_types"`
	Events        []string   `json:"events"`
	MinSeverity   string     `json:"min_severity"`
	CreatedBy     *uuid.UUID `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

const notificationRuleCols = `id, org_id, destination_id, project_id, name, enabled,
	scan_types, events, min_severity, created_by, created_at, updated_at`

func scanNotificationRule(row interface{ Scan(...any) error }) (NotificationRule, error) {
	var r NotificationRule
	var scanTypes, events []byte
	err := row.Scan(&r.ID, &r.OrgID, &r.DestinationID, &r.ProjectID, &r.Name, &r.Enabled,
		&scanTypes, &events, &r.MinSeverity, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(scanTypes, &r.ScanTypes); err != nil {
		return r, err
	}
	if err := json.Unmarshal(events, &r.Events); err != nil {
		return r, err
	}
	return r, nil
}

func notificationRuleArrays(r NotificationRule) (string, string, error) {
	scanTypes, err := json.Marshal(r.ScanTypes)
	if err != nil {
		return "", "", err
	}
	events, err := json.Marshal(r.Events)
	if err != nil {
		return "", "", err
	}
	return string(scanTypes), string(events), nil
}

func (s *Store) CreateNotificationRule(ctx context.Context, r NotificationRule) (NotificationRule, error) {
	scanTypes, events, err := notificationRuleArrays(r)
	if err != nil {
		return NotificationRule{}, err
	}
	out, err := scanNotificationRule(s.pool.QueryRow(ctx, `
		INSERT INTO notification_rules (org_id, destination_id, project_id, name, enabled, scan_types, events, min_severity, created_by)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9) RETURNING `+notificationRuleCols,
		r.OrgID, r.DestinationID, r.ProjectID, r.Name, r.Enabled, scanTypes, events, r.MinSeverity, r.CreatedBy))
	if isUniqueViolation(err) {
		return NotificationRule{}, ErrExists
	}
	return out, err
}

func (s *Store) NotificationRules(ctx context.Context, orgID uuid.UUID) ([]NotificationRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+notificationRuleCols+` FROM notification_rules WHERE org_id=$1 ORDER BY name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotificationRule{}
	for rows.Next() {
		r, err := scanNotificationRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateNotificationRule(ctx context.Context, r NotificationRule) (NotificationRule, error) {
	scanTypes, events, err := notificationRuleArrays(r)
	if err != nil {
		return NotificationRule{}, err
	}
	out, err := scanNotificationRule(s.pool.QueryRow(ctx, `
		UPDATE notification_rules SET destination_id=$3, project_id=$4, name=$5, enabled=$6,
			scan_types=$7::jsonb, events=$8::jsonb, min_severity=$9, updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING `+notificationRuleCols,
		r.OrgID, r.ID, r.DestinationID, r.ProjectID, r.Name, r.Enabled, scanTypes, events, r.MinSeverity))
	if errors.Is(err, pgx.ErrNoRows) {
		return NotificationRule{}, ErrNotFound
	}
	if isUniqueViolation(err) {
		return NotificationRule{}, ErrExists
	}
	return out, err
}

func (s *Store) DeleteNotificationRule(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM notification_rules WHERE org_id=$1 AND id=$2`, orgID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// EnabledNotificationRules returns enabled rules joined to enabled destination
// configuration. Secret ciphertext never leaves the trusted control plane.
func (s *Store) EnabledNotificationRules(ctx context.Context, orgID uuid.UUID, projectID uuid.UUID) ([]NotificationRule, map[uuid.UUID]NotificationDestination, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+prefixCols("r", notificationRuleCols)+`, `+prefixCols("d", notificationDestinationCols)+`
		FROM notification_rules r JOIN notification_destinations d ON d.id=r.destination_id
		WHERE r.org_id=$1 AND r.enabled AND d.enabled AND (r.project_id IS NULL OR r.project_id=$2)
		ORDER BY r.created_at`, orgID, projectID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	rules := []NotificationRule{}
	destinations := map[uuid.UUID]NotificationDestination{}
	for rows.Next() {
		var r NotificationRule
		var scanTypes, events []byte
		var d NotificationDestination
		if err := rows.Scan(&r.ID, &r.OrgID, &r.DestinationID, &r.ProjectID, &r.Name, &r.Enabled,
			&scanTypes, &events, &r.MinSeverity, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt,
			&d.ID, &d.OrgID, &d.Name, &d.URL, &d.URLCiphertext, &d.URLNonce, &d.PayloadMode, &d.Enabled,
			&d.SigningSecretCiphertext, &d.SigningSecretNonce, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(scanTypes, &r.ScanTypes); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(events, &r.Events); err != nil {
			return nil, nil, err
		}
		d.HasSigningSecret = len(d.SigningSecretCiphertext) > 0
		rules = append(rules, r)
		destinations[d.ID] = d
	}
	return rules, destinations, rows.Err()
}

type NotificationDelivery struct {
	ID             uuid.UUID       `json:"id"`
	OrgID          uuid.UUID       `json:"org_id"`
	DestinationID  uuid.UUID       `json:"destination_id"`
	RuleID         *uuid.UUID      `json:"rule_id"`
	ScanRequestID  *uuid.UUID      `json:"scan_request_id"`
	EventType      string          `json:"event_type"`
	Severity       string          `json:"severity"`
	Status         string          `json:"status"`
	Payload        json.RawMessage `json:"payload"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"max_attempts"`
	ResponseStatus *int            `json:"response_status"`
	Error          string          `json:"error"`
	NextRetryAt    *time.Time      `json:"next_retry_at"`
	LastAttemptAt  *time.Time      `json:"last_attempt_at"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

const notificationDeliveryCols = `id, org_id, destination_id, rule_id, scan_request_id, event_type, severity,
	status, payload, attempts, max_attempts, response_status, error, next_retry_at, last_attempt_at, created_at, updated_at`

func scanNotificationDelivery(row interface{ Scan(...any) error }) (NotificationDelivery, error) {
	var d NotificationDelivery
	err := row.Scan(&d.ID, &d.OrgID, &d.DestinationID, &d.RuleID, &d.ScanRequestID, &d.EventType, &d.Severity,
		&d.Status, &d.Payload, &d.Attempts, &d.MaxAttempts, &d.ResponseStatus, &d.Error, &d.NextRetryAt,
		&d.LastAttemptAt, &d.CreatedAt, &d.UpdatedAt)
	return d, err
}

// EnsureNotificationDelivery creates one immutable logical delivery and its
// deduplicated delivery job in one transaction. Repeats are idempotent, which
// makes notification.scan_event job retries safe.
func (s *Store) EnsureNotificationDelivery(ctx context.Context, d NotificationDelivery) (uuid.UUID, error) {
	if d.ID == uuid.Nil {
		d.ID = uuid.New()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id := d.ID
	_, err = tx.Exec(ctx, `
		INSERT INTO notification_deliveries (id, org_id, destination_id, rule_id, scan_request_id, event_type, severity, payload, max_attempts)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9)
		ON CONFLICT (scan_request_id, destination_id, event_type) WHERE scan_request_id IS NOT NULL DO NOTHING`,
		d.ID, d.OrgID, d.DestinationID, d.RuleID, d.ScanRequestID, d.EventType, d.Severity, string(d.Payload), d.MaxAttempts)
	if err != nil {
		return uuid.Nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT id FROM notification_deliveries WHERE org_id=$1 AND destination_id=$2 AND event_type=$3 AND scan_request_id IS NOT DISTINCT FROM $4 ORDER BY created_at DESC LIMIT 1`,
		d.OrgID, d.DestinationID, d.EventType, d.ScanRequestID).Scan(&id); err != nil {
		return uuid.Nil, err
	}
	payload, _ := json.Marshal(map[string]string{"delivery_id": id.String()})
	if _, err := tx.Exec(ctx, `
		INSERT INTO jobs (org_id, type, status, priority, payload, max_attempts, dedupe_key)
		VALUES ($1,'notification.deliver','queued',50,$2::jsonb,5,$3)
		ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING`, d.OrgID, string(payload), "notification-delivery:"+id.String()); err != nil {
		return uuid.Nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

func (s *Store) NotificationDeliveryByID(ctx context.Context, id uuid.UUID) (NotificationDelivery, NotificationDestination, error) {
	var d NotificationDelivery
	var dest NotificationDestination
	err := s.pool.QueryRow(ctx, `
		SELECT `+prefixCols("v", notificationDeliveryCols)+`, `+prefixCols("d", notificationDestinationCols)+`
		FROM notification_deliveries v JOIN notification_destinations d ON d.id=v.destination_id
		WHERE v.id=$1`, id).Scan(
		&d.ID, &d.OrgID, &d.DestinationID, &d.RuleID, &d.ScanRequestID, &d.EventType, &d.Severity,
		&d.Status, &d.Payload, &d.Attempts, &d.MaxAttempts, &d.ResponseStatus, &d.Error, &d.NextRetryAt,
		&d.LastAttemptAt, &d.CreatedAt, &d.UpdatedAt,
		&dest.ID, &dest.OrgID, &dest.Name, &dest.URL, &dest.URLCiphertext, &dest.URLNonce, &dest.PayloadMode, &dest.Enabled,
		&dest.SigningSecretCiphertext, &dest.SigningSecretNonce, &dest.CreatedBy, &dest.CreatedAt, &dest.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return NotificationDelivery{}, NotificationDestination{}, ErrNotFound
	}
	dest.HasSigningSecret = len(dest.SigningSecretCiphertext) > 0
	return d, dest, err
}

func (s *Store) NotificationDeliveries(ctx context.Context, orgID uuid.UUID, destinationID *uuid.UUID, limit int) ([]NotificationDelivery, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+notificationDeliveryCols+` FROM notification_deliveries
		WHERE org_id=$1 AND ($2::uuid IS NULL OR destination_id=$2)
		ORDER BY created_at DESC LIMIT $3`, orgID, destinationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotificationDelivery{}
	for rows.Next() {
		d, err := scanNotificationDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RecordNotificationAttempt appends immutable attempt evidence and updates the
// parent projection in the same transaction.
func (s *Store) RecordNotificationAttempt(ctx context.Context, deliveryID uuid.UUID, attempt int, outcome string, responseStatus *int, deliveryError, status string, nextRetryAt *time.Time, startedAt time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO notification_delivery_attempts (delivery_id, attempt, outcome, response_status, error, started_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, deliveryID, attempt, outcome, responseStatus, deliveryError, startedAt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE notification_deliveries SET attempts=$2, status=$3, response_status=$4, error=$5,
			next_retry_at=$6, last_attempt_at=now(), updated_at=now()
		WHERE id=$1`, deliveryID, attempt, status, responseStatus, deliveryError, nextRetryAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// prefixCols qualifies a comma-separated column list for joined queries.
func prefixCols(alias, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = alias + "." + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

// LegacyPlaintextNotificationURLs returns destinations created before URL
// encryption existed (full URL in url, no ciphertext).
func (s *Store) LegacyPlaintextNotificationURLs(ctx context.Context) ([]NotificationDestination, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+notificationDestinationCols+` FROM notification_destinations WHERE url_ciphertext IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotificationDestination{}
	for rows.Next() {
		d, err := scanNotificationDestination(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SetNotificationDestinationURL replaces a legacy plaintext URL with its
// encrypted envelope and redacted display form.
func (s *Store) SetNotificationDestinationURL(ctx context.Context, id uuid.UUID, display string, ciphertext, nonce []byte) error {
	_, err := s.pool.Exec(ctx, `UPDATE notification_destinations SET url=$2, url_ciphertext=$3, url_nonce=$4 WHERE id=$1 AND url_ciphertext IS NULL`,
		id, display, ciphertext, nonce)
	return err
}
