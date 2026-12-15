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

// WebhookDelivery is one verified or rejected provider delivery.
type WebhookDelivery struct {
	ID          uuid.UUID       `json:"id"`
	OrgID       *uuid.UUID      `json:"org_id"`
	Provider    string          `json:"provider"`
	ScopeKey    string          `json:"scope_key"`
	DeliveryID  string          `json:"delivery_id"`
	Event       string          `json:"event"`
	Payload     json.RawMessage `json:"payload"`
	SignatureOK bool            `json:"signature_ok"`
	Status      string          `json:"status"`
	Detail      string          `json:"detail"`
	ReceivedAt  time.Time       `json:"received_at"`
	ProcessedAt *time.Time      `json:"processed_at"`
}

// WebhookDeliverySummary is the concise list shape: no raw payload.
type WebhookDeliverySummary struct {
	ID          uuid.UUID  `json:"id"`
	OrgID       *uuid.UUID `json:"org_id"`
	Provider    string     `json:"provider"`
	ScopeKey    string     `json:"scope_key"`
	DeliveryID  string     `json:"delivery_id"`
	Event       string     `json:"event"`
	SignatureOK bool       `json:"signature_ok"`
	Status      string     `json:"status"`
	Detail      string     `json:"detail"`
	ReceivedAt  time.Time  `json:"received_at"`
	ProcessedAt *time.Time `json:"processed_at"`
	PayloadSize int        `json:"payload_size"`
}

const webhookCols = `id, org_id, provider, scope_key, delivery_id, event, payload, signature_ok, status, detail, received_at, processed_at`

const webhookSummaryCols = `id, org_id, provider, scope_key, delivery_id, event, signature_ok, status, detail, received_at, processed_at, octet_length(payload::text)`

func scanWebhook(row interface{ Scan(...any) error }) (WebhookDelivery, error) {
	var w WebhookDelivery
	err := row.Scan(&w.ID, &w.OrgID, &w.Provider, &w.ScopeKey, &w.DeliveryID, &w.Event, &w.Payload,
		&w.SignatureOK, &w.Status, &w.Detail, &w.ReceivedAt, &w.ProcessedAt)
	return w, err
}

// WebhookScopeKey derives the dedupe scope for a delivery when the caller did
// not pin one (org-scoped deliveries dedupe per org; unscoped per provider).
func WebhookScopeKey(w WebhookDelivery) string {
	if strings.TrimSpace(w.ScopeKey) != "" {
		return w.ScopeKey
	}
	if w.OrgID != nil {
		return w.OrgID.String()
	}
	return ""
}

// PutWebhookDelivery stores a delivery idempotently within its scope.
func (s *Store) PutWebhookDelivery(ctx context.Context, w WebhookDelivery) (WebhookDelivery, error) {
	if w.ID == uuid.Nil {
		w.ID = uuid.New()
	}
	return scanWebhook(s.pool.QueryRow(ctx, `
		INSERT INTO webhook_deliveries (id, org_id, provider, scope_key, delivery_id, event, payload, signature_ok, status, detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (provider, scope_key, delivery_id) DO UPDATE SET payload = webhook_deliveries.payload
		RETURNING `+webhookCols,
		w.ID, w.OrgID, w.Provider, WebhookScopeKey(w), w.DeliveryID, w.Event, string(w.Payload), w.SignatureOK, w.Status, w.Detail))
}

// RecordWebhookDeliveryAndEnqueue inserts the delivery and, only for the
// caller that wins the insert, enqueues exactly one processing job in the
// same transaction. Duplicate concurrent deliveries enqueue nothing.
// jobType "" (and nil jobPayload) records the delivery without a job.
func (s *Store) RecordWebhookDeliveryAndEnqueue(ctx context.Context, w WebhookDelivery, jobType string, jobPayload json.RawMessage, priority int) (WebhookDelivery, *Job, bool, error) {
	if w.ID == uuid.Nil {
		w.ID = uuid.New()
	}
	if len(w.Payload) == 0 {
		w.Payload = json.RawMessage(`{}`)
	}
	if priority == 0 {
		priority = 25
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return WebhookDelivery{}, nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	scope := WebhookScopeKey(w)
	row, err := scanWebhook(tx.QueryRow(ctx, `
		INSERT INTO webhook_deliveries (id, org_id, provider, scope_key, delivery_id, event, payload, signature_ok, status, detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (provider, scope_key, delivery_id) DO NOTHING
		RETURNING `+webhookCols,
		w.ID, w.OrgID, w.Provider, scope, w.DeliveryID, w.Event, string(w.Payload), w.SignatureOK, w.Status, w.Detail))
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return WebhookDelivery{}, nil, false, err
		}
		existing, ferr := scanWebhook(tx.QueryRow(ctx, `
			SELECT `+webhookCols+` FROM webhook_deliveries
			WHERE provider=$1 AND scope_key=$2 AND delivery_id=$3`,
			w.Provider, scope, w.DeliveryID))
		if ferr != nil {
			return WebhookDelivery{}, nil, false, ferr
		}
		if err := tx.Commit(ctx); err != nil {
			return WebhookDelivery{}, nil, false, err
		}
		return existing, nil, false, nil
	}

	var job *Job
	if jobType != "" && len(jobPayload) > 0 && w.OrgID != nil {
		j, jerr := scanJob(tx.QueryRow(ctx, `
			INSERT INTO jobs (org_id, project_id, type, payload, priority)
			VALUES ($1,NULL,$2,$3,$4) RETURNING `+jobCols,
			*w.OrgID, jobType, string(jobPayload), priority))
		if jerr != nil {
			return WebhookDelivery{}, nil, false, jerr
		}
		job = &j
		if _, uerr := tx.Exec(ctx, `UPDATE webhook_deliveries SET status='queued', detail='processing job queued' WHERE id=$1`, row.ID); uerr != nil {
			return WebhookDelivery{}, nil, false, uerr
		}
		row.Status = "queued"
		row.Detail = "processing job queued"
	}
	if err := tx.Commit(ctx); err != nil {
		return WebhookDelivery{}, nil, false, err
	}
	return row, job, job != nil, nil
}

// UpdateWebhookDelivery sets terminal processing state.
func (s *Store) UpdateWebhookDelivery(ctx context.Context, id uuid.UUID, status, detail string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE webhook_deliveries SET status=$2, detail=$3, processed_at=now() WHERE id=$1`, id, status, detail)
	return err
}

// WebhookDeliveryByID loads one org-scoped delivery including its payload.
func (s *Store) WebhookDeliveryByID(ctx context.Context, orgID, id uuid.UUID) (WebhookDelivery, error) {
	w, err := scanWebhook(s.pool.QueryRow(ctx, `
		SELECT `+webhookCols+` FROM webhook_deliveries WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return WebhookDelivery{}, ErrNotFound
	}
	return w, err
}

// WebhookDeliveryFilter configures the delivery list query.
type WebhookDeliveryFilter struct {
	Status   string
	Provider string
	Limit    int
	Offset   int
}

// WebhookDeliveriesFiltered lists org deliveries as payload-free summaries.
func (s *Store) WebhookDeliveriesFiltered(ctx context.Context, orgID uuid.UUID, f WebhookDeliveryFilter) ([]WebhookDeliverySummary, int, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args := []any{orgID}
	where := "org_id=$1"
	if st := strings.TrimSpace(f.Status); st != "" {
		args = append(args, st)
		where += fmt.Sprintf(" AND status=$%d", len(args))
	}
	if p := strings.TrimSpace(f.Provider); p != "" {
		args = append(args, p)
		where += fmt.Sprintf(" AND provider=$%d", len(args))
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM webhook_deliveries WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT `+webhookSummaryCols+` FROM webhook_deliveries
		WHERE `+where+`
		ORDER BY received_at DESC, id DESC
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []WebhookDeliverySummary{}
	for rows.Next() {
		var w WebhookDeliverySummary
		if err := rows.Scan(&w.ID, &w.OrgID, &w.Provider, &w.ScopeKey, &w.DeliveryID, &w.Event,
			&w.SignatureOK, &w.Status, &w.Detail, &w.ReceivedAt, &w.ProcessedAt, &w.PayloadSize); err != nil {
			return nil, 0, err
		}
		out = append(out, w)
	}
	return out, total, rows.Err()
}

// WebhookDeliveries lists recent org deliveries (summaries without payloads).
func (s *Store) WebhookDeliveries(ctx context.Context, orgID uuid.UUID, limit int) ([]WebhookDelivery, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+webhookCols+` FROM webhook_deliveries WHERE org_id=$1 ORDER BY received_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WebhookDelivery{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// JobByReplayKey returns an already-enqueued replay job for an idempotency key.
func (s *Store) JobByReplayKey(ctx context.Context, orgID uuid.UUID, replayKey string) (Job, error) {
	j, err := scanJob(s.pool.QueryRow(ctx, `
		SELECT `+jobCols+` FROM jobs
		WHERE org_id=$1 AND payload->>'webhook_replay_key'=$2
		ORDER BY created_at DESC LIMIT 1`, orgID, replayKey))
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	return j, err
}

// PruneWebhookDeliveries deletes terminal webhook deliveries older than their
// status cutoffs in bounded batches.
func (s *Store) PruneWebhookDeliveries(ctx context.Context, orgID *uuid.UUID, ignoredCutoff, processedCutoff time.Time, batchLimit int) (int64, error) {
	return pruneInBatches(batchLimit, func(limit int) (int64, error) {
		tag, err := s.pool.Exec(ctx, `
			DELETE FROM webhook_deliveries
			WHERE ctid IN (
				SELECT ctid FROM webhook_deliveries
				WHERE ($1::uuid IS NULL OR org_id=$1::uuid)
					AND (
						(status='ignored' AND COALESCE(processed_at, received_at) < $2::timestamptz)
						OR (status IN ('processed','failed') AND COALESCE(processed_at, received_at) < $3::timestamptz)
					)
				LIMIT $4
			)`, orgID, ignoredCutoff.UTC(), processedCutoff.UTC(), limit)
		if err != nil {
			return 0, err
		}
		return tag.RowsAffected(), nil
	})
}
