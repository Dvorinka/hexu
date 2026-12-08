package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// WebhookDelivery is one verified or rejected provider delivery.
type WebhookDelivery struct {
	ID          uuid.UUID       `json:"id"`
	OrgID       *uuid.UUID      `json:"org_id"`
	Provider    string          `json:"provider"`
	DeliveryID  string          `json:"delivery_id"`
	Event       string          `json:"event"`
	Payload     json.RawMessage `json:"payload"`
	SignatureOK bool            `json:"signature_ok"`
	Status      string          `json:"status"`
	Detail      string          `json:"detail"`
	ReceivedAt  time.Time       `json:"received_at"`
	ProcessedAt *time.Time      `json:"processed_at"`
}

const webhookCols = `id, org_id, provider, delivery_id, event, payload, signature_ok, status, detail, received_at, processed_at`

func scanWebhook(row interface{ Scan(...any) error }) (WebhookDelivery, error) {
	var w WebhookDelivery
	err := row.Scan(&w.ID, &w.OrgID, &w.Provider, &w.DeliveryID, &w.Event, &w.Payload,
		&w.SignatureOK, &w.Status, &w.Detail, &w.ReceivedAt, &w.ProcessedAt)
	return w, err
}

// PutWebhookDelivery stores a delivery idempotently.
func (s *Store) PutWebhookDelivery(ctx context.Context, w WebhookDelivery) (WebhookDelivery, error) {
	return scanWebhook(s.pool.QueryRow(ctx, `
		INSERT INTO webhook_deliveries (org_id, provider, delivery_id, event, payload, signature_ok, status, detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (provider, delivery_id) DO UPDATE SET payload = webhook_deliveries.payload
		RETURNING `+webhookCols,
		w.OrgID, w.Provider, w.DeliveryID, w.Event, string(w.Payload), w.SignatureOK, w.Status, w.Detail))
}

// UpdateWebhookDelivery sets terminal processing state.
func (s *Store) UpdateWebhookDelivery(ctx context.Context, id uuid.UUID, status, detail string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE webhook_deliveries SET status=$2, detail=$3, processed_at=now() WHERE id=$1`, id, status, detail)
	return err
}

// WebhookDeliveries lists recent org deliveries.
func (s *Store) WebhookDeliveries(ctx context.Context, orgID uuid.UUID, limit int) ([]WebhookDelivery, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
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
