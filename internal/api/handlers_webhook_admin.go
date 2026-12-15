package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

func (s *Server) getWebhookDelivery(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "delivery id must be a uuid")
		return
	}
	delivery, err := s.Store.WebhookDeliveryByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "webhook delivery not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"delivery": delivery})
}

type replayWebhookBody struct {
	IdempotencyKey string `json:"idempotency_key"`
	Note           string `json:"note"`
	Reason         string `json:"reason"`
}

func (s *Server) replayWebhookDelivery(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "delivery id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	delivery, err := s.Store.WebhookDeliveryByID(ctx, user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "webhook delivery not found")
			return
		}
		s.internalError(c, err)
		return
	}
	var body replayWebhookBody
	if c.Request.Body != nil {
		if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
			fail(c, http.StatusBadRequest, "invalid_json", "replay body must be valid JSON")
			return
		}
	}
	note := strings.TrimSpace(body.Note)
	if note == "" {
		note = strings.TrimSpace(body.Reason)
	}
	if len(note) > 500 {
		fail(c, http.StatusBadRequest, "invalid_note", "note must be at most 500 characters")
		return
	}
	payloadText := strings.TrimSpace(string(delivery.Payload))
	if payloadText == "" || payloadText == "{}" || payloadText == "null" {
		fail(c, http.StatusConflict, "payload_not_retained", "this delivery did not retain a replayable payload")
		return
	}
	idem := strings.TrimSpace(body.IdempotencyKey)
	replayKey := "webhook-replay:" + delivery.ID.String()
	if idem != "" {
		replayKey += ":" + idem
		if existing, err := s.Store.JobByReplayKey(ctx, user.OrgID, replayKey); err == nil {
			c.JSON(http.StatusAccepted, gin.H{"delivery": delivery, "job": existing})
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			s.internalError(c, err)
			return
		}
	} else {
		replayKey += ":" + uuid.NewString()
	}

	var jobType string
	var jobPayload []byte
	switch delivery.Provider {
	case "github":
		jobType = "github.webhook.process"
		appID := ""
		if _, err := uuid.Parse(delivery.ScopeKey); err == nil {
			appID = delivery.ScopeKey
		}
		jobPayload, _ = json.Marshal(map[string]any{
			"delivery_id":        delivery.ID.String(),
			"event":              delivery.Event,
			"payload":            json.RawMessage(delivery.Payload),
			"app_id":             appID,
			"webhook_replay_key": replayKey,
		})
	default:
		jobType = "provider.webhook.process"
		jobPayload, _ = json.Marshal(map[string]any{
			"delivery_id":        delivery.ID.String(),
			"provider":           delivery.Provider,
			"connection_id":      delivery.ScopeKey,
			"event":              delivery.Event,
			"payload":            json.RawMessage(delivery.Payload),
			"webhook_replay_key": replayKey,
		})
	}
	job, err := s.Store.EnqueueJob(ctx, user.OrgID, nil, jobType, jobPayload, 25)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "webhook_delivery.replayed", delivery.ID.String(), map[string]any{
		"provider": delivery.Provider, "event": delivery.Event, "delivery_id": delivery.DeliveryID,
		"replay_key": replayKey, "note": note, "job_id": job.ID.String(),
	})
	c.JSON(http.StatusAccepted, gin.H{"delivery": delivery, "job": job})
}
