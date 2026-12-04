package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

type webhookSecret struct {
	value string
	orgID uuid.UUID
	appID uuid.UUID
}

func (s *Server) webhookSecrets(ctx context.Context) []webhookSecret {
	rows, err := s.Store.AllGitHubApps(ctx)
	if err != nil {
		return nil
	}
	out := make([]webhookSecret, 0, len(rows))
	for _, row := range rows {
		if secret, err := s.Cipher.Decrypt(row.SecretCiphertext, row.SecretNonce); err == nil && secret != "" {
			out = append(out, webhookSecret{value: secret, orgID: row.OrgID, appID: row.ID})
		}
	}
	return out
}

func validGitHubSignature(secret string, body []byte, signature string) bool {
	if !strings.HasPrefix(signature, "sha256=") {
		return false
	}
	got, err := hex.DecodeString(strings.TrimPrefix(signature, "sha256="))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

func (s *Server) githubWebhook(c *gin.Context) {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, 2<<20))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "could not read webhook body")
		return
	}
	signature := c.GetHeader("X-Hub-Signature-256")
	var matched *webhookSecret
	for _, candidate := range s.webhookSecrets(c.Request.Context()) {
		if validGitHubSignature(candidate.value, body, signature) {
			copy := candidate
			matched = &copy
			break
		}
	}
	if matched == nil {
		fail(c, http.StatusUnauthorized, "invalid_signature", "webhook signature did not match a registered GitHub App")
		return
	}
	deliveryID := c.GetHeader("X-GitHub-Delivery")
	event := c.GetHeader("X-GitHub-Event")
	if deliveryID == "" || event == "" {
		fail(c, http.StatusBadRequest, "missing_headers", "X-GitHub-Delivery and X-GitHub-Event are required")
		return
	}
	if !json.Valid(body) {
		fail(c, http.StatusBadRequest, "invalid_json", "webhook payload must be JSON")
		return
	}
	row, err := s.Store.PutWebhookDelivery(c.Request.Context(), store.WebhookDelivery{
		OrgID: &matched.orgID, Provider: "github", DeliveryID: deliveryID, Event: event,
		Payload: body, SignatureOK: true, Status: "received",
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if row.Status != "received" {
		c.JSON(http.StatusAccepted, gin.H{"ok": true, "duplicate": true})
		return
	}
	payload, _ := json.Marshal(map[string]any{"delivery_id": row.ID.String(), "event": event, "payload": json.RawMessage(body), "app_id": matched.appID.String()})
	if _, err := s.Store.EnqueueJob(c.Request.Context(), matched.orgID, nil, "github.webhook.process", payload, 25); err != nil {
		s.internalError(c, err)
		return
	}
	_ = s.Store.UpdateWebhookDelivery(c.Request.Context(), row.ID, "queued", "processing job queued")
	c.JSON(http.StatusAccepted, gin.H{"ok": true})
}

func (s *Server) processWebhookPayload(ctx context.Context, orgID uuid.UUID, deliveryID, event string, body []byte, appIDText string) error {
	deliveryUUID, _ := uuid.Parse(deliveryID)
	status, detail := "ignored", "event is recorded but has no implemented action"
	switch event {
	case "installation":
		status, detail = s.processInstallationEvent(ctx, orgID, body, appIDText)
	case "installation_repositories":
		status, detail = s.processInstallationRepositoriesEvent(ctx, orgID, body)
	case "push", "repository":
		status, detail = s.processRepositorySignal(ctx, orgID, body)
	}
	if deliveryUUID != uuid.Nil {
		_ = s.Store.UpdateWebhookDelivery(ctx, deliveryUUID, status, detail)
	}
	if status == "failed" {
		return fmt.Errorf("%s", detail)
	}
	return nil
}

type installationEnvelope struct {
	Action       string `json:"action"`
	Installation struct {
		ID                  int64          `json:"id"`
		RepositorySelection string         `json:"repository_selection"`
		Permissions         map[string]any `json:"permissions"`
		Account             struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"account"`
	} `json:"installation"`
}

func (s *Server) processInstallationEvent(ctx context.Context, orgID uuid.UUID, body []byte, appIDText string) (string, string) {
	var event installationEnvelope
	if err := json.Unmarshal(body, &event); err != nil {
		return "failed", "installation payload is invalid: " + err.Error()
	}
	appID, err := uuid.Parse(appIDText)
	if err != nil {
		appID, err = s.findAppForOrg(ctx, orgID)
		if err != nil {
			return "failed", err.Error()
		}
	}
	if event.Action == "deleted" {
		connections, err := s.Store.Connections(ctx, orgID)
		if err != nil {
			return "failed", err.Error()
		}
		for _, conn := range connections {
			if conn.InstallationID != nil && *conn.InstallationID == event.Installation.ID {
				if err := s.Store.DisconnectConnection(ctx, orgID, conn.ID); err != nil {
					return "failed", err.Error()
				}
				return "processed", "installation deletion recorded; connection disconnected"
			}
		}
		return "ignored", "deleted installation was not connected"
	}
	capabilities, _ := json.Marshal(map[string]any{"permissions": event.Installation.Permissions})
	conn, err := s.Store.UpsertInstallationConnection(ctx, orgID, appID, event.Installation.ID,
		event.Installation.Account.Login, event.Installation.Account.Type, event.Installation.RepositorySelection, capabilities)
	if err != nil {
		return "failed", err.Error()
	}
	if err := s.enqueueSync(ctx, orgID, conn.ID); err != nil {
		return "failed", err.Error()
	}
	return "processed", "installation recorded and repository sync queued"
}

func (s *Server) processInstallationRepositoriesEvent(ctx context.Context, orgID uuid.UUID, body []byte) (string, string) {
	var event installationEnvelope
	if err := json.Unmarshal(body, &event); err != nil {
		return "failed", "installation_repositories payload is invalid: " + err.Error()
	}
	connections, err := s.Store.Connections(ctx, orgID)
	if err != nil {
		return "failed", err.Error()
	}
	for _, conn := range connections {
		if conn.InstallationID != nil && *conn.InstallationID == event.Installation.ID {
			if err := s.enqueueSync(ctx, orgID, conn.ID); err != nil {
				return "failed", err.Error()
			}
			return "processed", "repository selection changed; sync queued"
		}
	}
	return "ignored", "installation is not connected in this organization"
}

func (s *Server) processRepositorySignal(ctx context.Context, orgID uuid.UUID, body []byte) (string, string) {
	var event struct {
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
	}
	_ = json.Unmarshal(body, &event)
	if event.Installation.ID == 0 {
		return "ignored", "event has no installation context"
	}
	connections, err := s.Store.Connections(ctx, orgID)
	if err != nil {
		return "failed", err.Error()
	}
	for _, conn := range connections {
		if conn.InstallationID != nil && *conn.InstallationID == event.Installation.ID {
			if err := s.enqueueSync(ctx, orgID, conn.ID); err != nil {
				return "failed", err.Error()
			}
			return "processed", "repository metadata signal received; sync queued"
		}
	}
	return "ignored", "installation is not connected in this organization"
}

func (s *Server) findAppForOrg(ctx context.Context, orgID uuid.UUID) (uuid.UUID, error) {
	apps, err := s.Store.GitHubApps(ctx, orgID)
	if err != nil {
		return uuid.Nil, err
	}
	if len(apps) == 0 {
		return uuid.Nil, fmt.Errorf("no GitHub App is registered for this organization")
	}
	return apps[0].ID, nil
}

func (s *Server) enqueueSync(ctx context.Context, orgID, connectionID uuid.UUID) error {
	payload, _ := json.Marshal(map[string]string{"connection_id": connectionID.String()})
	_, err := s.Store.EnqueueJob(ctx, orgID, nil, "connection.sync", payload, 50)
	return err
}
