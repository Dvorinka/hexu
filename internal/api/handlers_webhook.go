package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

type webhookSecret struct {
	value    string
	orgID    uuid.UUID
	appID    uuid.UUID
	isShared bool
}

func (s *Server) webhookSecrets(ctx context.Context) []webhookSecret {
	rows, err := s.Store.AllGitHubApps(ctx)
	if err != nil {
		return nil
	}
	out := make([]webhookSecret, 0, len(rows))
	for _, row := range rows {
		if secret, err := s.Cipher.Decrypt(row.SecretCiphertext, row.SecretNonce); err == nil && secret != "" {
			out = append(out, webhookSecret{value: secret, orgID: row.OrgID, appID: row.ID, isShared: row.IsShared})
		}
	}
	return out
}

func extractWebhookInstallationID(body []byte) int64 {
	var env struct {
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
	}
	_ = json.Unmarshal(body, &env)
	return env.Installation.ID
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
	const maxWebhookBytes int64 = 2 << 20
	signature := c.GetHeader("X-Hub-Signature-256")
	if !strings.HasPrefix(signature, "sha256=") {
		fail(c, http.StatusUnauthorized, "invalid_signature", "webhook signature did not match a registered GitHub App")
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxWebhookBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "could not read webhook body")
		return
	}
	if int64(len(body)) > maxWebhookBytes {
		fail(c, http.StatusRequestEntityTooLarge, "payload_too_large", "webhook payload exceeds 2 MiB limit")
		return
	}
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

	ctx := c.Request.Context()
	installationID := extractWebhookInstallationID(body)
	var targetOrgID *uuid.UUID
	if installationID > 0 {
		if conn, err := s.Store.ConnectionByAppInstallation(ctx, matched.appID, installationID); err == nil {
			orgCopy := conn.OrgID
			targetOrgID = &orgCopy
		} else if !errors.Is(err, store.ErrNotFound) {
			s.internalError(c, err)
			return
		}
	}
	if targetOrgID == nil && !matched.isShared {
		orgCopy := matched.orgID
		targetOrgID = &orgCopy
	}

	initialStatus := "received"
	if targetOrgID == nil {
		initialStatus = "ignored"
	}
	row, err := s.Store.PutWebhookDelivery(ctx, store.WebhookDelivery{
		OrgID: targetOrgID, Provider: "github", DeliveryID: deliveryID, Event: event,
		Payload: body, SignatureOK: true, Status: initialStatus,
		Detail: func() string {
			if targetOrgID == nil {
				return "shared GitHub App installation awaits authenticated setup callback"
			}
			return ""
		}(),
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if targetOrgID == nil {
		c.JSON(http.StatusAccepted, gin.H{"ok": true, "ignored": true})
		return
	}
	if row.Status != "received" {
		c.JSON(http.StatusAccepted, gin.H{"ok": true, "duplicate": true})
		return
	}
	payload, _ := json.Marshal(map[string]any{"delivery_id": row.ID.String(), "event": event, "payload": json.RawMessage(body), "app_id": matched.appID.String()})
	if _, err := s.Store.EnqueueJob(ctx, *targetOrgID, nil, "github.webhook.process", payload, 25); err != nil {
		s.internalError(c, err)
		return
	}
	_ = s.Store.UpdateWebhookDelivery(ctx, row.ID, "queued", "processing job queued")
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
	case "push":
		status, detail = s.processPushEvent(ctx, orgID, body)
	case "repository":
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
	if event.Action == "suspend" {
		connections, err := s.Store.Connections(ctx, orgID)
		if err != nil {
			return "failed", err.Error()
		}
		for _, conn := range connections {
			if conn.InstallationID != nil && *conn.InstallationID == event.Installation.ID {
				if err := s.Store.SetConnectionState(ctx, conn.ID, "error", "GitHub App installation suspended", false); err != nil {
					return "failed", err.Error()
				}
				return "processed", "installation suspension recorded"
			}
		}
		return "ignored", "suspended installation was not connected"
	}
	capabilities, _ := json.Marshal(map[string]any{"permissions": event.Installation.Permissions})
	conn, err := s.Store.UpsertInstallationConnection(ctx, orgID, appID, event.Installation.ID,
		event.Installation.Account.Login, event.Installation.Account.Type, event.Installation.RepositorySelection, capabilities)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return "failed", "installation belongs to another organization"
		}
		return "failed", err.Error()
	}
	if err := s.enqueueSync(ctx, orgID, conn.ID); err != nil {
		return "failed", err.Error()
	}
	return "processed", "installation recorded and repository sync queued"
}

func (s *Server) processInstallationRepositoriesEvent(ctx context.Context, orgID uuid.UUID, body []byte) (string, string) {
	var event struct {
		installationEnvelope
		RepositoriesRemoved []struct {
			FullName string `json:"full_name"`
		} `json:"repositories_removed"`
	}
	if err := json.Unmarshal(body, &event); err != nil {
		return "failed", "installation_repositories payload is invalid: " + err.Error()
	}
	connections, err := s.Store.Connections(ctx, orgID)
	if err != nil {
		return "failed", err.Error()
	}
	for _, conn := range connections {
		if conn.InstallationID != nil && *conn.InstallationID == event.Installation.ID {
			if event.Action == "removed" && len(event.RepositoriesRemoved) > 0 {
				names := make([]string, 0, len(event.RepositoriesRemoved))
				for _, r := range event.RepositoriesRemoved {
					if trimmed := strings.TrimSpace(r.FullName); trimmed != "" {
						names = append(names, trimmed)
					}
				}
				if err := s.Store.MarkProjectsRemovedByName(ctx, orgID, conn.ID, names); err != nil {
					return "failed", err.Error()
				}
			}
			if err := s.enqueueSync(ctx, orgID, conn.ID); err != nil {
				return "failed", err.Error()
			}
			return "processed", "repository selection changed; sync queued"
		}
	}
	return "ignored", "installation is not connected in this organization"
}

type pushEventSignal struct {
	InstallationID int64
	RepoFullName   string
	DefaultBranch  string
	Branch         string
	After          string
}

func parsePushEventSignal(body []byte) (pushEventSignal, error) {
	var event struct {
		Ref        string `json:"ref"`
		After      string `json:"after"`
		Repository struct {
			FullName      string `json:"full_name"`
			DefaultBranch string `json:"default_branch"`
		} `json:"repository"`
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
	}
	if err := json.Unmarshal(body, &event); err != nil {
		return pushEventSignal{}, err
	}
	branch, isBranch := strings.CutPrefix(event.Ref, "refs/heads/")
	if !isBranch {
		branch = ""
	}
	return pushEventSignal{
		InstallationID: event.Installation.ID,
		RepoFullName:   event.Repository.FullName,
		DefaultBranch:  event.Repository.DefaultBranch,
		Branch:         branch,
		After:          strings.ToLower(event.After),
	}, nil
}

func validGitCommitSHA(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func zeroGitCommitSHA(value string) bool {
	return value != "" && strings.Trim(value, "0") == ""
}

func (s *Server) connectionByInstallationID(ctx context.Context, orgID uuid.UUID, installationID int64) (store.Connection, error) {
	connections, err := s.Store.Connections(ctx, orgID)
	if err != nil {
		return store.Connection{}, err
	}
	for _, conn := range connections {
		if conn.InstallationID != nil && *conn.InstallationID == installationID {
			return conn, nil
		}
	}
	return store.Connection{}, store.ErrNotFound
}

func (s *Server) processPushEvent(ctx context.Context, orgID uuid.UUID, body []byte) (string, string) {
	signal, err := parsePushEventSignal(body)
	if err != nil {
		return "failed", "push payload is invalid: " + err.Error()
	}
	if signal.InstallationID == 0 {
		return "ignored", "push event has no installation context"
	}
	if signal.Branch == "" {
		return "ignored", "push event is not a branch update"
	}
	if signal.After == "" || zeroGitCommitSHA(signal.After) {
		return "ignored", "branch deletion does not create inventory"
	}
	if !validGitCommitSHA(signal.After) {
		return "ignored", "push head is not a usable commit sha"
	}
	if signal.DefaultBranch != "" && signal.Branch != signal.DefaultBranch {
		return "ignored", "push is outside the repository default branch"
	}
	conn, err := s.connectionByInstallationID(ctx, orgID, signal.InstallationID)
	if err != nil {
		if err == store.ErrNotFound {
			return "ignored", "installation is not connected in this organization"
		}
		return "failed", err.Error()
	}
	project, err := s.Store.ProjectByRepo(ctx, orgID, "github", signal.RepoFullName)
	if err != nil {
		if err == store.ErrNotFound {
			if err := s.enqueueSyncTarget(ctx, orgID, conn.ID, signal); err != nil {
				return "failed", err.Error()
			}
			return "processed", "push references an unknown project; targeted repository sync queued"
		}
		return "failed", err.Error()
	}
	defaultBranch := signal.DefaultBranch
	if defaultBranch == "" {
		defaultBranch = project.DefaultBranch
	}
	if signal.Branch != defaultBranch {
		return "ignored", "push is outside the project default branch"
	}
	if project.Status != "active" {
		return "ignored", "project is not active"
	}
	if err := s.enqueueInventoryTarget(ctx, orgID, project.ID, signal.After); err != nil {
		return "failed", err.Error()
	}
	return "processed", "push head recorded; targeted inventory work present"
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
	conn, err := s.connectionByInstallationID(ctx, orgID, event.Installation.ID)
	if err != nil {
		if err == store.ErrNotFound {
			return "ignored", "installation is not connected in this organization"
		}
		return "failed", err.Error()
	}
	if err := s.enqueueSync(ctx, orgID, conn.ID); err != nil {
		return "failed", err.Error()
	}
	return "processed", "repository metadata signal received; sync queued"
}

func (s *Server) findAppForOrg(ctx context.Context, orgID uuid.UUID) (uuid.UUID, error) {
	apps, err := s.Store.AvailableGitHubApps(ctx, orgID)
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

func (s *Server) enqueueSyncTarget(ctx context.Context, orgID, connectionID uuid.UUID, signal pushEventSignal) error {
	payload, _ := json.Marshal(connectionSyncPayload{
		ConnectionID: connectionID.String(),
		InventoryTarget: &connectionInventoryTarget{
			RepoFullName:    signal.RepoFullName,
			Branch:          signal.Branch,
			TargetCommitSHA: signal.After,
		},
	})
	_, err := s.Store.EnqueueJob(ctx, orgID, nil, "connection.sync", payload, 50)
	return err
}
