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
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/store"
)

type webhookSecret struct {
	value    string
	orgID    uuid.UUID
	appID    uuid.UUID
	slug     string
	isShared bool
}

const webhookSecretCacheTTL = 60 * time.Second

// webhookSecrets returns decrypted GitHub App webhook secrets, cached for
// webhookSecretCacheTTL so an incoming webhook does not re-query and
// AES-GCM-decrypt every registered app. invalidateWebhookSecretCache drops
// the cache immediately when app registrations change.
func (s *Server) webhookSecrets(ctx context.Context) []webhookSecret {
	s.webhookSecretMu.Lock()
	defer s.webhookSecretMu.Unlock()
	if s.webhookSecretCache != nil && time.Since(s.webhookSecretCachedAt) < webhookSecretCacheTTL {
		return append([]webhookSecret(nil), s.webhookSecretCache...)
	}
	rows, err := s.Store.AllGitHubApps(ctx)
	if err != nil {
		return nil
	}
	out := make([]webhookSecret, 0, len(rows))
	for _, row := range rows {
		if secret, err := s.Cipher.Decrypt(row.SecretCiphertext, row.SecretNonce); err == nil && secret != "" {
			out = append(out, webhookSecret{
				value: secret, orgID: row.OrgID, appID: row.ID, slug: row.Slug, isShared: row.IsShared,
			})
		}
	}
	s.webhookSecretCache = out
	s.webhookSecretCachedAt = time.Now()
	return append([]webhookSecret(nil), out...)
}

func (s *Server) invalidateWebhookSecretCache() {
	s.webhookSecretMu.Lock()
	defer s.webhookSecretMu.Unlock()
	s.webhookSecretCache = nil
	s.webhookSecretCachedAt = time.Time{}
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

	fastIgnored := false
	initialStatus := "received"
	initialDetail := ""
	payloadToStore := json.RawMessage(body)
	if targetOrgID == nil {
		initialStatus = "ignored"
		initialDetail = "shared GitHub App installation awaits authenticated setup callback"
	} else if ignored, detail := classifyIgnoredGitHubWebhook(event, body, matched.slug); ignored {
		fastIgnored = true
		initialStatus = "ignored"
		initialDetail = detail
		payloadToStore = json.RawMessage("{}")
	}
	scopeKey := matched.appID.String()
	deliveryUUID := uuid.New()
	if targetOrgID == nil || fastIgnored {
		row, err := s.Store.PutWebhookDelivery(ctx, store.WebhookDelivery{
			ID: deliveryUUID, OrgID: targetOrgID, Provider: "github", ScopeKey: scopeKey,
			DeliveryID: deliveryID, Event: event,
			Payload: payloadToStore, SignatureOK: true, Status: initialStatus,
			Detail: initialDetail,
		})
		if err != nil {
			s.internalError(c, err)
			return
		}
		if targetOrgID == nil {
			c.JSON(http.StatusAccepted, gin.H{"ok": true, "ignored": true})
			return
		}
		if row.ProcessedAt == nil && row.Status == "ignored" {
			_ = s.Store.UpdateWebhookDelivery(ctx, row.ID, "ignored", initialDetail)
			c.JSON(http.StatusAccepted, gin.H{"ok": true, "ignored": true})
			return
		}
		c.JSON(http.StatusAccepted, gin.H{"ok": true, "duplicate": true})
		return
	}
	payload, _ := json.Marshal(map[string]any{"delivery_id": deliveryUUID.String(), "event": event, "payload": json.RawMessage(body), "app_id": matched.appID.String()})
	_, _, enqueued, err := s.Store.RecordWebhookDeliveryAndEnqueue(ctx, store.WebhookDelivery{
		ID: deliveryUUID, OrgID: targetOrgID, Provider: "github", ScopeKey: scopeKey,
		DeliveryID: deliveryID, Event: event,
		Payload: payloadToStore, SignatureOK: true, Status: "received",
	}, "github.webhook.process", payload, 25)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !enqueued {
		c.JSON(http.StatusAccepted, gin.H{"ok": true, "duplicate": true})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"ok": true})
}

func classifyIgnoredGitHubWebhook(event string, body []byte, appSlug string) (bool, string) {
	switch event {
	case "installation", "installation_repositories", "repository":
		return false, ""
	case "push":
		sig, err := parsePushEventSignal(body)
		if err != nil {
			return false, ""
		}
		if sig.InstallationID == 0 {
			return true, "push event has no installation context"
		}
		if sig.Branch == "" {
			return true, "push event is not a branch update"
		}
		if sig.After == "" || zeroGitCommitSHA(sig.After) {
			return true, "branch deletion does not create inventory"
		}
		if !validGitCommitSHA(sig.After) {
			return true, "push head is not a usable commit sha"
		}
		if sig.DefaultBranch != "" && sig.Branch != sig.DefaultBranch {
			return true, "push is outside the repository default branch"
		}
		return false, ""
	case "pull_request":
		var prEvent struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(body, &prEvent); err != nil || prEvent.Action == "" {
			return false, ""
		}
		if prEvent.Action != "closed" && prEvent.Action != "reopened" {
			return true, "pull_request action recorded"
		}
		return false, ""
	case "issues":
		var issueEvent struct {
			Action string `json:"action"`
			Issue  struct {
				PullRequest json.RawMessage `json:"pull_request"`
			} `json:"issue"`
		}
		if err := json.Unmarshal(body, &issueEvent); err != nil || issueEvent.Action == "" {
			return false, ""
		}
		if len(issueEvent.Issue.PullRequest) > 0 && string(issueEvent.Issue.PullRequest) != "null" {
			return true, "issue event belongs to a pull request"
		}
		if issueEvent.Action != "closed" && issueEvent.Action != "reopened" {
			return true, "issue action recorded"
		}
		return false, ""
	case "issue_comment":
		var commentEvent struct {
			Action string `json:"action"`
			Issue  struct {
				PullRequest json.RawMessage `json:"pull_request"`
			} `json:"issue"`
			Comment struct {
				Body              string `json:"body"`
				AuthorAssociation string `json:"author_association"`
				User              struct {
					Login string `json:"login"`
					Type  string `json:"type"`
				} `json:"user"`
			} `json:"comment"`
		}
		if err := json.Unmarshal(body, &commentEvent); err != nil || commentEvent.Action == "" {
			return false, ""
		}
		if commentEvent.Action != "created" {
			return true, "comment action recorded"
		}
		if len(commentEvent.Issue.PullRequest) == 0 || string(commentEvent.Issue.PullRequest) == "null" {
			return true, "comment is not on a pull request"
		}
		login := strings.TrimSpace(commentEvent.Comment.User.Login)
		if strings.EqualFold(commentEvent.Comment.User.Type, "Bot") || strings.HasSuffix(strings.ToLower(login), "[bot]") {
			return true, "ignoring bot comment"
		}
		switch strings.ToUpper(strings.TrimSpace(commentEvent.Comment.AuthorAssociation)) {
		case "OWNER", "MEMBER", "COLLABORATOR":
		default:
			return true, "commenter does not have repository maintainer association"
		}
		if parseHexuPRCommand(commentEvent.Comment.Body, appSlug) == "" {
			return true, "comment does not contain a supported @hexu command"
		}
		return false, ""
	default:
		return true, "event is recorded but has no implemented action"
	}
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
	case "pull_request":
		status, detail = s.processPullRequestEvent(ctx, orgID, body)
	case "issues":
		status, detail = s.processIssuesEvent(ctx, orgID, body)
	case "issue_comment":
		status, detail = s.processIssueCommentEvent(ctx, orgID, body, appIDText)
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

// validGitCommitSHA accepts lowercase 40-hex SHA-1 commits, the only object
// format HEXU's providers and scan contract support.
func validGitCommitSHA(value string) bool {
	return store.ValidCommitSHA(value)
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
	instanceKey := store.InstanceKeyForConnection("github", conn.BaseURL)
	project, err := s.Store.ProjectByRepoInstance(ctx, orgID, "github", instanceKey, signal.RepoFullName)
	if errors.Is(err, store.ErrNotFound) {
		project, err = s.Store.ProjectByRepo(ctx, orgID, "github", signal.RepoFullName)
	}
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
	active, err := s.Store.HasActiveConnectionSyncJob(ctx, orgID, connectionID)
	if err != nil {
		return err
	}
	if active {
		return nil
	}
	payload, _ := json.Marshal(map[string]string{"connection_id": connectionID.String()})
	_, err = s.Store.EnqueueJob(ctx, orgID, nil, "connection.sync", payload, 50)
	return err
}

func (s *Server) processPullRequestEvent(ctx context.Context, orgID uuid.UUID, body []byte) (string, string) {
	var event struct {
		Action      string `json:"action"`
		PullRequest struct {
			Number int    `json:"number"`
			State  string `json:"state"`
			Merged bool   `json:"merged"`
		} `json:"pull_request"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &event); err != nil {
		return "failed", "pull_request payload is invalid: " + err.Error()
	}
	if event.Action != "closed" && event.Action != "reopened" {
		return "ignored", "pull_request action recorded"
	}
	project, err := s.Store.ProjectByRepo(ctx, orgID, "github", event.Repository.FullName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "ignored", "repository is not tracked in this organization"
		}
		return "failed", err.Error()
	}
	it, err := s.Store.GitHubAutomationItemByExternalNumber(ctx, orgID, project.ID, "pull_request", event.PullRequest.Number)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "ignored", "pull request is not managed by HEXU automation"
		}
		return "failed", err.Error()
	}
	now := time.Now().UTC()
	nextStatus := "open"
	var closedAt *time.Time
	if event.PullRequest.Merged {
		nextStatus = "merged"
		closedAt = &now
	} else if event.Action == "closed" || strings.EqualFold(event.PullRequest.State, "closed") {
		nextStatus = "closed"
		closedAt = &now
	}
	if err := s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, nextStatus, closedAt, ""); err != nil {
		return "failed", err.Error()
	}
	if nextStatus != "open" && hexuManagedBranch(it.BranchName) {
		if ghClient, owner, repo, cliErr := s.projectGitHubClient(ctx, orgID, project); cliErr == nil {
			bestEffortDeleteSecurityBranch(ctx, ghClient, owner, repo, it.BranchName)
		}
	}
	s.Store.Audit(ctx, orgID, nil, "automation.webhook_pr", fmt.Sprintf("%s#%d status=%s", project.RepoFullName, it.ExternalNumber, nextStatus))
	return "processed", fmt.Sprintf("pull request #%d status synchronized to %s", it.ExternalNumber, nextStatus)
}

func (s *Server) processIssuesEvent(ctx context.Context, orgID uuid.UUID, body []byte) (string, string) {
	var event struct {
		Action string `json:"action"`
		Issue  struct {
			Number      int             `json:"number"`
			State       string          `json:"state"`
			PullRequest json.RawMessage `json:"pull_request"`
		} `json:"issue"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &event); err != nil {
		return "failed", "issues payload is invalid: " + err.Error()
	}
	if len(event.Issue.PullRequest) > 0 && string(event.Issue.PullRequest) != "null" {
		return "ignored", "issue event belongs to a pull request"
	}
	if event.Action != "closed" && event.Action != "reopened" {
		return "ignored", "issue action recorded"
	}
	project, err := s.Store.ProjectByRepo(ctx, orgID, "github", event.Repository.FullName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "ignored", "repository is not tracked in this organization"
		}
		return "failed", err.Error()
	}
	it, err := s.Store.GitHubAutomationItemByExternalNumber(ctx, orgID, project.ID, "issue", event.Issue.Number)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "ignored", "issue is not managed by HEXU automation"
		}
		return "failed", err.Error()
	}
	now := time.Now().UTC()
	nextStatus := "open"
	var closedAt *time.Time
	if event.Action == "closed" || strings.EqualFold(event.Issue.State, "closed") {
		nextStatus = "closed"
		closedAt = &now
	}
	if err := s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, nextStatus, closedAt, ""); err != nil {
		return "failed", err.Error()
	}
	s.Store.Audit(ctx, orgID, nil, "automation.webhook_issue", fmt.Sprintf("%s#%d status=%s", project.RepoFullName, it.ExternalNumber, nextStatus))
	return "processed", fmt.Sprintf("issue #%d status synchronized to %s", it.ExternalNumber, nextStatus)
}

func parseHexuPRCommand(commentBody, appSlug string) string {
	prefixes := []string{"@hexu"}
	if slug := strings.ToLower(strings.TrimSpace(appSlug)); slug != "" && slug != "hexu" {
		prefixes = append(prefixes, "@"+slug, "@"+slug+"[bot]")
	}
	for _, rawLine := range strings.Split(commentBody, "\n") {
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		for _, prefix := range prefixes {
			if !strings.HasPrefix(lower, prefix) {
				continue
			}
			after := lower[len(prefix):]
			if len(after) == 0 || (after[0] != ' ' && after[0] != '\t' && after[0] != ':' && after[0] != ',') {
				continue
			}
			rest := strings.TrimSpace(strings.TrimLeft(after, " \t:,"))
			if rest == "" {
				continue
			}
			cmd := strings.Fields(rest)[0]
			cmd = strings.TrimRight(cmd, ".,:;!?")
			switch cmd {
			case "rebase", "recreate", "close", "ignore":
				return cmd
			}
		}
	}
	return ""
}

func (s *Server) processIssueCommentEvent(ctx context.Context, orgID uuid.UUID, body []byte, appIDText string) (string, string) {
	var event struct {
		Action string `json:"action"`
		Issue  struct {
			Number      int             `json:"number"`
			State       string          `json:"state"`
			PullRequest json.RawMessage `json:"pull_request"`
		} `json:"issue"`
		Comment struct {
			Body              string `json:"body"`
			AuthorAssociation string `json:"author_association"`
			User              struct {
				Login string `json:"login"`
				Type  string `json:"type"`
			} `json:"user"`
		} `json:"comment"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &event); err != nil {
		return "failed", "issue_comment payload is invalid: " + err.Error()
	}
	if event.Action != "created" {
		return "ignored", "comment action recorded"
	}
	if len(event.Issue.PullRequest) == 0 || string(event.Issue.PullRequest) == "null" {
		return "ignored", "comment is not on a pull request"
	}
	senderLogin := strings.TrimSpace(event.Comment.User.Login)
	if strings.EqualFold(event.Comment.User.Type, "Bot") || strings.HasSuffix(strings.ToLower(senderLogin), "[bot]") {
		return "ignored", "ignoring bot comment"
	}
	switch strings.ToUpper(strings.TrimSpace(event.Comment.AuthorAssociation)) {
	case "OWNER", "MEMBER", "COLLABORATOR":
	default:
		return "ignored", "commenter does not have repository maintainer association"
	}
	var appSlug string
	if parsedAppID, err := uuid.Parse(appIDText); err == nil {
		if appRow, appErr := s.Store.GitHubAppByID(ctx, orgID, parsedAppID); appErr == nil {
			appSlug = appRow.Slug
		}
	}
	cmd := parseHexuPRCommand(event.Comment.Body, appSlug)
	if cmd == "" {
		return "ignored", "comment does not contain a supported @hexu command"
	}

	project, err := s.Store.ProjectByRepo(ctx, orgID, "github", event.Repository.FullName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "ignored", "repository is not tracked in this organization"
		}
		return "failed", err.Error()
	}
	it, err := s.Store.GitHubAutomationItemByExternalNumber(ctx, orgID, project.ID, "pull_request", event.Issue.Number)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "ignored", "pull request is not managed by HEXU automation"
		}
		return "failed", err.Error()
	}
	ghClient, owner, repo, err := s.projectGitHubClient(ctx, orgID, project)
	if err != nil {
		return "failed", fmt.Sprintf("github connection unavailable: %v", err)
	}
	// author_association describes a relationship, not a permission: a
	// read-only collaborator still reports COLLABORATOR. Check the real role.
	required, requiredName := 3, "write"
	if cmd == "ignore" {
		required, requiredName = 4, "maintain"
	}
	role, err := ghClient.RepositoryRole(ctx, owner, repo, senderLogin)
	if err != nil {
		return "failed", fmt.Sprintf("could not verify @%s repository permission: %v", senderLogin, err)
	}
	if role < required {
		_ = ghClient.CreateIssueComment(ctx, owner, repo, it.ExternalNumber,
			fmt.Sprintf("@%s `@hexu %s` requires %s access to this repository.", senderLogin, cmd, requiredName))
		return "ignored", fmt.Sprintf("@%s lacks %s permission for %s", senderLogin, requiredName, cmd)
	}
	return s.executePRCommand(ctx, orgID, project, it, ghClient, owner, repo, cmd, senderLogin)
}

// hexuIgnoreDeferral is how long `@hexu ignore` suppresses fix PRs before the
// findings resurface for a fresh decision.
const hexuIgnoreDeferral = 90 * 24 * time.Hour

func (s *Server) executePRCommand(
	ctx context.Context,
	orgID uuid.UUID,
	project store.Project,
	it store.GitHubAutomationItem,
	ghClient *github.Client,
	owner, repo, cmd, senderLogin string,
) (string, string) {
	now := time.Now().UTC()
	switch cmd {
	case "rebase", "recreate":
		var refreshed store.GitHubAutomationItem
		var execErr error
		if strings.HasPrefix(it.DedupKey, "pr:group:") {
			slug := strings.TrimPrefix(it.DedupKey, "pr:group:")
			refreshed, _, _, _, _, _, _, execErr = s.executeOpenGroupedSecurityPR(ctx, orgID, uuid.Nil, project, slug, nil)
		} else {
			refreshed, _, _, _, _, execErr = s.executeOpenSecurityPR(
				ctx, orgID, uuid.Nil, project,
				it.PackageName, it.Ecosystem, it.SourcePath, it.TargetVersion, it.VulnerabilityIDs,
			)
		}
		if execErr != nil {
			_ = ghClient.CreateIssueComment(ctx, owner, repo, it.ExternalNumber,
				fmt.Sprintf("Could not %s this PR: %v", cmd, execErr))
			return "failed", execErr.Error()
		}
		shortSHA := refreshed.CommitSHA
		if len(shortSHA) > 7 {
			shortSHA = shortSHA[:7]
		}
		_ = ghClient.CreateIssueComment(ctx, owner, repo, it.ExternalNumber,
			fmt.Sprintf("Rebased against `%s` (`%s`) as requested by @%s.", refreshed.BaseBranch, shortSHA, senderLogin))
		s.Store.Audit(ctx, orgID, nil, "automation.pr_command_rebase", fmt.Sprintf("%s#%d by=%s", project.RepoFullName, it.ExternalNumber, senderLogin))
		return "processed", fmt.Sprintf("rebased PR #%d", it.ExternalNumber)

	case "close":
		_ = ghClient.CreateIssueComment(ctx, owner, repo, it.ExternalNumber,
			fmt.Sprintf("Closing this PR and cleaning up branch `%s` as requested by @%s.", it.BranchName, senderLogin))
		if _, err := ghClient.ClosePullRequest(ctx, owner, repo, it.ExternalNumber); err != nil {
			return "failed", err.Error()
		}
		bestEffortDeleteSecurityBranch(ctx, ghClient, owner, repo, it.BranchName)
		if err := s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "closed", &now, ""); err != nil {
			return "failed", err.Error()
		}
		s.Store.Audit(ctx, orgID, nil, "automation.pr_command_close", fmt.Sprintf("%s#%d by=%s", project.RepoFullName, it.ExternalNumber, senderLogin))
		return "processed", fmt.Sprintf("closed PR #%d", it.ExternalNumber)

	case "ignore":
		findings, err := s.allProjectFindings(ctx, orgID, project.ID)
		if err != nil {
			return "failed", err.Error()
		}
		fpSet := map[string]bool{}
		for _, fp := range it.FindingFingerprints {
			fpSet[fp] = true
		}
		vulnSet := map[string]bool{}
		for _, v := range it.VulnerabilityIDs {
			vulnSet[v] = true
		}
		ignoredIDs := []string{}
		ignoredSeen := map[string]bool{}
		// Ignoring a fix is a risk decision, not evidence of non-exploitability:
		// record it as a time-boxed OpenVEX `affected` deferral, never `not_affected`.
		expires := now.Add(hexuIgnoreDeferral)
		detail := fmt.Sprintf("Fix deferred via `@hexu ignore` on GitHub PR #%d by @%s", it.ExternalNumber, senderLogin)
		action := fmt.Sprintf("Risk accepted by @%s; HEXU suppresses automated fix PRs for this finding until %s.", senderLogin, expires.Format("2006-01-02"))
		for _, f := range findings {
			if !fpSet[f.Fingerprint] && (!strings.EqualFold(f.PackageName, it.PackageName) || !vulnSet[f.VulnerabilityID]) {
				continue
			}
			if _, upErr := s.Store.UpsertFindingAssessment(ctx, store.FindingAssessment{
				OrgID:           orgID,
				ProjectID:       project.ID,
				Fingerprint:     f.Fingerprint,
				VulnerabilityID: f.VulnerabilityID,
				PackagePURL:     f.PackagePURL,
				SourcePath:      f.SourcePath,
				State:           "affected",
				Detail:          detail,
				ActionStatement: action,
				ExpiresAt:       &expires,
			}); upErr != nil {
				return "failed", upErr.Error()
			}
			if !ignoredSeen[f.VulnerabilityID] {
				ignoredSeen[f.VulnerabilityID] = true
				ignoredIDs = append(ignoredIDs, f.VulnerabilityID)
			}
		}
		comment := fmt.Sprintf("Deferred %d advisory finding(s) until %s as requested by @%s (%s), and closed this PR. They are recorded as OpenVEX `affected` (risk accepted), not `not_affected`.",
			len(ignoredIDs), expires.Format("2006-01-02"), senderLogin, strings.Join(ignoredIDs, ", "))
		if len(ignoredIDs) == 0 {
			comment = fmt.Sprintf("No active findings matched PR #%d; closing PR as requested by @%s.", it.ExternalNumber, senderLogin)
		} else if policy, polErr := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID); polErr != nil || automationConfidential(policy, project) {
			comment = fmt.Sprintf("Dismissed this update in HEXU as requested by @%s, and closed this PR.", senderLogin)
		}
		_ = ghClient.CreateIssueComment(ctx, owner, repo, it.ExternalNumber, comment)
		if _, err := ghClient.ClosePullRequest(ctx, owner, repo, it.ExternalNumber); err != nil {
			return "failed", err.Error()
		}
		bestEffortDeleteSecurityBranch(ctx, ghClient, owner, repo, it.BranchName)
		if err := s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "closed", &now, ""); err != nil {
			return "failed", err.Error()
		}
		s.Store.Audit(ctx, orgID, nil, "automation.pr_command_ignore", fmt.Sprintf("%s#%d ignored=%d by=%s", project.RepoFullName, it.ExternalNumber, len(ignoredIDs), senderLogin))
		return "processed", fmt.Sprintf("ignored %d advisories and closed PR #%d", len(ignoredIDs), it.ExternalNumber)
	default:
		return "ignored", "unsupported command"
	}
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
