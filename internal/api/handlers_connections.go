package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/store"
)

func (s *Server) githubAppManifest(c *gin.Context) {
	user, _ := currentUser(c)
	base := s.Cfg.PublicBaseURL
	name := fmt.Sprintf("hexu-%s", user.OrgID.String()[:8])
	// Read-only by default. Pull-request write is intentionally absent until the
	// remediation engine exists and the operator explicitly reconfigures the app.
	manifest := gin.H{
		"name":         name,
		"url":          base,
		"public":       false,
		"redirect_url": base + "/api/v1/github-app/callback",
		"hook_attributes": gin.H{
			"url":    base + "/api/v1/webhooks/github",
			"active": true,
		},
		"default_permissions": gin.H{
			"contents": "read",
			"metadata": "read",
		},
		"default_events": []string{"push", "repository"},
	}
	c.JSON(http.StatusOK, gin.H{"url": "https://github.com/settings/apps/new", "manifest": manifest})
}

func (s *Server) githubAppStatus(c *gin.Context) {
	user, _ := currentUser(c)
	apps, err := s.Store.GitHubApps(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	views := make([]gin.H, 0, len(apps))
	for _, a := range apps {
		views = append(views, gin.H{"id": a.ID, "app_id": a.AppID, "slug": a.Slug, "name": a.Name, "html_url": a.HTMLURL, "created_at": a.CreatedAt})
	}
	c.JSON(http.StatusOK, gin.H{"apps": views})
}

func (s *Server) githubAppCallback(c *gin.Context) {
	user, _ := currentUser(c)
	code := c.Query("code")
	if code == "" {
		fail(c, http.StatusBadRequest, "missing_code", "GitHub returned no conversion code")
		return
	}
	conv, err := github.New(s.Cfg.GitHubAPIURL, "").ConvertManifestCode(c.Request.Context(), code)
	if err != nil {
		fail(c, http.StatusBadGateway, "github_conversion_failed", err.Error())
		return
	}
	pemCT, pemN, err := s.Cipher.Encrypt(conv.PEM)
	if err != nil {
		s.internalError(c, err)
		return
	}
	secCT, secN, err := s.Cipher.Encrypt(conv.WebhookSecret)
	if err != nil {
		s.internalError(c, err)
		return
	}
	stored, err := s.Store.PutGitHubApp(c.Request.Context(), store.GitHubApp{
		OrgID: user.OrgID, AppID: conv.ID, Slug: conv.Slug, Name: conv.Name,
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN,
		HTMLURL: conv.HTMLURL, CreatedBy: user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if _, err := s.Store.PutPendingGitHubConnection(c.Request.Context(), user.OrgID, stored.ID); err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.register", conv.Slug)
	c.Redirect(http.StatusFound, fmt.Sprintf("https://github.com/apps/%s/installations/new", stored.Slug))
}

func (s *Server) syncConnection(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connection id must be a uuid")
		return
	}
	if _, err := s.Store.ConnectionByID(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "connection not found")
			return
		}
		s.internalError(c, err)
		return
	}
	payload, _ := json.Marshal(map[string]string{"connection_id": id.String()})
	job, err := s.Store.EnqueueJob(c.Request.Context(), user.OrgID, nil, "connection.sync", payload, 50)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "connection.sync", id.String())
	c.JSON(http.StatusAccepted, gin.H{"job": job})
}

func (s *Server) disconnectConnection(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connection id must be a uuid")
		return
	}
	if err := s.Store.DisconnectConnection(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "connection not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "connection.disconnect", id.String())
	c.Status(http.StatusNoContent)
}

type connectionInventoryTarget struct {
	RepoFullName    string `json:"repo_full_name"`
	Branch          string `json:"branch"`
	TargetCommitSHA string `json:"target_commit_sha"`
}

type connectionSyncPayload struct {
	ConnectionID    string                     `json:"connection_id"`
	InventoryTarget *connectionInventoryTarget `json:"inventory_target,omitempty"`
}

// ExecuteJob executes the small internal job set implemented in the foundation.
func (s *Server) ExecuteJob(ctx context.Context, job store.Job) error {
	switch job.Type {
	case "connection.sync":
		var payload connectionSyncPayload
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		id, err := uuid.Parse(payload.ConnectionID)
		if err != nil {
			return err
		}
		return s.performConnectionSync(ctx, job.OrgID, id, payload.InventoryTarget)
	case "project.inventory":
		var payload struct {
			ProjectID       string `json:"project_id"`
			TargetCommitSHA string `json:"target_commit_sha"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		id, err := uuid.Parse(payload.ProjectID)
		if err != nil {
			return err
		}
		return s.performProjectInventory(ctx, job.OrgID, id, payload.TargetCommitSHA)
	case "project.dependency.parse":
		return s.performDependencyParse(ctx, job)
	case pushScanJobType:
		return s.performPushScan(ctx, job)
	case "intelligence.sync":
		var payload struct {
			SourceKey string `json:"source_key"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		return s.performIntelligenceSync(ctx, job.OrgID, payload.SourceKey)
	case "github.webhook.process":
		var payload struct {
			DeliveryID string          `json:"delivery_id"`
			Event      string          `json:"event"`
			Payload    json.RawMessage `json:"payload"`
			AppID      string          `json:"app_id"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		return s.processWebhookPayload(ctx, job.OrgID, payload.DeliveryID, payload.Event, payload.Payload, payload.AppID)
	case "provider.webhook.process":
		var payload struct {
			DeliveryID   string          `json:"delivery_id"`
			Provider     string          `json:"provider"`
			ConnectionID string          `json:"connection_id"`
			Event        string          `json:"event"`
			Payload      json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		return s.processProviderWebhookPayload(ctx, job.OrgID, payload.Provider, payload.ConnectionID, payload.DeliveryID, payload.Event, payload.Payload)
	case "notification.scan_event":
		return s.performScanNotificationEvent(ctx, job)
	case "notification.deliver":
		return s.performNotificationDelivery(ctx, job)
	default:
		return fmt.Errorf("unknown job type %q", job.Type)
	}
}

func (s *Server) githubAppForConnection(ctx context.Context, orgID uuid.UUID, conn store.Connection) (*github.App, int64, error) {
	if s.Cipher == nil {
		return nil, 0, errors.New("secret cipher is not configured")
	}
	if conn.GitHubAppID == nil || conn.InstallationID == nil {
		return nil, 0, errors.New("connection has no GitHub installation yet")
	}
	appRow, err := s.Store.GitHubAppByID(ctx, orgID, *conn.GitHubAppID)
	if err != nil {
		return nil, 0, err
	}
	pem, err := s.Cipher.Decrypt(appRow.PEMCiphertext, appRow.PEMNonce)
	if err != nil {
		return nil, 0, err
	}
	app, err := github.NewApp(strconv.FormatInt(appRow.AppID, 10), pem, s.Cfg.GitHubAPIURL)
	if err != nil {
		return nil, 0, err
	}
	return app, *conn.InstallationID, nil
}

func (s *Server) installationClient(ctx context.Context, orgID uuid.UUID, conn store.Connection) (*github.Client, error) {
	app, installationID, err := s.githubAppForConnection(ctx, orgID, conn)
	if err != nil {
		return nil, err
	}
	return app.InstallationClient(ctx, installationID)
}

func validateConnectionInventoryTarget(target *connectionInventoryTarget) error {
	if target == nil {
		return nil
	}
	target.TargetCommitSHA = strings.ToLower(target.TargetCommitSHA)
	if target.RepoFullName == "" || target.Branch == "" || !validGitCommitSHA(target.TargetCommitSHA) {
		return errors.New("connection sync inventory target is invalid")
	}
	return nil
}

func connectionInventoryTargetCommit(target *connectionInventoryTarget, project store.Project) string {
	if target == nil || !strings.EqualFold(target.RepoFullName, project.RepoFullName) || target.Branch != project.DefaultBranch {
		return ""
	}
	return target.TargetCommitSHA
}

func (s *Server) performConnectionSync(ctx context.Context, orgID, connectionID uuid.UUID, inventoryTarget *connectionInventoryTarget) error {
	if err := validateConnectionInventoryTarget(inventoryTarget); err != nil {
		return err
	}
	conn, err := s.Store.ConnectionByID(ctx, orgID, connectionID)
	if err != nil {
		return err
	}
	client, err := s.providerClient(ctx, orgID, conn)
	if err != nil {
		_ = s.Store.SetConnectionState(ctx, conn.ID, "error", err.Error(), false)
		return err
	}
	repos, err := client.ListInstallationRepositories(ctx)
	if err != nil {
		_ = s.Store.SetConnectionState(ctx, conn.ID, "error", err.Error(), false)
		return err
	}
	providerName := conn.Provider
	if providerName == "" {
		providerName = "github"
	}
	seen := make([]string, 0, len(repos))
	projects := make([]store.Project, 0, len(repos))
	for _, repo := range repos {
		seen = append(seen, repo.FullName)
		branch := repo.DefaultBranch
		if branch == "" {
			branch = "main"
		}
		slugInput := repo.FullName
		if providerName != "github" {
			slugInput = providerName + "-" + repo.FullName
		}
		project, err := s.Store.UpsertProject(ctx, store.Project{
			OrgID: orgID, ConnectionID: &conn.ID, Slug: slugify(slugInput), Name: repo.Name,
			Provider: providerName, RepoFullName: repo.FullName, RepoURL: repo.HTMLURL,
			DefaultBranch: branch, Private: repo.Private, Archived: repo.Archived, Status: "active",
		})
		if err != nil {
			return err
		}
		projects = append(projects, project)
	}
	// Guard against wiping all active projects on transient empty provider listings
	// (explicit installation_repositories.removed webhooks handle targeted removals).
	if len(seen) > 0 {
		if err := s.Store.MarkMissingProjects(ctx, orgID, conn.ID, seen); err != nil {
			return err
		}
	}
	if err := s.Store.SetConnectionState(ctx, conn.ID, "connected", "", true); err != nil {
		return err
	}
	for _, project := range projects {
		if err := s.enqueueInventoryTarget(ctx, orgID, project.ID, connectionInventoryTargetCommit(inventoryTarget, project)); err != nil {
			s.Log.Warn("enqueue project inventory after repository sync",
				zap.String("project_id", project.ID.String()),
				zap.String("repository", project.RepoFullName),
				zap.Error(err))
			s.Store.Audit(ctx, orgID, nil, "project.inventory.enqueue_failed", project.ID.String())
		}
	}
	return nil
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(v string) string {
	v = strings.ToLower(strings.ReplaceAll(v, "/", "-"))
	v = strings.Trim(nonSlug.ReplaceAllString(v, "-"), "-")
	if v == "" {
		return "repository"
	}
	if len(v) > 80 {
		v = strings.Trim(v[:80], "-")
	}
	return v
}
