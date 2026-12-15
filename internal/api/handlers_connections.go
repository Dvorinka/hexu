package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/store"
)

const (
	ghAppStateDomain = "hexu-gh-state-v1:"
	ghAppStateTTL    = 15 * time.Minute
)

type githubAppFlowState struct {
	Kind     string    `json:"k"`
	OrgID    uuid.UUID `json:"o"`
	UserID   uuid.UUID `json:"u"`
	AppID    uuid.UUID `json:"a,omitempty"`
	Shared   bool      `json:"s,omitempty"`
	Public   bool      `json:"p,omitempty"`
	IssuedAt int64     `json:"t"`
	Nonce    string    `json:"n"`
}

func signGitHubAppState(secret []byte, st githubAppFlowState) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("state signing secret is not configured")
	}
	var nonceBytes [12]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", err
	}
	st.Nonce = hex.EncodeToString(nonceBytes[:])
	if st.IssuedAt == 0 {
		st.IssuedAt = time.Now().Unix()
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(ghAppStateDomain))
	_, _ = mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

func verifyGitHubAppState(secret []byte, token, expectedKind string, orgID, userID uuid.UUID, now time.Time) (githubAppFlowState, error) {
	if len(secret) == 0 {
		return githubAppFlowState{}, errors.New("state signing secret is not configured")
	}
	payload, sigText, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || payload == "" || sigText == "" {
		return githubAppFlowState{}, errors.New("malformed state token")
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil {
		return githubAppFlowState{}, errors.New("invalid state signature")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(ghAppStateDomain))
	_, _ = mac.Write([]byte(payload))
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return githubAppFlowState{}, errors.New("state signature mismatch")
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return githubAppFlowState{}, errors.New("invalid state encoding")
	}
	var st githubAppFlowState
	if err := json.Unmarshal(raw, &st); err != nil {
		return githubAppFlowState{}, errors.New("invalid state payload")
	}
	if st.Kind != expectedKind || st.OrgID != orgID || st.UserID != userID {
		return githubAppFlowState{}, errors.New("state binding mismatch")
	}
	if st.IssuedAt <= 0 || now.Sub(time.Unix(st.IssuedAt, 0)) > ghAppStateTTL {
		return githubAppFlowState{}, errors.New("state expired")
	}
	return st, nil
}

// githubHTMLBase derives the browser-facing GitHub/GHES origin from the
// configured API URL (https://api.github.com -> https://github.com;
// https://ghe.example.com/api/v3 -> https://ghe.example.com) so manifest and
// installation links land on the configured Enterprise host, not github.com.
func (s *Server) githubHTMLBase() string {
	raw := ""
	if s.Cfg != nil {
		raw = strings.TrimSpace(s.Cfg.GitHubAPIURL)
	}
	if raw == "" {
		return "https://github.com"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "https://github.com"
	}
	host := u.Hostname()
	if strings.EqualFold(host, "api.github.com") {
		host = "github.com"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	if port := u.Port(); port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func (s *Server) githubAppHTMLBase(a store.GitHubApp) string {
	if html := strings.TrimSpace(a.HTMLURL); html != "" {
		if u, err := url.Parse(html); err == nil && u.Hostname() != "" {
			scheme := strings.ToLower(u.Scheme)
			if scheme == "" {
				scheme = "https"
			}
			if port := u.Port(); port != "" {
				return scheme + "://" + u.Hostname() + ":" + port
			}
			return scheme + "://" + u.Hostname()
		}
	}
	return s.githubHTMLBase()
}

func (s *Server) githubAppView(a store.GitHubApp, viewerOrgID uuid.UUID) gin.H {
	webhookBase := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	view := gin.H{
		"id":                 a.ID,
		"app_id":             a.AppID,
		"slug":               a.Slug,
		"name":               a.Name,
		"html_url":           a.HTMLURL,
		"connect_url":        "/api/v1/github-app/install?app_id=" + url.QueryEscape(a.ID.String()),
		"webhook_url":        webhookBase + "/api/v1/webhooks/github",
		"has_webhook_secret": len(a.SecretCiphertext) > 0,
		"has_oauth_client":   a.ClientID != "" && len(a.ClientSecretCiphertext) > 0,
		"is_shared":          a.IsShared,
		"public":             a.Public,
		"owned_by_org":       a.OrgID == viewerOrgID,
		"created_at":         a.CreatedAt,
	}
	if a.Slug != "" {
		escapedSlug := url.PathEscape(a.Slug)
		htmlBase := s.githubAppHTMLBase(a)
		view["install_url"] = htmlBase + "/apps/" + escapedSlug + "/installations/new"
		view["settings_url"] = htmlBase + "/settings/apps/" + escapedSlug
	}
	return view
}

func (s *Server) githubAppManifest(c *gin.Context) {
	user, _ := currentUser(c)
	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	existing, err := s.Store.GitHubApps(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	name := fmt.Sprintf("hexu-%s", user.OrgID.String()[:8])
	if len(existing) > 0 {
		var suffix [2]byte
		_, _ = rand.Read(suffix[:])
		name = fmt.Sprintf("%s-%s", name, hex.EncodeToString(suffix[:]))
	}
	isShared := strings.EqualFold(strings.TrimSpace(c.Query("shared")), "true")
	isPublic := isShared || strings.EqualFold(strings.TrimSpace(c.Query("public")), "true")
	installCallback := base + "/api/v1/github-app/install/callback"
	manifest := gin.H{
		"name":                     name,
		"description":              "Self-hosted dependency intelligence, SBOM, vulnerability triage, and approval-gated update control plane.",
		"url":                      base,
		"public":                   isPublic,
		"redirect_url":             base + "/api/v1/github-app/callback",
		"callback_urls":            []string{installCallback},
		"setup_url":                installCallback,
		"setup_on_update":          true,
		"request_oauth_on_install": true,
		"hook_attributes": gin.H{
			"url":    base + "/api/v1/webhooks/github",
			"active": true,
		},
		"default_permissions": gin.H{
			"contents":      "write",
			"issues":        "write",
			"metadata":      "read",
			"pull_requests": "write",
		},
		"default_events": []string{"push", "repository", "pull_request", "issues", "issue_comment"},
	}
	createURL := s.githubHTMLBase() + "/settings/apps/new"
	if len(s.Cfg.SecretKey) > 0 {
		state, err := signGitHubAppState(s.Cfg.SecretKey, githubAppFlowState{
			Kind:   "manifest",
			OrgID:  user.OrgID,
			UserID: user.ID,
			Shared: isShared,
			Public: isPublic,
		})
		if err != nil {
			s.internalError(c, err)
			return
		}
		createURL += "?state=" + url.QueryEscape(state)
	}
	c.JSON(http.StatusOK, gin.H{"url": createURL, "manifest": manifest})
}

func (s *Server) githubAppStatus(c *gin.Context) {
	user, _ := currentUser(c)
	apps, err := s.Store.AvailableGitHubApps(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	views := make([]gin.H, 0, len(apps))
	for _, a := range apps {
		views = append(views, s.githubAppView(a, user.OrgID))
	}
	conns, err := s.Store.Connections(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	ghConns := make([]store.Connection, 0, len(conns))
	for _, conn := range conns {
		if conn.Provider == "github" {
			ghConns = append(ghConns, conn)
		}
	}
	c.JSON(http.StatusOK, gin.H{"apps": views, "connections": ghConns})
}

func (s *Server) registerGitHubApp(c *gin.Context) {
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unconfigured", "secret encryption cipher is not configured")
		return
	}
	user, _ := currentUser(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	var req struct {
		AppID         int64  `json:"app_id"`
		PrivateKeyPEM string `json:"private_key_pem"`
		WebhookSecret string `json:"webhook_secret"`
		ClientID      string `json:"client_id"`
		ClientSecret  string `json:"client_secret"`
		IsShared      bool   `json:"is_shared"`
		Public        bool   `json:"public"`
		Slug          string `json:"slug"`
		Name          string `json:"name"`
		HTMLURL       string `json:"html_url"`
		Reconcile     *bool  `json:"reconcile"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "app_id and private_key_pem are required")
		return
	}
	req.PrivateKeyPEM = strings.TrimSpace(req.PrivateKeyPEM)
	req.ClientID = strings.TrimSpace(req.ClientID)
	req.ClientSecret = strings.TrimSpace(req.ClientSecret)
	req.Slug = strings.TrimSpace(req.Slug)
	req.Name = strings.TrimSpace(req.Name)
	req.HTMLURL = strings.TrimSpace(req.HTMLURL)
	if req.AppID <= 0 || req.PrivateKeyPEM == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "positive app_id and private_key_pem are required")
		return
	}
	if len(req.Slug) > 160 || len(req.Name) > 160 || len(req.HTMLURL) > 512 || len(req.ClientID) > 160 || len(req.ClientSecret) > 512 {
		fail(c, http.StatusBadRequest, "invalid_body", "app metadata fields exceed allowed length")
		return
	}
	if req.HTMLURL != "" && !strings.HasPrefix(req.HTMLURL, "https://") && !strings.HasPrefix(req.HTMLURL, "http://") {
		fail(c, http.StatusBadRequest, "invalid_body", "html_url must be an http or https URL")
		return
	}

	ghApp, err := github.NewApp(strconv.FormatInt(req.AppID, 10), req.PrivateKeyPEM, s.Cfg.GitHubAPIURL)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_private_key", err.Error())
		return
	}
	meta, err := ghApp.GetMetadata(c.Request.Context())
	if err != nil {
		fail(c, http.StatusBadGateway, "github_app_verification_failed", "failed to verify GitHub App credentials against GitHub API: "+err.Error())
		return
	}
	if meta.ID != 0 && meta.ID != req.AppID {
		fail(c, http.StatusBadRequest, "app_id_mismatch", fmt.Sprintf("GitHub returned app_id %d which does not match requested app_id %d", meta.ID, req.AppID))
		return
	}
	slug := meta.Slug
	if slug == "" {
		slug = req.Slug
	}
	if slug == "" {
		slug = fmt.Sprintf("github-app-%d", req.AppID)
	}
	name := meta.Name
	if name == "" {
		name = req.Name
	}
	if name == "" {
		name = slug
	}
	htmlURL := meta.HTMLURL
	if htmlURL == "" {
		htmlURL = req.HTMLURL
	}
	if htmlURL == "" {
		htmlURL = s.githubHTMLBase() + "/apps/" + url.PathEscape(slug)
	}

	pemCT, pemN, err := s.Cipher.Encrypt(req.PrivateKeyPEM)
	if err != nil {
		s.internalError(c, err)
		return
	}
	existingApps, err := s.Store.GitHubApps(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	var existing *store.GitHubApp
	for i := range existingApps {
		if existingApps[i].AppID == req.AppID {
			existing = &existingApps[i]
			break
		}
	}

	var secCT, secN []byte
	if req.WebhookSecret != "" {
		secCT, secN, err = s.Cipher.Encrypt(req.WebhookSecret)
		if err != nil {
			s.internalError(c, err)
			return
		}
	} else if existing != nil && len(existing.SecretCiphertext) > 0 {
		secCT, secN = existing.SecretCiphertext, existing.SecretNonce
	} else {
		secCT, secN, err = s.Cipher.Encrypt("")
		if err != nil {
			s.internalError(c, err)
			return
		}
	}

	clientID := req.ClientID
	if clientID == "" && existing != nil {
		clientID = existing.ClientID
	}
	var clientSecCT, clientSecN []byte
	if req.ClientSecret != "" {
		clientSecCT, clientSecN, err = s.Cipher.Encrypt(req.ClientSecret)
		if err != nil {
			s.internalError(c, err)
			return
		}
	} else if existing != nil && len(existing.ClientSecretCiphertext) > 0 {
		clientSecCT, clientSecN = existing.ClientSecretCiphertext, existing.ClientSecretNonce
	}

	isShared := req.IsShared
	isPublic := req.Public || isShared
	if isShared && (clientID == "" || len(clientSecCT) == 0) {
		fail(c, http.StatusBadRequest, "oauth_required_for_shared_app", "client_id and client_secret are required when sharing a GitHub App across organizations")
		return
	}

	stored, err := s.Store.PutGitHubApp(c.Request.Context(), store.GitHubApp{
		OrgID: user.OrgID, AppID: req.AppID, Slug: slug, Name: name,
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN,
		ClientID: clientID, ClientSecretCiphertext: clientSecCT, ClientSecretNonce: clientSecN,
		IsShared: isShared, Public: isPublic,
		HTMLURL: htmlURL, CreatedBy: user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if stored.ID != uuid.Nil {
		s.invalidateGitHubAppCache(stored.ID)
	}
	s.invalidateWebhookSecretCache()
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.register", stored.Slug)

	shouldReconcile := (req.Reconcile == nil || *req.Reconcile) && !isShared
	conns := []store.Connection{}
	jobs := []store.Job{}
	if shouldReconcile {
		res, err := s.reconcileOneGitHubAppWithClient(c.Request.Context(), user.OrgID, stored, ghApp, meta, true)
		if err != nil {
			fail(c, http.StatusBadGateway, "github_app_reconcile_failed", err.Error())
			return
		}
		stored = res.App
		conns = res.Connections
		jobs = res.Jobs
	}
	if !isShared && len(conns) == 0 {
		pending, err := s.Store.PutPendingGitHubConnection(c.Request.Context(), user.OrgID, stored.ID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		conns = []store.Connection{pending}
	}
	c.JSON(http.StatusCreated, gin.H{
		"app":         s.githubAppView(stored, user.OrgID),
		"metadata":    meta,
		"connections": conns,
		"jobs":        jobs,
	})
}

func (s *Server) updateGitHubApp(c *gin.Context) {
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unconfigured", "secret encryption cipher is not configured")
		return
	}
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "app id must be a uuid")
		return
	}
	existing, err := s.Store.GitHubAppByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	var req struct {
		ClientID     *string `json:"client_id"`
		ClientSecret *string `json:"client_secret"`
		IsShared     *bool   `json:"is_shared"`
		Public       *bool   `json:"public"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid GitHub App update payload")
		return
	}

	clientID := existing.ClientID
	if req.ClientID != nil {
		clientID = strings.TrimSpace(*req.ClientID)
		if len(clientID) > 160 {
			fail(c, http.StatusBadRequest, "invalid_body", "client_id exceeds allowed length")
			return
		}
	}
	clientSecCT, clientSecN := existing.ClientSecretCiphertext, existing.ClientSecretNonce
	if req.ClientSecret != nil {
		secretVal := strings.TrimSpace(*req.ClientSecret)
		if len(secretVal) > 512 {
			fail(c, http.StatusBadRequest, "invalid_body", "client_secret exceeds allowed length")
			return
		}
		if secretVal == "" {
			clientSecCT, clientSecN = nil, nil
		} else {
			clientSecCT, clientSecN, err = s.Cipher.Encrypt(secretVal)
			if err != nil {
				s.internalError(c, err)
				return
			}
		}
	}
	isShared := existing.IsShared
	if req.IsShared != nil {
		isShared = *req.IsShared
	}
	isPublic := existing.Public
	if req.Public != nil {
		isPublic = *req.Public
	}
	if isShared {
		isPublic = true
		if clientID == "" || len(clientSecCT) == 0 {
			fail(c, http.StatusBadRequest, "oauth_required_for_shared_app", "client_id and client_secret are required when sharing a GitHub App across organizations")
			return
		}
	}
	updated, err := s.Store.UpdateGitHubAppSettings(c.Request.Context(), user.OrgID, id, clientID, clientSecCT, clientSecN, isShared, isPublic)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.invalidateGitHubAppCache(updated.ID)
	s.invalidateWebhookSecretCache()
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.update", updated.Slug)
	c.JSON(http.StatusOK, gin.H{"app": s.githubAppView(updated, user.OrgID)})
}

func (s *Server) deleteGitHubApp(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "app id must be a uuid")
		return
	}
	if err := s.Store.DeleteGitHubApp(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.invalidateGitHubAppCache(id)
	s.invalidateWebhookSecretCache()
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.delete", id.String())
	c.Status(http.StatusNoContent)
}

type githubAppReconcileResult struct {
	App         store.GitHubApp
	Metadata    github.AppMetadata
	Connections []store.Connection
	Jobs        []store.Job
}

func (s *Server) reconcileOneGitHubApp(ctx context.Context, orgID uuid.UUID, appRow store.GitHubApp, syncRepos bool) (githubAppReconcileResult, error) {
	ghApp, err := s.cachedGitHubApp(appRow)
	if err != nil {
		return githubAppReconcileResult{}, err
	}
	meta, err := ghApp.GetMetadata(ctx)
	if err != nil {
		return githubAppReconcileResult{}, fmt.Errorf("fetch GitHub App metadata: %w", err)
	}
	return s.reconcileOneGitHubAppWithClient(ctx, orgID, appRow, ghApp, meta, syncRepos)
}

func (s *Server) recordGitHubInstallation(ctx context.Context, orgID, appID uuid.UUID, inst github.AppInstallation, syncRepos bool) (store.Connection, *store.Job, error) {
	capabilities, _ := json.Marshal(map[string]any{
		"permissions": inst.Permissions,
		"events":      inst.Events,
	})
	conn, err := s.Store.UpsertInstallationConnection(ctx, orgID, appID, inst.ID,
		inst.Account.Login, inst.Account.Type, inst.RepositorySelection, capabilities)
	if err != nil {
		return store.Connection{}, nil, err
	}
	if !syncRepos {
		return conn, nil, nil
	}
	payload, _ := json.Marshal(map[string]string{"connection_id": conn.ID.String()})
	job, err := s.Store.EnqueueJob(ctx, orgID, nil, "connection.sync", payload, 50)
	if err != nil {
		return store.Connection{}, nil, fmt.Errorf("enqueue sync for installation %d: %w", inst.ID, err)
	}
	return conn, &job, nil
}

func (s *Server) reconcileOneGitHubAppWithClient(ctx context.Context, orgID uuid.UUID, appRow store.GitHubApp, ghApp *github.App, meta github.AppMetadata, syncRepos bool) (githubAppReconcileResult, error) {
	if appRow.OrgID == orgID {
		newSlug := strings.TrimSpace(meta.Slug)
		if newSlug == "" {
			newSlug = appRow.Slug
		}
		newName := strings.TrimSpace(meta.Name)
		if newName == "" {
			newName = appRow.Name
		}
		newHTMLURL := strings.TrimSpace(meta.HTMLURL)
		if newHTMLURL == "" {
			newHTMLURL = appRow.HTMLURL
		}
		if newSlug != appRow.Slug || newName != appRow.Name || newHTMLURL != appRow.HTMLURL {
			updated, err := s.Store.UpdateGitHubAppMetadata(ctx, orgID, appRow.ID, newSlug, newName, newHTMLURL)
			if err != nil {
				return githubAppReconcileResult{}, fmt.Errorf("update GitHub App metadata: %w", err)
			}
			appRow = updated
		}
	}

	conns := make([]store.Connection, 0)
	jobs := []store.Job{}

	// Shared or externally owned apps never scan global GET /app/installations;
	// only installations already bound to this organization are refreshed.
	if appRow.IsShared || appRow.OrgID != orgID {
		existing, err := s.Store.Connections(ctx, orgID)
		if err != nil {
			return githubAppReconcileResult{}, fmt.Errorf("list organization connections: %w", err)
		}
		for _, conn := range existing {
			if conn.Provider != "github" || conn.Status == "disconnected" ||
				conn.GitHubAppID == nil || *conn.GitHubAppID != appRow.ID ||
				conn.InstallationID == nil || *conn.InstallationID <= 0 {
				continue
			}
			inst, err := ghApp.GetInstallation(ctx, *conn.InstallationID)
			if err != nil {
				return githubAppReconcileResult{}, fmt.Errorf("fetch installation %d: %w", *conn.InstallationID, err)
			}
			if inst.SuspendedAt != nil {
				_ = s.Store.SetConnectionState(ctx, conn.ID, "error", "GitHub App installation is suspended", false)
				continue
			}
			updatedConn, job, err := s.recordGitHubInstallation(ctx, orgID, appRow.ID, inst, syncRepos)
			if err != nil {
				return githubAppReconcileResult{}, fmt.Errorf("record installation %d: %w", inst.ID, err)
			}
			conns = append(conns, updatedConn)
			if job != nil {
				jobs = append(jobs, *job)
			}
		}
		return githubAppReconcileResult{
			App:         appRow,
			Metadata:    meta,
			Connections: conns,
			Jobs:        jobs,
		}, nil
	}

	installations, err := ghApp.ListInstallations(ctx)
	if err != nil {
		return githubAppReconcileResult{}, fmt.Errorf("list GitHub App installations: %w", err)
	}

	for _, inst := range installations {
		if inst.SuspendedAt != nil {
			continue
		}
		conn, job, err := s.recordGitHubInstallation(ctx, orgID, appRow.ID, inst, syncRepos)
		if err != nil {
			return githubAppReconcileResult{}, fmt.Errorf("record installation %d: %w", inst.ID, err)
		}
		conns = append(conns, conn)
		if job != nil {
			jobs = append(jobs, *job)
		}
	}
	return githubAppReconcileResult{
		App:         appRow,
		Metadata:    meta,
		Connections: conns,
		Jobs:        jobs,
	}, nil
}

func (s *Server) reconcileGitHubApp(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		AppID string `json:"app_id"`
		Sync  *bool  `json:"sync"`
	}
	if c.Request.Body != nil {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes)
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			fail(c, http.StatusBadRequest, "invalid_body", "invalid reconcile request payload")
			return
		}
	}
	var targetAppID *uuid.UUID
	if trimmed := strings.TrimSpace(req.AppID); trimmed != "" {
		parsed, err := uuid.Parse(trimmed)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "app_id must be a uuid")
			return
		}
		targetAppID = &parsed
	}
	syncRepos := req.Sync == nil || *req.Sync

	var apps []store.GitHubApp
	if targetAppID != nil {
		appRow, err := s.Store.GitHubAppForOrgAccess(c.Request.Context(), user.OrgID, *targetAppID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
				return
			}
			s.internalError(c, err)
			return
		}
		apps = []store.GitHubApp{appRow}
	} else {
		var err error
		apps, err = s.Store.AvailableGitHubApps(c.Request.Context(), user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		if len(apps) == 0 {
			fail(c, http.StatusNotFound, "not_found", "no GitHub App registered for this organization")
			return
		}
	}

	appViews := make([]gin.H, 0, len(apps))
	liveMetadata := make([]github.AppMetadata, 0, len(apps))
	discovered := make([]store.Connection, 0)
	jobs := []store.Job{}
	for _, appRow := range apps {
		res, err := s.reconcileOneGitHubApp(c.Request.Context(), user.OrgID, appRow, syncRepos)
		if err != nil {
			fail(c, http.StatusBadGateway, "github_app_reconcile_failed", err.Error())
			return
		}
		appViews = append(appViews, s.githubAppView(res.App, user.OrgID))
		liveMetadata = append(liveMetadata, res.Metadata)
		discovered = append(discovered, res.Connections...)
		jobs = append(jobs, res.Jobs...)
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.reconcile", res.App.Slug)
	}
	allConns, err := s.Store.Connections(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	ghConns := make([]store.Connection, 0, len(allConns))
	for _, conn := range allConns {
		if conn.Provider == "github" {
			ghConns = append(ghConns, conn)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"apps":                     appViews,
		"live_metadata":            liveMetadata,
		"installations_discovered": len(discovered),
		"connections":              ghConns,
		"jobs":                     jobs,
	})
}

func (s *Server) githubAppCallback(c *gin.Context) {
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unconfigured", "secret encryption cipher is not configured")
		return
	}
	user, _ := currentUser(c)
	code := c.Query("code")
	if code == "" {
		fail(c, http.StatusBadRequest, "missing_code", "GitHub returned no conversion code")
		return
	}
	var isShared, isPublic bool
	rawState := strings.TrimSpace(c.Query("state"))
	if len(s.Cfg.SecretKey) > 0 {
		st, err := verifyGitHubAppState(s.Cfg.SecretKey, rawState, "manifest", user.OrgID, user.ID, time.Now())
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_oauth_state", "manifest state verification failed")
			return
		}
		isShared = st.Shared
		isPublic = st.Public || st.Shared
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
	var clientSecCT, clientSecN []byte
	if conv.ClientSecret != "" {
		clientSecCT, clientSecN, err = s.Cipher.Encrypt(conv.ClientSecret)
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	stored, err := s.Store.PutGitHubApp(c.Request.Context(), store.GitHubApp{
		OrgID: user.OrgID, AppID: conv.ID, Slug: conv.Slug, Name: conv.Name,
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN,
		ClientID: conv.ClientID, ClientSecretCiphertext: clientSecCT, ClientSecretNonce: clientSecN,
		IsShared: isShared, Public: isPublic,
		HTMLURL: conv.HTMLURL, CreatedBy: user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !isShared {
		if _, err := s.Store.PutPendingGitHubConnection(c.Request.Context(), user.OrgID, stored.ID); err != nil {
			s.internalError(c, err)
			return
		}
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "github_app.register", conv.Slug)
	installURL := fmt.Sprintf("%s/apps/%s/installations/new", s.githubAppHTMLBase(stored), url.PathEscape(stored.Slug))
	if len(s.Cfg.SecretKey) > 0 {
		installState, err := signGitHubAppState(s.Cfg.SecretKey, githubAppFlowState{
			Kind:   "install",
			OrgID:  user.OrgID,
			UserID: user.ID,
			AppID:  stored.ID,
		})
		if err != nil {
			s.internalError(c, err)
			return
		}
		installURL += "?state=" + url.QueryEscape(installState)
	}
	c.Redirect(http.StatusFound, installURL)
}

func (s *Server) startGitHubAppInstall(c *gin.Context) {
	if len(s.Cfg.SecretKey) == 0 {
		s.internalError(c, errors.New("HEXU_SECRET_KEY is not configured"))
		return
	}
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	var appRow store.GitHubApp
	if rawAppID := strings.TrimSpace(c.Query("app_id")); rawAppID != "" {
		appUUID, err := uuid.Parse(rawAppID)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "app_id must be a uuid")
			return
		}
		appRow, err = s.Store.GitHubAppForOrgAccess(ctx, user.OrgID, appUUID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
				return
			}
			s.internalError(c, err)
			return
		}
	} else {
		apps, err := s.Store.AvailableGitHubApps(ctx, user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		if len(apps) == 0 {
			fail(c, http.StatusNotFound, "not_found", "no GitHub App available")
			return
		}
		appRow = apps[0]
	}
	if appRow.Slug == "" {
		fail(c, http.StatusBadRequest, "missing_slug", "GitHub App has no slug")
		return
	}
	state, err := signGitHubAppState(s.Cfg.SecretKey, githubAppFlowState{
		Kind:   "install",
		OrgID:  user.OrgID,
		UserID: user.ID,
		AppID:  appRow.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.Redirect(http.StatusFound, fmt.Sprintf("%s/apps/%s/installations/new?state=%s", s.githubAppHTMLBase(appRow), url.PathEscape(appRow.Slug), url.QueryEscape(state)))
}

func (s *Server) githubAppInstallCallback(c *gin.Context) {
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unconfigured", "secret encryption cipher is not configured")
		return
	}
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	setupAction := strings.TrimSpace(c.Query("setup_action"))
	if setupAction == "request" {
		c.Redirect(http.StatusFound, base+"/integrations?github_install=requested")
		return
	}
	instIDText := strings.TrimSpace(c.Query("installation_id"))
	installationID, err := strconv.ParseInt(instIDText, 10, 64)
	if err != nil || installationID <= 0 {
		fail(c, http.StatusBadRequest, "invalid_installation_id", "positive installation_id query parameter is required")
		return
	}

	rawState := strings.TrimSpace(c.Query("state"))
	var appRow store.GitHubApp
	var stateVerified bool
	if rawState != "" {
		st, err := verifyGitHubAppState(s.Cfg.SecretKey, rawState, "install", user.OrgID, user.ID, time.Now())
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_oauth_state", "installation state verification failed")
			return
		}
		appRow, err = s.Store.GitHubAppForOrgAccess(ctx, user.OrgID, st.AppID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
				return
			}
			s.internalError(c, err)
			return
		}
		stateVerified = true
	} else if setupAction == "update" {
		conns, err := s.Store.Connections(ctx, user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		var bound *store.Connection
		for i := range conns {
			if conns[i].Provider == "github" && conns[i].Status != "disconnected" &&
				conns[i].InstallationID != nil && *conns[i].InstallationID == installationID &&
				conns[i].GitHubAppID != nil {
				bound = &conns[i]
				break
			}
		}
		if bound == nil {
			fail(c, http.StatusBadRequest, "invalid_oauth_state", "installation state parameter is required for new bindings")
			return
		}
		appRow, err = s.Store.GitHubAppForOrgAccess(ctx, user.OrgID, *bound.GitHubAppID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "GitHub App not found")
				return
			}
			s.internalError(c, err)
			return
		}
	} else {
		fail(c, http.StatusBadRequest, "invalid_oauth_state", "installation state verification failed")
		return
	}

	hasOAuth := appRow.ClientID != "" && len(appRow.ClientSecretCiphertext) > 0
	code := strings.TrimSpace(c.Query("code"))
	if appRow.IsShared && !hasOAuth {
		s.internalError(c, errors.New("shared GitHub App is missing OAuth client credentials"))
		return
	}
	if hasOAuth && (code != "" || appRow.IsShared || (stateVerified && setupAction != "update")) {
		if code == "" {
			fail(c, http.StatusBadRequest, "missing_oauth_code", "GitHub OAuth authorization code is required to verify installation ownership")
			return
		}
		clientSecret, err := s.Cipher.Decrypt(appRow.ClientSecretCiphertext, appRow.ClientSecretNonce)
		if err != nil || clientSecret == "" {
			s.internalError(c, errors.New("failed to decrypt GitHub App OAuth client secret"))
			return
		}
		redirectURI := base + "/api/v1/github-app/install/callback"
		userTok, err := github.ExchangeUserOAuthCode(ctx, github.OAuthBaseURL(s.Cfg.GitHubAPIURL), appRow.ClientID, clientSecret, code, redirectURI)
		if err != nil {
			fail(c, http.StatusBadGateway, "oauth_exchange_failed", err.Error())
			return
		}
		allowed, err := github.UserCanAccessInstallation(ctx, s.Cfg.GitHubAPIURL, userTok, installationID)
		if err != nil {
			fail(c, http.StatusBadGateway, "installation_verification_failed", err.Error())
			return
		}
		if !allowed {
			fail(c, http.StatusForbidden, "installation_ownership_unverified", "GitHub account does not have access to this installation")
			return
		}
	}

	ghApp, err := s.cachedGitHubApp(appRow)
	if err != nil {
		s.internalError(c, err)
		return
	}
	inst, err := ghApp.GetInstallation(ctx, installationID)
	if err != nil {
		fail(c, http.StatusBadGateway, "github_installation_fetch_failed", err.Error())
		return
	}
	if inst.SuspendedAt != nil {
		fail(c, http.StatusBadRequest, "installation_suspended", "GitHub App installation is suspended")
		return
	}
	conn, _, err := s.recordGitHubInstallation(ctx, user.OrgID, appRow.ID, inst, true)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "installation_already_claimed", "this GitHub installation is already connected to another organization")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "github_app.install_bind", strconv.FormatInt(inst.ID, 10))
	redirect := base + "/integrations?connected=github&connection_id=" + url.QueryEscape(conn.ID.String())
	if inst.Account.Login != "" {
		redirect += "&account=" + url.QueryEscape(inst.Account.Login)
	}
	c.Redirect(http.StatusFound, redirect)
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
			Force           bool   `json:"force"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		id, err := uuid.Parse(payload.ProjectID)
		if err != nil {
			return err
		}
		if payload.Force {
			return s.performProjectInventoryForce(ctx, job.OrgID, id, payload.TargetCommitSHA, true)
		}
		return s.performProjectInventory(ctx, job.OrgID, id, payload.TargetCommitSHA)
	case "project.dependency.parse":
		return s.performDependencyParse(ctx, job)
	case quickScanJobType:
		var payload struct {
			ProjectID   string `json:"project_id"`
			RequestedBy string `json:"requested_by"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		id, err := uuid.Parse(payload.ProjectID)
		if err != nil {
			return err
		}
		requestedBy, _ := uuid.Parse(payload.RequestedBy)
		return s.performProjectQuickScan(ctx, job.OrgID, id, requestedBy, job.ID)
	case pushScanJobType:
		return s.performPushScan(ctx, job)
	case automationReconcileJobType:
		var payload struct {
			ProjectID string `json:"project_id"`
			ActorID   string `json:"actor_id"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		projectID, err := uuid.Parse(payload.ProjectID)
		if err != nil && job.ProjectID != nil {
			projectID = *job.ProjectID
		}
		if projectID == uuid.Nil {
			return errors.New("automation.reconcile payload missing project_id")
		}
		actorID, _ := uuid.Parse(payload.ActorID)
		s.reconcileProjectAutomationAfterScan(ctx, job.OrgID, projectID, actorID)
		return nil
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
	case maintenanceCleanupJobType:
		var payload struct {
			IncludeRecentCompleted bool `json:"include_recent_completed"`
		}
		if len(job.Payload) > 0 && string(job.Payload) != "null" {
			if err := json.Unmarshal(job.Payload, &payload); err != nil {
				return err
			}
		}
		_, err := s.performMaintenanceCleanup(ctx, job.OrgID, payload.IncludeRecentCompleted)
		return err
	default:
		return fmt.Errorf("unknown job type %q", job.Type)
	}
}

func (s *Server) invalidateGitHubAppCache(id uuid.UUID) {
	if id == uuid.Nil {
		return
	}
	s.ghAppMu.Lock()
	delete(s.ghAppCache, id)
	s.ghAppMu.Unlock()
}

func githubAppKeyHash(ciphertext, nonce []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(ciphertext)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(nonce)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *Server) cachedGitHubApp(appRow store.GitHubApp) (*github.App, error) {
	if s.Cipher == nil {
		return nil, errors.New("secret encryption cipher is not configured")
	}
	apiBase := ""
	if s.Cfg != nil {
		apiBase = s.Cfg.GitHubAPIURL
	}
	keyHash := githubAppKeyHash(appRow.PEMCiphertext, appRow.PEMNonce)

	s.ghAppMu.Lock()
	if s.ghAppCache != nil {
		if entry, ok := s.ghAppCache[appRow.ID]; ok &&
			entry.appID == appRow.AppID &&
			entry.keyHash == keyHash &&
			entry.apiBase == apiBase {
			app := entry.app
			s.ghAppMu.Unlock()
			return app, nil
		}
	}
	s.ghAppMu.Unlock()

	pemText, err := s.Cipher.Decrypt(appRow.PEMCiphertext, appRow.PEMNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt GitHub App key: %w", err)
	}
	app, err := github.NewApp(strconv.FormatInt(appRow.AppID, 10), pemText, apiBase)
	if err != nil {
		return nil, fmt.Errorf("parse GitHub App key: %w", err)
	}

	s.ghAppMu.Lock()
	if s.ghAppCache == nil {
		s.ghAppCache = map[uuid.UUID]cachedGitHubApp{}
	}
	if entry, ok := s.ghAppCache[appRow.ID]; ok &&
		entry.appID == appRow.AppID &&
		entry.keyHash == keyHash &&
		entry.apiBase == apiBase {
		cached := entry.app
		s.ghAppMu.Unlock()
		return cached, nil
	}
	s.ghAppCache[appRow.ID] = cachedGitHubApp{
		appID:   appRow.AppID,
		keyHash: keyHash,
		apiBase: apiBase,
		app:     app,
	}
	s.ghAppMu.Unlock()
	return app, nil
}

func (s *Server) githubAppForConnection(ctx context.Context, orgID uuid.UUID, conn store.Connection) (*github.App, int64, error) {
	if s.Cipher == nil {
		return nil, 0, errors.New("secret cipher is not configured")
	}
	if conn.GitHubAppID == nil || conn.InstallationID == nil {
		return nil, 0, errors.New("connection has no GitHub installation yet")
	}
	appRow, err := s.Store.GitHubAppForOrgAccess(ctx, orgID, *conn.GitHubAppID)
	if err != nil {
		return nil, 0, err
	}
	app, err := s.cachedGitHubApp(appRow)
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
		instanceKey := store.InstanceKeyForConnection(providerName, conn.BaseURL)
		slugInput := repo.FullName
		if providerName != "github" {
			slugInput = providerName + "-" + instanceKey + "-" + repo.FullName
		} else if instanceKey != "github.com" {
			slugInput = instanceKey + "-" + repo.FullName
		}
		extID := ""
		if repo.ID != 0 {
			extID = strconv.FormatInt(repo.ID, 10)
		}
		project, err := s.Store.UpsertProject(ctx, store.Project{
			OrgID: orgID, ConnectionID: &conn.ID, Slug: slugify(slugInput), Name: repo.Name,
			Provider: providerName, InstanceKey: instanceKey, ExternalRepoID: extID,
			RepoFullName: repo.FullName, RepoURL: repo.HTMLURL,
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
