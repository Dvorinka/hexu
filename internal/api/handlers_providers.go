package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/store"
)

var _ provider.RepoClient = (*github.Client)(nil)

func (s *Server) providerClient(ctx context.Context, orgID uuid.UUID, conn store.Connection) (provider.RepoClient, error) {
	if conn.Provider == "" || conn.Provider == provider.ProviderGitHub {
		return s.installationClient(ctx, orgID, conn)
	}
	if s.Cipher == nil {
		return nil, errors.New("secret cipher is not configured")
	}
	if len(conn.TokenCiphertext) == 0 || len(conn.TokenNonce) == 0 {
		if conn.Provider == provider.ProviderGit {
			// Public generic-git remotes may have no credential at all.
			return provider.NewClientForConnectionWithUsername(conn.Provider, conn.BaseURL, "", "", conn.ExternalNamespace, false)
		}
		return nil, fmt.Errorf("%s connection has no stored access token", conn.Provider)
	}
	token, err := s.Cipher.Decrypt(conn.TokenCiphertext, conn.TokenNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s token: %w", conn.Provider, err)
	}
	oauthMode := false
	username := ""
	if len(conn.Capabilities) > 0 {
		var caps struct {
			Mode     string `json:"mode"`
			Username string `json:"username"`
		}
		if err := json.Unmarshal(conn.Capabilities, &caps); err == nil {
			if caps.Mode == "oauth2" {
				oauthMode = true
			}
			username = caps.Username
		}
	}
	return provider.NewClientForConnectionWithUsername(conn.Provider, conn.BaseURL, token, username, conn.ExternalNamespace, oauthMode)
}

type connectProviderInput struct {
	Provider          string `json:"provider"`
	BaseURL           string `json:"base_url"`
	Token             string `json:"token"`
	Username          string `json:"username"`
	ExternalNamespace string `json:"external_namespace"`
}

func sanitizeNamespace(raw string) (string, error) {
	ns := strings.Trim(strings.TrimSpace(raw), "/")
	if ns == "" {
		return "", nil
	}
	if len(ns) > 200 || strings.Contains(ns, "..") || strings.ContainsAny(ns, "?#\\") {
		return "", errors.New("external_namespace contains invalid characters or length")
	}
	for _, r := range ns {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", errors.New("external_namespace must not contain whitespace or control characters")
		}
	}
	return ns, nil
}

type providerVerifyError struct {
	err error
}

func (e providerVerifyError) Error() string { return e.err.Error() }

func (s *Server) persistProviderConnection(ctx context.Context, orgID uuid.UUID, providerName, baseURL, token, namespace, mode string) (store.Connection, string, uuid.UUID, error) {
	return s.persistProviderConnectionWithUsername(ctx, orgID, providerName, baseURL, token, "", namespace, mode)
}

func (s *Server) persistProviderConnectionWithUsername(ctx context.Context, orgID uuid.UUID, providerName, baseURL, token, username, namespace, mode string) (store.Connection, string, uuid.UUID, error) {
	if s.Cipher == nil {
		return store.Connection{}, "", uuid.Nil, errors.New("secret cipher is not configured")
	}
	identity, _, err := provider.VerifyCredentialsWithUsername(ctx, providerName, baseURL, token, username, namespace, mode == "oauth2")
	if err != nil {
		return store.Connection{}, "", uuid.Nil, providerVerifyError{err: err}
	}
	webhookSecret, err := provider.NewWebhookSecret()
	if err != nil {
		return store.Connection{}, "", uuid.Nil, err
	}
	tokenCT, tokenNonce, err := s.Cipher.Encrypt(token)
	if err != nil {
		return store.Connection{}, "", uuid.Nil, err
	}
	secCT, secNonce, err := s.Cipher.Encrypt(webhookSecret)
	if err != nil {
		return store.Connection{}, "", uuid.Nil, err
	}
	selection := "all"
	if namespace != "" {
		selection = "namespace"
	}
	capsMap := map[string]any{
		"mode":    mode,
		"webhook": providerName,
	}
	if strings.TrimSpace(username) != "" {
		capsMap["username"] = strings.TrimSpace(username)
	}
	caps, _ := json.Marshal(capsMap)
	conn, err := s.Store.UpsertProviderConnection(ctx, store.Connection{
		OrgID:               orgID,
		Provider:            providerName,
		Status:              "connected",
		AccountLogin:        identity.Login,
		AccountType:         identity.AccountType,
		RepositorySelection: selection,
		Capabilities:        caps,
		BaseURL:             baseURL,
		ExternalNamespace:   namespace,
		TokenCiphertext:     tokenCT,
		TokenNonce:          tokenNonce,
		WebhookSecretCT:     secCT,
		WebhookSecretNonce:  secNonce,
	})
	if err != nil {
		return store.Connection{}, "", uuid.Nil, err
	}
	payload, _ := json.Marshal(map[string]string{"connection_id": conn.ID.String()})
	job, err := s.Store.EnqueueJob(ctx, orgID, nil, "connection.sync", payload, 50)
	if err != nil {
		return store.Connection{}, "", uuid.Nil, err
	}
	return conn, webhookSecret, job.ID, nil
}

func (s *Server) connectProvider(c *gin.Context) {
	user, _ := currentUser(c)
	var input connectProviderInput
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	providerName := strings.ToLower(strings.TrimSpace(input.Provider))
	if !provider.ValidTokenProvider(providerName) {
		fail(c, http.StatusBadRequest, "invalid_provider", "provider must be one of github-pat, gitlab, gitea, forgejo, bitbucket, azuredevops, or git")
		return
	}
	token := strings.TrimSpace(input.Token)
	if len(token) > 512 {
		fail(c, http.StatusBadRequest, "invalid_token", "access token must be at most 512 characters")
		return
	}
	if token == "" && providerName != provider.ProviderGit {
		fail(c, http.StatusBadRequest, "invalid_token", "access token is required")
		return
	}
	username := strings.TrimSpace(input.Username)
	if len(username) > 128 || strings.ContainsAny(username, " \t\r\n") {
		fail(c, http.StatusBadRequest, "invalid_username", "username must be at most 128 characters without whitespace")
		return
	}
	cleanBase, _, err := provider.NormalizeBaseURL(providerName, input.BaseURL)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_base_url", err.Error())
		return
	}
	namespace, err := sanitizeNamespace(input.ExternalNamespace)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_namespace", err.Error())
		return
	}
	if s.Cipher == nil {
		s.internalError(c, errors.New("secret cipher is not configured"))
		return
	}
	ctx := c.Request.Context()
	conn, webhookSecret, jobID, err := s.persistProviderConnectionWithUsername(ctx, user.OrgID, providerName, cleanBase, token, username, namespace, "token")
	if err != nil {
		var verifyErr providerVerifyError
		if errors.As(err, &verifyErr) {
			fail(c, http.StatusBadGateway, "provider_verification_failed", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "connection.provider.connect", providerName+":"+conn.AccountLogin)
	c.JSON(http.StatusCreated, gin.H{
		"connection":     conn,
		"webhook_url":    strings.TrimRight(s.Cfg.PublicBaseURL, "/") + "/api/v1/webhooks/" + providerName,
		"webhook_secret": webhookSecret,
		"job_id":         jobID,
	})
}

func (s *Server) providerOAuthConfig(providerName string) (provider.OAuthConfig, bool) {
	if s.Cfg == nil {
		return provider.OAuthConfig{}, false
	}
	var baseURL, clientID, clientSecret string
	switch providerName {
	case provider.ProviderGitLab:
		baseURL, clientID, clientSecret = s.Cfg.GitLabBaseURL, s.Cfg.GitLabClientID, s.Cfg.GitLabClientSecret
	case provider.ProviderGitea:
		baseURL, clientID, clientSecret = s.Cfg.GiteaBaseURL, s.Cfg.GiteaClientID, s.Cfg.GiteaClientSecret
	case provider.ProviderForgejo:
		baseURL, clientID, clientSecret = s.Cfg.ForgejoBaseURL, s.Cfg.ForgejoClientID, s.Cfg.ForgejoClientSecret
	default:
		return provider.OAuthConfig{}, false
	}
	cleanBase, _, err := provider.NormalizeBaseURL(providerName, baseURL)
	if err != nil {
		cleanBase = ""
	}
	configured := cleanBase != "" && clientID != "" && clientSecret != ""
	return provider.OAuthConfig{
		Provider:     providerName,
		BaseURL:      cleanBase,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURI:  strings.TrimRight(s.Cfg.PublicBaseURL, "/") + "/api/v1/oauth/" + providerName + "/callback",
	}, configured
}

func (s *Server) listOAuthProviders(c *gin.Context) {
	providers := make([]gin.H, 0, 3)
	for _, p := range []string{provider.ProviderGitLab, provider.ProviderGitea, provider.ProviderForgejo} {
		cfg, configured := s.providerOAuthConfig(p)
		providers = append(providers, gin.H{
			"provider":   p,
			"configured": configured,
			"base_url":   cfg.BaseURL,
		})
	}
	c.JSON(http.StatusOK, gin.H{"providers": providers})
}

func (s *Server) startProviderOAuth(c *gin.Context) {
	user, _ := currentUser(c)
	p := strings.ToLower(strings.TrimSpace(c.Param("provider")))
	if !provider.ValidTokenProvider(p) {
		fail(c, http.StatusBadRequest, "invalid_provider", "provider must be gitlab, gitea, or forgejo")
		return
	}
	cfg, configured := s.providerOAuthConfig(p)
	if !configured {
		fail(c, http.StatusConflict, "provider_oauth_unconfigured", "OAuth client credentials are not configured for "+p)
		return
	}
	if len(s.Cfg.SecretKey) == 0 {
		s.internalError(c, errors.New("HEXU_SECRET_KEY is not configured"))
		return
	}
	state := provider.SignOAuthState(s.Cfg.SecretKey, user.OrgID, p, time.Now())
	authURL, err := provider.OAuthAuthorizeURL(cfg, state)
	if err != nil {
		fail(c, http.StatusBadRequest, "oauth_url_invalid", err.Error())
		return
	}
	c.Redirect(http.StatusFound, authURL)
}

func (s *Server) callbackProviderOAuth(c *gin.Context) {
	user, _ := currentUser(c)
	p := strings.ToLower(strings.TrimSpace(c.Param("provider")))
	if !provider.ValidTokenProvider(p) {
		fail(c, http.StatusBadRequest, "invalid_provider", "provider must be gitlab, gitea, or forgejo")
		return
	}
	cfg, configured := s.providerOAuthConfig(p)
	if !configured {
		fail(c, http.StatusConflict, "provider_oauth_unconfigured", "OAuth client credentials are not configured for "+p)
		return
	}
	code := strings.TrimSpace(c.Query("code"))
	state := strings.TrimSpace(c.Query("state"))
	if code == "" || state == "" {
		fail(c, http.StatusBadRequest, "missing_oauth_params", "code and state query parameters are required")
		return
	}
	if len(s.Cfg.SecretKey) == 0 {
		s.internalError(c, errors.New("HEXU_SECRET_KEY is not configured"))
		return
	}
	stateOrg, stateProvider, err := provider.VerifyOAuthState(s.Cfg.SecretKey, state, time.Now(), 10*time.Minute)
	if err != nil || stateOrg != user.OrgID || stateProvider != p {
		fail(c, http.StatusBadRequest, "invalid_oauth_state", "OAuth state verification failed")
		return
	}
	namespace, err := sanitizeNamespace(c.Query("namespace"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_namespace", err.Error())
		return
	}
	ctx := c.Request.Context()
	token, err := provider.ExchangeOAuthCode(ctx, cfg, code)
	if err != nil {
		fail(c, http.StatusBadGateway, "oauth_exchange_failed", err.Error())
		return
	}
	conn, _, _, err := s.persistProviderConnection(ctx, user.OrgID, p, cfg.BaseURL, token, namespace, "oauth2")
	if err != nil {
		var verifyErr providerVerifyError
		if errors.As(err, &verifyErr) {
			fail(c, http.StatusBadGateway, "provider_verification_failed", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "connection.provider.oauth", p+":"+conn.AccountLogin)
	redirect := strings.TrimRight(s.Cfg.PublicBaseURL, "/") + "/integrations?connected=" + url.QueryEscape(p) + "&connection_id=" + url.QueryEscape(conn.ID.String())
	c.Redirect(http.StatusFound, redirect)
}

func (s *Server) gitlabWebhook(c *gin.Context) {
	s.handleProviderWebhook(c, provider.ProviderGitLab)
}

func (s *Server) giteaWebhook(c *gin.Context) {
	s.handleProviderWebhook(c, provider.ProviderGitea)
}

func (s *Server) forgejoWebhook(c *gin.Context) {
	s.handleProviderWebhook(c, provider.ProviderForgejo)
}

func (s *Server) githubPATWebhook(c *gin.Context) {
	s.handleProviderWebhook(c, provider.ProviderGitHubPAT)
}

func (s *Server) bitbucketWebhook(c *gin.Context) {
	s.handleProviderWebhook(c, provider.ProviderBitbucket)
}

func (s *Server) azureDevOpsWebhook(c *gin.Context) {
	s.handleProviderWebhook(c, provider.ProviderAzureDevOps)
}

func extractWebhookHeaders(c *gin.Context, providerName string) (event, deliveryID, secretOrSig string, err error) {
	switch providerName {
	case provider.ProviderGitLab:
		secretOrSig = c.GetHeader("X-Gitlab-Token")
		if secretOrSig == "" {
			return "", "", "", errors.New("X-Gitlab-Token header is required")
		}
		event = strings.TrimSpace(c.GetHeader("X-Gitlab-Event"))
		if event == "" {
			return "", "", "", errors.New("X-Gitlab-Event header is required")
		}
		deliveryID = strings.TrimSpace(c.GetHeader("X-Gitlab-Event-UUID"))
		return event, deliveryID, secretOrSig, nil
	case provider.ProviderGitHubPAT:
		secretOrSig = strings.TrimSpace(c.GetHeader("X-Hub-Signature-256"))
		if secretOrSig == "" {
			return "", "", "", errors.New("X-Hub-Signature-256 header is required")
		}
		event = strings.TrimSpace(c.GetHeader("X-GitHub-Event"))
		if event == "" {
			return "", "", "", errors.New("webhook event header is required")
		}
		deliveryID = strings.TrimSpace(c.GetHeader("X-GitHub-Delivery"))
		return event, deliveryID, secretOrSig, nil
	case provider.ProviderBitbucket:
		for _, hdr := range []string{"X-Hub-Signature-256", "X-Hub-Signature"} {
			if v := strings.TrimSpace(c.GetHeader(hdr)); v != "" {
				secretOrSig = v
				break
			}
		}
		if secretOrSig == "" {
			return "", "", "", errors.New("webhook HMAC signature header is required")
		}
		event = strings.TrimSpace(c.GetHeader("X-Event-Key"))
		if event == "" {
			return "", "", "", errors.New("webhook event header is required")
		}
		for _, hdr := range []string{"X-Request-UUID", "X-Request-Id", "X-Delivery-Id", "X-GitHub-Delivery"} {
			if v := strings.TrimSpace(c.GetHeader(hdr)); v != "" {
				deliveryID = v
				break
			}
		}
		return event, deliveryID, secretOrSig, nil
	case provider.ProviderAzureDevOps:
		for _, hdr := range []string{"X-Hexu-Webhook-Secret", "X-Webhook-Secret", "X-Hexu-Secret"} {
			if v := strings.TrimSpace(c.GetHeader(hdr)); v != "" {
				secretOrSig = v
				break
			}
		}
		if secretOrSig == "" {
			if auth := strings.TrimSpace(c.GetHeader("Authorization")); strings.HasPrefix(auth, "Basic ") {
				secretOrSig = auth
			} else {
				return "", "", "", errors.New("webhook shared-secret header is required")
			}
		}
		event = strings.TrimSpace(c.GetHeader("X-Azure-DevOps-Event") + c.GetHeader("X-Event-Type"))
		// Azure sets eventType in the body; the header is best-effort. The
		// normalized processor derives push events from body eventType, so
		// an empty header is acceptable when a body eventType is present.
		deliveryID = strings.TrimSpace(c.GetHeader("X-Request-Id"))
		return event, deliveryID, secretOrSig, nil
	case provider.ProviderGitea, provider.ProviderForgejo:
		for _, hdr := range []string{"X-Forgejo-Signature", "X-Gitea-Signature", "X-Hub-Signature-256"} {
			if v := strings.TrimSpace(c.GetHeader(hdr)); v != "" {
				secretOrSig = v
				break
			}
		}
		if secretOrSig == "" {
			return "", "", "", errors.New("webhook HMAC signature header is required")
		}
		for _, hdr := range []string{"X-Forgejo-Event", "X-Gitea-Event", "X-GitHub-Event"} {
			if v := strings.TrimSpace(c.GetHeader(hdr)); v != "" {
				event = v
				break
			}
		}
		if event == "" {
			return "", "", "", errors.New("webhook event header is required")
		}
		for _, hdr := range []string{"X-Forgejo-Delivery", "X-Gitea-Delivery", "X-GitHub-Delivery"} {
			if v := strings.TrimSpace(c.GetHeader(hdr)); v != "" {
				deliveryID = v
				break
			}
		}
		return event, deliveryID, secretOrSig, nil
	default:
		return "", "", "", fmt.Errorf("unsupported webhook provider %q", providerName)
	}
}

func verifyProviderWebhookAuth(providerName, secret string, body []byte, secretOrSig string) bool {
	switch providerName {
	case provider.ProviderGitLab:
		return provider.ValidGitLabToken(secret, secretOrSig)
	case provider.ProviderGitea, provider.ProviderForgejo, provider.ProviderGitHubPAT:
		return provider.ValidGiteaSignature(secret, body, secretOrSig)
	case provider.ProviderBitbucket:
		return provider.ValidBitbucketSignature(secret, body, secretOrSig)
	case provider.ProviderAzureDevOps:
		return provider.ValidAzureWebhookSecret(secret, secretOrSig)
	default:
		return false
	}
}

func (s *Server) handleProviderWebhook(c *gin.Context, providerName string) {
	const maxWebhookBytes int64 = 2 << 20
	event, deliveryID, secretOrSig, hdrErr := extractWebhookHeaders(c, providerName)
	if hdrErr != nil {
		status := http.StatusUnauthorized
		code := "invalid_signature"
		if strings.Contains(hdrErr.Error(), "event") {
			status = http.StatusBadRequest
			code = "missing_headers"
		}
		fail(c, status, code, hdrErr.Error())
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
	if !json.Valid(body) {
		fail(c, http.StatusBadRequest, "invalid_json", "webhook payload must be JSON")
		return
	}
	if s.Cipher == nil {
		s.internalError(c, errors.New("secret cipher is not configured"))
		return
	}
	ctx := c.Request.Context()
	candidates, err := s.Store.AllProviderConnections(ctx, providerName)
	if err != nil {
		s.internalError(c, err)
		return
	}
	var matched *store.Connection
	for i := range candidates {
		secret, decErr := s.Cipher.Decrypt(candidates[i].WebhookSecretCT, candidates[i].WebhookSecretNonce)
		if decErr != nil {
			continue
		}
		if verifyProviderWebhookAuth(providerName, secret, body, secretOrSig) {
			copyConn := candidates[i]
			matched = &copyConn
			break
		}
	}
	if matched == nil {
		fail(c, http.StatusUnauthorized, "invalid_signature", "webhook authentication did not match an active "+providerName+" connection")
		return
	}
	if deliveryID == "" {
		sum := sha256.Sum256(append([]byte(event+"\n"), body...))
		deliveryID = providerName + "-" + hex.EncodeToString(sum[:16])
	}
	deliveryUUID := uuid.New()
	jobPayload, _ := json.Marshal(map[string]any{
		"delivery_id":   deliveryUUID.String(),
		"provider":      providerName,
		"connection_id": matched.ID.String(),
		"event":         event,
		"payload":       json.RawMessage(body),
	})
	_, _, enqueued, err := s.Store.RecordWebhookDeliveryAndEnqueue(ctx, store.WebhookDelivery{
		ID: deliveryUUID, OrgID: &matched.OrgID, Provider: providerName, ScopeKey: matched.ID.String(),
		DeliveryID: deliveryID,
		Event:      event, Payload: body, SignatureOK: true, Status: "received",
	}, "provider.webhook.process", jobPayload, 25)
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

func (s *Server) processProviderWebhookPayload(ctx context.Context, orgID uuid.UUID, providerName, connIDText, deliveryID, event string, body []byte) error {
	deliveryUUID, _ := uuid.Parse(deliveryID)
	status, detail := s.handleNormalizedProviderWebhook(ctx, orgID, providerName, connIDText, event, body)
	if deliveryUUID != uuid.Nil {
		_ = s.Store.UpdateWebhookDelivery(ctx, deliveryUUID, status, detail)
	}
	if status == "failed" {
		return fmt.Errorf("%s", detail)
	}
	return nil
}

func isPushWebhookEvent(providerName, event string, objectKind string) bool {
	lower := strings.ToLower(strings.TrimSpace(event))
	if providerName == provider.ProviderGitLab {
		return lower == "push hook" || lower == "system hook" && objectKind == "push" || lower == "push"
	}
	if providerName == provider.ProviderBitbucket {
		return lower == "repo:push"
	}
	if providerName == provider.ProviderAzureDevOps {
		return lower == "git.push" || objectKind == "git.push"
	}
	return lower == "push"
}

func (s *Server) handleNormalizedProviderWebhook(ctx context.Context, orgID uuid.UUID, providerName, connIDText, event string, body []byte) (string, string) {
	connID, err := uuid.Parse(connIDText)
	if err != nil {
		return "failed", "webhook job missing connection_id"
	}
	var payload struct {
		ObjectKind string `json:"object_kind"`
		EventType  string `json:"eventType"`
		Ref        string `json:"ref"`
		After      string `json:"after"`
		Project    struct {
			PathWithNamespace string `json:"path_with_namespace"`
			DefaultBranch     string `json:"default_branch"`
		} `json:"project"`
		Repository struct {
			FullName      string `json:"full_name"`
			DefaultBranch string `json:"default_branch"`
			Name          string `json:"name"`
			Project       struct {
				Name string `json:"name"`
			} `json:"project"`
		} `json:"repository"`
		Push struct {
			Changes []struct {
				New struct {
					Name   string `json:"name"`
					Type   string `json:"type"`
					Target struct {
						Hash string `json:"hash"`
					} `json:"target"`
				} `json:"new"`
			} `json:"changes"`
		} `json:"push"`
		Resource struct {
			RefUpdates []struct {
				Name        string `json:"name"`
				NewObjectID string `json:"newObjectId"`
			} `json:"refUpdates"`
			Repository struct {
				Name    string `json:"name"`
				Project struct {
					Name string `json:"name"`
				} `json:"project"`
			} `json:"repository"`
		} `json:"resource"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "failed", "provider webhook payload is invalid: " + err.Error()
	}
	// Bitbucket Cloud/DC push payloads carry changes under push.changes[].
	if providerName == provider.ProviderBitbucket && len(payload.Push.Changes) > 0 {
		ch := payload.Push.Changes[0].New
		if ch.Type == "branch" && ch.Name != "" {
			payload.Ref = "refs/heads/" + ch.Name
		}
		payload.After = strings.ToLower(strings.TrimSpace(ch.Target.Hash))
	}
	// Azure DevOps git.push payloads carry refUpdates under resource.
	if providerName == provider.ProviderAzureDevOps && len(payload.Resource.RefUpdates) > 0 {
		payload.Ref = payload.Resource.RefUpdates[0].Name
		payload.After = strings.ToLower(strings.TrimSpace(payload.Resource.RefUpdates[0].NewObjectID))
	}
	objectKind := payload.ObjectKind
	if objectKind == "" {
		objectKind = payload.EventType
	}
	if !isPushWebhookEvent(providerName, event, objectKind) {
		return "ignored", "event is recorded; push events trigger inventory updates"
	}
	branch, isBranch := strings.CutPrefix(payload.Ref, "refs/heads/")
	if !isBranch || branch == "" {
		return "ignored", "push event is not a branch update"
	}
	after := strings.ToLower(strings.TrimSpace(payload.After))
	if after == "" || zeroGitCommitSHA(after) {
		return "ignored", "branch deletion does not create inventory"
	}
	if !validGitCommitSHA(after) {
		return "ignored", "push head is not a usable commit sha"
	}
	repoFullName := strings.TrimSpace(payload.Project.PathWithNamespace)
	defaultBranch := strings.TrimSpace(payload.Project.DefaultBranch)
	if repoFullName == "" {
		repoFullName = strings.TrimSpace(payload.Repository.FullName)
		if defaultBranch == "" {
			defaultBranch = strings.TrimSpace(payload.Repository.DefaultBranch)
		}
	}
	if repoFullName == "" && providerName == provider.ProviderAzureDevOps {
		proj := strings.TrimSpace(payload.Resource.Repository.Project.Name)
		repoName := strings.TrimSpace(payload.Resource.Repository.Name)
		if proj != "" && repoName != "" {
			repoFullName = proj + "/" + repoName
		}
	}
	if repoFullName == "" {
		return "failed", "push payload missing repository full name"
	}
	if defaultBranch != "" && branch != defaultBranch {
		return "ignored", "push is outside the repository default branch"
	}
	conn, err := s.Store.ConnectionByID(ctx, orgID, connID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "ignored", "connection no longer exists in this organization"
		}
		return "failed", err.Error()
	}
	if conn.Status == "disconnected" {
		return "ignored", "connection is disconnected"
	}
	instanceKey := store.InstanceKeyForConnection(providerName, conn.BaseURL)
	project, err := s.Store.ProjectByRepoInstance(ctx, orgID, providerName, instanceKey, repoFullName)
	if errors.Is(err, store.ErrNotFound) {
		project, err = s.Store.ProjectByRepo(ctx, orgID, providerName, repoFullName)
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			target := pushEventSignal{
				RepoFullName:  repoFullName,
				DefaultBranch: defaultBranch,
				Branch:        branch,
				After:         after,
			}
			if err := s.enqueueSyncTarget(ctx, orgID, conn.ID, target); err != nil {
				return "failed", err.Error()
			}
			return "processed", "push references an unknown project; targeted repository sync queued"
		}
		return "failed", err.Error()
	}
	if defaultBranch == "" {
		defaultBranch = project.DefaultBranch
	}
	if branch != defaultBranch {
		return "ignored", "push is outside the project default branch"
	}
	if project.Status != "active" {
		return "ignored", "project is not active"
	}
	if err := s.enqueueInventoryTarget(ctx, orgID, project.ID, after); err != nil {
		return "failed", err.Error()
	}
	return "processed", "push head recorded; targeted inventory work present"
}
