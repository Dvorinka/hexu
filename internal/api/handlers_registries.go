package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/grypescanner"
	"github.com/dvorinka/hexu/internal/store"
)

type registryConnectionInput struct {
	Name               string `json:"name"`
	RegistryURL        string `json:"registry_url"`
	Username           string `json:"username"`
	Secret             string `json:"secret"`
	Password           string `json:"password"`
	Token              string `json:"token"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
}

func (in registryConnectionInput) secretValue() string {
	if in.Secret != "" {
		return in.Secret
	}
	if in.Password != "" {
		return in.Password
	}
	return in.Token
}

func (s *Server) listRegistryConnections(c *gin.Context) {
	user, _ := currentUser(c)
	conns, err := s.Store.RegistryConnections(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if conns == nil {
		conns = []store.RegistryConnection{}
	}
	c.JSON(http.StatusOK, gin.H{"connections": conns})
}

func (s *Server) createRegistryConnection(c *gin.Context) {
	user, _ := currentUser(c)
	var input registryConnectionInput
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	name := strings.TrimSpace(input.Name)
	registryURL := strings.TrimSpace(input.RegistryURL)
	username := strings.TrimSpace(input.Username)
	secret := input.secretValue()
	if registryURL == "" || len(registryURL) > 512 {
		fail(c, http.StatusBadRequest, "invalid_registry_url", "registry_url is required and must be at most 512 characters")
		return
	}
	if len(name) > 128 || len(username) > 256 || len(secret) > 512 {
		fail(c, http.StatusBadRequest, "invalid_body", "registry connection fields exceed allowed length")
		return
	}
	if strings.ContainsAny(username, " \t\r\n") {
		fail(c, http.StatusBadRequest, "invalid_username", "username must not contain whitespace")
		return
	}
	if s.Cipher == nil {
		s.internalError(c, errors.New("secret cipher is not configured"))
		return
	}
	ctx := c.Request.Context()
	client, err := provider.NewOCIClient(registryURL, username, secret, input.InsecureSkipVerify)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_registry_url", err.Error())
		return
	}
	// Verify connectivity and credentials before persisting anything.
	if err := client.Verify(ctx); err != nil {
		fail(c, http.StatusBadGateway, "registry_verification_failed", err.Error())
		return
	}
	_ = s.Store.SetRegistryConnectionStatus // keep referenced for future status updates
	secretCT, secretNonce, err := s.Cipher.Encrypt(secret)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if name == "" {
		name = client.BaseURL()
	}
	stored, err := s.Store.CreateRegistryConnection(ctx, store.RegistryConnection{
		OrgID: user.OrgID, Name: name, RegistryURL: client.BaseURL(), Username: username,
		SecretCiphertext: secretCT, SecretNonce: secretNonce,
		InsecureSkipVerify: input.InsecureSkipVerify, Status: "connected",
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "registry-connection.create", stored.RegistryURL)
	c.JSON(http.StatusCreated, gin.H{"connection": stored})
}

func (s *Server) deleteRegistryConnection(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "registry connection id must be a uuid")
		return
	}
	if err := s.Store.DeleteRegistryConnection(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "registry connection not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "registry-connection.delete", id.String())
	c.Status(http.StatusNoContent)
}

func (s *Server) registryClientFor(ctx context.Context, conn store.RegistryConnection) (*provider.OCIClient, error) {
	secret := ""
	if s.Cipher != nil && (len(conn.SecretCiphertext) > 0 || len(conn.SecretNonce) > 0) {
		decrypted, err := s.Cipher.Decrypt(conn.SecretCiphertext, conn.SecretNonce)
		if err != nil {
			return nil, err
		}
		secret = decrypted
	}
	return provider.NewOCIClient(conn.RegistryURL, conn.Username, secret, conn.InsecureSkipVerify)
}

// resolveRegistryImage resolves repository:tag to an immutable digest and,
// when project_id is supplied, queues a container-image scan request
// targeting that digest.
func (s *Server) resolveRegistryImage(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "registry connection id must be a uuid")
		return
	}
	var req struct {
		Repository string  `json:"repository"`
		Tag        string  `json:"tag"`
		Image      string  `json:"image"`
		ProjectID  *string `json:"project_id"`
	}
	if c.Request.Body != nil {
		if err := c.ShouldBindJSON(&req); err != nil {
			fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
			return
		}
	}
	repository := strings.TrimSpace(req.Repository)
	tag := strings.TrimSpace(req.Tag)
	if req.Image != "" {
		img := strings.TrimSpace(req.Image)
		// Split repo:tag on the last colon when the suffix is not a port.
		if idx := strings.LastIndex(img, ":"); idx > 0 {
			suffix := img[idx+1:]
			if !strings.Contains(suffix, "/") && !strings.HasPrefix(suffix, "sha256:") {
				if repository == "" {
					repository = img[:idx]
				}
				if tag == "" {
					tag = suffix
				}
			} else if repository == "" {
				repository = img
			}
		} else if repository == "" {
			repository = img
		}
	}
	if repository == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "repository (or image) is required")
		return
	}
	ctx := c.Request.Context()
	conn, err := s.Store.RegistryConnectionByID(ctx, user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "registry connection not found")
			return
		}
		s.internalError(c, err)
		return
	}
	client, err := s.registryClientFor(ctx, conn)
	if err != nil {
		s.internalError(c, err)
		return
	}
	digest, err := client.ResolveDigest(ctx, repository, tag)
	if err != nil {
		_ = s.Store.SetRegistryConnectionStatus(ctx, conn.ID, "error", err.Error())
		fail(c, http.StatusBadGateway, "registry_resolve_failed", err.Error())
		return
	}
	_ = s.Store.SetRegistryConnectionStatus(ctx, conn.ID, "connected", "")

	resp := gin.H{"repository": repository, "tag": tag, "digest": digest, "registry_url": conn.RegistryURL}

	projectIDText := ""
	if req.ProjectID != nil {
		projectIDText = strings.TrimSpace(*req.ProjectID)
	}
	if projectIDText == "" {
		projectIDText = strings.TrimSpace(c.Query("project_id"))
	}
	if projectIDText != "" {
		projectID, perr := uuid.Parse(projectIDText)
		if perr != nil {
			fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
			return
		}
		if _, err := s.Store.ProjectByID(ctx, user.OrgID, projectID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "project not found")
				return
			}
			s.internalError(c, err)
			return
		}
		stored, scanErr := s.queueContainerImageScan(ctx, user, projectID, digest)
		if scanErr != nil {
			s.internalError(c, scanErr)
			return
		}
		resp["scan_request"] = stored
		resp["project_id"] = projectID
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "registry-connection.resolve", repository+"@"+digest)
	c.JSON(http.StatusOK, resp)
}

func (s *Server) queueContainerImageScan(ctx context.Context, user store.User, projectID uuid.UUID, digest string) (store.ScanRequest, error) {
	work, err := validateScanIntent(user, createScanRequestBody{
		ProjectID: projectID,
		ScanType:  scancontract.ScanContainerVulnerabilities,
		Target:    scancontract.ScanTarget{Kind: scancontract.TargetContainerImage, Reference: digest},
		Engine: scancontract.EngineSpec{
			Name: "grype", Version: grypescanner.PinnedVersion,
			ConfigSHA256: grypescanner.DefaultConfigSHA256,
		},
		Isolation:      grypescanner.DefaultIsolation(),
		TimeoutSeconds: 600,
		Priority:       100,
		MaxAttempts:    3,
		IdempotencyKey: "registry-" + uuid.NewString(),
	})
	if err != nil {
		return store.ScanRequest{}, err
	}
	targetJSON, _ := json.Marshal(work.Target)
	engineJSON, _ := json.Marshal(work.Engine)
	isolationJSON, _ := json.Marshal(work.Isolation)
	stored, err := s.Store.CreateScanRequest(ctx, store.ScanRequest{
		ID: work.ScanRequestID, OrgID: user.OrgID, ProjectID: projectID,
		ScanType: string(work.ScanType), Target: targetJSON, Engine: engineJSON, Isolation: isolationJSON,
		WorkerPool: "default", InputDigest: work.InputDigest, IdempotencyKey: work.IdempotencyKey,
		Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds, MaxAttempts: 3,
		RequestedBy: &user.ID,
	}, nil)
	if err != nil {
		return store.ScanRequest{}, err
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "registry-connection.scan_queue", stored.ID.String())
	return stored, nil
}
