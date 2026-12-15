package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/grypescanner"
	"github.com/dvorinka/hexu/internal/scanner/syftscanner"
	"github.com/dvorinka/hexu/internal/scanner/trivyscanner"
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

// registryImageInput is the shared resolve/scan body. Engine and scan_type
// are selectable on /scan (and honored on /resolve when a scan is queued).
type registryImageInput struct {
	Repository string  `json:"repository"`
	Tag        string  `json:"tag"`
	Image      string  `json:"image"`
	ProjectID  *string `json:"project_id"`
	Engine     string  `json:"engine"`
	ScanType   string  `json:"scan_type"`
}

// registryHostOf extracts the host[:port] authority from a registry URL.
func registryHostOf(registryURL string) string {
	raw := strings.TrimSpace(registryURL)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func egressHostOf(hostport string) string {
	if idx := strings.LastIndexByte(hostport, ':'); idx >= 0 {
		return hostport[:idx]
	}
	return hostport
}

// containerScanPlan maps an engine/scan_type selection to pinned engine
// facts and remote-pull isolation. Defaults: grype + container-vulnerabilities.
func containerScanPlan(engine, scanType, egressHost string) (scancontract.ScanType, scancontract.EngineSpec, scancontract.IsolationPolicy, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "" {
		engine = "grype"
	}
	scanType = strings.ToLower(strings.TrimSpace(scanType))
	if scanType == "" {
		scanType = string(scancontract.ScanContainerVulnerabilities)
	}
	switch engine {
	case "grype":
		if scanType != string(scancontract.ScanContainerVulnerabilities) {
			return "", scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, fmt.Errorf("engine grype supports scan_type container-vulnerabilities only")
		}
		return scancontract.ScanContainerVulnerabilities,
			scancontract.EngineSpec{Name: "grype", Version: grypescanner.PinnedVersion, ConfigSHA256: grypescanner.DefaultConfigSHA256},
			grypescanner.ImageIsolation(egressHost), nil
	case "trivy":
		if scanType != string(scancontract.ScanContainerVulnerabilities) {
			return "", scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, fmt.Errorf("engine trivy supports scan_type container-vulnerabilities only")
		}
		return scancontract.ScanContainerVulnerabilities,
			scancontract.EngineSpec{Name: "trivy", Version: trivyscanner.PinnedVersion, ConfigSHA256: trivyscanner.DefaultConfigSHA256},
			trivyscanner.ImageIsolation(egressHost), nil
	case "syft":
		if scanType != string(scancontract.ScanSBOM) {
			return "", scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, fmt.Errorf("engine syft supports scan_type sbom-analysis only")
		}
		return scancontract.ScanSBOM,
			scancontract.EngineSpec{Name: "syft", Version: syftscanner.PinnedVersion, ConfigSHA256: syftscanner.DefaultConfigSHA256},
			syftscanner.ImageIsolation(egressHost), nil
	default:
		return "", scancontract.EngineSpec{}, scancontract.IsolationPolicy{}, fmt.Errorf("engine must be grype, trivy, or syft")
	}
}

// resolveRegistryImage resolves repository:tag to an immutable digest,
// records it in registry_image_digests, and queues a digest-pinned
// container scan when project_id is supplied.
func (s *Server) resolveRegistryImage(c *gin.Context) {
	s.resolveOrScanRegistryImage(c, false)
}

// scanRegistryImage is the /scan alias: same resolution, with selectable
// engine/scan_type when project_id queues a scan.
func (s *Server) scanRegistryImage(c *gin.Context) {
	s.resolveOrScanRegistryImage(c, true)
}

func (s *Server) resolveOrScanRegistryImage(c *gin.Context, _ bool) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "registry connection id must be a uuid")
		return
	}
	var req registryImageInput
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
	hostport := registryHostOf(conn.RegistryURL)
	egressHost := egressHostOf(hostport)
	// Strip a host prefix the caller may have included in repository; the
	// OCI client addresses /v2/<repository>/... on the connection itself.
	repoPath := repository
	if hostport != "" && strings.HasPrefix(repoPath, hostport+"/") {
		repoPath = strings.TrimPrefix(repoPath, hostport+"/")
	}
	// Validate engine/scan_type selection before any registry traffic.
	engineSel := strings.ToLower(strings.TrimSpace(req.Engine))
	if engineSel == "" {
		engineSel = strings.ToLower(strings.TrimSpace(c.Query("engine")))
	}
	scanTypeSel := strings.ToLower(strings.TrimSpace(req.ScanType))
	if scanTypeSel == "" {
		scanTypeSel = strings.ToLower(strings.TrimSpace(c.Query("scan_type")))
	}
	plannedType, plannedEngine, plannedIsolation, planErr := containerScanPlan(engineSel, scanTypeSel, egressHost)
	if planErr != nil {
		fail(c, http.StatusBadRequest, "invalid_engine", planErr.Error())
		return
	}
	client, err := s.registryClientFor(ctx, conn)
	if err != nil {
		s.internalError(c, err)
		return
	}
	digest, err := client.ResolveDigest(ctx, repoPath, tag)
	if err != nil {
		_ = s.Store.SetRegistryConnectionStatus(ctx, conn.ID, "error", err.Error())
		fail(c, http.StatusBadGateway, "registry_resolve_failed", err.Error())
		return
	}
	_ = s.Store.SetRegistryConnectionStatus(ctx, conn.ID, "connected", "")

	resp := gin.H{"repository": repoPath, "tag": tag, "digest": digest, "registry_url": conn.RegistryURL}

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
		imageName := ""
		if hostport != "" {
			imageName = hostport + "/" + repoPath
		}
		resp["image_name"] = imageName
		// Record the digest first so the scan link below always has a row.
		imageRow, upErr := s.Store.UpsertRegistryImageDigest(ctx, store.RegistryImageDigest{
			OrgID: user.OrgID, RegistryConnectionID: conn.ID, ProjectID: &projectID,
			Repository: repoPath, Tag: tag, Digest: digest,
		})
		if upErr != nil {
			s.internalError(c, upErr)
			return
		}
		resp["registry_image"] = imageRow
		if len(conn.SecretCiphertext) > 0 {
			// Broker stored registry credentials to the claiming worker
			// for the remote pull; Docker Hub token endpoint needs its
			// own egress allowance alongside the registry host.
			plannedIsolation.CredentialMode = "brokered-read-only"
			switch egressHost {
			case "docker.io", "registry-1.docker.io", "index.docker.io":
				plannedIsolation.AllowedEgress = append(plannedIsolation.AllowedEgress, "auth.docker.io")
			}
		}
		stored, scanErr := s.queueContainerImageScan(ctx, user, projectID, digest, imageName, plannedType, plannedEngine, plannedIsolation)
		if scanErr != nil {
			if strings.Contains(scanErr.Error(), "image_name") || strings.Contains(scanErr.Error(), "container image") {
				fail(c, http.StatusBadRequest, "invalid_image", scanErr.Error())
				return
			}
			s.internalError(c, scanErr)
			return
		}
		if linkErr := s.Store.SetRegistryImageDigestScan(ctx, user.OrgID, imageRow.ID, &projectID, stored.ID); linkErr != nil {
			s.internalError(c, linkErr)
			return
		}
		resp["scan_request"] = stored
		resp["project_id"] = projectID
		resp["engine"] = plannedEngine.Name
		resp["scan_type"] = string(plannedType)
	} else {
		imageRow, upErr := s.Store.UpsertRegistryImageDigest(ctx, store.RegistryImageDigest{
			OrgID: user.OrgID, RegistryConnectionID: conn.ID,
			Repository: repoPath, Tag: tag, Digest: digest,
		})
		if upErr != nil {
			s.internalError(c, upErr)
			return
		}
		if hostport != "" {
			resp["image_name"] = hostport + "/" + repoPath
		}
		resp["registry_image"] = imageRow
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "registry-connection.resolve", repoPath+"@"+digest)
	c.JSON(http.StatusOK, resp)
}

// listRegistryImages returns one connection's resolved digest history.
func (s *Server) listRegistryImages(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "registry connection id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	if _, err := s.Store.RegistryConnectionByID(ctx, user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "registry connection not found")
			return
		}
		s.internalError(c, err)
		return
	}
	limit, offset, ok := boundedPageParams(c, 50, 200)
	if !ok {
		return
	}
	items, total, err := s.Store.ListRegistryImageDigests(ctx, user.OrgID, id, limit, offset)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if items == nil {
		items = []store.RegistryImageDigest{}
	}
	c.JSON(http.StatusOK, gin.H{
		"images": items,
		"page":   gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) queueContainerImageScan(ctx context.Context, user store.User, projectID uuid.UUID, digest, imageName string, scanType scancontract.ScanType, engine scancontract.EngineSpec, isolation scancontract.IsolationPolicy) (store.ScanRequest, error) {
	work, err := validateScanIntent(user, createScanRequestBody{
		ProjectID:      projectID,
		ScanType:       scanType,
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetContainerImage, Reference: digest, ImageName: imageName},
		Engine:         engine,
		Isolation:      isolation,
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
