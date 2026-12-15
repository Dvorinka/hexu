package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/agentcontract"
	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/updatecontract"
)

type brokerError struct {
	status  int
	code    string
	message string
}

func (e *brokerError) Error() string { return e.message }

func permissionsForCredentialMode(workerKind, mode string) (map[string]string, error) {
	switch mode {
	case "brokered-read-only":
		return map[string]string{"contents": "read"}, nil
	case "brokered-pr-write":
		if workerKind != "update" && workerKind != "agent" {
			return nil, fmt.Errorf("brokered-pr-write is valid only for update or agent workers")
		}
		return map[string]string{"contents": "write", "pull_requests": "write"}, nil
	default:
		return nil, fmt.Errorf("credential mode %q does not allow brokered tokens", mode)
	}
}

func parseGitHubRepoName(fullName string) (string, error) {
	parts := strings.Split(strings.TrimSpace(fullName), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("project repo_full_name must be owner/repo")
	}
	return parts[1], nil
}

func (s *Server) issueBrokeredCredential(ctx context.Context, orgID, projectID uuid.UUID, workerKind string, workerID, runID uuid.UUID, credentialMode string, leaseExpiresAt time.Time) (store.CredentialGrant, string, error) {
	if s.Cipher == nil {
		return store.CredentialGrant{}, "", &brokerError{http.StatusServiceUnavailable, "broker_unavailable", "credential broker cipher is not configured"}
	}
	permissions, err := permissionsForCredentialMode(workerKind, credentialMode)
	if err != nil {
		return store.CredentialGrant{}, "", &brokerError{http.StatusForbidden, "credential_mode_forbidden", err.Error()}
	}
	if _, err := s.Store.ActiveCredentialGrantForRun(ctx, workerKind, runID); err == nil {
		return store.CredentialGrant{}, "", &brokerError{http.StatusConflict, "credential_grant_exists", "an active credential grant already exists for this run"}
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.CredentialGrant{}, "", err
	}

	proj, err := s.Store.ProjectByID(ctx, orgID, projectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.CredentialGrant{}, "", &brokerError{http.StatusNotFound, "not_found", "project not found"}
		}
		return store.CredentialGrant{}, "", err
	}
	if proj.Provider != "github" || proj.ConnectionID == nil {
		return store.CredentialGrant{}, "", &brokerError{http.StatusConflict, "provider_unavailable", "project is not linked to an active GitHub installation"}
	}
	repoName, err := parseGitHubRepoName(proj.RepoFullName)
	if err != nil {
		return store.CredentialGrant{}, "", &brokerError{http.StatusConflict, "provider_unavailable", err.Error()}
	}
	conn, err := s.Store.ConnectionByID(ctx, orgID, *proj.ConnectionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.CredentialGrant{}, "", &brokerError{http.StatusConflict, "provider_unavailable", "project connection not found"}
		}
		return store.CredentialGrant{}, "", err
	}
	if conn.Status != "connected" && conn.Status != "installed" {
		return store.CredentialGrant{}, "", &brokerError{http.StatusConflict, "provider_unavailable", "project GitHub installation is not active"}
	}

	app, installationID, err := s.githubAppForConnection(ctx, orgID, conn)
	if err != nil {
		return store.CredentialGrant{}, "", &brokerError{http.StatusConflict, "provider_unavailable", err.Error()}
	}
	scoped, err := app.CreateScopedInstallationToken(ctx, installationID, repoName, permissions)
	if err != nil {
		return store.CredentialGrant{}, "", &brokerError{http.StatusBadGateway, "broker_mint_failed", "failed to mint scoped GitHub installation token"}
	}

	revokeBestEffort := func(reason string) {
		if revErr := github.RevokeInstallationToken(ctx, s.Cfg.GitHubAPIURL, scoped.Token); revErr != nil && s.Log != nil {
			s.Log.Warn("failed to revoke discarded scoped token", zap.String("reason", reason), zap.Error(revErr))
		}
	}

	ct, nonce, err := s.Cipher.Encrypt(scoped.Token)
	if err != nil {
		revokeBestEffort("encrypt_failed")
		return store.CredentialGrant{}, "", err
	}
	sum := sha256.Sum256([]byte(scoped.Token))
	permsJSON, err := json.Marshal(scoped.Permissions)
	if err != nil {
		revokeBestEffort("marshal_failed")
		return store.CredentialGrant{}, "", err
	}
	upstreamExpiresAt := scoped.ExpiresAt.UTC()
	expiresAt := upstreamExpiresAt
	if !leaseExpiresAt.IsZero() && leaseExpiresAt.UTC().Before(expiresAt) {
		expiresAt = leaseExpiresAt.UTC()
	}
	// Re-verify the run/request has not been cancelled between mint and persist.
	if active, aerr := s.Store.CredentialRunStillActive(ctx, workerKind, orgID, runID); aerr != nil {
		revokeBestEffort("run_recheck_failed")
		return store.CredentialGrant{}, "", aerr
	} else if !active {
		revokeBestEffort("run_cancelled")
		return store.CredentialGrant{}, "", &brokerError{http.StatusConflict, "request_cancelled", "run is no longer actively leased"}
	}

	grant, err := s.Store.CreateCredentialGrant(ctx, store.CredentialGrant{
		OrgID:             orgID,
		ProjectID:         projectID,
		WorkerKind:        workerKind,
		WorkerID:          workerID,
		RunID:             runID,
		CredentialMode:    credentialMode,
		Provider:          "github",
		Repository:        proj.RepoFullName,
		Permissions:       permsJSON,
		TokenSHA256:       hex.EncodeToString(sum[:]),
		TokenCiphertext:   ct,
		TokenNonce:        nonce,
		ExpiresAt:         expiresAt,
		UpstreamExpiresAt: &upstreamExpiresAt,
	})
	if err != nil {
		revokeBestEffort("persist_failed")
		if errors.Is(err, store.ErrExists) {
			return store.CredentialGrant{}, "", &brokerError{http.StatusConflict, "credential_grant_exists", "an active credential grant already exists for this run"}
		}
		return store.CredentialGrant{}, "", err
	}
	s.Store.Audit(ctx, orgID, nil, "credential_grant.issued", grant.ID.String()+":"+workerKind+":"+runID.String()+":"+credentialMode)
	return grant, scoped.Token, nil
}

func (s *Server) revokeCredentialGrant(ctx context.Context, grant store.CredentialGrant, reason string) error {
	upstreamErr := ""
	if s.Cipher != nil && len(grant.TokenCiphertext) > 0 && len(grant.TokenNonce) > 0 {
		token, err := s.Cipher.Decrypt(grant.TokenCiphertext, grant.TokenNonce)
		if err != nil || token == "" {
			upstreamErr = "sealed token could not be decrypted for upstream revocation"
		} else if revErr := github.RevokeInstallationToken(ctx, s.Cfg.GitHubAPIURL, token); revErr != nil {
			upstreamErr = revErr.Error()
			if s.Log != nil {
				s.Log.Warn("github installation token revocation failed", zap.String("grant_id", grant.ID.String()), zap.Error(revErr))
			}
		}
	}
	if upstreamErr != "" {
		// Only wipe once upstream confirms, or the upstream token has expired.
		if grant.UpstreamExpiresAt != nil && !grant.UpstreamExpiresAt.After(time.Now().UTC()) {
			if err := s.Store.MarkCredentialGrantRevoked(ctx, grant.ID, reason); err != nil {
				return err
			}
			s.Store.AuditWithMeta(ctx, grant.OrgID, nil, "credential_grant.revoked", grant.ID.String()+":"+reason, map[string]any{"upstream_expired": true})
			return nil
		}
		if err := s.Store.MarkCredentialGrantRevocationPending(ctx, grant.ID, reason, upstreamErr); err != nil {
			return err
		}
		s.Store.AuditWithMeta(ctx, grant.OrgID, nil, "credential_grant.revocation_pending", grant.ID.String()+":"+reason, map[string]any{"error": store.SanitizeRevocationError(upstreamErr)})
		return nil
	}
	if err := s.Store.MarkCredentialGrantRevoked(ctx, grant.ID, reason); err != nil {
		return err
	}
	s.Store.AuditWithMeta(ctx, grant.OrgID, nil, "credential_grant.revoked", grant.ID.String()+":"+reason, map[string]any{"upstream_confirmed": true})
	return nil
}

// RetryPendingCredentialRevocations retries upstream revocation for grants
// whose earlier attempt failed transiently, wiping only on confirmation/expiry.
func (s *Server) RetryPendingCredentialRevocations(ctx context.Context) error {
	if _, err := s.Store.WipeExpiredPendingCredentialGrants(ctx, time.Now().UTC()); err != nil {
		return err
	}
	grants, err := s.Store.PendingRevocationCredentialGrants(ctx, 50)
	if err != nil {
		return err
	}
	var firstErr error
	for _, grant := range grants {
		if err := s.revokeCredentialGrant(ctx, grant, "revocation_retry"); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) revokeRunGrants(ctx context.Context, workerKind string, runID uuid.UUID, reason string) {
	grant, err := s.Store.ActiveCredentialGrantForRun(ctx, workerKind, runID)
	if err != nil {
		return
	}
	_ = s.revokeCredentialGrant(ctx, grant, reason)
}

func (s *Server) revokeRequestGrants(ctx context.Context, workerKind string, orgID, requestID uuid.UUID, reason string) {
	grants, err := s.Store.ActiveCredentialGrantsForRequest(ctx, workerKind, orgID, requestID)
	if err != nil {
		return
	}
	for _, grant := range grants {
		_ = s.revokeCredentialGrant(ctx, grant, reason)
	}
}

// ReconcileExpiredCredentialGrants revokes active grants whose TTL or lease window passed.
func (s *Server) ReconcileExpiredCredentialGrants(ctx context.Context) error {
	grants, err := s.Store.ExpiredActiveCredentialGrants(ctx, time.Now().UTC(), 50)
	if err != nil {
		return err
	}
	var firstErr error
	for _, grant := range grants {
		if err := s.revokeCredentialGrant(ctx, grant, "expired"); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := s.RetryPendingCredentialRevocations(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (s *Server) writeBrokerResponse(c *gin.Context, grant store.CredentialGrant, token string, err error) {
	if err != nil {
		var be *brokerError
		if errors.As(err, &be) {
			fail(c, be.status, be.code, be.message)
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"grant":       grant,
		"token":       token,
		"provider":    grant.Provider,
		"repository":  grant.Repository,
		"permissions": grant.Permissions,
		"expires_at":  grant.ExpiresAt,
	})
}

func (s *Server) issueScanRunCredential(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	run, ok := s.activeLeasedScanRun(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	req, err := s.Store.ScanRequestByID(ctx, worker.OrgID, run.ScanRequestID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan request not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if req.Status != "running" || strings.TrimSpace(req.CancellationReason) != "" {
		fail(c, http.StatusConflict, "request_cancelled", "scan request is cancelled or not actively running")
		return
	}
	var work scancontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	if work.Isolation.CredentialMode != "brokered-read-only" {
		fail(c, http.StatusForbidden, "credential_mode_forbidden", "scan run isolation policy does not permit brokered credentials")
		return
	}
	grant, token, err := s.issueBrokeredCredential(ctx, worker.OrgID, run.ProjectID, "scan", worker.ID, run.ID, work.Isolation.CredentialMode, run.LeaseExpiresAt)
	s.writeBrokerResponse(c, grant, token, err)
}

func (s *Server) revokeScanRunCredential(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	s.revokeWorkerRunCredential(c, "scan", worker.OrgID, worker.ID)
}

// imageRegistryHostport derives the registry authority (host[:port]) from a
// container image name. A first path component without '.' or ':' (and not
// localhost) implies Docker Hub, matching OCI reference rules.
func imageRegistryHostport(imageName string) string {
	first, _, _ := strings.Cut(strings.TrimSpace(imageName), "/")
	if first == "" {
		return ""
	}
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return first
	}
	return "docker.io"
}

// registryConnectionForHost returns the newest registry connection in the
// org whose normalized host matches hostport (host part, case-insensitive).
func (s *Server) registryConnectionForHost(ctx context.Context, orgID uuid.UUID, hostport string) (store.RegistryConnection, bool) {
	conns, err := s.Store.RegistryConnections(ctx, orgID)
	if err != nil {
		return store.RegistryConnection{}, false
	}
	want := strings.ToLower(egressHostOf(hostport))
	for _, conn := range conns {
		if strings.ToLower(egressHostOf(registryHostOf(conn.RegistryURL))) == want {
			return conn, true
		}
	}
	return store.RegistryConnection{}, false
}

// issueRegistryCredential brokers short-lived registry credentials to the
// worker holding an active container-image scan lease whose isolation
// policy is brokered-read-only. The decrypted secret transits only in this
// response; the grant row and audit event record host and parties, never
// the secret.
func (s *Server) issueRegistryCredential(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	run, ok := s.activeLeasedScanRun(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	req, err := s.Store.ScanRequestByID(ctx, worker.OrgID, run.ScanRequestID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "scan request not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if req.Status != "running" || strings.TrimSpace(req.CancellationReason) != "" {
		fail(c, http.StatusConflict, "request_cancelled", "scan request is cancelled or not actively running")
		return
	}
	var work scancontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	if work.Target.Kind != scancontract.TargetContainerImage || work.Isolation.CredentialMode != "brokered-read-only" {
		fail(c, http.StatusForbidden, "credential_mode_forbidden", "scan run is not a brokered container-image pull")
		return
	}
	hostport := imageRegistryHostport(work.Target.ImageName)
	if hostport == "" {
		fail(c, http.StatusBadRequest, "invalid_image", "container image name has no registry host")
		return
	}
	conn, found := s.registryConnectionForHost(ctx, worker.OrgID, hostport)
	if !found || len(conn.SecretCiphertext) == 0 {
		fail(c, http.StatusNotFound, "registry_credential_not_found", "no registry credential configured for host "+hostport)
		return
	}
	if s.Cipher == nil {
		s.internalError(c, errors.New("cipher unavailable"))
		return
	}
	secret, err := s.Cipher.Decrypt(conn.SecretCiphertext, conn.SecretNonce)
	if err != nil {
		s.internalError(c, err)
		return
	}
	expires := time.Now().UTC().Add(15 * time.Minute)
	if run.LeaseExpiresAt.Before(expires) {
		expires = run.LeaseExpiresAt
	}
	grant, err := s.Store.CreateRegistryCredentialGrant(ctx, store.RegistryCredentialGrant{
		OrgID: worker.OrgID, RegistryConnectionID: conn.ID, WorkerID: worker.ID,
		ScanRunID: run.ID, RegistryHost: hostport, ExpiresAt: expires,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, worker.OrgID, nil, "registry.credential.issue", hostport+" grant="+grant.ID.String())
	c.JSON(http.StatusCreated, gin.H{
		"grant_id":   grant.ID,
		"registry":   hostport,
		"username":   conn.Username,
		"password":   secret,
		"expires_at": grant.ExpiresAt,
	})
}

type revokeRegistryCredentialRequest struct {
	GrantID uuid.UUID `json:"grant_id"`
}

func (s *Server) revokeRegistryCredential(c *gin.Context) {
	worker, _ := currentScanWorker(c)
	run, ok := s.activeLeasedScanRun(c)
	if !ok {
		return
	}
	var req revokeRegistryCredentialRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.GrantID == uuid.Nil {
		fail(c, http.StatusBadRequest, "invalid_body", "grant_id is required")
		return
	}
	ctx := c.Request.Context()
	revoked, err := s.Store.RevokeRegistryCredentialGrant(ctx, worker.OrgID, req.GrantID, worker.ID, run.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !revoked {
		fail(c, http.StatusNotFound, "not_found", "registry credential grant not found")
		return
	}
	s.Store.Audit(ctx, worker.OrgID, nil, "registry.credential.revoke", req.GrantID.String())
	c.Status(http.StatusNoContent)
}

func (s *Server) issueUpdateRunCredential(c *gin.Context) {
	worker, _ := currentUpdateWorker(c)
	run, ok := s.activeLeasedUpdateRun(c)
	if !ok {
		return
	}
	var work updatecontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	if work.Phase != updatecontract.PhaseApply {
		fail(c, http.StatusForbidden, "plan_credentials_forbidden", "plan phase forbids brokered repository write credentials")
		return
	}
	if run.ApprovedPlanDigest == "" || work.ApprovedPlanDigest != run.ApprovedPlanDigest {
		fail(c, http.StatusForbidden, "unapproved_apply", "apply run lacks a matching approved_plan_digest")
		return
	}
	if work.Isolation.CredentialMode != "brokered-pr-write" || !work.Isolation.AutomergeForbidden || !work.Isolation.HooksDisabled {
		fail(c, http.StatusForbidden, "credential_mode_forbidden", "apply run isolation policy forbids brokered PR credentials")
		return
	}
	ctx := c.Request.Context()
	req, err := s.Store.UpdateRequestByID(ctx, worker.OrgID, run.UpdateRequestID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "update request not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if req.Status != "running" || strings.TrimSpace(req.CancellationReason) != "" {
		fail(c, http.StatusConflict, "request_cancelled", "update request is cancelled or not actively running")
		return
	}
	grant, token, err := s.issueBrokeredCredential(ctx, worker.OrgID, run.ProjectID, "update", worker.ID, run.ID, work.Isolation.CredentialMode, run.LeaseExpiresAt)
	s.writeBrokerResponse(c, grant, token, err)
}

func (s *Server) revokeUpdateRunCredential(c *gin.Context) {
	worker, _ := currentUpdateWorker(c)
	s.revokeWorkerRunCredential(c, "update", worker.OrgID, worker.ID)
}

func (s *Server) issueAgentRunCredential(c *gin.Context) {
	worker, _ := currentAgentWorker(c)
	run, ok := s.activeLeasedAgentRun(c)
	if !ok {
		return
	}
	var work agentcontract.WorkEnvelope
	if err := json.Unmarshal(run.WorkEnvelope, &work); err != nil {
		s.internalError(c, err)
		return
	}
	if work.Phase != agentcontract.PhaseApply {
		fail(c, http.StatusForbidden, "propose_credentials_forbidden", "propose phase forbids brokered repository credentials")
		return
	}
	if run.ApprovedProposalDigest == "" || work.ApprovedProposalDigest != run.ApprovedProposalDigest {
		fail(c, http.StatusForbidden, "unapproved_apply", "agent apply run lacks a matching approved_proposal_digest")
		return
	}
	if work.Isolation.CredentialMode != "brokered-pr-write" || !work.Isolation.AutomergeForbidden || !work.Isolation.HooksDisabled || !work.Isolation.ForbidWorkflowEdits {
		fail(c, http.StatusForbidden, "credential_mode_forbidden", "agent apply isolation policy forbids brokered PR credentials")
		return
	}
	ctx := c.Request.Context()
	task, err := s.Store.AgentTaskByID(ctx, worker.OrgID, run.AgentTaskID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "agent task not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if task.Status != "running" || strings.TrimSpace(task.CancellationReason) != "" {
		fail(c, http.StatusConflict, "task_cancelled", "agent task is cancelled or not actively running")
		return
	}
	grant, token, err := s.issueBrokeredCredential(ctx, worker.OrgID, run.ProjectID, "agent", worker.ID, run.ID, work.Isolation.CredentialMode, run.LeaseExpiresAt)
	s.writeBrokerResponse(c, grant, token, err)
}

func (s *Server) revokeAgentRunCredential(c *gin.Context) {
	worker, _ := currentAgentWorker(c)
	s.revokeWorkerRunCredential(c, "agent", worker.OrgID, worker.ID)
}

func (s *Server) revokeWorkerRunCredential(c *gin.Context, workerKind string, orgID, workerID uuid.UUID) {
	runID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "run id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	grant, err := s.Store.ActiveCredentialGrantForRun(ctx, workerKind, runID)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{"revoked": false})
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if grant.OrgID != orgID || grant.WorkerID != workerID {
		fail(c, http.StatusForbidden, "forbidden", "credential grant belongs to another worker")
		return
	}
	if err := s.revokeCredentialGrant(ctx, grant, "worker_revoked"); err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"revoked": true})
}

func (s *Server) listCredentialGrants(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	workerKind := strings.TrimSpace(c.Query("worker_kind"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	grants, err := s.Store.CredentialGrants(c.Request.Context(), user.OrgID, projectID, workerKind, limit)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported worker_kind") {
			fail(c, http.StatusBadRequest, "invalid_worker_kind", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"credential_grants": grants})
}
