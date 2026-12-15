// Package api is HEXU's control-plane HTTP surface.
package api

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/buildinfo"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/telemetry"
)

// Server owns API dependencies and routing.
type Server struct {
	Cfg                    *config.Config
	Store                  *store.Store
	Cipher                 *secrets.Cipher
	Log                    *zap.Logger
	Started                time.Time
	Engine                 *gin.Engine
	Artifacts              *artifacts.Store
	Metrics                *telemetry.Metrics
	sentry                 *telemetry.SentryClient
	tracer                 atomic.Pointer[telemetry.Tracer]
	lastAutomationSync     atomic.Int64
	lastMaintenanceCleanup atomic.Int64
	nextSIEMFlushUnixNano  atomic.Int64
	limiter                *loginLimiter
	deviceLimiter          *loginLimiter
	extSevMu               sync.Mutex
	extSevCache            map[string]extSevEntry
	ghAppMu                sync.Mutex
	ghAppCache             map[uuid.UUID]cachedGitHubApp
	httpClient             *http.Client
	intelImportOnce        sync.Once
	intelImportSem         chan struct{}
	intelETagMu            sync.Mutex
	intelETags             map[string]string
	webhookSecretMu        sync.Mutex
	webhookSecretCache     []webhookSecret
	webhookSecretCachedAt  time.Time
}

var sharedOSVHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	},
}

type extSevEntry struct {
	severity  string
	expiresAt time.Time
}

type cachedGitHubApp struct {
	appID   int64
	keyHash [32]byte
	apiBase string
	app     *github.App
}

// New constructs the API server.
func New(cfg *config.Config, st *store.Store, cipher *secrets.Cipher, log *zap.Logger, artifactStore *artifacts.Store) *Server {
	s := &Server{
		Cfg:           cfg,
		Store:         st,
		Cipher:        cipher,
		Log:           log,
		Started:       time.Now(),
		Artifacts:     artifactStore,
		Metrics:       telemetry.NewMetrics(),
		limiter:       newLoginLimiter(8, time.Minute),
		deviceLimiter: newLoginLimiter(20, time.Minute),
		ghAppCache:    map[uuid.UUID]cachedGitHubApp{},
		httpClient:    sharedOSVHTTPClient,
		intelETags:    map[string]string{},
	}
	if cfg != nil && cfg.SentryDSN != "" {
		if sc, err := telemetry.NewSentryClient(cfg.SentryDSN, cfg.Env); err == nil {
			s.sentry = sc
		}
	}
	s.tracer.Store(telemetry.NewDisabled(cfg.OTELServiceName, buildinfo.Current().Version, cfg.Env))
	if artifactStore != nil {
		st := artifactStore.Status()
		s.Metrics.SetArtifactStorageInfo(st.DefaultBackend, st.ControlPlaneEnabled, st.ObjectStoreEnabled)
	}
	s.Engine = s.buildRouter()
	return s
}

// SetSentryClient installs the opt-in Sentry client (nil-safe).
func (s *Server) SetSentryClient(c *telemetry.SentryClient) { s.sentry = c }

// SentryClient returns the active Sentry client, if any.
func (s *Server) SentryClient() *telemetry.SentryClient { return s.sentry }

// FlushSentry drains queued Sentry events up to timeout.
func (s *Server) FlushSentry(timeout time.Duration) {
	if s.sentry != nil {
		s.sentry.Flush(timeout)
	}
}

// SetTracer replaces the server's active OpenTelemetry tracer atomically.
func (s *Server) SetTracer(tracer *telemetry.Tracer) {
	if tracer == nil {
		return
	}
	s.tracer.Store(tracer)
}

// osvHTTPClient returns the server's shared pooled HTTP client for OSV
// lookups, so quick scans reuse idle connections instead of dialing fresh.
func (s *Server) osvHTTPClient() *http.Client {
	if s != nil && s.httpClient != nil {
		return s.httpClient
	}
	return sharedOSVHTTPClient
}

func (s *Server) activeTracer() *telemetry.Tracer {
	if tr := s.tracer.Load(); tr != nil {
		return tr
	}
	return telemetry.NewDisabled("hexu-api", buildinfo.Current().Version, "development")
}

func (s *Server) buildRouter() *gin.Engine {
	if s.Cfg.Env == "production" {
		gin.SetMode(gin.ReleaseMode)
	}
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(s.sentryRecovery(), s.observabilityMiddleware(), s.securityHeaders(), s.cors(), s.gzipMiddleware(), s.staticCacheHeaders())
	r.GET("/healthz", s.health)
	r.GET("/readyz", s.ready)
	r.GET("/metrics", s.prometheusMetrics)
	r.GET("/api/v1/meta", s.meta)
	r.GET("/api/v1/auth/oidc/providers", s.listPublicOIDCProviders)
	r.GET("/api/v1/auth/oidc/:slug/start", s.startOIDC)
	r.GET("/api/v1/auth/oidc/:slug/callback", s.oidcCallback)
	// Wave 8A: SAML 2.0 SP (public)
	r.GET("/api/v1/auth/saml/providers", s.listPublicSAMLProviders)
	r.GET("/api/v1/auth/saml/:slug/metadata", s.samlMetadata)
	r.GET("/api/v1/auth/saml/:slug/start", s.startSAML)
	r.POST("/api/v1/auth/saml/:slug/acs", s.samlACS)
	// Wave 8A: SCIM 2.0 provisioning (bearer-token scoped to token org)
	scimV2 := r.Group("/api/v1/scim/v2", s.requireSCIMToken())
	{
		scimV2.GET("/ServiceProviderConfig", s.scimServiceProviderConfig)
		scimV2.GET("/Users", s.scimListUsers)
		scimV2.POST("/Users", s.scimCreateUser)
		scimV2.GET("/Users/:id", s.scimGetUser)
		scimV2.PUT("/Users/:id", s.scimPutUser)
		scimV2.PATCH("/Users/:id", s.scimPatchUser)
		scimV2.DELETE("/Users/:id", s.scimDeleteUser)
		scimV2.GET("/Groups", s.scimListGroups)
		scimV2.POST("/Groups", s.scimCreateGroup)
		scimV2.GET("/Groups/:id", s.scimGetGroup)
		scimV2.PUT("/Groups/:id", s.scimPutGroup)
		scimV2.PATCH("/Groups/:id", s.scimPatchGroup)
		scimV2.DELETE("/Groups/:id", s.scimDeleteGroup)
	}
	r.POST("/api/v1/auth/login", s.login)
	r.POST("/api/v1/auth/token", s.cliToken)
	r.POST("/api/v1/auth/device", s.startCLIDeviceAuth)
	r.POST("/api/v1/auth/device/poll", s.pollCLIDeviceAuth)
	r.POST("/api/v1/webhooks/github", s.githubWebhook)
	r.POST("/api/v1/webhooks/github-pat", s.githubPATWebhook)
	r.POST("/api/v1/webhooks/gitlab", s.gitlabWebhook)
	r.POST("/api/v1/webhooks/gitea", s.giteaWebhook)
	r.POST("/api/v1/webhooks/forgejo", s.forgejoWebhook)
	r.POST("/api/v1/webhooks/bitbucket", s.bitbucketWebhook)
	r.POST("/api/v1/webhooks/azuredevops", s.azureDevOpsWebhook)

	scanWorker := r.Group("/api/v1/scan-worker", s.requireScanWorker())
	{
		scanWorker.POST("/claim", s.claimScanWork)
		scanWorker.POST("/runs/:id/heartbeat", s.heartbeatScanRun)
		scanWorker.POST("/runs/:id/artifacts", s.uploadScanArtifact)
		scanWorker.GET("/runs/:id/artifacts/input", s.downloadScanInputArtifact)
		scanWorker.GET("/runs/:id/materialize", s.materializeScanSnapshot)
		scanWorker.POST("/runs/:id/credentials", s.issueScanRunCredential)
		scanWorker.POST("/runs/:id/credentials/revoke", s.revokeScanRunCredential)
		scanWorker.POST("/runs/:id/registry-credential", s.issueRegistryCredential)
		scanWorker.POST("/runs/:id/registry-credential/revoke", s.revokeRegistryCredential)
		scanWorker.POST("/runs/:id/result", s.completeScanRun)
	}

	updateWorker := r.Group("/api/v1/update-worker", s.requireUpdateWorker())
	{
		updateWorker.POST("/claim", s.claimUpdateWork)
		updateWorker.POST("/runs/:id/heartbeat", s.heartbeatUpdateRun)
		updateWorker.GET("/runs/:id/materialize", s.materializeUpdateSnapshot)
		updateWorker.POST("/runs/:id/credentials", s.issueUpdateRunCredential)
		updateWorker.POST("/runs/:id/credentials/revoke", s.revokeUpdateRunCredential)
		updateWorker.POST("/runs/:id/result", s.completeUpdateRun)
	}

	agentWorker := r.Group("/api/v1/agent-worker", s.requireAgentWorker())
	{
		agentWorker.POST("/claim", s.claimAgentWork)
		agentWorker.POST("/runs/:id/heartbeat", s.heartbeatAgentRun)
		agentWorker.GET("/runs/:id/materialize", s.materializeAgentSnapshot)
		agentWorker.POST("/runs/:id/credentials", s.issueAgentRunCredential)
		agentWorker.POST("/runs/:id/credentials/revoke", s.revokeAgentRunCredential)
		agentWorker.POST("/runs/:id/result", s.completeAgentRun)
	}

	authed := r.Group("/api/v1", s.requireAuth())
	admin := r.Group("/api/v1", s.requireAuth(), s.requireRole("admin"))
	{
		authed.POST("/auth/logout", s.logout)
		authed.GET("/auth/me", s.me)
		authed.GET("/auth/sessions", s.listSessions)
		authed.DELETE("/auth/sessions/:id", s.revokeSession)
		authed.DELETE("/auth/sessions", s.revokeAllSessions)
		authed.GET("/org/policy", s.getOrgPolicy)
		authed.GET("/projects/:id/policy/evaluations", s.requireProjectPermission("read"), s.listProjectPolicyEvaluations)
		authed.GET("/projects/:id/supply-chain-signals", s.requireProjectPermission("read"), s.getProjectSupplyChainSignals)
		authed.POST("/projects/:id/supply-chain-signals/refresh", s.requireScope("write"), s.requireProjectPermission("maintain"), s.refreshProjectSupplyChainSignals)
		authed.POST("/projects/:id/policy/publish-gate", s.requireScope("write"), s.requireProjectPermission("maintain"), s.publishProjectGate)
		authed.GET("/auth/device/info", s.cliDeviceInfo)
		authed.POST("/auth/device/approve", s.approveCLIDeviceAuth)
		authed.GET("/auth/tokens", s.listTokens)
		authed.POST("/auth/tokens", s.requireScope("write"), s.createToken)
		authed.DELETE("/auth/tokens/:id", s.requireScope("write"), s.revokeToken)
		authed.POST("/ci/ingest", s.requireScope("write"), s.ingestCIScan)

		authed.GET("/overview", s.overview)
		authed.GET("/observability/status", s.observabilityStatus)
		authed.GET("/fleet/status", s.getFleetStatus)
		authed.GET("/org/members", s.listOrgMembers)
		authed.GET("/teams", s.listTeams)
		authed.GET("/teams/:id", s.getTeam)
		authed.GET("/projects", s.listProjects)
		authed.GET("/dependency-index", s.dependencyIndex)
		authed.GET("/projects/:id/inventory", s.requireProjectPermission("read"), s.projectInventory)
		authed.GET("/projects/:id/inventory/snapshots", s.requireProjectPermission("read"), s.projectInventorySnapshots)
		authed.GET("/projects/:id/dependency-diff", s.requireProjectPermission("read"), s.projectDependencyDiff)
		authed.GET("/projects/:id/dependency-graph", s.requireProjectPermission("read"), s.projectDependencyGraph)
		authed.GET("/projects/:id/scan-schedules", s.requireProjectPermission("read"), s.listScanSchedules)
		authed.GET("/projects/:id/update-schedule", s.requireProjectPermission("read"), s.getUpdateSchedule)
		authed.GET("/projects/:id/workspaces", s.requireProjectPermission("read"), s.getProjectWorkspaces)
		authed.GET("/updates/portfolio/campaigns", s.listPortfolioUpdateCampaigns)
		authed.GET("/jobs", s.listJobs)
		authed.GET("/jobs/:id", s.getJob)
		authed.GET("/intelligence/sources", s.listIntelligenceSources)
		authed.GET("/intelligence/osv-mirror", s.getOSVMirrorStatus)
		authed.GET("/intelligence/items", s.listIntelligenceItems)
		authed.GET("/intelligence/policy", s.getSeverityPolicy)
		authed.GET("/intelligence/matches", s.listIntelligenceMatches)
		authed.GET("/scan-workers", s.listScanWorkers)
		authed.GET("/scan-requests", s.listScanRequests)
		authed.GET("/update-workers", s.listUpdateWorkers)
		authed.GET("/update-requests", s.listUpdateRequests)
		authed.GET("/update-requests/:id", s.getUpdateRequest)
		authed.GET("/agent-workers", s.listAgentWorkers)
		authed.GET("/agent-tasks", s.listAgentTasks)
		authed.GET("/agent-tasks/:id", s.getAgentTask)
		authed.GET("/credential-grants", s.listCredentialGrants)
		authed.GET("/remediation-plans", s.listRemediationPlans)
		authed.GET("/remediation-plans/:id", s.getRemediationPlan)
		authed.GET("/scan-requests/:id", s.getScanRequest)
		authed.GET("/scan-requests/:id/artifacts/:artifact_id/content", s.downloadScanArtifact)
		authed.GET("/scan-requests/:id/diff", s.scanRequestDiff)
		authed.GET("/scan-requests/:id/sbom", s.downloadScanSBOM)
		authed.GET("/scan-requests/:id/sbom/diff", s.scanRequestSBOMDiff)
		authed.GET("/sboms", s.listSBOMs)
		authed.GET("/scan-requests/:id/findings", s.scanRequestEvidence(false))
		authed.GET("/scan-requests/:id/observations", s.scanRequestObservations)
		authed.GET("/scan-requests/:id/packages", s.scanRequestEvidence(true))
		authed.GET("/projects/:id/findings", s.requireProjectPermission("read"), s.projectFindings)
		authed.GET("/findings", s.listPortfolioFindings)
		authed.GET("/findings/packages", s.listPortfolioPackages)
		authed.GET("/findings/advisories", s.listPortfolioAdvisories)
		authed.GET("/automation/items", s.listAutomationItems)
		authed.GET("/automation/policies", s.listAutomationPolicies)
		authed.POST("/automation/sync", s.requireScope("write"), s.syncAutomationItems)
		authed.GET("/projects/:id/automation/policy", s.requireProjectPermission("read"), s.getProjectAutomationPolicy)
		authed.PUT("/projects/:id/automation/policy", s.requireScope("write"), s.requireProjectPermission("maintain"), s.upsertProjectAutomationPolicy)
		authed.POST("/projects/:id/automation/open-pr", s.requireScope("write"), s.requireProjectPermission("maintain"), s.openSecurityPR)
		authed.POST("/projects/:id/automation/open-issue", s.requireScope("write"), s.requireProjectPermission("maintain"), s.openSecurityIssue)
		authed.POST("/projects/:id/automation/reconcile", s.requireScope("write"), s.requireProjectPermission("maintain"), s.reconcileProjectAutomation)
		authed.POST("/projects/:id/automation/commit-status", s.requireScope("write"), s.requireProjectPermission("maintain"), s.publishCommitStatus)
		authed.GET("/projects/:id/finding-assessments", s.requireProjectPermission("read"), s.listFindingAssessments)
		authed.PUT("/projects/:id/finding-assessments", s.requireScope("write"), s.requireProjectPermission("maintain"), s.upsertFindingAssessment)
		authed.POST("/projects/:id/scans", s.requireScope("write"), s.requireProjectPermission("maintain"), s.startProjectScan)
		authed.POST("/projects/:id/scans/quick", s.requireScope("write"), s.requireProjectPermission("maintain"), s.startProjectQuickScan)
		authed.POST("/projects/:id/scans/archive", s.requireScope("write"), s.requireProjectPermission("maintain"), s.startProjectArchiveScan)
		authed.POST("/projects/:id/updates/plan", s.requireScope("write"), s.requireProjectPermission("maintain"), s.queueUpdatePlan)
		authed.POST("/projects/:id/updates/security-fix", s.requireScope("write"), s.requireProjectPermission("maintain"), s.queueSecurityFix)
		authed.POST("/projects/:id/agent-tasks", s.requireScope("agent:write"), s.requireProjectPermission("maintain"), s.queueAgentTask)
		authed.POST("/agent-tasks/:id/cancel", s.requireScope("agent:write"), s.cancelAgentTask)
		authed.POST("/projects/:id/remediation-plans", s.requireScope("write"), s.requireProjectPermission("maintain"), s.createRemediationPlan)
		authed.POST("/projects/:id/risk-acceptances", s.requireScope("write"), s.requireProjectPermission("triage"), s.createRiskAcceptance)
		authed.GET("/risk-acceptances", s.listRiskAcceptances)
		authed.GET("/risk-acceptances/:id", s.getRiskAcceptance)
		authed.POST("/risk-acceptances/:id/cancel", s.requireScope("write"), s.cancelRiskAcceptance)
		authed.GET("/projects/:id/vex", s.requireProjectPermission("read"), s.downloadProjectVEX)
		authed.GET("/projects/:id/report", s.requireProjectPermission("read"), s.projectReport)
		authed.GET("/reports/portfolio", s.portfolioReport)
		authed.GET("/reports/compliance", s.complianceReport)
		authed.GET("/reports/trends", s.postureTrends)
		authed.GET("/reports/executive", s.executiveReportHandler)
		authed.POST("/reports/trends/snapshot", s.requireScope("write"), s.capturePostureSnapshot)
		authed.GET("/webhook-deliveries", s.listWebhookDeliveries)
		authed.GET("/notifications/destinations", s.listNotificationDestinations)
		authed.GET("/notifications/rules", s.listNotificationRules)
		authed.GET("/notifications/deliveries", s.listNotificationDeliveries)
		authed.GET("/connections", s.listConnections)
		authed.GET("/connections/registries", s.listRegistryConnections)
		authed.GET("/connections/registries/:id/images", s.listRegistryImages)
		authed.GET("/oauth/providers", s.listOAuthProviders)
		authed.GET("/github-app/status", s.githubAppStatus)

		admin.GET("/github-app/manifest", s.requireScope("admin"), s.githubAppManifest)
		admin.GET("/github-app/callback", s.requireScope("admin"), s.githubAppCallback)
		admin.GET("/github-app/install", s.requireScope("write"), s.startGitHubAppInstall)
		admin.GET("/github-app/install/callback", s.requireScope("write"), s.githubAppInstallCallback)
		admin.POST("/github-app/register", s.requireScope("admin"), s.registerGitHubApp)
		admin.PATCH("/github-app/:id", s.requireScope("admin"), s.updateGitHubApp)
		admin.DELETE("/github-app/:id", s.requireScope("admin"), s.deleteGitHubApp)
		admin.POST("/github-app/reconcile", s.requireScope("write"), s.reconcileGitHubApp)
		admin.GET("/oauth/:provider/start", s.requireScope("admin"), s.startProviderOAuth)
		admin.GET("/oauth/:provider/callback", s.requireScope("admin"), s.callbackProviderOAuth)
		admin.POST("/connections/provider", s.requireScope("admin"), s.connectProvider)
		admin.GET("/auth/sso/providers", s.listSSOProvidersAdmin)
		admin.POST("/auth/sso/providers", s.requireScope("write"), s.createSSOProvider)
		admin.DELETE("/auth/sso/providers/:id", s.requireScope("write"), s.deleteSSOProvider)
		// Wave 8A: SAML/SCIM/SIEM admin
		admin.GET("/auth/sso/saml/providers", s.listSAMLProvidersAdmin)
		admin.POST("/auth/sso/saml/providers", s.requireScope("write"), s.createSAMLProvider)
		admin.DELETE("/auth/sso/saml/providers/:id", s.requireScope("write"), s.deleteSAMLProvider)
		admin.GET("/scim/tokens", s.listSCIMTokenAdmin)
		admin.POST("/scim/tokens", s.requireScope("write"), s.createSCIMTokenAdmin)
		admin.DELETE("/scim/tokens/:id", s.requireScope("write"), s.deleteSCIMTokenAdmin)
		admin.GET("/siem/sinks", s.listSIEMSinks)
		admin.POST("/siem/sinks", s.requireScope("write"), s.createSIEMSink)
		admin.DELETE("/siem/sinks/:id", s.requireScope("write"), s.deleteSIEMSink)
		admin.POST("/siem/sinks/:id/flush", s.requireScope("write"), s.flushSIEMSink)
		admin.PUT("/org/policy", s.requireScope("write"), s.upsertOrgPolicy)
		admin.POST("/connections/registries", s.requireScope("write"), s.createRegistryConnection)
		admin.DELETE("/connections/registries/:id", s.requireScope("write"), s.deleteRegistryConnection)
		admin.POST("/connections/registries/:id/resolve", s.requireScope("write"), s.resolveRegistryImage)
		admin.POST("/connections/registries/:id/scan", s.requireScope("write"), s.scanRegistryImage)
		admin.POST("/org/members", s.requireScope("admin"), s.createOrgMember)
		admin.PATCH("/org/members/:user_id", s.requireScope("admin"), s.updateOrgMemberRole)
		admin.POST("/teams", s.requireScope("admin"), s.createTeam)
		admin.DELETE("/teams/:id", s.requireScope("admin"), s.deleteTeam)
		admin.PUT("/teams/:id/members/:user_id", s.requireScope("admin"), s.upsertTeamMember)
		admin.DELETE("/teams/:id/members/:user_id", s.requireScope("admin"), s.removeTeamMember)
		admin.PUT("/teams/:id/projects/:project_id", s.requireScope("admin"), s.upsertTeamProjectGrant)
		admin.DELETE("/teams/:id/projects/:project_id", s.requireScope("admin"), s.deleteTeamProjectGrant)
		admin.POST("/intelligence/sources/:key/sync", s.requireScope("write"), s.syncIntelligenceSource)
		admin.PUT("/intelligence/policy", s.requireScope("admin"), s.upsertSeverityPolicy)
		admin.DELETE("/intelligence/policy", s.requireScope("admin"), s.resetSeverityPolicy)
		admin.POST("/scan-workers", s.requireScope("admin"), s.createScanWorker)
		admin.POST("/scan-workers/:id/drain", s.requireScope("admin"), s.drainScanWorker)
		admin.POST("/scan-workers/:id/enable", s.requireScope("admin"), s.enableScanWorker)
		admin.POST("/scan-workers/:id/disable", s.requireScope("admin"), s.disableScanWorker)
		admin.POST("/update-workers", s.requireScope("admin"), s.createUpdateWorker)
		admin.POST("/update-workers/:id/disable", s.requireScope("admin"), s.disableUpdateWorker)
		admin.POST("/agent-workers", s.requireScope("admin"), s.createAgentWorker)
		admin.POST("/agent-workers/:id/disable", s.requireScope("admin"), s.disableAgentWorker)
		admin.POST("/agent-tasks/:id/approve", s.requireScope("admin"), s.approveAgentTask)
		admin.POST("/agent-tasks/:id/reject", s.requireScope("write"), s.rejectAgentTask)
		admin.POST("/update-requests/:id/approve", s.requireScope("write"), s.approveUpdateRequest)
		admin.POST("/update-requests/:id/reject", s.requireScope("write"), s.rejectUpdateRequest)
		admin.POST("/update-requests/:id/cancel", s.requireScope("write"), s.cancelUpdateRequest)
		admin.POST("/scan-requests", s.requireScope("write"), s.createScanRequest)
		admin.POST("/scans/quick-all", s.requireScope("write"), s.startPortfolioQuickScan)
		admin.PUT("/automation/policies/apply-all", s.requireScope("write"), s.applyAllAutomationPolicies)
		admin.POST("/automation/reconcile-all", s.requireScope("write"), s.reconcileAllAutomation)
		admin.POST("/projects/:id/sboms/import", s.requireScope("write"), s.importProjectSBOM)
		admin.PUT("/projects/:id/scan-schedules/:scan_type", s.requireScope("write"), s.upsertScanSchedule)
		admin.PUT("/projects/:id/update-schedule", s.requireScope("write"), s.upsertUpdateSchedule)
		admin.POST("/updates/portfolio/plan", s.requireScope("write"), s.createPortfolioUpdateCampaign)
		admin.POST("/risk-acceptances/:id/approve", s.requireScope("write"), s.approveRiskAcceptance)
		admin.POST("/risk-acceptances/:id/reject", s.requireScope("write"), s.rejectRiskAcceptance)
		admin.POST("/risk-acceptances/:id/revoke", s.requireScope("write"), s.revokeRiskAcceptance)
		admin.POST("/remediation-plans/:id/queue-update", s.requireScope("write"), s.queueRemediationUpdate)
		admin.POST("/remediation-plans/:id/verify", s.requireScope("write"), s.verifyRemediationPlan)
		admin.POST("/remediation-plans/:id/cancel", s.requireScope("write"), s.cancelRemediationPlan)
		admin.POST("/scan-requests/:id/cancel", s.requireScope("write"), s.cancelScanRequest)
		admin.POST("/notifications/destinations", s.requireScope("admin"), s.createNotificationDestination)
		admin.PUT("/notifications/destinations/:id", s.requireScope("admin"), s.updateNotificationDestination)
		admin.DELETE("/notifications/destinations/:id", s.requireScope("admin"), s.deleteNotificationDestination)
		admin.POST("/notifications/destinations/:id/test", s.requireScope("admin"), s.testNotificationDestination)
		admin.POST("/notifications/evaluate-alerts", s.requireScope("write"), s.evaluateNotificationAlerts)
		admin.POST("/notifications/digest", s.requireScope("write"), s.sendNotificationDigest)
		admin.POST("/notifications/rules", s.requireScope("admin"), s.createNotificationRule)
		admin.PUT("/notifications/rules/:id", s.requireScope("admin"), s.updateNotificationRule)
		admin.DELETE("/notifications/rules/:id", s.requireScope("admin"), s.deleteNotificationRule)
		admin.POST("/connections/:id/sync", s.requireScope("write"), s.syncConnection)
		admin.DELETE("/connections/:id", s.requireScope("admin"), s.disconnectConnection)
		admin.POST("/jobs/cleanup", s.requireScope("write"), s.cleanupCompletedQueue)
		admin.GET("/audit-events", s.listAuditEvents)
		admin.GET("/webhook-deliveries/:id", s.getWebhookDelivery)
		admin.POST("/webhook-deliveries/:id/replay", s.requireScope("write"), s.replayWebhookDelivery)
	}
	if s.Cfg.WebDir != "" {
		r.Static("/assets", s.Cfg.WebDir+"/assets")
		r.StaticFile("/favicon.svg", s.Cfg.WebDir+"/favicon.svg")
		r.StaticFile("/theme.js", s.Cfg.WebDir+"/theme.js")
		r.NoRoute(func(c *gin.Context) {
			c.File(s.Cfg.WebDir + "/index.html")
		})
	}
	return r
}

func (s *Server) internalError(c *gin.Context, err error) {
	s.sentryCapture(c, err)
	s.Log.Error("internal error",
		zap.String("path", c.Request.URL.Path),
		zap.String("trace_id", telemetry.TraceIDFromContext(c.Request.Context())),
		zap.Error(err),
	)
	fail(c, http.StatusInternalServerError, "internal_error", "internal server error")
}

func (s *Server) health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"ok": true, "service": "hexu", "started_at": s.Started})
}

func (s *Server) ready(c *gin.Context) {
	if err := s.Store.Pool().Ping(c.Request.Context()); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"ok": false, "database": "unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "database": "ok"})
}

func (s *Server) meta(c *gin.Context) {
	info := buildinfo.Current()
	c.JSON(http.StatusOK, gin.H{
		"name":     "HEXU",
		"version":  info.Version,
		"commit":   info.ShortCommit,
		"built_at": info.BuildTime,
		"api":      "v1",
	})
}
