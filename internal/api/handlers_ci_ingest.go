package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

const maxCIIngestBytes int64 = 16 << 20

var validCIEngineName = regexp.MustCompile(`^[a-z0-9][a-z0-9.+_-]{1,63}$`)

type ciIngestRequest struct {
	ProjectID      *uuid.UUID              `json:"project_id,omitempty"`
	Provider       string                  `json:"provider"`
	InstanceKey    string                  `json:"instance_key,omitempty"`
	RepoFullName   string                  `json:"repo_full_name"`
	RepoURL        string                  `json:"repo_url,omitempty"`
	DefaultBranch  string                  `json:"default_branch,omitempty"`
	CommitSHA      string                  `json:"commit_sha,omitempty"`
	Branch         string                  `json:"branch,omitempty"`
	PRNumber       int                     `json:"pr_number,omitempty"`
	CISource       string                  `json:"ci_source,omitempty"`
	RunURL         string                  `json:"run_url,omitempty"`
	IdempotencyKey string                  `json:"idempotency_key,omitempty"`
	FailOn         string                  `json:"fail_on,omitempty"`
	ScanTypes      []string                `json:"scan_types,omitempty"`
	EngineName     string                  `json:"engine_name,omitempty"`
	EngineVersion  string                  `json:"engine_version,omitempty"`
	InputScope     string                  `json:"input_scope,omitempty"`
	Packages       []store.ScanPackage     `json:"packages"`
	Findings       []store.ScanFinding     `json:"findings"`
	Secrets        []store.ScanObservation `json:"secrets"`
	Misconfigs     []store.ScanObservation `json:"misconfigs"`
	Warnings       []string                `json:"warnings,omitempty"`
}

func unmarshalJSONStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	return dec.Decode(dst)
}

func ciSeverityRank(sev string) int {
	switch intel.NormalizeSeverity(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func validCIFailOnThreshold(raw string) (int, string, bool) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "":
		return 0, "", true
	case "critical":
		return 4, "critical", true
	case "high":
		return 3, "high", true
	case "medium":
		return 2, "medium", true
	case "low":
		return 1, "low", true
	default:
		return 0, "", false
	}
}

func validateCIIngestObservations(rows []store.ScanObservation, expectedKind string) error {
	for i := range rows {
		r := rows[i]
		if r.RedactedMatch != "[redacted]" {
			return fmt.Errorf("observation %q must use [redacted] marker", r.ObservationID)
		}
		if strings.TrimSpace(r.ObservationID) == "" || strings.TrimSpace(r.Title) == "" || strings.TrimSpace(r.SourcePath) == "" {
			return fmt.Errorf("observation at index %d requires observation_id, title, and source_path", i)
		}
		if expectedKind != "" && strings.TrimSpace(r.Kind) == "" {
			rows[i].Kind = expectedKind
		}
		if strings.TrimSpace(r.Severity) == "" {
			rows[i].Severity = "HIGH"
		}
	}
	return nil
}

func (s *Server) intelMatchesForScanRun(ctx context.Context, orgID, scanRunID uuid.UUID) (map[string]store.IntelligenceMatch, error) {
	byKey := make(map[string]store.IntelligenceMatch)
	if scanRunID == uuid.Nil {
		return byKey, nil
	}
	rows, err := s.Store.IntelligenceSignalsForScanRun(ctx, orgID, scanRunID)
	if err != nil {
		return nil, err
	}
	for _, m := range rows {
		key := findingFingerprint(m.PackagePURL, m.VulnerabilityID, m.SourcePath)
		byKey[key] = m
	}
	return byKey, nil
}

func (s *Server) persistNormalizedScanRecord(
	ctx context.Context,
	orgID, requestedBy, projectID uuid.UUID,
	scanType string,
	target scancontract.ScanTarget,
	engine scancontract.EngineSpec,
	isolation scancontract.IsolationPolicy,
	idemKey string,
	schema string,
	normPayload any,
	evInput store.ScanEvidenceInput,
	now time.Time,
) (store.ScanRequest, store.ScanEvidence, error) {
	rawNorm, err := json.Marshal(normPayload)
	if err != nil {
		return store.ScanRequest{}, store.ScanEvidence{}, err
	}
	sum := sha256.Sum256(rawNorm)
	normSHA := hex.EncodeToString(sum[:])
	requestID := uuid.New()
	runID := uuid.New()
	normRef := scancontract.ArtifactRef{
		Kind:      scancontract.ArtifactNormalizedOutput,
		Storage:   s.Artifacts.DefaultStorage(),
		Key:       artifacts.RunKeyPrefix(orgID, runID) + "normalized/ci.json",
		SHA256:    normSHA,
		SizeBytes: int64(len(rawNorm)),
		MediaType: "application/json",
		Schema:    schema,
	}
	if _, _, err := s.Artifacts.Put(ctx, normRef, bytes.NewReader(rawNorm)); err != nil {
		return store.ScanRequest{}, store.ScanEvidence{}, err
	}
	if target.Kind == "" {
		target.Kind = scancontract.TargetFilesystemArchive
	}
	if target.Reference == "" {
		target.Reference = normSHA
	}
	evInput.ScanType = scanType
	evInput.Schema = schema
	evInput.NormalizedSHA256 = normSHA

	return s.Store.PersistCIIngestScan(ctx, store.CIIngestScanParams{
		OrgID:              orgID,
		ProjectID:          projectID,
		RequestedBy:        requestedBy,
		ScanRequestID:      requestID,
		ScanRunID:          runID,
		ScanType:           scanType,
		Target:             target,
		Engine:             engine,
		Isolation:          isolation,
		InputDigest:        normSHA,
		IdempotencyKey:     idemKey,
		NormalizedArtifact: normRef,
		Evidence:           evInput,
		FinishedAt:         now,
	})
}

func (s *Server) persistCINormalizedScan(
	ctx context.Context,
	user store.User,
	projectID uuid.UUID,
	scanType string,
	engine scancontract.EngineSpec,
	isolation scancontract.IsolationPolicy,
	idemKey string,
	schema string,
	normPayload any,
	evInput store.ScanEvidenceInput,
	now time.Time,
) (store.ScanRequest, store.ScanEvidence, error) {
	return s.persistNormalizedScanRecord(
		ctx, user.OrgID, user.ID, projectID, scanType,
		scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive},
		engine, isolation, idemKey, schema, normPayload, evInput, now,
	)
}

func (s *Server) ingestCIScan(c *gin.Context) {
	user, _ := currentUser(c)
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}

	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, maxCIIngestBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	if int64(len(raw)) > maxCIIngestBytes {
		fail(c, http.StatusRequestEntityTooLarge, "payload_too_large", "CI ingest payload exceeds maximum size limit")
		return
	}

	var req ciIngestRequest
	if err := unmarshalJSONStrict(raw, &req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "request body must be valid CI ingest JSON")
		return
	}

	failRank, failThreshold, ok := validCIFailOnThreshold(req.FailOn)
	if !ok {
		fail(c, http.StatusBadRequest, "invalid_body", "fail_on must be empty, critical, high, medium, or low")
		return
	}
	req.CommitSHA = strings.ToLower(strings.TrimSpace(req.CommitSHA))
	if req.CommitSHA != "" && !store.ValidCommitSHA(req.CommitSHA) {
		fail(c, http.StatusBadRequest, "invalid_body", "commit_sha must be the 40-hex git commit of the scanned checkout")
		return
	}
	req.Branch = strings.TrimSpace(req.Branch)
	if err := validateCIIngestObservations(req.Secrets, "secret"); err != nil {
		fail(c, http.StatusBadRequest, "unredacted_secret", err.Error())
		return
	}
	if err := validateCIIngestObservations(req.Misconfigs, "misconfiguration"); err != nil {
		fail(c, http.StatusBadRequest, "unredacted_secret", err.Error())
		return
	}

	ctx := c.Request.Context()
	var project store.Project
	var projectCreated bool
	instanceKey := ""

	if req.ProjectID != nil && *req.ProjectID != uuid.Nil {
		project, err = s.Store.ProjectByID(ctx, user.OrgID, *req.ProjectID)
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		if !s.ensureProjectPermission(c, user, project.ID, "maintain") {
			return
		}
	} else {
		if strings.TrimSpace(req.RepoFullName) == "" {
			fail(c, http.StatusBadRequest, "invalid_body", "project_id or repo_full_name is required")
			return
		}
		provider := strings.ToLower(strings.TrimSpace(req.Provider))
		if provider == "" {
			provider = "ci"
		}
		instanceKey = strings.ToLower(strings.TrimSpace(req.InstanceKey))
		if instanceKey == "" && req.RepoURL != "" {
			// Derive the instance host from the repository URL when supplied.
			if u := strings.TrimPrefix(req.RepoURL, "https://"); u != req.RepoURL {
				if host, _, found := strings.Cut(u, "/"); found {
					instanceKey = strings.ToLower(host)
				}
			} else if u := strings.TrimPrefix(req.RepoURL, "http://"); u != req.RepoURL {
				if host, _, found := strings.Cut(u, "/"); found {
					instanceKey = strings.ToLower(host)
				}
			}
		}
		if roleRank(user.Role) >= roleRank("admin") {
			project, projectCreated, err = s.Store.EnsureCIProjectInInstance(ctx, user.OrgID, provider, instanceKey, req.RepoFullName, req.RepoURL, req.DefaultBranch)
			if err != nil {
				if errors.Is(err, store.ErrAmbiguous) {
					fail(c, http.StatusConflict, "ambiguous_repository", "multiple projects match this repository; supply instance_key or project_id")
					return
				}
				s.internalError(c, err)
				return
			}
		} else {
			project, err = s.Store.LookupCIProjectInInstance(ctx, user.OrgID, provider, instanceKey, req.RepoFullName)
			if errors.Is(err, store.ErrAmbiguous) {
				fail(c, http.StatusConflict, "ambiguous_repository", "multiple projects match this repository; supply instance_key or project_id")
				return
			}
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusForbidden, "forbidden", "creating a new CI project requires an admin or owner role")
				return
			}
			if err != nil {
				s.internalError(c, err)
				return
			}
			if !s.ensureProjectPermission(c, user, project.ID, "maintain") {
				return
			}
		}
	}

	// Only uploads attested for the project's default branch, outside a pull
	// request, describe the project's current posture.
	defaultBranch := project.DefaultBranch
	if defaultBranch == "" {
		defaultBranch = strings.TrimSpace(req.DefaultBranch)
	}
	offDefaultBranch := req.PRNumber > 0 || req.Branch == "" || req.Branch != defaultBranch
	ciEvidence := func(in store.ScanEvidenceInput) store.ScanEvidenceInput {
		in.CommitSHA, in.Branch, in.OffDefaultBranch = req.CommitSHA, req.Branch, offDefaultBranch
		return in
	}

	engineName := strings.ToLower(strings.TrimSpace(req.EngineName))
	if !validCIEngineName.MatchString(engineName) {
		engineName = "hexu-ci"
	}
	engineVersion := strings.TrimSpace(req.EngineVersion)
	if engineVersion == "" || len(engineVersion) > 96 {
		engineVersion = "0.1.0"
	}
	inputScope := strings.TrimSpace(req.InputScope)
	if inputScope == "" {
		inputScope = evidence.InputScopeFullRepository
	}

	cfgSum := sha256.Sum256([]byte(engineName + "|" + engineVersion + "|" + req.CISource + "|" + inputScope))
	engine := scancontract.EngineSpec{
		Name:         engineName,
		Version:      engineVersion,
		ConfigSHA256: hex.EncodeToString(cfgSum[:]),
	}
	// The scan ran on the client's CI runner; HEXU only enforces the upload size.
	isolation := scancontract.IsolationPolicy{
		NetworkPolicy:    scancontract.NetworkClientAttested,
		CredentialMode:   scancontract.CredentialClientAttested,
		MaxOutputBytes:   maxCIIngestBytes,
		MaxArtifactBytes: maxCIIngestBytes,
	}

	for i := range req.Packages {
		if strings.TrimSpace(req.Packages[i].SourceType) == "" {
			req.Packages[i].SourceType = "lockfile"
		}
	}
	req.Packages = store.DeduplicateScanPackages(req.Packages)
	req.Findings = store.DeduplicateScanFindings(req.Findings)
	req.Secrets = store.DeduplicateScanObservations(req.Secrets)
	req.Misconfigs = store.DeduplicateScanObservations(req.Misconfigs)

	for i := range req.Findings {
		// Keep a client verdict only when it is one HEXU defines; never invent a
		// confirmation the client did not report (older CLIs send none).
		if rv := strings.TrimSpace(req.Findings[i].RangeEvaluation); rv == "" || !evidence.ValidRangeEvaluation(rv) {
			req.Findings[i].RangeEvaluation = evidence.RangeUnauditedNoEvidence
		}
		// Client-attested: keep only sources this server knows.
		if !evidence.ValidSeveritySource(req.Findings[i].SeveritySource) {
			req.Findings[i].SeveritySource = ""
		}
		// Reachability is client-attested: keep only known classes/sources,
		// otherwise fail closed to the Called signal or unknown.
		{
			reach, src := store.NormalizeScanFindingReachability(req.Findings[i])
			switch src {
			case "", "govulncheck", "ast-go", "ast-js", "ast-py", "callgraph":
			default:
				src = ""
			}
			req.Findings[i].Reachability = reach
			req.Findings[i].ReachabilitySource = src
		}
		if req.Findings[i].Aliases == nil {
			req.Findings[i].Aliases = []string{}
		}
		if req.Findings[i].FixedVersions == nil {
			req.Findings[i].FixedVersions = []string{}
		}
	}

	wantType := map[string]bool{}
	for _, st := range req.ScanTypes {
		wantType[strings.TrimSpace(st)] = true
	}
	wantDeps := len(req.Packages) > 0 || len(req.Findings) > 0 || wantType[string(scancontract.ScanDependencyVulnerabilities)] || (len(wantType) == 0 && len(req.Secrets) == 0 && len(req.Misconfigs) == 0)
	wantSecrets := len(req.Secrets) > 0 || wantType[string(scancontract.ScanSecretDetection)]
	wantMisconfigs := len(req.Misconfigs) > 0 || wantType[string(scancontract.ScanMisconfiguration)]

	baseIdem := strings.TrimSpace(req.IdempotencyKey)
	if baseIdem == "" {
		baseIdem = "ci-" + project.ID.String() + "-" + uuid.NewString()
	}
	now := time.Now().UTC()
	var scans []gin.H
	var depsScanRunID uuid.UUID

	if wantDeps {
		normPkgs := make([]evidence.NormalizedPackage, 0, len(req.Packages))
		for _, p := range req.Packages {
			normPkgs = append(normPkgs, evidence.NormalizedPackage{
				Ecosystem:        p.Ecosystem,
				Name:             p.Name,
				Version:          p.Version,
				PURL:             p.PURL,
				SourcePath:       p.SourcePath,
				SourceType:       p.SourceType,
				DependencyGroups: p.DependencyGroups,
			})
		}
		normFindings := make([]evidence.NormalizedFinding, 0, len(req.Findings))
		for _, f := range req.Findings {
			normFindings = append(normFindings, evidence.NormalizedFinding{
				ID:                 f.VulnerabilityID,
				Aliases:            f.Aliases,
				Summary:            f.Summary,
				Severity:           f.Severity,
				SeveritySource:     f.SeveritySource,
				Called:             f.Called,
				Reachability:       f.Reachability,
				ReachabilitySource: f.ReachabilitySource,
				FixedVersions:      f.FixedVersions,
				RangeEvaluation:    f.RangeEvaluation,
				PackagePURL:        f.PackagePURL,
				PackageName:        f.PackageName,
				PackageVersion:     f.PackageVersion,
				Ecosystem:          f.Ecosystem,
				SourcePath:         f.SourcePath,
			})
		}
		normOut := evidence.NormalizedOutput{
			Schema:   evidence.NormalizedSchema,
			ScanType: string(scancontract.ScanDependencyVulnerabilities),
			Packages: normPkgs,
			Findings: normFindings,
			Warnings: req.Warnings,
		}
		sReq, sEv, err := s.persistCINormalizedScan(
			ctx, user, project.ID, string(scancontract.ScanDependencyVulnerabilities),
			engine, isolation, baseIdem+":"+string(scancontract.ScanDependencyVulnerabilities),
			evidence.NormalizedSchema, normOut,
			ciEvidence(store.ScanEvidenceInput{
				InputScope: inputScope,
				Warnings:   req.Warnings,
				Packages:   req.Packages,
				Findings:   req.Findings,
			}),
			now,
		)
		if err != nil {
			if errors.Is(err, store.ErrExists) {
				fail(c, http.StatusConflict, "ci_scan_already_ingested", "a CI scan with this idempotency_key has already been ingested")
				return
			}
			s.internalError(c, err)
			return
		}
		depsScanRunID = sEv.ScanRunID
		scans = append(scans, gin.H{"scan_type": scancontract.ScanDependencyVulnerabilities, "scan_request": sReq, "evidence": sEv})
	}

	if wantSecrets {
		obsList := make([]evidence.NormalizedObservation, 0, len(req.Secrets))
		for _, o := range req.Secrets {
			obsList = append(obsList, evidence.NormalizedObservation{
				ID: o.ObservationID, Kind: o.Kind, Category: o.Category, Title: o.Title, Severity: o.Severity,
				SourcePath: o.SourcePath, StartLine: o.StartLine, EndLine: o.EndLine, Offset: o.MatchOffset, RedactedMatch: o.RedactedMatch,
			})
		}
		normObs := evidence.NormalizedObservations{
			Schema: evidence.ObservationsSchema, ScanType: string(scancontract.ScanSecretDetection),
			InputScope: inputScope, Observations: obsList, Warnings: req.Warnings,
		}
		sReq, sEv, err := s.persistCINormalizedScan(
			ctx, user, project.ID, string(scancontract.ScanSecretDetection),
			engine, isolation, baseIdem+":"+string(scancontract.ScanSecretDetection),
			evidence.ObservationsSchema, normObs,
			ciEvidence(store.ScanEvidenceInput{InputScope: inputScope, Warnings: req.Warnings, Observations: req.Secrets}),
			now,
		)
		if err != nil {
			if errors.Is(err, store.ErrExists) {
				fail(c, http.StatusConflict, "ci_scan_already_ingested", "a CI scan with this idempotency_key has already been ingested")
				return
			}
			s.internalError(c, err)
			return
		}
		scans = append(scans, gin.H{"scan_type": scancontract.ScanSecretDetection, "scan_request": sReq, "evidence": sEv})
	}

	if wantMisconfigs {
		obsList := make([]evidence.NormalizedObservation, 0, len(req.Misconfigs))
		for _, o := range req.Misconfigs {
			obsList = append(obsList, evidence.NormalizedObservation{
				ID: o.ObservationID, Kind: o.Kind, Category: o.Category, Title: o.Title, Severity: o.Severity,
				SourcePath: o.SourcePath, StartLine: o.StartLine, EndLine: o.EndLine, Offset: o.MatchOffset, RedactedMatch: o.RedactedMatch,
			})
		}
		normObs := evidence.NormalizedObservations{
			Schema: evidence.ObservationsSchema, ScanType: string(scancontract.ScanMisconfiguration),
			InputScope: inputScope, Observations: obsList, Warnings: req.Warnings,
		}
		sReq, sEv, err := s.persistCINormalizedScan(
			ctx, user, project.ID, string(scancontract.ScanMisconfiguration),
			engine, isolation, baseIdem+":"+string(scancontract.ScanMisconfiguration),
			evidence.ObservationsSchema, normObs,
			ciEvidence(store.ScanEvidenceInput{InputScope: inputScope, Warnings: req.Warnings, Observations: req.Misconfigs}),
			now,
		)
		if err != nil {
			if errors.Is(err, store.ErrExists) {
				fail(c, http.StatusConflict, "ci_scan_already_ingested", "a CI scan with this idempotency_key has already been ingested")
				return
			}
			s.internalError(c, err)
			return
		}
		scans = append(scans, gin.H{"scan_type": scancontract.ScanMisconfiguration, "scan_request": sReq, "evidence": sEv})
	}

	if depsScanRunID != uuid.Nil {
		if err := s.Store.RebuildIntelligenceMatchesForScanRun(ctx, user.OrgID, project.ID, depsScanRunID); err != nil {
			s.internalError(c, err)
			return
		}
		s.evaluatePolicyForRun(ctx, user.OrgID, project.ID, depsScanRunID)
		// Best-effort native PR gate: publish when the project opted in
		// (pr_gate_enabled) or this upload carries a PR number. Never blocks
		// or fails the CI ingest response.
		if req.CommitSHA != "" {
			gateEnabled, _ := s.Store.ProjectPRGateEnabled(ctx, user.OrgID, project.ID)
			if gateEnabled || req.PRNumber > 0 {
				if _, gerr := s.publishGateForProject(ctx, user.OrgID, project, req.CommitSHA, req.PRNumber); gerr != nil && s.Log != nil {
					s.Log.Warn("auto PR gate publish failed", zap.Error(gerr))
				}
			}
		}
	}
	if wantDeps {
		if pol, polErr := s.Store.GitHubAutomationPolicy(ctx, user.OrgID, project.ID); polErr == nil && (pol.AutoPREnabled || pol.AutoIssueEnabled) {
			_, _, _ = s.enqueueAutomationReconcile(ctx, user.OrgID, project.ID, user.ID)
		}
	}
	policyRec, err := s.Store.SeverityPolicy(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	assessments, err := s.Store.FindingAssessmentsByFingerprint(ctx, user.OrgID, project.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	matchesByKey, err := s.intelMatchesForScanRun(ctx, user.OrgID, depsScanRunID)
	if err != nil {
		s.internalError(c, err)
		return
	}

	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
	suppressedByVEX := 0
	activeFindings := 0
	blockingCount := 0

	addSeverity := func(sev string) {
		norm := intel.NormalizeSeverity(sev)
		counts[strings.ToLower(norm)]++
		activeFindings++
		if failRank > 0 && ciSeverityRank(norm) >= failRank {
			blockingCount++
		}
	}

	for _, f := range req.Findings {
		fp := findingFingerprint(f.PackagePURL, f.VulnerabilityID, f.SourcePath)
		if a, ok := assessments[fp]; ok && (a.State == "not_affected" || a.State == "fixed") {
			suppressedByVEX++
			continue
		}
		eff := intel.NormalizeSeverity(f.Severity)
		if m, ok := matchesByKey[fp]; ok {
			eval := evaluateIntelligenceMatch(policyRec.SeverityPolicy, m)
			if ciSeverityRank(eval.EffectiveSeverity) > ciSeverityRank(eff) {
				eff = eval.EffectiveSeverity
			}
		}
		addSeverity(eff)
	}
	for _, sObs := range req.Secrets {
		addSeverity(sObs.Severity)
	}
	for _, mObs := range req.Misconfigs {
		addSeverity(mObs.Severity)
	}

	gatePassed := failRank == 0 || blockingCount == 0

	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	projectURL := base + "/projects/" + project.ID.String()
	scanURL := base + "/scans"

	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "ci.ingest", fmt.Sprintf("project=%s commit=%s branch=%s", project.ID, req.CommitSHA, req.Branch), map[string]any{"instance_key": instanceKey})
	c.JSON(http.StatusCreated, gin.H{
		"project":         project,
		"project_created": projectCreated,
		"scans":           scans,
		"summary": gin.H{
			"packages_count":    len(req.Packages),
			"vulns_count":       len(req.Findings),
			"secrets_count":     len(req.Secrets),
			"misconfigs_count":  len(req.Misconfigs),
			"suppressed_by_vex": suppressedByVEX,
			"active_findings":   activeFindings,
			"severity":          counts,
		},
		"gate": gin.H{
			"fail_on":           failThreshold,
			"passed":            gatePassed,
			"blocking_count":    blockingCount,
			"suppressed_by_vex": suppressedByVEX,
		},
		"project_url": projectURL,
		"scan_url":    scanURL,
	})
}
