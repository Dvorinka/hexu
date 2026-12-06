//go:build dbtest

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/scancontract"
)

func seedScanContractFixture(orgID, projectID uuid.UUID, scanType scancontract.ScanType) (scancontract.ScanTarget, scancontract.EngineSpec, scancontract.IsolationPolicy, string, []ScanArtifact) {
	snapshotID := uuid.New()
	target := scancontract.ScanTarget{
		Kind:       scancontract.TargetRepositorySnapshot,
		SnapshotID: &snapshotID,
		Reference:  strings.Repeat("a", 40),
	}
	engineName := "osv-scanner"
	engineVersion := "2.3.1"
	netPolicy := "controlled-egress"
	egress := []string{"api.osv.dev"}
	if scanType == scancontract.ScanSBOM {
		engineName = "syft"
		engineVersion = "1.57.2"
		netPolicy = "artifact-only"
		egress = nil
	}
	engine := scancontract.EngineSpec{
		Name:         engineName,
		Version:      engineVersion,
		ConfigSHA256: strings.Repeat("b", 64),
	}
	isolation := scancontract.IsolationPolicy{
		DisposableWorkspace:    true,
		NetworkPolicy:          netPolicy,
		CredentialMode:         "none",
		AllowedEgress:          egress,
		ReadOnlyRootFilesystem: true,
		NoNewPrivileges:        true,
		MaxOutputBytes:         4 * 1024 * 1024,
		MaxArtifactBytes:       8 * 1024 * 1024,
		MaxMemoryMiB:           512,
		MaxPIDs:                64,
		MaxCPUMillicores:       1000,
		MaxDiskMiB:             256,
	}
	work := scancontract.WorkEnvelope{
		Contract:  scancontract.Version,
		OrgID:     orgID,
		ProjectID: projectID,
		ScanType:  scanType,
		Engine:    engine,
		Target:    target,
		Isolation: isolation,
	}
	_ = work.SealInputDigest()
	return target, engine, isolation, work.InputDigest, nil
}

func registerTestScanWorker(t *testing.T, st *Store, ctx context.Context, orgID, userID uuid.UUID, name string, scanTypes []string) (ScanWorker, string) {
	t.Helper()
	caps, err := json.Marshal(map[string]any{"scan_types": scanTypes})
	if err != nil {
		t.Fatalf("marshal worker capabilities: %v", err)
	}
	token := "hexu_scanworker_" + uuid.NewString()
	sum := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(sum[:])
	w, err := st.CreateScanWorker(ctx, ScanWorker{
		OrgID:        orgID,
		Name:         name,
		TokenHash:    tokenHash,
		TokenPrefix:  token[:12],
		Capabilities: json.RawMessage(caps),
		RegisteredBy: &userID,
	})
	if err != nil {
		t.Fatalf("create scan worker %s: %v", name, err)
	}
	return w, tokenHash
}

func mustCreateTestScanRequest(t *testing.T, st *Store, ctx context.Context, orgID, projectID, userID uuid.UUID, scanType scancontract.ScanType, maxAttempts int, isolationOverride json.RawMessage) (ScanRequest, scancontract.ScanTarget, scancontract.EngineSpec) {
	t.Helper()
	target, engine, isolation, digest, inputArtifacts := seedScanContractFixture(orgID, projectID, scanType)
	targetJSON, _ := json.Marshal(target)
	engineJSON, _ := json.Marshal(engine)
	isoJSON := isolationOverride
	if len(isoJSON) == 0 {
		isoJSON, _ = json.Marshal(isolation)
	}
	req, err := st.CreateScanRequest(ctx, ScanRequest{
		ID:             uuid.New(),
		OrgID:          orgID,
		ProjectID:      projectID,
		ScanType:       string(scanType),
		Target:         targetJSON,
		Engine:         engineJSON,
		Isolation:      isoJSON,
		InputDigest:    digest,
		IdempotencyKey: "dbtest-" + uuid.NewString(),
		Priority:       50,
		TimeoutSeconds: 120,
		MaxAttempts:    maxAttempts,
		RequestedBy:    &userID,
	}, inputArtifacts)
	if err != nil {
		t.Fatalf("create scan request: %v", err)
	}
	return req, target, engine
}

func TestScanWorkerClaimCapabilityAndLegacyBackfill(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "scan-cap", "active")

	osvWorker, osvHash := registerTestScanWorker(t, st, ctx, orgID, userID, "osv-"+uuid.NewString()[:8], []string{"dependency-vulnerabilities"})
	syftWorker, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "syft-"+uuid.NewString()[:8], []string{"sbom-analysis"})

	// Duplicate worker name within org must fail with ErrExists.
	if _, err := st.CreateScanWorker(ctx, ScanWorker{
		OrgID: orgID, Name: osvWorker.Name, TokenHash: "deadbeef" + uuid.NewString(),
		TokenPrefix: "hexu_scanwor", Capabilities: json.RawMessage(`{"scan_types":["dependency-vulnerabilities"]}`),
		RegisteredBy: &userID,
	}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate worker name err = %v, want ErrExists", err)
	}

	lookedUp, err := st.ScanWorkerByToken(ctx, osvHash)
	if err != nil {
		t.Fatalf("ScanWorkerByToken: %v", err)
	}
	if lookedUp.ID != osvWorker.ID {
		t.Fatalf("worker id mismatch: got %s want %s", lookedUp.ID, osvWorker.ID)
	}

	// Legacy isolation payload intentionally omits max_cpu_millicores and max_disk_mib.
	legacyIsolation := json.RawMessage(`{
		"disposable_workspace":true,
		"network_policy":"controlled-egress",
		"credential_mode":"none",
		"allowed_egress":["api.osv.dev"],
		"read_only_root_filesystem":true,
		"no_new_privileges":true,
		"max_output_bytes":4194304,
		"max_artifact_bytes":8388608,
		"max_memory_mib":512,
		"max_pids":64
	}`)
	req, _, _ := mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 3, legacyIsolation)

	if _, _, err := st.ClaimScanRun(ctx, syftWorker); !errors.Is(err, ErrNotFound) {
		t.Fatalf("incapable syft worker claim err = %v, want ErrNotFound", err)
	}

	run, work, err := st.ClaimScanRun(ctx, osvWorker)
	if err != nil {
		t.Fatalf("capable osv worker claim failed: %v", err)
	}
	if run.Attempt != 1 || work.Attempt != 1 {
		t.Fatalf("attempt mismatch: run=%d work=%d, want 1", run.Attempt, work.Attempt)
	}
	if work.Isolation.MaxCPUMillicores != 1000 || work.Isolation.MaxDiskMiB != 256 {
		t.Fatalf("legacy isolation backfill wrong: cpu=%d disk=%d, want 1000/256",
			work.Isolation.MaxCPUMillicores, work.Isolation.MaxDiskMiB)
	}
	if work.InputDigest != req.InputDigest {
		t.Fatalf("input digest mismatch: work=%s req=%s", work.InputDigest, req.InputDigest)
	}
}

func TestScanConcurrentClaimExclusive(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "scan-race", "active")

	w1, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "race-w1-"+uuid.NewString()[:8], []string{"dependency-vulnerabilities"})
	w2, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "race-w2-"+uuid.NewString()[:8], []string{"dependency-vulnerabilities"})
	mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 2, nil)

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, 2)
	workers := []ScanWorker{w1, w2}
	for i := range workers {
		wg.Add(1)
		go func(idx int, w ScanWorker) {
			defer wg.Done()
			<-start
			_, _, errs[idx] = st.ClaimScanRun(ctx, w)
		}(i, workers[i])
	}
	close(start)
	wg.Wait()

	var okCount, notFoundCount int
	for _, err := range errs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, ErrNotFound):
			notFoundCount++
		default:
			t.Fatalf("unexpected concurrent claim error: %v", err)
		}
	}
	if okCount != 1 || notFoundCount != 1 {
		t.Fatalf("concurrent claim counts ok=%d notFound=%d, want 1/1", okCount, notFoundCount)
	}
}

func TestScanCancellationHeartbeatAndLeaseExpiryRetry(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "scan-lease", "active")
	worker, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "lease-w-"+uuid.NewString()[:8], []string{"dependency-vulnerabilities"})

	// Case 1: queued scan cancels immediately.
	queuedReq, _, _ := mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 2, nil)
	cancelled, err := st.CancelScanRequest(ctx, orgID, queuedReq.ID, "operator aborted before claim")
	if err != nil {
		t.Fatalf("cancel queued request: %v", err)
	}
	if cancelled.Status != "cancelled" {
		t.Fatalf("queued cancel status = %q, want cancelled", cancelled.Status)
	}

	// Case 2: running scan enters cancelling; heartbeat observes it; expired lease reconciles to cancelled.
	cancelReq, _, _ := mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 2, nil)
	cancelRun, _, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("claim cancelling request: %v", err)
	}
	cancelling, err := st.CancelScanRequest(ctx, orgID, cancelReq.ID, "operator cancelled mid-run")
	if err != nil || cancelling.Status != "cancelling" {
		t.Fatalf("cancel running request status=%q err=%v, want cancelling", cancelling.Status, err)
	}
	hb, err := st.HeartbeatScanRun(ctx, worker, cancelRun.ID)
	if err != nil {
		t.Fatalf("heartbeat cancelling run: %v", err)
	}
	if hb.RequestStatus != "cancelling" || hb.CancellationReason != "operator cancelled mid-run" {
		t.Fatalf("unexpected heartbeat state: %+v", hb)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE scan_runs SET lease_expires_at = now() - interval '2 seconds' WHERE id=$1`, cancelRun.ID); err != nil {
		t.Fatalf("backdate cancel run lease: %v", err)
	}
	if err := st.ExpireScanLeases(ctx); err != nil {
		t.Fatalf("ExpireScanLeases (cancel): %v", err)
	}
	gotCancelReq, err := st.ScanRequestByID(ctx, orgID, cancelReq.ID)
	if err != nil || gotCancelReq.Status != "cancelled" {
		t.Fatalf("expired cancelling request status=%q err=%v, want cancelled", gotCancelReq.Status, err)
	}
	cancelRuns, err := st.ScanRunsForRequest(ctx, orgID, cancelReq.ID)
	if err != nil || len(cancelRuns) != 1 || cancelRuns[0].Status != "cancelled" {
		t.Fatalf("expired cancelling runs=%+v err=%v", cancelRuns, err)
	}

	// Case 3: uncancelled expired lease retries once (max_attempts=2) then fails terminally on attempt 2.
	retryReq, _, _ := mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 2, nil)
	run1, _, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("claim attempt 1: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE scan_runs SET lease_expires_at = now() - interval '2 seconds' WHERE id=$1`, run1.ID); err != nil {
		t.Fatalf("backdate attempt 1 lease: %v", err)
	}
	if err := st.ExpireScanLeases(ctx); err != nil {
		t.Fatalf("ExpireScanLeases (attempt 1): %v", err)
	}
	afterExpiry1, err := st.ScanRequestByID(ctx, orgID, retryReq.ID)
	if err != nil || afterExpiry1.Status != "queued" || !afterExpiry1.NextAttemptAt.After(time.Now().UTC().Add(-time.Second)) {
		t.Fatalf("expected queued retry with future backoff, got status=%q next_attempt_at=%v err=%v",
			afterExpiry1.Status, afterExpiry1.NextAttemptAt, err)
	}

	if _, err := st.pool.Exec(ctx, `UPDATE scan_requests SET next_attempt_at = now() - interval '1 second' WHERE id=$1`, retryReq.ID); err != nil {
		t.Fatalf("make retry due: %v", err)
	}
	run2, _, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("claim attempt 2: %v", err)
	}
	if run2.Attempt != 2 {
		t.Fatalf("second claim attempt = %d, want 2", run2.Attempt)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE scan_runs SET lease_expires_at = now() - interval '2 seconds' WHERE id=$1`, run2.ID); err != nil {
		t.Fatalf("backdate attempt 2 lease: %v", err)
	}
	if err := st.ExpireScanLeases(ctx); err != nil {
		t.Fatalf("ExpireScanLeases (attempt 2): %v", err)
	}
	afterExpiry2, err := st.ScanRequestByID(ctx, orgID, retryReq.ID)
	if err != nil || afterExpiry2.Status != "failed" {
		t.Fatalf("exhausted lease expiry status=%q err=%v, want failed", afterExpiry2.Status, err)
	}
}

func TestScanCompleteRetryableNonRetryableAndEvidence(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "scan-complete", "active")
	worker, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "complete-w-"+uuid.NewString()[:8], []string{"dependency-vulnerabilities"})

	req, target, engine := mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 2, nil)
	run1, work1, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("claim attempt 1: %v", err)
	}
	started := time.Now().UTC().Add(-2 * time.Second)
	finished1 := time.Now().UTC()
	retryFail := scancontract.ResultEnvelope{
		Contract:      scancontract.Version,
		ScanRequestID: req.ID,
		ScanRunID:     run1.ID,
		OrgID:         orgID,
		InputDigest:   work1.InputDigest,
		Status:        scancontract.ResultFailed,
		Engine: scancontract.EngineEvidence{
			Name: engine.Name, Version: engine.Version, ConfigSHA256: engine.ConfigSHA256,
		},
		StartedAt:  started,
		FinishedAt: finished1,
		Errors: []scancontract.ScanError{
			{Code: "upstream_timeout", Message: "osv query timed out", Retryable: true},
		},
	}
	if err := st.CompleteScanRun(ctx, worker, retryFail, nil); err != nil {
		t.Fatalf("complete attempt 1 retryable failure: %v", err)
	}
	midReq, err := st.ScanRequestByID(ctx, orgID, req.ID)
	if err != nil || midReq.Status != "queued" || !midReq.NextAttemptAt.After(finished1) {
		t.Fatalf("retryable error did not requeue with future next_attempt_at: status=%q next=%v err=%v",
			midReq.Status, midReq.NextAttemptAt, err)
	}

	if _, err := st.pool.Exec(ctx, `UPDATE scan_requests SET next_attempt_at = now() - interval '1 second' WHERE id=$1`, req.ID); err != nil {
		t.Fatalf("make attempt 2 runnable: %v", err)
	}
	run2, work2, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("claim attempt 2: %v", err)
	}
	if run2.Attempt != 2 {
		t.Fatalf("run2 attempt = %d, want 2", run2.Attempt)
	}

	rawKey := artifacts.RunKeyPrefix(orgID, run2.ID) + "raw.json"
	normKey := artifacts.RunKeyPrefix(orgID, run2.ID) + "normalized.json"
	normSHA := strings.Repeat("c", 64)
	finished2 := time.Now().UTC()
	successResult := scancontract.ResultEnvelope{
		Contract:      scancontract.Version,
		ScanRequestID: req.ID,
		ScanRunID:     run2.ID,
		OrgID:         orgID,
		InputDigest:   work2.InputDigest,
		Status:        scancontract.ResultSucceeded,
		Engine: scancontract.EngineEvidence{
			Name: engine.Name, Version: engine.Version, ConfigSHA256: engine.ConfigSHA256,
		},
		StartedAt:  finished1,
		FinishedAt: finished2,
		RawOutput: &scancontract.ArtifactRef{
			Kind: scancontract.ArtifactRawOutput, Storage: "control-plane", Key: rawKey,
			SHA256: strings.Repeat("d", 64), SizeBytes: 128, MediaType: "application/json",
		},
		NormalizedOutput: &scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane", Key: normKey,
			SHA256: normSHA, SizeBytes: 64, MediaType: "application/json", Schema: "hexu.scan.normalized.v1",
		},
		Summary: scancontract.ScanSummary{PackageCount: 1, FindingCount: 1},
	}
	evidence := &ScanEvidenceInput{
		ScanType:         string(scancontract.ScanDependencyVulnerabilities),
		Schema:           "hexu.scan.normalized.v1",
		NormalizedSHA256: normSHA,
		Packages: []ScanPackage{
			{Ecosystem: "golang", Name: "example.com/mod", Version: "v1.0.0", PURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod", SourceType: "lockfile", DependencyGroups: []string{}},
		},
		Findings: []ScanFinding{
			{VulnerabilityID: "CVE-2026-9999", Severity: "HIGH", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", PackageName: "example.com/mod", PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod"},
		},
	}
	if err := st.CompleteScanRun(ctx, worker, successResult, evidence); err != nil {
		t.Fatalf("complete attempt 2 succeeded: %v", err)
	}
	if err := st.CompleteScanRun(ctx, worker, successResult, evidence); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate CompleteScanRun err = %v, want ErrConflict", err)
	}

	finalReq, err := st.ScanRequestByID(ctx, orgID, req.ID)
	if err != nil || finalReq.Status != "succeeded" {
		t.Fatalf("final request status=%q err=%v, want succeeded", finalReq.Status, err)
	}
	runs, err := st.ScanRunsForRequest(ctx, orgID, req.ID)
	if err != nil || len(runs) != 2 || runs[0].Status != "failed" || runs[1].Status != "succeeded" {
		t.Fatalf("runs mismatch: %+v err=%v", runs, err)
	}
	storedArtifacts, err := st.ScanArtifacts(ctx, orgID, req.ID)
	if err != nil || len(storedArtifacts) != 2 {
		t.Fatalf("artifacts len=%d err=%v, want 2", len(storedArtifacts), err)
	}
	exists, err := st.ScanRequestForSnapshotExists(ctx, orgID, project.ID, *target.SnapshotID, string(scancontract.ScanDependencyVulnerabilities))
	if err != nil || !exists {
		t.Fatalf("ScanRequestForSnapshotExists = (%v, %v), want (true, nil)", exists, err)
	}
	otherExists, err := st.ScanRequestForSnapshotExists(ctx, orgID, project.ID, *target.SnapshotID, string(scancontract.ScanSBOM))
	if err != nil || otherExists {
		t.Fatalf("ScanRequestForSnapshotExists wrong scan type = (%v, %v), want (false, nil)", otherExists, err)
	}

	// Non-retryable error must fail immediately even when max_attempts = 3.
	nonRetryReq, _, eng3 := mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 3, nil)
	nonRetryRun, nonRetryWork, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("claim non-retryable request: %v", err)
	}
	if err := st.CompleteScanRun(ctx, worker, scancontract.ResultEnvelope{
		Contract:      scancontract.Version,
		ScanRequestID: nonRetryReq.ID,
		ScanRunID:     nonRetryRun.ID,
		OrgID:         orgID,
		InputDigest:   nonRetryWork.InputDigest,
		Status:        scancontract.ResultFailed,
		Engine: scancontract.EngineEvidence{
			Name: eng3.Name, Version: eng3.Version, ConfigSHA256: eng3.ConfigSHA256,
		},
		StartedAt:  time.Now().UTC().Add(-time.Second),
		FinishedAt: time.Now().UTC(),
		Errors:     []scancontract.ScanError{{Code: "scanner_no_package_sources", Message: "no manifests", Retryable: false}},
	}, nil); err != nil {
		t.Fatalf("complete non-retryable failure: %v", err)
	}
	gotNonRetry, err := st.ScanRequestByID(ctx, orgID, nonRetryReq.ID)
	if err != nil || gotNonRetry.Status != "failed" {
		t.Fatalf("non-retryable error status=%q err=%v, want failed", gotNonRetry.Status, err)
	}
}

func TestSBOMCatalogAndPackageDiff(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "sbom-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "sbom-b", "active")
	worker, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "sbom-w-"+uuid.NewString()[:8], []string{"sbom-analysis", "dependency-vulnerabilities"})

	pkgA := ScanPackage{Ecosystem: "golang", Name: "example.com/a", Version: "v1.0.0", PURL: "pkg:golang/example.com/a@v1.0.0", SourcePath: "go.mod", SourceType: "manifest", DependencyGroups: []string{}}
	pkgB := ScanPackage{Ecosystem: "golang", Name: "example.com/b", Version: "v1.1.0", PURL: "pkg:golang/example.com/b@v1.1.0", SourcePath: "go.mod", SourceType: "manifest", DependencyGroups: []string{}}
	pkgC := ScanPackage{Ecosystem: "golang", Name: "example.com/c", Version: "v2.0.0", PURL: "pkg:golang/example.com/c@v2.0.0", SourcePath: "go.mod", SourceType: "manifest", DependencyGroups: []string{}}

	completeSBOMRun := func(proj Project, stype scancontract.ScanType, finished time.Time, pkgs []ScanPackage) (ScanRequest, ScanRun) {
		req, _, eng := mustCreateTestScanRequest(t, st, ctx, orgID, proj.ID, userID, stype, 1, nil)
		run, work, err := st.ClaimScanRun(ctx, worker)
		if err != nil {
			t.Fatalf("claim %s scan: %v", stype, err)
		}
		normSHA := strings.Repeat("e", 64)
		res := scancontract.ResultEnvelope{
			Contract:      scancontract.Version,
			ScanRequestID: req.ID,
			ScanRunID:     run.ID,
			OrgID:         orgID,
			InputDigest:   work.InputDigest,
			Status:        scancontract.ResultSucceeded,
			Engine:        scancontract.EngineEvidence{Name: eng.Name, Version: eng.Version, ConfigSHA256: eng.ConfigSHA256},
			StartedAt:     finished.Add(-time.Second),
			FinishedAt:    finished,
			RawOutput: &scancontract.ArtifactRef{
				Kind: scancontract.ArtifactRawOutput, Storage: "control-plane",
				Key: artifacts.RunKeyPrefix(orgID, run.ID) + "raw.json", SHA256: strings.Repeat("1", 64), SizeBytes: 32, MediaType: "application/json",
			},
			NormalizedOutput: &scancontract.ArtifactRef{
				Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
				Key: artifacts.RunKeyPrefix(orgID, run.ID) + "normalized.json", SHA256: normSHA, SizeBytes: 32, MediaType: "application/json", Schema: "hexu.scan.normalized.v1",
			},
			Summary: scancontract.ScanSummary{PackageCount: len(pkgs)},
		}
		ev := &ScanEvidenceInput{
			ScanType:         string(stype),
			Schema:           "hexu.scan.normalized.v1",
			NormalizedSHA256: normSHA,
			Packages:         pkgs,
		}
		if err := st.CompleteScanRun(ctx, worker, res, ev); err != nil {
			t.Fatalf("complete %s scan: %v", stype, err)
		}
		return req, run
	}

	t1 := time.Now().UTC().Add(-10 * time.Minute)
	t2 := time.Now().UTC().Add(-5 * time.Minute)
	t3 := time.Now().UTC().Add(-2 * time.Minute)
	req1, run1 := completeSBOMRun(projA, scancontract.ScanSBOM, t1, []ScanPackage{pkgA, pkgB})
	req2, run2 := completeSBOMRun(projA, scancontract.ScanSBOM, t2, []ScanPackage{pkgB, pkgC})
	req3, _ := completeSBOMRun(projB, scancontract.ScanDependencyVulnerabilities, t3, []ScanPackage{pkgB})

	catalog, total, err := st.SBOMCatalog(ctx, orgID, nil, "", 50, 0)
	if err != nil || total != 3 || len(catalog) != 3 {
		t.Fatalf("SBOMCatalog all total=%d len=%d err=%v, want 3", total, len(catalog), err)
	}
	gotOrder := []uuid.UUID{catalog[0].ScanRequestID, catalog[1].ScanRequestID, catalog[2].ScanRequestID}
	wantOrder := []uuid.UUID{req3.ID, req2.ID, req1.ID}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("SBOMCatalog order = %v, want newest-first %v", gotOrder, wantOrder)
	}
	if catalog[1].EngineName != "syft" || catalog[1].PackageCount != 2 {
		t.Fatalf("catalog entry metadata mismatch: %+v", catalog[1])
	}

	filteredProj, projTotal, err := st.SBOMCatalog(ctx, orgID, &projA.ID, "sbom-analysis", 50, 0)
	if err != nil || projTotal != 2 || len(filteredProj) != 2 {
		t.Fatalf("SBOMCatalog project+type filter total=%d len=%d err=%v", projTotal, len(filteredProj), err)
	}
	if _, _, err := st.SBOMCatalog(ctx, orgID, nil, "license-risks", 50, 0); err == nil {
		t.Fatal("SBOMCatalog accepted unsupported scan_type")
	}

	added, addedTotal, err := st.ScanPackagesOnlyIn(ctx, orgID, run2.ID, run1.ID, 50)
	if err != nil || addedTotal != 1 || len(added) != 1 || added[0].PURL != pkgC.PURL {
		t.Fatalf("ScanPackagesOnlyIn added = (%+v, %d, %v), want [%s]", added, addedTotal, err, pkgC.PURL)
	}
	removed, removedTotal, err := st.ScanPackagesOnlyIn(ctx, orgID, run1.ID, run2.ID, 50)
	if err != nil || removedTotal != 1 || len(removed) != 1 || removed[0].PURL != pkgA.PURL {
		t.Fatalf("ScanPackagesOnlyIn removed = (%+v, %d, %v), want [%s]", removed, removedTotal, err, pkgA.PURL)
	}
}

func TestPersistImportedSBOMAndDiff(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	proj := newDBTestProject(t, st, ctx, orgID, "sbom-import", "active")

	worker, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "imp-w-"+uuid.NewString()[:8], []string{"sbom-analysis"})
	baseReq, _, baseEng := mustCreateTestScanRequest(t, st, ctx, orgID, proj.ID, userID, scancontract.ScanSBOM, 1, nil)
	baseRun, baseWork, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("ClaimScanRun base: %v", err)
	}
	baseNormSHA := strings.Repeat("5", 64)
	if err := st.CompleteScanRun(ctx, worker, scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: baseReq.ID, ScanRunID: baseRun.ID, OrgID: orgID,
		InputDigest: baseWork.InputDigest, Status: scancontract.ResultSucceeded,
		Engine:    scancontract.EngineEvidence{Name: baseEng.Name, Version: baseEng.Version, ConfigSHA256: baseEng.ConfigSHA256},
		StartedAt: time.Now().UTC().Add(-time.Second), FinishedAt: time.Now().UTC(),
		RawOutput:        &scancontract.ArtifactRef{Kind: scancontract.ArtifactRawOutput, Storage: "control-plane", Key: artifacts.RunKeyPrefix(orgID, baseRun.ID) + "raw.json", SHA256: strings.Repeat("6", 64), SizeBytes: 10, MediaType: "application/vnd.cyclonedx+json"},
		NormalizedOutput: &scancontract.ArtifactRef{Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane", Key: artifacts.RunKeyPrefix(orgID, baseRun.ID) + "norm.json", SHA256: baseNormSHA, SizeBytes: 10, MediaType: "application/json", Schema: "hexu.scan.normalized.v1"},
		Summary:          scancontract.ScanSummary{PackageCount: 1},
	}, &ScanEvidenceInput{
		ScanType: "sbom-analysis", Schema: "hexu.scan.normalized.v1", NormalizedSHA256: baseNormSHA,
		Packages: []ScanPackage{
			{Ecosystem: "golang", Name: "example.com/shared", Version: "v1.0.0", PURL: "pkg:golang/example.com/shared@v1.0.0", SourcePath: "go.mod", SourceType: "gomod", DependencyGroups: []string{}},
		},
	}); err != nil {
		t.Fatalf("CompleteScanRun base: %v", err)
	}

	reqID := uuid.New()
	runID := uuid.New()
	rawSHA := strings.Repeat("7", 64)
	normSHA := strings.Repeat("8", 64)
	target := scancontract.ScanTarget{Kind: scancontract.TargetSBOM, Reference: rawSHA}
	eng := scancontract.EngineSpec{Name: "sbom-import", Version: "spdx-2.3", ConfigSHA256: strings.Repeat("4", 64)}
	iso := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "artifact-only", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 16 << 20, MaxArtifactBytes: 16 << 20, MaxMemoryMiB: 128, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 64,
	}
	work := scancontract.WorkEnvelope{Contract: scancontract.Version, OrgID: orgID, ProjectID: proj.ID, ScanType: scancontract.ScanSBOM, Engine: eng, Target: target, Isolation: iso}
	digest, err := work.ComputeInputDigest()
	if err != nil {
		t.Fatalf("ComputeInputDigest: %v", err)
	}
	params := ImportSBOMParams{
		OrgID: orgID, ProjectID: proj.ID, RequestedBy: userID, ScanRequestID: reqID, ScanRunID: runID,
		Target: target, Engine: eng, Isolation: iso, InputDigest: digest, IdempotencyKey: "import-" + proj.ID.String() + "-" + rawSHA,
		RawArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactRawOutput, Storage: "control-plane", Key: artifacts.RunKeyPrefix(orgID, runID) + "raw/imported.spdx.json",
			SHA256: rawSHA, SizeBytes: 128, MediaType: "application/spdx+json", Schema: "spdx-2.3",
		},
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane", Key: artifacts.RunKeyPrefix(orgID, runID) + "normalized/imported.json",
			SHA256: normSHA, SizeBytes: 128, MediaType: "application/json", Schema: "hexu.scan.normalized.v1",
		},
		Evidence: ScanEvidenceInput{
			ScanType: "sbom-analysis", Schema: "hexu.scan.normalized.v1", NormalizedSHA256: normSHA, Warnings: []string{},
			Packages: []ScanPackage{
				{Ecosystem: "golang", Name: "example.com/shared", Version: "v1.0.0", PURL: "pkg:golang/example.com/shared@v1.0.0", SourcePath: "go.mod", SourceType: "imported-spdx", DependencyGroups: []string{}},
				{Ecosystem: "npm", Name: "added-lib", Version: "2.0.0", PURL: "pkg:npm/added-lib@2.0.0", SourcePath: "imported-sbom", SourceType: "imported-spdx", DependencyGroups: []string{}},
			},
		},
		FinishedAt: time.Now().UTC(),
	}

	req, ev, err := st.PersistImportedSBOM(ctx, params)
	if err != nil {
		t.Fatalf("PersistImportedSBOM: %v", err)
	}
	if req.Status != "succeeded" || ev.PackageCount != 2 {
		t.Fatalf("unexpected PersistImportedSBOM result: req=%+v ev=%+v", req, ev)
	}
	params.ScanRequestID = uuid.New()
	params.ScanRunID = uuid.New()
	if _, _, err := st.PersistImportedSBOM(ctx, params); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate PersistImportedSBOM err = %v, want ErrExists", err)
	}

	runs, err := st.ScanRunsForRequest(ctx, orgID, req.ID)
	if err != nil || len(runs) != 1 || runs[0].WorkerID != nil {
		t.Fatalf("ScanRunsForRequest imported runs = %+v (err=%v), want 1 run with nil WorkerID", runs, err)
	}
	cat, catTotal, err := st.SBOMCatalog(ctx, orgID, &proj.ID, "sbom-analysis", 50, 0)
	if err != nil || catTotal != 2 || len(cat) != 2 {
		t.Fatalf("SBOMCatalog after import = (%d, %d, %v), want 2", len(cat), catTotal, err)
	}
	added, addedTotal, err := st.ScanPackagesOnlyIn(ctx, orgID, ev.ScanRunID, baseRun.ID, 50)
	if err != nil || addedTotal != 1 || len(added) != 1 || added[0].Name != "added-lib" {
		t.Fatalf("ScanPackagesOnlyIn(imported, base) = (%+v, %d, %v), want added-lib", added, addedTotal, err)
	}
}
