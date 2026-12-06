//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/scancontract"
)

func seedBaselineScanRequest(t *testing.T, st *Store, ctx context.Context, orgID, userID, projectID uuid.UUID, worker ScanWorker, key string, truncated bool, findings []ScanFinding) ScanRequest {
	t.Helper()
	target, engine, isolation, digest, inArtifacts := seedScanContractFixture(orgID, projectID, scancontract.ScanDependencyVulnerabilities)
	tJSON, _ := json.Marshal(target)
	eJSON, _ := json.Marshal(engine)
	iJSON, _ := json.Marshal(isolation)

	req, err := st.CreateScanRequest(ctx, ScanRequest{
		ID:             uuid.New(),
		OrgID:          orgID,
		ProjectID:      projectID,
		ScanType:       string(scancontract.ScanDependencyVulnerabilities),
		Target:         tJSON,
		Engine:         eJSON,
		Isolation:      iJSON,
		InputDigest:    digest,
		IdempotencyKey: key,
		Priority:       100,
		TimeoutSeconds: 300,
		MaxAttempts:    3,
		RequestedBy:    &userID,
	}, inArtifacts)
	if err != nil {
		t.Fatalf("CreateScanRequest(%s): %v", key, err)
	}

	run, work, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("ClaimScanRun(%s): %v", key, err)
	}
	if run.ScanRequestID != req.ID {
		t.Fatalf("claimed unexpected scan request %s != %s", run.ScanRequestID, req.ID)
	}

	finished := time.Now().UTC()
	rawRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactRawOutput, Storage: "control-plane",
		Key: artifacts.RunKeyPrefix(orgID, run.ID) + "raw.json", SHA256: strings.Repeat("1", 64),
		SizeBytes: 128, MediaType: "application/json",
	}
	normRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
		Key: artifacts.RunKeyPrefix(orgID, run.ID) + "norm.json", SHA256: strings.Repeat("2", 64),
		SizeBytes: 128, MediaType: "application/json", Schema: "hexu.scan.normalized.v1",
	}
	result := scancontract.ResultEnvelope{
		Contract:         scancontract.Version,
		ScanRequestID:    req.ID,
		ScanRunID:        run.ID,
		OrgID:            orgID,
		InputDigest:      work.InputDigest,
		Status:           scancontract.ResultSucceeded,
		Engine:           scancontract.EngineEvidence{Name: work.Engine.Name, Version: work.Engine.Version, ConfigSHA256: work.Engine.ConfigSHA256},
		StartedAt:        finished.Add(-time.Second),
		FinishedAt:       finished,
		RawOutput:        &rawRef,
		NormalizedOutput: &normRef,
	}
	ev := &ScanEvidenceInput{
		ScanType:         string(scancontract.ScanDependencyVulnerabilities),
		Schema:           "hexu.scan.normalized.v1",
		NormalizedSHA256: normRef.SHA256,
		Truncated:        truncated,
		Findings:         findings,
	}
	if err := st.CompleteScanRun(ctx, worker, result, ev); err != nil {
		t.Fatalf("CompleteScanRun(%s): %v", key, err)
	}
	return req
}

func TestRemediationPlanLifecycleAndVerificationDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	// Clean remediation_plans before newDBTestOrgAndUser deletes scan_runs (ON DELETE RESTRICT).
	t.Cleanup(func() {
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM remediation_plans WHERE org_id=$1`, orgID)
	})

	project := newDBTestProject(t, st, ctx, orgID, "remediate", "active")
	worker, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "rem-worker", []string{"dependency-vulnerabilities"})

	baselineFindings := []ScanFinding{
		{
			VulnerabilityID: "GHSA-rem-1",
			Summary:         "Lodash prototype pollution",
			Severity:        "HIGH",
			FixedVersions:   []string{"4.17.21"},
			PackagePURL:     "pkg:npm/lodash@4.17.20",
			PackageName:     "lodash",
			PackageVersion:  "4.17.20",
			Ecosystem:       "npm",
			SourcePath:      "package-lock.json",
		},
		{
			VulnerabilityID: "GHSA-rem-2",
			Summary:         "Minimist prototype pollution",
			Severity:        "MEDIUM",
			FixedVersions:   []string{"1.2.8"},
			PackagePURL:     "pkg:npm/minimist@1.2.5",
			PackageName:     "minimist",
			PackageVersion:  "1.2.5",
			Ecosystem:       "npm",
			SourcePath:      "package-lock.json",
		},
	}
	baselineReq := seedBaselineScanRequest(t, st, ctx, orgID, userID, project.ID, worker, "rem-baseline-1", false, baselineFindings)

	// Missing finding must fail closed with ErrNotFound.
	_, _, err := st.CreateRemediationPlan(ctx, RemediationPlan{
		OrgID: orgID, ProjectID: project.ID, Title: "Bad plan",
		BaselineScanRequestID: baselineReq.ID, CreatedBy: &userID, UpdatedBy: &userID,
	}, []RemediationPlanItemInput{{VulnerabilityID: "GHSA-missing", PackagePURL: "pkg:npm/lodash@4.17.20", SourcePath: "package-lock.json"}})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing finding, got %v", err)
	}

	// Create valid plan capturing both findings (one inherits FixedVersions[0], one sets explicit target).
	plan, items, err := st.CreateRemediationPlan(ctx, RemediationPlan{
		OrgID: orgID, ProjectID: project.ID, Title: "Patch npm transitive dependencies",
		Summary:               "Upgrade lodash and minimist to fixed releases",
		BaselineScanRequestID: baselineReq.ID, CreatedBy: &userID, UpdatedBy: &userID,
	}, []RemediationPlanItemInput{
		{VulnerabilityID: "GHSA-rem-1", PackagePURL: "pkg:npm/lodash@4.17.20", SourcePath: "package-lock.json"},
		{VulnerabilityID: "GHSA-rem-2", PackagePURL: "pkg:npm/minimist@1.2.5", SourcePath: "package-lock.json", TargetVersion: "1.2.8"},
	})
	if err != nil {
		t.Fatalf("CreateRemediationPlan: %v", err)
	}
	if plan.Status != "draft" || plan.ItemCount != 2 || len(items) != 2 || items[0].TargetVersion != "4.17.21" {
		t.Fatalf("unexpected plan/items after create: plan=%+v items=%+v", plan, items)
	}

	// Reusing baseline scan as verification scan must fail with ErrConflict.
	if _, _, err := st.AttachRemediationVerificationScan(ctx, orgID, plan.ID, baselineReq.ID, &userID); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict when reusing baseline scan, got %v", err)
	}

	// Verification scan #1: GHSA-rem-1 persists as alias on upgraded version; GHSA-rem-2 is gone -> failed, 1 resolved, 1 persisted.
	verifyReq1, _, _ := mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 3, nil)
	attached, _, err := st.AttachRemediationVerificationScan(ctx, orgID, plan.ID, verifyReq1.ID, &userID)
	if err != nil || attached.Status != "verifying" || attached.VerificationStatus != "running" {
		t.Fatalf("AttachRemediationVerificationScan failed: plan=%+v err=%v", attached, err)
	}

	// Complete verifyReq1 cleanly except alias match for GHSA-rem-1.
	run1, work1, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatal(err)
	}
	fin1 := time.Now().UTC()
	refRaw := scancontract.ArtifactRef{Kind: scancontract.ArtifactRawOutput, Storage: "control-plane", Key: artifacts.RunKeyPrefix(orgID, run1.ID) + "r.json", SHA256: strings.Repeat("3", 64), SizeBytes: 64, MediaType: "application/json"}
	refNorm := scancontract.ArtifactRef{Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane", Key: artifacts.RunKeyPrefix(orgID, run1.ID) + "n.json", SHA256: strings.Repeat("4", 64), SizeBytes: 64, MediaType: "application/json", Schema: "hexu.scan.normalized.v1"}
	if err := st.CompleteScanRun(ctx, worker, scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: verifyReq1.ID, ScanRunID: run1.ID, OrgID: orgID,
		InputDigest: work1.InputDigest, Status: scancontract.ResultSucceeded, Engine: scancontract.EngineEvidence{Name: work1.Engine.Name, Version: work1.Engine.Version, ConfigSHA256: work1.Engine.ConfigSHA256},
		StartedAt: fin1.Add(-time.Second), FinishedAt: fin1, RawOutput: &refRaw, NormalizedOutput: &refNorm,
	}, &ScanEvidenceInput{
		ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: "hexu.scan.normalized.v1", NormalizedSHA256: refNorm.SHA256,
		Findings: []ScanFinding{{
			VulnerabilityID: "CVE-2026-9999", Aliases: []string{"GHSA-rem-1"},
			Severity: "HIGH", PackagePURL: "pkg:npm/lodash@4.17.21-rc1", PackageName: "lodash", PackageVersion: "4.17.21-rc1",
			Ecosystem: "npm", SourcePath: "package-lock.json",
		}},
	}); err != nil {
		t.Fatal(err)
	}

	partialPlan, partialItems, err := st.RemediationPlanByID(ctx, orgID, plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if partialPlan.Status != "failed" || partialPlan.VerificationStatus != "failed" || partialPlan.ResolvedCount != 1 || partialPlan.PersistedCount != 1 || len(partialItems) != 2 {
		t.Fatalf("expected failed partial verification, got plan=%+v items=%+v", partialPlan, partialItems)
	}

	// Truncated already-succeeded verification scan fails closed as inconclusive.
	truncReq := seedBaselineScanRequest(t, st, ctx, orgID, userID, project.ID, worker, "rem-verify-trunc", true, nil)
	truncPlan, _, err := st.AttachRemediationVerificationScan(ctx, orgID, plan.ID, truncReq.ID, &userID)
	if err != nil {
		t.Fatal(err)
	}
	if truncPlan.Status != "failed" || truncPlan.VerificationStatus != "inconclusive" || truncPlan.InconclusiveCount != 2 {
		t.Fatalf("expected inconclusive truncated verification, got %+v", truncPlan)
	}

	// Queued verification scan cancellation fails the verifying plan cleanly.
	cancelScanReq, _, _ := mustCreateTestScanRequest(t, st, ctx, orgID, project.ID, userID, scancontract.ScanDependencyVulnerabilities, 3, nil)
	if _, _, err := st.AttachRemediationVerificationScan(ctx, orgID, plan.ID, cancelScanReq.ID, &userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CancelScanRequest(ctx, orgID, cancelScanReq.ID, "aborted"); err != nil {
		t.Fatal(err)
	}
	cancelledVerifyPlan, _, err := st.RemediationPlanByID(ctx, orgID, plan.ID)
	if err != nil || cancelledVerifyPlan.Status != "failed" || cancelledVerifyPlan.VerificationStatus != "failed" || cancelledVerifyPlan.InconclusiveCount != 2 {
		t.Fatalf("expected cancelled verification scan to fail plan cleanly, got %+v (err=%v)", cancelledVerifyPlan, err)
	}

	// Clean verification scan (0 targeted findings remain) verifies the plan immediately.
	cleanReq := seedBaselineScanRequest(t, st, ctx, orgID, userID, project.ID, worker, "rem-verify-clean", false, nil)
	verifiedPlan, verifiedItems, err := st.AttachRemediationVerificationScan(ctx, orgID, plan.ID, cleanReq.ID, &userID)
	if err != nil {
		t.Fatal(err)
	}
	if verifiedPlan.Status != "verified" || verifiedPlan.VerificationStatus != "passed" || verifiedPlan.VerifiedAt == nil || verifiedPlan.ResolvedCount != 2 || verifiedPlan.PersistedCount != 0 {
		t.Fatalf("expected verified passed plan, got %+v (items=%+v)", verifiedPlan, verifiedItems)
	}

	// Verified plan is terminal and rejects CancelRemediationPlan.
	if _, err := st.CancelRemediationPlan(ctx, orgID, plan.ID, &userID); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict cancelling verified plan, got %v", err)
	}
}
