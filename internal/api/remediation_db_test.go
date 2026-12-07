//go:build dbtest

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

func uploadScanArtifactsForTest(t *testing.T, srv *Server, workerToken string, runID uuid.UUID, orgID uuid.UUID, rawData, normData []byte) (scancontract.ArtifactRef, scancontract.ArtifactRef) {
	t.Helper()
	upload := func(kind scancontract.ArtifactKind, filename, schema string, payload []byte) scancontract.ArtifactRef {
		sum := sha256.Sum256(payload)
		sumHex := hex.EncodeToString(sum[:])
		req := httptest.NewRequest(http.MethodPost, "/api/v1/scan-worker/runs/"+runID.String()+"/artifacts", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+workerToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Hexu-Artifact-Kind", string(kind))
		req.Header.Set("X-Hexu-Artifact-Key", artifacts.RunKeyPrefix(orgID, runID)+filename)
		req.Header.Set("X-Hexu-Artifact-SHA256", sumHex)
		req.Header.Set("X-Hexu-Artifact-Size-Bytes", strconv.Itoa(len(payload)))
		if schema != "" {
			req.Header.Set("X-Hexu-Artifact-Schema", schema)
		}
		rec := httptest.NewRecorder()
		srv.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("upload artifact %s = %d: %s", filename, rec.Code, rec.Body.String())
		}
		var out struct {
			Artifact scancontract.ArtifactRef `json:"artifact"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Artifact
	}
	rawRef := upload(scancontract.ArtifactRawOutput, "raw.json", "", rawData)
	normRef := upload(scancontract.ArtifactNormalizedOutput, "normalized.json", "hexu.scan.normalized.v1", normData)
	return rawRef, normRef
}

func completeClaimedScanForTest(t *testing.T, srv *Server, workerToken string, packages []evidence.NormalizedPackage, findings []evidence.NormalizedFinding) store.ScanRequest {
	t.Helper()
	claimRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{
		"Authorization": "Bearer " + workerToken,
	})
	if claimRec.Code != http.StatusOK {
		t.Fatalf("POST /scan-worker/claim = %d: %s", claimRec.Code, claimRec.Body.String())
	}
	var claimed struct {
		Work *scancontract.WorkEnvelope `json:"work"`
	}
	if err := json.Unmarshal(claimRec.Body.Bytes(), &claimed); err != nil || claimed.Work == nil {
		t.Fatalf("decode claim = %v body=%s", err, claimRec.Body.String())
	}
	work := claimed.Work

	if packages == nil {
		packages = []evidence.NormalizedPackage{}
	}
	if findings == nil {
		findings = []evidence.NormalizedFinding{}
	}
	scanType := string(work.ScanType)
	if scanType == "" {
		scanType = string(scancontract.ScanDependencyVulnerabilities)
	}
	normPayload, _ := json.Marshal(evidence.NormalizedOutput{
		Schema:    evidence.NormalizedSchema,
		ScanType:  scanType,
		Packages:  packages,
		Findings:  findings,
		Truncated: false,
	})
	rawPayload := []byte(`{"results":[]}`)
	rawRef, normRef := uploadScanArtifactsForTest(t, srv, workerToken, work.ScanRunID, work.OrgID, rawPayload, normPayload)

	finished := time.Now().UTC()
	resRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/result", scancontract.ResultEnvelope{
		Contract:      scancontract.Version,
		ScanRequestID: work.ScanRequestID,
		ScanRunID:     work.ScanRunID,
		OrgID:         work.OrgID,
		InputDigest:   work.InputDigest,
		Status:        scancontract.ResultSucceeded,
		Engine: scancontract.EngineEvidence{
			Name: work.Engine.Name, Version: work.Engine.Version, ConfigSHA256: work.Engine.ConfigSHA256,
		},
		StartedAt:        finished.Add(-time.Second),
		FinishedAt:       finished,
		Summary:          scancontract.ScanSummary{PackageCount: len(packages), FindingCount: len(findings)},
		RawOutput:        &rawRef,
		NormalizedOutput: &normRef,
	}, map[string]string{"Authorization": "Bearer " + workerToken})
	if resRec.Code != http.StatusOK {
		t.Fatalf("POST /scan-worker/runs/%s/result = %d: %s", work.ScanRunID, resRec.Code, resRec.Body.String())
	}
	return store.ScanRequest{ID: work.ScanRequestID}
}

func TestRemediationPlanAPILifecycleAndVerificationDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM remediation_plans WHERE org_id=$1`, user.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, user.OrgID)
	})

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)
	proj := seedUpdateProjectWithSnapshot(t, st, user, "rem-api", false)

	// Mint read-only API token and verify write endpoints require write scope.
	readTokRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "read-rem", "scopes": []string{"read"},
	}, nil, cookie)
	if readTokRec.Code != http.StatusCreated {
		t.Fatalf("create read token = %d: %s", readTokRec.Code, readTokRec.Body.String())
	}
	var readTokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(readTokRec.Body.Bytes(), &readTokResp)
	readAuth := map[string]string{"Authorization": "Bearer " + readTokResp.Token}

	// No baseline scan yet -> 409 no_baseline_scan.
	recNoBase := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/remediation-plans", map[string]any{
		"title": "Fix lodash",
		"items": []map[string]string{{"vulnerability_id": "GHSA-1", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json"}},
	}, nil, cookie)
	if recNoBase.Code != http.StatusConflict || apiErrorCode(t, recNoBase) != "no_baseline_scan" {
		t.Fatalf("expected 409 no_baseline_scan, got %d: %s", recNoBase.Code, recNoBase.Body.String())
	}

	// Read-only token must be rejected with 403 on write route.
	recScope := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/remediation-plans", map[string]any{
		"title": "Fix lodash",
		"items": []map[string]string{{"vulnerability_id": "GHSA-1", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json"}},
	}, readAuth)
	if recScope.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only token, got %d: %s", recScope.Code, recScope.Body.String())
	}

	// Register scan worker and complete baseline dependency-vulnerabilities scan.
	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name": "rem-api-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{
			"scan_types": []string{"dependency-vulnerabilities"},
		},
	}, nil, cookie)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register scan worker = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)

	startBaseRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans?scan_type=dependency-vulnerabilities", nil, nil, cookie)
	if startBaseRec.Code != http.StatusCreated {
		t.Fatalf("start baseline scan = %d: %s", startBaseRec.Code, startBaseRec.Body.String())
	}
	completeClaimedScanForTest(t, srv, regResp.Token, []evidence.NormalizedPackage{
		{
			Ecosystem:  "npm",
			Name:       "lodash",
			Version:    "4.17.20",
			PURL:       "pkg:npm/lodash@4.17.20",
			SourcePath: "package.json",
			SourceType: "manifest",
		},
	}, []evidence.NormalizedFinding{
		{
			ID:             "GHSA-api-1",
			Summary:        "Prototype pollution",
			Severity:       "HIGH",
			FixedVersions:  []string{"4.17.21"},
			PackagePURL:    "pkg:npm/lodash@4.17.20",
			PackageName:    "lodash",
			PackageVersion: "4.17.20",
			Ecosystem:      "npm",
			SourcePath:     "package.json",
		},
	})

	// Create remediation plan -> 201.
	createRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/remediation-plans", map[string]any{
		"title":   "Patch lodash in API service",
		"summary": "Tracks lodash upgrade and verification scan",
		"items": []map[string]string{{
			"vulnerability_id": "GHSA-api-1",
			"package_purl":     "pkg:npm/lodash@4.17.20",
			"source_path":      "package.json",
		}},
	}, nil, cookie)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create remediation plan = %d: %s", createRec.Code, createRec.Body.String())
	}
	var createBody struct {
		Plan  store.RemediationPlan       `json:"remediation_plan"`
		Items []store.RemediationPlanItem `json:"items"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &createBody)
	planID := createBody.Plan.ID.String()
	if createBody.Plan.Status != "draft" || len(createBody.Items) != 1 || createBody.Items[0].TargetVersion != "4.17.21" {
		t.Fatalf("unexpected created plan/items: %+v", createBody)
	}

	// Read-only token can list and fetch remediation plans.
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/remediation-plans?project_id="+proj.ID.String(), nil, readAuth)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), planID) {
		t.Fatalf("GET /remediation-plans with read token = %d: %s", listRec.Code, listRec.Body.String())
	}

	// Queue linked update plan -> 201, status advances to in_progress.
	updRec := doJSONRequest(srv, http.MethodPost, "/api/v1/remediation-plans/"+planID+"/queue-update", map[string]any{
		"grouping": "ecosystem",
	}, nil, cookie)
	if updRec.Code != http.StatusCreated {
		t.Fatalf("POST /queue-update = %d: %s", updRec.Code, updRec.Body.String())
	}
	var updBody struct {
		Plan store.RemediationPlan `json:"remediation_plan"`
	}
	_ = json.Unmarshal(updRec.Body.Bytes(), &updBody)
	if updBody.Plan.Status != "in_progress" || updBody.Plan.UpdateRequestID == nil {
		t.Fatalf("expected in_progress plan with update_request_id, got %+v", updBody.Plan)
	}

	// Trigger verification scan -> 202, status is verifying/running.
	verifyRec := doJSONRequest(srv, http.MethodPost, "/api/v1/remediation-plans/"+planID+"/verify", map[string]any{}, nil, cookie)
	if verifyRec.Code != http.StatusAccepted {
		t.Fatalf("POST /verify = %d: %s", verifyRec.Code, verifyRec.Body.String())
	}
	var verifyBody struct {
		Plan store.RemediationPlan `json:"remediation_plan"`
	}
	_ = json.Unmarshal(verifyRec.Body.Bytes(), &verifyBody)
	if verifyBody.Plan.Status != "verifying" || verifyBody.Plan.VerificationStatus != "running" {
		t.Fatalf("expected verifying/running, got %+v", verifyBody.Plan)
	}

	// Worker completes verification scan with zero findings -> automatic verification passes!
	completeClaimedScanForTest(t, srv, regResp.Token, []evidence.NormalizedPackage{
		{
			Ecosystem:  "npm",
			Name:       "lodash",
			Version:    "4.17.21",
			PURL:       "pkg:npm/lodash@4.17.21",
			SourcePath: "package.json",
			SourceType: "manifest",
		},
	}, []evidence.NormalizedFinding{})
	getRec := doJSONRequest(srv, http.MethodGet, "/api/v1/remediation-plans/"+planID, nil, readAuth)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /remediation-plans/%s = %d: %s", planID, getRec.Code, getRec.Body.String())
	}
	var getBody struct {
		Plan  store.RemediationPlan       `json:"remediation_plan"`
		Items []store.RemediationPlanItem `json:"items"`
	}
	_ = json.Unmarshal(getRec.Body.Bytes(), &getBody)
	if getBody.Plan.Status != "verified" || getBody.Plan.VerificationStatus != "passed" || getBody.Plan.ResolvedCount != 1 {
		t.Fatalf("expected verified/passed after clean scan, got %+v", getBody.Plan)
	}

	// Terminal verified plan rejects cancellation with 409.
	cancelRec := doJSONRequest(srv, http.MethodPost, "/api/v1/remediation-plans/"+planID+"/cancel", nil, nil, cookie)
	if cancelRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 cancelling verified plan, got %d: %s", cancelRec.Code, cancelRec.Body.String())
	}
}
