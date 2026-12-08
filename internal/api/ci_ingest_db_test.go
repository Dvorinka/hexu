//go:build dbtest

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func newCIDBTestServer(t *testing.T, st *store.Store) *Server {
	t.Helper()
	cipher, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}
	t.Cleanup(func() { _ = artStore.Close() })

	cfg := &config.Config{
		Env:           "development",
		SessionTTL:    time.Hour,
		PublicBaseURL: "https://hexu.example.invalid",
	}
	return New(cfg, st, cipher, zap.NewNop(), artStore)
}

func TestCLIDeviceAuthLifecycleAndSecurityBoundsDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-device-test-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := newCIDBTestServer(t, st)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	// Mint an API token to prove /auth/device/approve rejects API tokens (session-only).
	tokRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name":   "non-interactive",
		"scopes": []string{"read", "write", "admin"},
	}, nil, ownerCookie)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("mint token status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	// Create a non-admin member user to verify admin-scope escalation guard.
	memberEmail := "member-" + uuid.NewString()[:6] + "@example.invalid"
	memberCreate := doJSONRequest(srv, http.MethodPost, "/api/v1/org/members", map[string]any{
		"email":    memberEmail,
		"name":     "CI Member",
		"password": password,
		"role":     "member",
	}, nil, ownerCookie)
	if memberCreate.Code != http.StatusCreated {
		t.Fatalf("create member status=%d body=%s", memberCreate.Code, memberCreate.Body.String())
	}
	var memberResp struct {
		Member struct {
			UserID uuid.UUID `json:"user_id"`
		} `json:"member"`
	}
	_ = json.Unmarshal(memberCreate.Body.Bytes(), &memberResp)
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM users WHERE id=$1`, memberResp.Member.UserID)
	})
	memberCookie := sessionCookieFromLogin(t, srv, memberEmail, password)

	// 1. Start device auth flow requesting admin scope.
	startRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device", map[string]any{
		"client_name": "hexu-ci-workstation",
		"scopes":      []string{"read", "write", "admin"},
	}, nil)
	if startRec.Code != http.StatusCreated {
		t.Fatalf("start device auth status=%d body=%s", startRec.Code, startRec.Body.String())
	}
	var started struct {
		DeviceCode              string   `json:"device_code"`
		UserCode                string   `json:"user_code"`
		VerificationURI         string   `json:"verification_uri"`
		VerificationURIComplete string   `json:"verification_uri_complete"`
		Scopes                  []string `json:"scopes"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &started)
	if started.DeviceCode == "" || started.UserCode == "" || !strings.HasSuffix(started.VerificationURIComplete, "?code="+started.UserCode) {
		t.Fatalf("unexpected start response: %+v", started)
	}

	// 2. Poll before approval -> 202 pending.
	pollPending := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device/poll", map[string]any{"device_code": started.DeviceCode}, nil)
	if pollPending.Code != http.StatusAccepted {
		t.Fatalf("poll pending status=%d want 202 body=%s", pollPending.Code, pollPending.Body.String())
	}

	// 3. Info lookup with browser session -> 200 pending.
	infoRec := doJSONRequest(srv, http.MethodGet, "/api/v1/auth/device/info?code="+started.UserCode, nil, nil, ownerCookie)
	if infoRec.Code != http.StatusOK {
		t.Fatalf("device info status=%d body=%s", infoRec.Code, infoRec.Body.String())
	}

	// 4. API token cannot approve device flow -> 403 session_required.
	apiApp := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device/approve", map[string]any{
		"user_code": started.UserCode,
		"approve":   true,
	}, map[string]string{"Authorization": "Bearer " + tokResp.Token})
	if apiApp.Code != http.StatusForbidden || apiErrorCode(t, apiApp) != "session_required" {
		t.Fatalf("expected 403 session_required for api token approve, got %d %s", apiApp.Code, apiApp.Body.String())
	}

	// 5. Non-admin member cannot approve requested admin scope -> 403 forbidden.
	memberApp := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device/approve", map[string]any{
		"user_code": started.UserCode,
		"approve":   true,
	}, nil, memberCookie)
	if memberApp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin granting admin scope, got %d %s", memberApp.Code, memberApp.Body.String())
	}

	// 6. Owner approves with narrowed scopes.
	ownerApp := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device/approve", map[string]any{
		"user_code":  started.UserCode,
		"approve":    true,
		"token_name": "laptop-cli",
		"scopes":     []string{"read", "write"},
		"days":       30,
	}, nil, ownerCookie)
	if ownerApp.Code != http.StatusOK {
		t.Fatalf("owner approve status=%d body=%s", ownerApp.Code, ownerApp.Body.String())
	}

	// 7. Single-use poll succeeds with plaintext token; replay returns 410 Gone.
	pollOK := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device/poll", map[string]any{"device_code": started.DeviceCode}, nil)
	if pollOK.Code != http.StatusOK {
		t.Fatalf("poll approved status=%d body=%s", pollOK.Code, pollOK.Body.String())
	}
	var approvedPoll struct {
		Status string `json:"status"`
		Token  string `json:"token"`
	}
	_ = json.Unmarshal(pollOK.Body.Bytes(), &approvedPoll)
	if approvedPoll.Status != "approved" || !strings.HasPrefix(approvedPoll.Token, auth.APIPrefix) {
		t.Fatalf("unexpected approved poll response: %+v", approvedPoll)
	}
	// Verify returned token authenticates against /api/v1/auth/me.
	meRec := doJSONRequest(srv, http.MethodGet, "/api/v1/auth/me", nil, map[string]string{"Authorization": "Bearer " + approvedPoll.Token})
	if meRec.Code != http.StatusOK {
		t.Fatalf("/auth/me with device-flow token status=%d body=%s", meRec.Code, meRec.Body.String())
	}

	replayRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device/poll", map[string]any{"device_code": started.DeviceCode}, nil)
	if replayRec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone on second poll replay, got %d %s", replayRec.Code, replayRec.Body.String())
	}

	// 8. Deny path returns 403 access_denied.
	denyStart := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device", nil, nil)
	if denyStart.Code != http.StatusCreated {
		t.Fatalf("deny start status=%d", denyStart.Code)
	}
	var denyStarted struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	_ = json.Unmarshal(denyStart.Body.Bytes(), &denyStarted)
	denyFalse := false
	denyApp := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device/approve", map[string]any{
		"user_code": denyStarted.UserCode,
		"approve":   denyFalse,
	}, nil, ownerCookie)
	if denyApp.Code != http.StatusOK {
		t.Fatalf("deny approve status=%d body=%s", denyApp.Code, denyApp.Body.String())
	}
	denyPoll := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device/poll", map[string]any{"device_code": denyStarted.DeviceCode}, nil)
	if denyPoll.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on denied poll, got %d %s", denyPoll.Code, denyPoll.Body.String())
	}
}

func TestCIIngestRBACRedactionVEXGateAndPersistenceDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-ingest-test-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := newCIDBTestServer(t, st)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	// Mint write-scoped API token for CI runner.
	tokRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name":   "ci-upload-runner",
		"scopes": []string{"read", "write"},
	}, nil, ownerCookie)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("mint write token status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	var ciTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &ciTok)
	ciAuth := map[string]string{"Authorization": "Bearer " + ciTok.Token}

	// Non-admin member cannot create a brand new project on /ci/ingest.
	memberEmail := "ci-member-" + uuid.NewString()[:6] + "@example.invalid"
	memberCreate := doJSONRequest(srv, http.MethodPost, "/api/v1/org/members", map[string]any{
		"email":    memberEmail,
		"name":     "Member User",
		"password": password,
		"role":     "member",
	}, nil, ownerCookie)
	var memberResp struct {
		Member struct {
			UserID uuid.UUID `json:"user_id"`
		} `json:"member"`
	}
	_ = json.Unmarshal(memberCreate.Body.Bytes(), &memberResp)
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM users WHERE id=$1`, memberResp.Member.UserID)
	})
	memberCookie := sessionCookieFromLogin(t, srv, memberEmail, password)

	repoFullName := "dvorinka/ci-ingest-app-" + uuid.NewString()[:6]
	forbidNew := doJSONRequest(srv, http.MethodPost, "/api/v1/ci/ingest", map[string]any{
		"provider":       "github",
		"repo_full_name": repoFullName,
	}, nil, memberCookie)
	if forbidNew.Code != http.StatusForbidden {
		t.Fatalf("expected 403 creating unknown repo as non-admin, got %d %s", forbidNew.Code, forbidNew.Body.String())
	}

	// Unredacted secret match MUST be rejected fail-closed with 400.
	unredacted := doJSONRequest(srv, http.MethodPost, "/api/v1/ci/ingest", map[string]any{
		"provider":       "github",
		"repo_full_name": repoFullName,
		"secrets": []store.ScanObservation{{
			ObservationID: "github-pat",
			Kind:          "secret",
			Title:         "GitHub PAT",
			Severity:      "HIGH",
			SourcePath:    ".env",
			StartLine:     1,
			EndLine:       1,
			RedactedMatch: "ghp_SHOULD_FAIL",
		}},
	}, ciAuth)
	if unredacted.Code != http.StatusBadRequest || apiErrorCode(t, unredacted) != "unredacted_secret" {
		t.Fatalf("expected 400 unredacted_secret, got %d %s", unredacted.Code, unredacted.Body.String())
	}

	// Valid multi-type CI ingest auto-creates project and fails gate at fail_on=high.
	ingestPayload := map[string]any{
		"provider":        "github",
		"repo_full_name":  repoFullName,
		"repo_url":        "https://github.com/" + repoFullName,
		"default_branch":  "main",
		"commit_sha":      "1234567890abcdef1234567890abcdef12345678",
		"branch":          "main",
		"ci_source":       "github-actions",
		"idempotency_key": "run-" + uuid.NewString(),
		"fail_on":         "high",
		"packages": []store.ScanPackage{{
			Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", SourcePath: "pnpm-lock.yaml", SourceType: "lockfile",
		}},
		"findings": []store.ScanFinding{{
			VulnerabilityID: "GHSA-35jh-r3h4-6jhm", Summary: "Command injection in lodash", Severity: "HIGH",
			FixedVersions: []string{"4.17.21"}, PackagePURL: "pkg:npm/lodash@4.17.20", PackageName: "lodash", PackageVersion: "4.17.20",
			Ecosystem: "npm", SourcePath: "pnpm-lock.yaml",
		}},
		"misconfigs": []store.ScanObservation{{
			ObservationID: "docker-root",
			Kind:          "misconfiguration",
			Category:      "dockerfile",
			Title:         "Container runs as root",
			Severity:      "MEDIUM",
			SourcePath:    "Dockerfile",
			StartLine:     3,
			EndLine:       3,
			RedactedMatch: "[redacted]",
		}},
	}
	ingRec := doJSONRequest(srv, http.MethodPost, "/api/v1/ci/ingest", ingestPayload, ciAuth)
	if ingRec.Code != http.StatusCreated {
		t.Fatalf("CI ingest status=%d body=%s", ingRec.Code, ingRec.Body.String())
	}
	var ingResp struct {
		Project struct {
			ID uuid.UUID `json:"id"`
		} `json:"project"`
		ProjectCreated bool `json:"project_created"`
		Scans          []struct {
			ScanType    string `json:"scan_type"`
			ScanRequest struct {
				ID uuid.UUID `json:"id"`
			} `json:"scan_request"`
		} `json:"scans"`
		Gate struct {
			Passed          bool `json:"passed"`
			BlockingCount   int  `json:"blocking_count"`
			SuppressedByVEX int  `json:"suppressed_by_vex"`
		} `json:"gate"`
	}
	_ = json.Unmarshal(ingRec.Body.Bytes(), &ingResp)
	if !ingResp.ProjectCreated || len(ingResp.Scans) != 2 {
		t.Fatalf("expected project_created=true and 2 scans (deps+misconfig), got %+v", ingResp)
	}
	if ingResp.Gate.Passed || ingResp.Gate.BlockingCount != 1 {
		t.Fatalf("expected failed gate with 1 blocking finding, got %+v", ingResp.Gate)
	}

	// Verify persisted findings and observations are readable via standard API endpoints.
	pfRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+ingResp.Project.ID.String()+"/findings", nil, nil, ownerCookie)
	if pfRec.Code != http.StatusOK || !strings.Contains(pfRec.Body.String(), "GHSA-35jh-r3h4-6jhm") {
		t.Fatalf("project findings readback unexpected: %d %s", pfRec.Code, pfRec.Body.String())
	}

	// Add a VEX not_affected assessment for GHSA-35jh-r3h4-6jhm, then re-ingest and verify gate passes.
	vexRec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+ingResp.Project.ID.String()+"/finding-assessments", map[string]any{
		"vulnerability_id": "GHSA-35jh-r3h4-6jhm",
		"package_purl":     "pkg:npm/lodash@4.17.20",
		"source_path":      "pnpm-lock.yaml",
		"state":            "not_affected",
		"justification":    "vulnerable_code_not_in_execute_path",
		"detail":           "template helper disabled in CI config",
	}, nil, ownerCookie)
	if vexRec.Code != http.StatusOK {
		t.Fatalf("put VEX assessment status=%d body=%s", vexRec.Code, vexRec.Body.String())
	}

	ingestPayload["idempotency_key"] = "run-" + uuid.NewString()
	ing2Rec := doJSONRequest(srv, http.MethodPost, "/api/v1/ci/ingest", ingestPayload, ciAuth)
	if ing2Rec.Code != http.StatusCreated {
		t.Fatalf("second CI ingest status=%d body=%s", ing2Rec.Code, ing2Rec.Body.String())
	}
	var ing2Resp struct {
		ProjectCreated bool `json:"project_created"`
		Gate           struct {
			Passed          bool `json:"passed"`
			BlockingCount   int  `json:"blocking_count"`
			SuppressedByVEX int  `json:"suppressed_by_vex"`
		} `json:"gate"`
	}
	_ = json.Unmarshal(ing2Rec.Body.Bytes(), &ing2Resp)
	if ing2Resp.ProjectCreated || !ing2Resp.Gate.Passed || ing2Resp.Gate.SuppressedByVEX != 1 {
		t.Fatalf("expected existing project with VEX-suppressed passing gate, got %+v", ing2Resp)
	}
}

func TestCIIngestDeduplicatesPackagesFindingsAndObservationsDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := newCIDBTestServer(t, st)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	repoFullName := "dvorinka/ci-dedupe-" + uuid.NewString()[:6]
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/ci/ingest", map[string]any{
		"provider":       "github",
		"repo_full_name": repoFullName,
		"default_branch": "main",
		"packages": []store.ScanPackage{
			{Ecosystem: "npm", Name: "debug", Version: "2.6.9", PURL: "pkg:npm/debug@2.6.9", SourcePath: "apps/mobile/package-lock.json", DependencyGroups: []string{"prod"}},
			{Ecosystem: "npm", Name: "debug", Version: "2.6.9", PURL: "pkg:npm/debug@2.6.9", SourcePath: "apps/mobile/package-lock.json", DependencyGroups: []string{"dev"}},
		},
		"findings": []store.ScanFinding{
			{VulnerabilityID: "GHSA-gxpj-cx7g-858c", Severity: "LOW", PackagePURL: "pkg:npm/debug@2.6.9", PackageName: "debug", PackageVersion: "2.6.9", Ecosystem: "npm", SourcePath: "apps/mobile/package-lock.json"},
			{VulnerabilityID: "GHSA-gxpj-cx7g-858c", Severity: "LOW", PackagePURL: "pkg:npm/debug@2.6.9", PackageName: "debug", PackageVersion: "2.6.9", Ecosystem: "npm", SourcePath: "apps/mobile/package-lock.json"},
		},
		"misconfigs": []store.ScanObservation{
			{ObservationID: "docker-root", Kind: "misconfiguration", Title: "Container runs as root", Severity: "MEDIUM", SourcePath: "Dockerfile", StartLine: 1, EndLine: 1, RedactedMatch: "[redacted]"},
			{ObservationID: "docker-root", Kind: "misconfiguration", Title: "Container runs as root", Severity: "MEDIUM", SourcePath: "Dockerfile", StartLine: 1, EndLine: 1, RedactedMatch: "[redacted]"},
		},
	}, nil, ownerCookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("duplicate ingest status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Summary struct {
			PackagesCount   int `json:"packages_count"`
			VulnsCount      int `json:"vulns_count"`
			MisconfigsCount int `json:"misconfigs_count"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Summary.PackagesCount != 1 || resp.Summary.VulnsCount != 1 || resp.Summary.MisconfigsCount != 1 {
		t.Fatalf("expected deduplicated counts (1/1/1), got %+v", resp.Summary)
	}
}

func TestCIIngestPostureFollowsDefaultBranchDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := newCIDBTestServer(t, st)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	repoFullName := "dvorinka/ci-posture-" + uuid.NewString()[:6]
	mainCommit := strings.Repeat("a", 40)
	ingest := func(branch, commit string, pr int, vulnID string) (int, store.ScanEvidence, uuid.UUID) {
		t.Helper()
		body := map[string]any{
			"provider":       "github",
			"repo_full_name": repoFullName,
			"default_branch": "main",
			"branch":         branch,
			"commit_sha":     commit,
			"pr_number":      pr,
			"packages":       []store.ScanPackage{{Ecosystem: "npm", Name: "debug", Version: "2.6.9", PURL: "pkg:npm/debug@2.6.9", SourcePath: "package-lock.json"}},
			"findings":       []store.ScanFinding{{VulnerabilityID: vulnID, Severity: "HIGH", PackagePURL: "pkg:npm/debug@2.6.9", PackageName: "debug", PackageVersion: "2.6.9", Ecosystem: "npm", SourcePath: "package-lock.json"}},
		}
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/ci/ingest", body, nil, ownerCookie)
		if rec.Code != http.StatusCreated {
			return rec.Code, store.ScanEvidence{}, uuid.Nil
		}
		var resp struct {
			Project struct {
				ID uuid.UUID `json:"id"`
			} `json:"project"`
			Scans []struct {
				Evidence store.ScanEvidence `json:"evidence"`
			} `json:"scans"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Scans) != 1 {
			t.Fatalf("decode ingest response (%v): %s", err, rec.Body.String())
		}
		return rec.Code, resp.Scans[0].Evidence, resp.Project.ID
	}

	code, mainEv, projectID := ingest("main", mainCommit, 0, "GHSA-main-0001")
	if code != http.StatusCreated || mainEv.CommitSHA != mainCommit || mainEv.Branch != "main" || !mainEv.OnDefaultBranch {
		t.Fatalf("default-branch upload = %d %+v", code, mainEv)
	}
	code, prEv, _ := ingest("feature/x", strings.Repeat("b", 40), 7, "GHSA-pr-0002")
	if code != http.StatusCreated || prEv.OnDefaultBranch || prEv.Branch != "feature/x" {
		t.Fatalf("pull-request upload = %d %+v", code, prEv)
	}

	latest, err := st.LatestScanEvidence(ctx, owner.OrgID, projectID, "dependency-vulnerabilities")
	if err != nil || latest.ScanRunID != mainEv.ScanRunID {
		t.Fatalf("latest evidence = %+v (%v), want default-branch run %s", latest, err, mainEv.ScanRunID)
	}
	report, err := st.PortfolioReport(ctx, owner.OrgID)
	if err != nil {
		t.Fatalf("PortfolioReport: %v", err)
	}
	found := false
	for _, row := range report.Projects {
		if row.ProjectID != projectID {
			continue
		}
		found = true
		if row.LatestCommitSHA != mainCommit || row.FindingCount != 1 {
			t.Fatalf("portfolio row followed the pull request: %+v", row)
		}
	}
	if !found {
		t.Fatal("project missing from portfolio report")
	}
	previous, err := st.PreviousScanEvidence(ctx, owner.OrgID, prEv)
	if err != nil || previous.ScanRunID != mainEv.ScanRunID {
		t.Fatalf("pull-request diff base = %+v (%v), want default-branch run", previous, err)
	}

	if code, _, _ := ingest("main", strings.Repeat("c", 64), 0, "GHSA-digest-0003"); code != http.StatusBadRequest {
		t.Fatalf("64-hex commit accepted with status %d", code)
	}
	code, noCommitEv, _ := ingest("main", "", 0, "GHSA-nocommit-0004")
	if code != http.StatusCreated || noCommitEv.CommitSHA != "" || !noCommitEv.OnDefaultBranch {
		t.Fatalf("upload without commit = %d %+v", code, noCommitEv)
	}
}
