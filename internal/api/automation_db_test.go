//go:build dbtest

package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/blobintegrity"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func TestPortfolioFindingsQuickScanAndGitHubAutomationDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	secretKey := []byte("01234567890123456789012345678901")
	cipher, err := secrets.New(secretKey)
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}

	var osvPatched atomic.Bool
	osvMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						PURL string `json:"purl"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			if !osvPatched.Load() {
				for i, q := range req.Queries {
					if strings.HasSuffix(q.Package.PURL, "/pgx/v5@v5.7.6") {
						results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-9jj7-4m8r-rfcm"}}}
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GHSA-9jj7-4m8r-rfcm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-9jj7-4m8r-rfcm",
				"aliases":           []string{"CVE-2026-33816"},
				"summary":           "Memory-safety vulnerability in pgx",
				"database_specific": map[string]string{"severity": "CRITICAL"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "github.com/jackc/pgx/v5", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "5.9.0"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvMock.Close()

	goModContent := "module github.com/acme/demo\n\ngo 1.25\n\nrequire github.com/jackc/pgx/v5 v5.7.6\n"
	goSumContent := "github.com/jackc/pgx/v5 v5.9.0 h1:pgxzip=\ngithub.com/jackc/pgx/v5 v5.9.0/go.mod h1:pgxmod=\n" +
		"github.com/jackc/pgx/v5 v5.9.1 h1:pgxzip1=\ngithub.com/jackc/pgx/v5 v5.9.1/go.mod h1:pgxmod1=\n" +
		"golang.org/x/crypto v0.52.0 h1:cryptozip=\ngolang.org/x/crypto v0.52.0/go.mod h1:cryptomod=\n"
	goModBytes := []byte(goModContent)
	blobHash := sha1.New()
	_, _ = fmt.Fprintf(blobHash, "blob %d\x00", len(goModBytes))
	_, _ = blobHash.Write(goModBytes)
	goModBlobSHA := hex.EncodeToString(blobHash.Sum(nil))
	var branchCreated atomic.Bool
	var branchDeleted atomic.Bool
	var prMerged atomic.Bool
	var prState string = "open"
	var issueState string = "open"
	var issueComments atomic.Int32
	var createdPRCount atomic.Int32

	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/888001/access_tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_automation_tok",
				"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/demo/contents/go.sum":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path": "go.sum", "sha": "gosumsha", "size": len(goSumContent), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(goSumContent)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/demo/contents/go.mod":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path":     "go.mod",
				"sha":      "gomodsha",
				"size":     len(goModContent),
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(goModContent)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/demo/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ref":    "refs/heads/main",
				"object": map[string]string{"type": "commit", "sha": strings.Repeat("a", 40)},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/demo/git/ref/heads/hexu/"):
			if !branchCreated.Load() {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ref":    "refs/" + strings.TrimPrefix(r.URL.Path, "/repos/acme/demo/git/ref/"),
				"object": map[string]string{"type": "commit", "sha": strings.Repeat("b", 40)},
			})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/demo/git/refs/heads/hexu/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ref":    "refs/" + strings.TrimPrefix(r.URL.Path, "/repos/acme/demo/git/refs/"),
				"object": map[string]string{"type": "commit", "sha": strings.Repeat("e", 40)},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/demo/git/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":  strings.Repeat("a", 40),
				"tree": map[string]string{"sha": strings.Repeat("c", 40)},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/git/blobs":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("d", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/git/trees":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("e", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/git/commits":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("b", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/git/refs":
			branchCreated.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ref":    "refs/heads/hexu/security/branch",
				"object": map[string]string{"type": "commit", "sha": strings.Repeat("b", 40)},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/labels":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/demo/pulls":
			if createdPRCount.Load() > 0 && !prMerged.Load() {
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number":   11,
					"state":    "open",
					"title":    "chore(security): bump github.com/jackc/pgx/v5 to 5.9.0 (CRITICAL)",
					"html_url": "https://github.com/acme/demo/pull/11",
				}})
				return
			}
			_ = json.NewEncoder(w).Encode([]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/pulls":
			createdPRCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   11,
				"state":    "open",
				"title":    "chore(security): bump github.com/jackc/pgx/v5 to 5.9.0 (CRITICAL)",
				"html_url": "https://github.com/acme/demo/pull/11",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/demo/pulls/11":
			var pReq struct {
				Title string `json:"title"`
				State string `json:"state"`
			}
			_ = json.NewDecoder(r.Body).Decode(&pReq)
			if pReq.State != "" {
				prState = pReq.State
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   11,
				"state":    prState,
				"title":    pReq.Title,
				"html_url": "https://github.com/acme/demo/pull/11",
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/acme/demo/git/refs/heads/hexu/"):
			branchDeleted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/demo/pulls/11":
			st := prState
			merged := prMerged.Load()
			if merged {
				st = "closed"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 11,
				"state":  st,
				"merged": merged,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/issues/11/comments":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/repos/acme/demo/issues/") && strings.HasSuffix(r.URL.Path, "/labels"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/demo/issues":
			_ = json.NewEncoder(w).Encode([]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/issues":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   12,
				"state":    issueState,
				"title":    "[HEXU][CRITICAL] Security vulnerability in github.com/jackc/pgx/v5",
				"html_url": "https://github.com/acme/demo/issues/12",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/demo/issues/12":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   12,
				"state":    issueState,
				"html_url": "https://github.com/acme/demo/issues/12",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/demo/issues/12/comments":
			issueComments.Add(1)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/demo/issues/12":
			var patch map[string]string
			_ = json.NewDecoder(r.Body).Decode(&patch)
			if patch["state"] != "" {
				issueState = patch["state"]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   12,
				"state":    issueState,
				"title":    "[HEXU][CRITICAL] Security vulnerability",
				"html_url": "https://github.com/acme/demo/issues/12",
			})
		default:
			t.Fatalf("unexpected GitHub request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer ghMock.Close()

	pemCT, pemN, _ := cipher.Encrypt(pemText)
	secCT, secN, _ := cipher.Encrypt("webhook-secret")
	ghApp, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: owner.OrgID, AppID: 6099111, Slug: "hexu-auto-test", Name: "HEXU Auto Test",
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN, CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	conn, err := st.UpsertInstallationConnection(ctx, owner.OrgID, ghApp.ID, 888001, "acme", "Organization", "selected", []byte(`{"permissions":{"contents":"write","pull_requests":"write","issues":"write"}}`))
	if err != nil {
		t.Fatalf("UpsertInstallationConnection: %v", err)
	}
	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, ConnectionID: &conn.ID, Slug: "acme-demo", Name: "demo",
		Provider: "github", RepoFullName: "acme/demo", RepoURL: "https://github.com/acme/demo", DefaultBranch: "main", Private: true,
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}

	commitSHA := strings.Repeat("1", 40)
	treeSHA := strings.Repeat("2", 40)
	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: owner.OrgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: commitSHA, TreeSHA: treeSHA,
	}, []store.RepositoryFileEntry{{
		Path: "go.mod", EntryType: "blob", Mode: "100644", BlobSHA: goModBlobSHA,
		Ecosystem: "go", FileKind: "manifest",
	}})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
	if err != nil || len(entries) != 1 {
		t.Fatalf("RepositoryDependencyEntries: %d %v", len(entries), err)
	}
	blob, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID:         owner.OrgID,
		Provider:      "github",
		BlobSHA:       entries[0].BlobSHA,
		SizeBytes:     int64(len(goModBytes)),
		Content:       goModBytes,
		ContentSHA256: blobintegrity.ContentSHA256(goModBytes),
		Encoding:      "utf-8",
		FetchedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("PutRepositoryBlob: %v", err)
	}
	ing, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
		OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: entries[0].ID,
		RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1048576,
	})
	if err != nil {
		t.Fatalf("PutManifestFileIngestion: %v", err)
	}
	if err := st.ReplaceDependencyOccurrences(ctx, ing, []store.DependencyOccurrenceInput{{
		Ecosystem: "golang", Namespace: "github.com/jackc", Name: "pgx/v5", Version: "v5.7.6",
		PURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6", Relationship: "direct", Scope: "unknown",
		ResolvedVersion: "v5.7.6", Locator: "require:github.com/jackc/pgx/v5", Parser: "hexu-dependency-parser/1",
	}}); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences: %v", err)
	}

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}
	srv := New(&config.Config{
		Env:           "development",
		SecretKey:     secretKey,
		SessionTTL:    time.Hour,
		PublicBaseURL: "https://hexu.example",
		GitHubAPIURL:  ghMock.URL,
		OSVBaseURL:    osvMock.URL,
	}, st, cipher, zap.NewNop(), artStore)

	// 1. Run built-in quick scan against mocked OSV.
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("performProjectQuickScan: %v", err)
	}

	sess := sessionCookieFromLogin(t, srv, owner.Email, password)

	// 2. Verify GET /api/v1/findings returns the new CRITICAL finding with summary counts.
	fRec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings?severity=CRITICAL", nil, nil, sess)
	if fRec.Code != http.StatusOK {
		t.Fatalf("GET /findings status=%d body=%s", fRec.Code, fRec.Body.String())
	}
	var fResp struct {
		Findings []store.PortfolioFinding       `json:"findings"`
		Summary  store.PortfolioFindingsSummary `json:"summary"`
	}
	_ = json.Unmarshal(fRec.Body.Bytes(), &fResp)
	if len(fResp.Findings) != 1 || fResp.Findings[0].VulnerabilityID != "GHSA-9jj7-4m8r-rfcm" || fResp.Summary.Critical != 1 {
		t.Fatalf("unexpected portfolio findings: %+v summary=%+v", fResp.Findings, fResp.Summary)
	}

	// 2b. Verify GET /api/v1/findings/packages groups server-side and populates facets & suggested_version.
	pkgRec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings/packages?severity=CRITICAL&ecosystem=golang&sort=risk", nil, nil, sess)
	if pkgRec.Code != http.StatusOK {
		t.Fatalf("GET /findings/packages status=%d body=%s", pkgRec.Code, pkgRec.Body.String())
	}
	var pkgResp struct {
		Packages []store.PortfolioPackageGroup  `json:"packages"`
		Summary  store.PortfolioPackagesSummary `json:"summary"`
		Page     struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	_ = json.Unmarshal(pkgRec.Body.Bytes(), &pkgResp)
	if pkgResp.Page.Total != 1 || len(pkgResp.Packages) != 1 || pkgResp.Packages[0].PackageName != "github.com/jackc/pgx/v5" || pkgResp.Summary.TotalPackages != 1 || len(pkgResp.Summary.Ecosystems) != 1 {
		t.Fatalf("unexpected /findings/packages response: %+v", pkgResp)
	}
	if pg := pkgResp.Packages[0]; pg.SuggestedVersion == "" || pg.CanTryPR || !strings.Contains(pg.PRBlocker, "go.sum") || !pg.CanPlanUpdate {
		t.Fatalf("go.mod bump must be PR-blocked with a go.sum blocker and plannable via update worker, got try=%v plan=%v blocker=%q", pg.CanTryPR, pg.CanPlanUpdate, pg.PRBlocker)
	}
	if badSort := doJSONRequest(srv, http.MethodGet, "/api/v1/findings/packages?sort=invalid", nil, nil, sess); badSort.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid /findings/packages sort, got %d", badSort.Code)
	}
	if depRec := doJSONRequest(srv, http.MethodGet, "/api/v1/dependency-index?ecosystem=maven&vulnerable_only=true&sort=vulns", nil, nil, sess); depRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for maven dependency index filter, got %d body=%s", depRec.Code, depRec.Body.String())
	}
	if intelBad := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/matches?signal=invalid", nil, nil, sess); intelBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid intelligence signal filter, got %d", intelBad.Code)
	}

	// 3. Open security PR and verify idempotent upsert + DB tracking.
	prRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/open-pr", map[string]any{
		"package_name": "github.com/jackc/pgx/v5",
		"ecosystem":    "golang",
		"source_path":  "go.mod",
	}, nil, sess)
	if prRec.Code != http.StatusCreated {
		t.Fatalf("POST open-pr status=%d body=%s", prRec.Code, prRec.Body.String())
	}
	var prResp struct {
		Item    store.GitHubAutomationItem `json:"item"`
		Updated bool                       `json:"updated"`
	}
	_ = json.Unmarshal(prRec.Body.Bytes(), &prResp)
	if prResp.Item.BranchName != "hexu/security/github.com-jackc-pgx-v5" || prResp.Item.DedupKey != "pr:golang:github.com/jackc/pgx/v5:go.mod" {
		t.Fatalf("expected versionless superseding branch/dedupKey, got branch=%q dedup=%q", prResp.Item.BranchName, prResp.Item.DedupKey)
	}
	if createdPRCount.Load() != 1 {
		t.Fatalf("expected 1 PR created, got %d", createdPRCount.Load())
	}

	// Verify open-pr with a higher target_version supersedes the open PR instead of duplicating it.
	prRec2 := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/open-pr", map[string]any{
		"package_name":   "github.com/jackc/pgx/v5",
		"ecosystem":      "golang",
		"source_path":    "go.mod",
		"target_version": "5.9.1",
	}, nil, sess)
	if prRec2.Code != http.StatusOK {
		t.Fatalf("superseding open-pr status=%d body=%s", prRec2.Code, prRec2.Body.String())
	}
	var prResp2 struct {
		Item    store.GitHubAutomationItem `json:"item"`
		Updated bool                       `json:"updated"`
	}
	_ = json.Unmarshal(prRec2.Body.Bytes(), &prResp2)
	if !prResp2.Updated || createdPRCount.Load() != 1 || prResp2.Item.TargetVersion != "5.9.1" {
		t.Fatalf("expected PR #11 updated in place to 5.9.1 without creating duplicate PR: %+v creates=%d", prResp2, createdPRCount.Load())
	}

	// 4. Open security Issue, then run clean quick scan -> syncAutomationItems auto-closes issue + marks PR merged!
	issRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/open-issue", map[string]any{
		"mode":         "package",
		"package_name": "github.com/jackc/pgx/v5",
		"ecosystem":    "golang",
		"source_path":  "go.mod",
	}, nil, sess)
	if issRec.Code != http.StatusCreated {
		t.Fatalf("POST open-issue status=%d body=%s", issRec.Code, issRec.Body.String())
	}

	// Simulate merging PR #11, syncing merged PR + deleting branch, then re-scanning patched code
	// to verify post-scan reconciliation auto-closes Issue #12.
	prMerged.Store(true)
	syncRec := doJSONRequest(srv, http.MethodPost, "/api/v1/automation/sync", map[string]any{"project_id": project.ID}, nil, sess)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("POST /automation/sync status=%d body=%s", syncRec.Code, syncRec.Body.String())
	}
	var syncResp struct {
		Synced int `json:"synced"`
		Merged int `json:"merged"`
		Closed int `json:"closed"`
	}
	_ = json.Unmarshal(syncRec.Body.Bytes(), &syncResp)
	if syncResp.Merged != 1 || !branchDeleted.Load() {
		t.Fatalf("expected 1 merged PR + deleted branch, got %+v branchDeleted=%v", syncResp, branchDeleted.Load())
	}

	time.Sleep(15 * time.Millisecond)
	osvPatched.Store(true)
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("second performProjectQuickScan: %v", err)
	}
	if issueState != "closed" || issueComments.Load() != 1 {
		t.Fatalf("expected post-scan reconciliation to auto-close issue #12 with 1 comment, got state=%q comments=%d", issueState, issueComments.Load())
	}

	// Verify automation policy roundtrip as well.
	polRec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+project.ID.String()+"/automation/policy", map[string]any{
		"auto_pr_enabled": true,
		"min_severity":    "critical",
		"max_open_prs":    3,
	}, nil, sess)
	if polRec.Code != http.StatusOK {
		t.Fatalf("PUT policy status=%d body=%s", polRec.Code, polRec.Body.String())
	}
}

func TestGroupedPRSupersedeReconcileQuickAllAndMavenDB(t *testing.T) {
	// One finding per page: grouping must still see every finding.
	defer func(n int) { automationFindingsPage = n }(automationFindingsPage)
	automationFindingsPage = 1
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	secretKey := []byte("01234567890123456789012345678901")
	cipher, err := secrets.New(secretKey)
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}

	osvMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						PURL string `json:"purl"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				switch {
				case strings.HasSuffix(q.Package.PURL, "/pgx/v5@v5.7.6"):
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-9jj7-4m8r-rfcm"}}}
				case strings.HasSuffix(q.Package.PURL, "/x/crypto@v0.48.0"):
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GO-2026-0001"}}}
				case strings.HasSuffix(q.Package.PURL, "/transitive-only@v1.0.0"):
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GO-2026-0002"}}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GHSA-9jj7-4m8r-rfcm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-9jj7-4m8r-rfcm",
				"summary":           "pgx bug",
				"database_specific": map[string]string{"severity": "CRITICAL"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "github.com/jackc/pgx/v5", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "5.9.0"}}}},
				}},
			})
		case "/v1/vulns/GO-2026-0001":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GO-2026-0001",
				"summary":           "crypto bug",
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "golang.org/x/crypto", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "0.52.0"}}}},
				}},
			})
		case "/v1/vulns/GO-2026-0002":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GO-2026-0002",
				"summary":           "unlisted module bug",
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "github.com/acme/transitive-only", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "1.2.3"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvMock.Close()

	goModContent := "module github.com/acme/grouped\n\ngo 1.25\n\nrequire (\n\tgithub.com/jackc/pgx/v5 v5.7.6\n\tgolang.org/x/crypto v0.48.0\n)\n"
	goSumContent := "github.com/jackc/pgx/v5 v5.9.0 h1:pgxzip=\ngithub.com/jackc/pgx/v5 v5.9.0/go.mod h1:pgxmod=\n" +
		"github.com/jackc/pgx/v5 v5.9.1 h1:pgxzip1=\ngithub.com/jackc/pgx/v5 v5.9.1/go.mod h1:pgxmod1=\n" +
		"golang.org/x/crypto v0.52.0 h1:cryptozip=\ngolang.org/x/crypto v0.52.0/go.mod h1:cryptomod=\n"
	goModBytes := []byte(goModContent)
	blobHash := sha1.New()
	_, _ = fmt.Fprintf(blobHash, "blob %d\x00", len(goModBytes))
	_, _ = blobHash.Write(goModBytes)
	goModBlobSHA := hex.EncodeToString(blobHash.Sum(nil))

	var lastBlobContent atomic.Value
	var prCreated atomic.Bool
	var prCreates atomic.Int32
	var prUpdates atomic.Int32
	var branchCreated atomic.Bool

	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/888002/access_tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_grp_tok", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/grouped/contents/go.sum":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path": "go.sum", "sha": "gosumsha", "size": len(goSumContent), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(goSumContent)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/grouped/contents/go.mod":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path": "go.mod", "sha": "gomodsha2", "size": len(goModContent), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(goModContent)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/grouped/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": strings.Repeat("a", 40)}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/grouped/git/ref/heads/hexu/"):
			if !branchCreated.Load() {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + strings.TrimPrefix(r.URL.Path, "/repos/acme/grouped/git/ref/"), "object": map[string]string{"type": "commit", "sha": strings.Repeat("b", 40)}})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/grouped/git/refs/heads/hexu/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + strings.TrimPrefix(r.URL.Path, "/repos/acme/grouped/git/refs/"), "object": map[string]string{"type": "commit", "sha": strings.Repeat("e", 40)}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/grouped/git/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": strings.Repeat("a", 40), "tree": map[string]string{"sha": strings.Repeat("c", 40)}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/grouped/git/blobs":
			var bReq struct {
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&bReq)
			lastBlobContent.Store(bReq.Content)
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("d", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/grouped/git/trees":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("e", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/grouped/git/commits":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("b", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/grouped/git/refs":
			var refReq struct {
				Ref string `json:"ref"`
			}
			_ = json.NewDecoder(r.Body).Decode(&refReq)
			branchCreated.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": refReq.Ref, "object": map[string]string{"type": "commit", "sha": strings.Repeat("b", 40)}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/grouped/labels":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/grouped/pulls":
			if prCreated.Load() {
				_ = json.NewEncoder(w).Encode([]map[string]any{{"number": 21, "state": "open", "title": "existing", "html_url": "https://github.com/acme/grouped/pull/21"}})
				return
			}
			_ = json.NewEncoder(w).Encode([]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/grouped/pulls":
			prCreated.Store(true)
			prCreates.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 21, "state": "open", "title": "chore(security): update 2 golang packages (CRITICAL)", "html_url": "https://github.com/acme/grouped/pull/21"})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/grouped/pulls/21":
			prUpdates.Add(1)
			var pReq struct {
				Title string `json:"title"`
			}
			_ = json.NewDecoder(r.Body).Decode(&pReq)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 21, "state": "open", "title": pReq.Title, "html_url": "https://github.com/acme/grouped/pull/21"})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/grouped/pulls/21":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 21, "state": "open", "merged": false})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/repos/acme/grouped/issues/") && strings.HasSuffix(r.URL.Path, "/labels"):
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected GitHub request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer ghMock.Close()

	pemCT, pemN, _ := cipher.Encrypt(pemText)
	secCT, secN, _ := cipher.Encrypt("webhook-secret-2")
	ghApp, _ := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: owner.OrgID, AppID: 6099112, Slug: "hexu-grp-test", Name: "HEXU Group Test",
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN, CreatedBy: owner.ID,
	})
	conn, _ := st.UpsertInstallationConnection(ctx, owner.OrgID, ghApp.ID, 888002, "acme", "Organization", "selected", []byte(`{"permissions":{"contents":"write","pull_requests":"write","issues":"write"}}`))
	project, _ := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, ConnectionID: &conn.ID, Slug: "acme-grouped", Name: "grouped",
		Provider: "github", RepoFullName: "acme/grouped", RepoURL: "https://github.com/acme/grouped", DefaultBranch: "main", Private: true,
	})

	pomBytes := []byte("<project/>")
	pomHash := sha1.New()
	_, _ = fmt.Fprintf(pomHash, "blob %d\x00", len(pomBytes))
	_, _ = pomHash.Write(pomBytes)
	pomBlobSHA := hex.EncodeToString(pomHash.Sum(nil))

	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: owner.OrgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("3", 40), TreeSHA: strings.Repeat("4", 40),
	}, []store.RepositoryFileEntry{
		{Path: "go.mod", EntryType: "blob", Mode: "100644", BlobSHA: goModBlobSHA, Ecosystem: "go", FileKind: "manifest"},
		{Path: "pom.xml", EntryType: "blob", Mode: "100644", BlobSHA: pomBlobSHA, Ecosystem: "maven", FileKind: "manifest"},
	})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
	if err != nil || len(entries) != 2 {
		t.Fatalf("RepositoryDependencyEntries: len=%d err=%v", len(entries), err)
	}
	blobGo, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID: owner.OrgID, Provider: "github", BlobSHA: goModBlobSHA, SizeBytes: int64(len(goModBytes)),
		Content: goModBytes, ContentSHA256: blobintegrity.ContentSHA256(goModBytes), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("PutRepositoryBlob go: %v", err)
	}
	blobPom, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID: owner.OrgID, Provider: "github", BlobSHA: pomBlobSHA, SizeBytes: int64(len(pomBytes)),
		Content: pomBytes, ContentSHA256: blobintegrity.ContentSHA256(pomBytes), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("PutRepositoryBlob pom: %v", err)
	}

	var goEntry, pomEntry store.RepositoryFileEntry
	for _, e := range entries {
		if e.Path == "go.mod" {
			goEntry = e
		} else {
			pomEntry = e
		}
	}
	ingGo, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: goEntry.ID, RepositoryBlobID: &blobGo.ID, Status: "fetched", MaxBytes: 1048576})
	if err != nil {
		t.Fatalf("PutManifestFileIngestion go: %v", err)
	}
	ingPom, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: pomEntry.ID, RepositoryBlobID: &blobPom.ID, Status: "fetched", MaxBytes: 1048576})
	if err != nil {
		t.Fatalf("PutManifestFileIngestion pom: %v", err)
	}

	if err := st.ReplaceDependencyOccurrences(ctx, ingGo, []store.DependencyOccurrenceInput{
		{Ecosystem: "golang", Namespace: "github.com/jackc", Name: "pgx/v5", Version: "v5.7.6", PURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6", Relationship: "direct", Scope: "runtime", ResolvedVersion: "v5.7.6", Locator: "require:1", Parser: "hexu-dependency-parser/3"},
		{Ecosystem: "golang", Namespace: "golang.org/x", Name: "crypto", Version: "v0.48.0", PURL: "pkg:golang/golang.org/x/crypto@v0.48.0", Relationship: "direct", Scope: "runtime", ResolvedVersion: "v0.48.0", Locator: "require:2", Parser: "hexu-dependency-parser/3"},
		{Ecosystem: "golang", Namespace: "github.com/acme", Name: "transitive-only", Version: "v1.0.0", PURL: "pkg:golang/github.com/acme/transitive-only@v1.0.0", Relationship: "transitive", Scope: "runtime", ResolvedVersion: "v1.0.0", Locator: "require:3", Parser: "hexu-dependency-parser/3"},
	}); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences go: %v", err)
	}
	// Verify migration 0037 allows maven ecosystem persistence.
	if err := st.ReplaceDependencyOccurrences(ctx, ingPom, []store.DependencyOccurrenceInput{
		{Ecosystem: "maven", Namespace: "com.google.guava", Name: "guava", Version: "33.3.1-jre", PURL: "pkg:maven/com.google.guava/guava@33.3.1-jre", Relationship: "direct", Scope: "runtime", ResolvedVersion: "33.3.1-jre", Locator: "dep:1", Parser: "hexu-dependency-parser/3"},
	}); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences maven (migration 0037): %v", err)
	}

	artStore, _ := artifacts.Open(t.TempDir())
	srv := New(&config.Config{
		Env: "development", SecretKey: secretKey, SessionTTL: time.Hour,
		PublicBaseURL: "https://hexu.example", GitHubAPIURL: ghMock.URL, OSVBaseURL: osvMock.URL,
	}, st, cipher, zap.NewNop(), artStore)

	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("performProjectQuickScan: %v", err)
	}

	sess := sessionCookieFromLogin(t, srv, owner.Email, password)

	// 1. Set grouping=ecosystem and trigger POST /automation/reconcile on demand.
	polRec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+project.ID.String()+"/automation/policy", map[string]any{
		"auto_pr_enabled": true,
		"min_severity":    "high",
		"grouping":        "ecosystem",
		"max_open_prs":    5,
	}, nil, sess)
	if polRec.Code != http.StatusOK {
		t.Fatalf("PUT policy status=%d body=%s", polRec.Code, polRec.Body.String())
	}

	recRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/reconcile", map[string]any{}, nil, sess)
	if recRec.Code != http.StatusOK {
		t.Fatalf("POST reconcile status=%d body=%s", recRec.Code, recRec.Body.String())
	}
	var recSum ReconcileAutomationSummary
	_ = json.Unmarshal(recRec.Body.Bytes(), &recSum)
	if recSum.OpenedPRs != 1 || recSum.Skipped != 1 || prCreates.Load() != 1 {
		t.Fatalf("unexpected reconcile summary=%+v prCreates=%d", recSum, prCreates.Load())
	}
	pushedGoMod, _ := lastBlobContent.Load().(string)
	if !strings.Contains(pushedGoMod, "github.com/jackc/pgx/v5 v5.9.0") || !strings.Contains(pushedGoMod, "golang.org/x/crypto v0.52.0") {
		t.Fatalf("grouped commit missing both patched modules:\n%s", pushedGoMod)
	}

	// Verify skipped transitive-only package did NOT falsely inherit the grouped PR badge.
	items, _ := st.OpenGitHubAutomationItems(ctx, owner.OrgID, &project.ID, "pull_request")
	if len(items) != 1 || items[0].BranchName != "hexu/security/group-golang" || items[0].FindingCount != 2 {
		t.Fatalf("unexpected grouped automation item: %+v", items)
	}

	// 2. Explicit grouped open-pr updates the same PR in place instead of creating a duplicate.
	grpRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/open-pr", map[string]any{
		"group_ecosystem": "golang",
	}, nil, sess)
	if grpRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK updating existing grouped PR, got %d body=%s", grpRec.Code, grpRec.Body.String())
	}
	var grpResp struct {
		Updated         bool                   `json:"updated"`
		PatchedPackages []GroupedPRPatchResult `json:"patched_packages"`
		SkippedPackages []GroupedPRSkipResult  `json:"skipped_packages"`
	}
	_ = json.Unmarshal(grpRec.Body.Bytes(), &grpResp)
	if !grpResp.Updated || prUpdates.Load() != 1 || prCreates.Load() != 1 || len(grpResp.PatchedPackages) != 2 || len(grpResp.SkippedPackages) != 1 {
		t.Fatalf("unexpected grouped PR update response: %+v creates=%d updates=%d", grpResp, prCreates.Load(), prUpdates.Load())
	}

	// 3. Verify POST /api/v1/scans/quick-all enqueues 1 job then skips active duplicate.
	qa1 := doJSONRequest(srv, http.MethodPost, "/api/v1/scans/quick-all", nil, nil, sess)
	if qa1.Code != http.StatusAccepted {
		t.Fatalf("POST /scans/quick-all status=%d body=%s", qa1.Code, qa1.Body.String())
	}
	var qaResp1 struct {
		Queued  int      `json:"queued"`
		Skipped int      `json:"skipped"`
		JobIDs  []string `json:"job_ids"`
	}
	_ = json.Unmarshal(qa1.Body.Bytes(), &qaResp1)
	if qaResp1.Queued != 1 || len(qaResp1.JobIDs) != 1 {
		t.Fatalf("expected 1 queued job in quick-all, got %+v", qaResp1)
	}
	qa2 := doJSONRequest(srv, http.MethodPost, "/api/v1/scans/quick-all", nil, nil, sess)
	if qa2.Code != http.StatusAccepted {
		t.Fatalf("second POST /scans/quick-all status=%d body=%s", qa2.Code, qa2.Body.String())
	}
	var qaResp2 struct {
		Queued  int `json:"queued"`
		Skipped int `json:"skipped"`
	}
	_ = json.Unmarshal(qa2.Body.Bytes(), &qaResp2)
	if qaResp2.Queued != 0 || qaResp2.Skipped != 1 {
		t.Fatalf("expected duplicate quick-all to skip active job, got %+v", qaResp2)
	}
}

func TestDependabotParityWebhooksCommandsAutoCloseAndPortfolioPolicyDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	secretKey := []byte("01234567890123456789012345678901")
	cipher, err := secrets.New(secretKey)
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}

	var osvPatched atomic.Bool
	osvMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						PURL string `json:"purl"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			if !osvPatched.Load() {
				for i, q := range req.Queries {
					if strings.HasSuffix(q.Package.PURL, "/pgx/v5@v5.7.6") {
						results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-9jj7-4m8r-rfcm"}}}
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GHSA-9jj7-4m8r-rfcm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-9jj7-4m8r-rfcm",
				"summary":           "pgx sql injection bug",
				"database_specific": map[string]string{"severity": "CRITICAL"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "github.com/jackc/pgx/v5", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "5.9.0"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvMock.Close()

	goModContent := "module github.com/acme/parity\n\ngo 1.25\n\nrequire github.com/jackc/pgx/v5 v5.7.6\n"
	goSumContent := "github.com/jackc/pgx/v5 v5.9.0 h1:pgxzip=\ngithub.com/jackc/pgx/v5 v5.9.0/go.mod h1:pgxmod=\n" +
		"github.com/jackc/pgx/v5 v5.9.1 h1:pgxzip1=\ngithub.com/jackc/pgx/v5 v5.9.1/go.mod h1:pgxmod1=\n" +
		"golang.org/x/crypto v0.52.0 h1:cryptozip=\ngolang.org/x/crypto v0.52.0/go.mod h1:cryptomod=\n"
	goModBytes := []byte(goModContent)
	blobHash := sha1.New()
	_, _ = fmt.Fprintf(blobHash, "blob %d\x00", len(goModBytes))
	_, _ = blobHash.Write(goModBytes)
	goModBlobSHA := hex.EncodeToString(blobHash.Sum(nil))

	type mockItemState struct {
		kind   string
		number int
		state  string
		merged bool
		title  string
		body   string
	}
	var mu sync.Mutex
	nextNumber := 30
	branchCreated := false
	branchDeletedCount := 0
	prPatchCount := 0
	items := map[int]*mockItemState{}
	commentsByNumber := map[int][]string{}

	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/888003/access_tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_parity_tok", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/parity/contents/go.sum":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path": "go.sum", "sha": "gosumsha", "size": len(goSumContent), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(goSumContent)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/parity/contents/go.mod":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path": "go.mod", "sha": "gomodsha3", "size": len(goModContent), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(goModContent)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/parity/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": strings.Repeat("a", 40)}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/git/ref/heads/hexu/"):
			if !branchCreated {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + strings.TrimPrefix(r.URL.Path, "/repos/acme/parity/git/ref/"), "object": map[string]string{"type": "commit", "sha": strings.Repeat("b", 40)}})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/git/refs/heads/hexu/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + strings.TrimPrefix(r.URL.Path, "/repos/acme/parity/git/refs/"), "object": map[string]string{"type": "commit", "sha": strings.Repeat("e", 40)}})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/git/refs/heads/hexu/"):
			branchCreated = false
			branchDeletedCount++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/git/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": strings.Repeat("a", 40), "tree": map[string]string{"sha": strings.Repeat("c", 40)}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/parity/git/blobs":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("d", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/parity/git/trees":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("e", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/parity/git/commits":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("f", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/parity/git/refs":
			var refReq struct {
				Ref string `json:"ref"`
			}
			_ = json.NewDecoder(r.Body).Decode(&refReq)
			branchCreated = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": refReq.Ref, "object": map[string]string{"type": "commit", "sha": strings.Repeat("f", 40)}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/parity/labels":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/parity/pulls":
			var openPRs []map[string]any
			for _, it := range items {
				if it.kind == "pull_request" && it.state == "open" {
					openPRs = append(openPRs, map[string]any{
						"number":   it.number,
						"state":    it.state,
						"title":    it.title,
						"html_url": fmt.Sprintf("https://github.com/acme/parity/pull/%d", it.number),
					})
				}
			}
			if openPRs == nil {
				openPRs = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(openPRs)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/parity/pulls":
			var pReq struct {
				Title string `json:"title"`
				Body  string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&pReq)
			nextNumber++
			num := nextNumber
			items[num] = &mockItemState{kind: "pull_request", number: num, state: "open", title: pReq.Title, body: pReq.Body}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   num,
				"state":    "open",
				"title":    pReq.Title,
				"html_url": fmt.Sprintf("https://github.com/acme/parity/pull/%d", num),
			})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/pulls/"):
			var num int
			_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/repos/acme/parity/pulls/"), "%d", &num)
			var pReq struct {
				Title string `json:"title"`
				Body  string `json:"body"`
				State string `json:"state"`
			}
			_ = json.NewDecoder(r.Body).Decode(&pReq)
			prPatchCount++
			it := items[num]
			if it == nil {
				http.NotFound(w, r)
				return
			}
			if pReq.Title != "" {
				it.title = pReq.Title
			}
			if pReq.Body != "" {
				it.body = pReq.Body
			}
			if pReq.State != "" {
				it.state = pReq.State
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   num,
				"state":    it.state,
				"title":    it.title,
				"html_url": fmt.Sprintf("https://github.com/acme/parity/pull/%d", num),
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/pulls/"):
			var num int
			_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/repos/acme/parity/pulls/"), "%d", &num)
			it := items[num]
			if it == nil {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"number": num, "state": it.state, "merged": it.merged})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/parity/issues":
			var openIssues []map[string]any
			for _, it := range items {
				if it.kind == "issue" && it.state == "open" {
					openIssues = append(openIssues, map[string]any{
						"number":   it.number,
						"state":    it.state,
						"title":    it.title,
						"html_url": fmt.Sprintf("https://github.com/acme/parity/issues/%d", it.number),
					})
				}
			}
			if openIssues == nil {
				openIssues = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(openIssues)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/parity/issues":
			var iReq struct {
				Title string `json:"title"`
				Body  string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&iReq)
			nextNumber++
			num := nextNumber
			items[num] = &mockItemState{kind: "issue", number: num, state: "open", title: iReq.Title, body: iReq.Body}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   num,
				"state":    "open",
				"title":    iReq.Title,
				"html_url": fmt.Sprintf("https://github.com/acme/parity/issues/%d", num),
			})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/issues/"):
			var num int
			_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/repos/acme/parity/issues/"), "%d", &num)
			var patch struct {
				State string `json:"state"`
			}
			_ = json.NewDecoder(r.Body).Decode(&patch)
			if it := items[num]; it != nil {
				if patch.State != "" {
					it.state = patch.State
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number":   num,
					"state":    it.state,
					"title":    it.title,
					"html_url": fmt.Sprintf("https://github.com/acme/parity/issues/%d", num),
				})
				return
			}
			http.NotFound(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/issues/"):
			var num int
			_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/repos/acme/parity/issues/"), "%d", &num)
			if it := items[num]; it != nil {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number":   num,
					"state":    it.state,
					"html_url": fmt.Sprintf("https://github.com/acme/parity/issues/%d", num),
				})
				return
			}
			http.NotFound(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/collaborators/") && strings.HasSuffix(r.URL.Path, "/permission"):
			login := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/repos/acme/parity/collaborators/"), "/permission")
			role := map[string]string{"octocat": "admin", "maintainer": "maintain", "collab": "write", "reader": "read"}[login]
			if role == "" {
				role = "none"
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"permission": role, "role_name": role})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/issues/") && strings.HasSuffix(r.URL.Path, "/comments"):
			trimmed := strings.TrimPrefix(r.URL.Path, "/repos/acme/parity/issues/")
			trimmed = strings.TrimSuffix(trimmed, "/comments")
			var num int
			_, _ = fmt.Sscanf(trimmed, "%d", &num)
			var cReq struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&cReq)
			commentsByNumber[num] = append(commentsByNumber[num], cReq.Body)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/repos/acme/parity/issues/") && strings.HasSuffix(r.URL.Path, "/labels"):
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected GitHub request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer ghMock.Close()

	webhookSecret := "parity-webhook-secret"
	pemCT, pemN, _ := cipher.Encrypt(pemText)
	secCT, secN, _ := cipher.Encrypt(webhookSecret)
	ghApp, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: owner.OrgID, AppID: 6099113, Slug: "hexu-parity-test", Name: "HEXU Parity Test",
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN, CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	conn, err := st.UpsertInstallationConnection(ctx, owner.OrgID, ghApp.ID, 888003, "acme", "Organization", "selected", []byte(`{"permissions":{"contents":"write","pull_requests":"write","issues":"write"}}`))
	if err != nil {
		t.Fatalf("UpsertInstallationConnection: %v", err)
	}
	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, ConnectionID: &conn.ID, Slug: "acme-parity", Name: "parity",
		Provider: "github", RepoFullName: "acme/parity", RepoURL: "https://github.com/acme/parity", DefaultBranch: "main", Private: true,
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}

	commitSHA := strings.Repeat("3", 40)
	treeSHA := strings.Repeat("4", 40)
	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: owner.OrgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: commitSHA, TreeSHA: treeSHA,
	}, []store.RepositoryFileEntry{{
		Path: "go.mod", EntryType: "blob", Mode: "100644", BlobSHA: goModBlobSHA,
		Ecosystem: "go", FileKind: "manifest",
	}})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	entries, _ := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
	blob, _ := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID: owner.OrgID, Provider: "github", BlobSHA: entries[0].BlobSHA, SizeBytes: int64(len(goModBytes)),
		Content: goModBytes, ContentSHA256: blobintegrity.ContentSHA256(goModBytes), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
	})
	ing, _ := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
		OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: entries[0].ID,
		RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1048576,
	})
	if err := st.ReplaceDependencyOccurrences(ctx, ing, []store.DependencyOccurrenceInput{{
		Ecosystem: "golang", Namespace: "github.com/jackc", Name: "pgx/v5", Version: "v5.7.6",
		PURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6", Relationship: "direct", Scope: "unknown",
		ResolvedVersion: "v5.7.6", Locator: "require:github.com/jackc/pgx/v5", Parser: "hexu-dependency-parser/1",
	}}); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences: %v", err)
	}

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}
	srv := New(&config.Config{
		Env:           "development",
		SecretKey:     secretKey,
		SessionTTL:    time.Hour,
		PublicBaseURL: "https://hexu.example",
		GitHubAPIURL:  ghMock.URL,
		OSVBaseURL:    osvMock.URL,
	}, st, cipher, zap.NewNop(), artStore)
	sess := sessionCookieFromLogin(t, srv, owner.Email, password)

	// 1. Portfolio policy endpoints: apply-all -> policies summary -> reconcile-all.
	polList1 := doJSONRequest(srv, http.MethodGet, "/api/v1/automation/policies", nil, nil, sess)
	if polList1.Code != http.StatusOK {
		t.Fatalf("GET /automation/policies status=%d body=%s", polList1.Code, polList1.Body.String())
	}
	var polSum1 struct {
		TotalGitHubProjects int `json:"total_github_projects"`
		AutoPREnabled       int `json:"auto_pr_enabled"`
		AutoIssueEnabled    int `json:"auto_issue_enabled"`
	}
	_ = json.Unmarshal(polList1.Body.Bytes(), &polSum1)
	if polSum1.TotalGitHubProjects != 1 || polSum1.AutoPREnabled != 0 || polSum1.AutoIssueEnabled != 0 {
		t.Fatalf("unexpected initial policy summary: %+v", polSum1)
	}

	applyRec := doJSONRequest(srv, http.MethodPut, "/api/v1/automation/policies/apply-all", map[string]any{
		"auto_pr_enabled":    true,
		"auto_issue_enabled": true,
		"min_severity":       "critical",
		"grouping":           "package",
		"max_open_prs":       5,
		"labels":             []string{"security", "hexu"},
	}, nil, sess)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("PUT /automation/policies/apply-all status=%d body=%s", applyRec.Code, applyRec.Body.String())
	}
	var applyResp struct {
		Updated int                          `json:"updated"`
		Skipped int                          `json:"skipped"`
		Policy  store.GitHubAutomationPolicy `json:"policy"`
	}
	_ = json.Unmarshal(applyRec.Body.Bytes(), &applyResp)
	if applyResp.Updated != 1 || !applyResp.Policy.AutoPREnabled || !applyResp.Policy.AutoIssueEnabled {
		t.Fatalf("unexpected apply-all response: %+v", applyResp)
	}

	recAll1 := doJSONRequest(srv, http.MethodPost, "/api/v1/automation/reconcile-all", map[string]any{}, nil, sess)
	if recAll1.Code != http.StatusAccepted {
		t.Fatalf("POST /automation/reconcile-all status=%d body=%s", recAll1.Code, recAll1.Body.String())
	}
	var recAllResp struct {
		Queued int      `json:"queued"`
		JobIDs []string `json:"job_ids"`
	}
	_ = json.Unmarshal(recAll1.Body.Bytes(), &recAllResp)
	if recAllResp.Queued != 1 || len(recAllResp.JobIDs) != 1 {
		t.Fatalf("expected 1 queued reconcile job, got %+v", recAllResp)
	}
	drainOrgJobs(t, ctx, st, srv, owner.OrgID)

	// 2. Quick scan automatically opens PR #31 (with @hexu commands footer) and digest Issue #32.
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("first performProjectQuickScan: %v", err)
	}
	mu.Lock()
	pr31 := items[31]
	issue32 := items[32]
	if pr31 == nil || issue32 == nil {
		mu.Unlock()
		t.Fatalf("expected PR #31 and Issue #32 opened, got items=%+v", items)
	}
	if !strings.Contains(pr31.body, "@hexu rebase") || !strings.Contains(pr31.body, "@hexu close") || !strings.Contains(pr31.body, "@hexu ignore") {
		prBody := pr31.body
		mu.Unlock()
		t.Fatalf("expected PR body to document @hexu commands, got:\n%s", prBody)
	}
	mu.Unlock()

	sendWebhook := func(eventName string, payload map[string]any) (string, string) {
		bodyBytes, _ := json.Marshal(payload)
		delivID := "deliv-" + uuid.NewString()
		rec := doRawGitHubWebhook(srv, bodyBytes, map[string]string{
			"X-Hub-Signature-256": signTestGitHubWebhook(webhookSecret, bodyBytes),
			"X-GitHub-Delivery":   delivID,
			"X-GitHub-Event":      eventName,
		})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("webhook %s status=%d body=%s", eventName, rec.Code, rec.Body.String())
		}
		drainOrgJobs(t, ctx, st, srv, owner.OrgID)
		var status, detail string
		if err := st.Pool().QueryRow(ctx, `SELECT status, detail FROM webhook_deliveries WHERE delivery_id=$1`, delivID).Scan(&status, &detail); err != nil {
			t.Fatalf("query webhook_deliveries %s: %v", delivID, err)
		}
		return status, detail
	}

	// 3. Guarded issue_comment webhooks: reject bot user, non-maintainer, and substring mismatch (@hexu-other).
	if status, _ := sendWebhook("issue_comment", map[string]any{
		"action":       "created",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"issue":        map[string]any{"number": 31, "state": "open", "pull_request": map[string]any{"url": "https://api.github.com/repos/acme/parity/pulls/31"}},
		"comment": map[string]any{
			"body":               "@hexu close",
			"author_association": "OWNER",
			"user":               map[string]any{"login": "hexu-parity-test[bot]", "type": "Bot"},
		},
	}); status != "ignored" {
		t.Fatalf("expected bot comment ignored, got status=%q", status)
	}
	if status, _ := sendWebhook("issue_comment", map[string]any{
		"action":       "created",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"issue":        map[string]any{"number": 31, "state": "open", "pull_request": map[string]any{"url": "https://api.github.com/repos/acme/parity/pulls/31"}},
		"comment": map[string]any{
			"body":               "@hexu close",
			"author_association": "NONE",
			"user":               map[string]any{"login": "stranger", "type": "User"},
		},
	}); status != "ignored" {
		t.Fatalf("expected untrusted commenter ignored, got status=%q", status)
	}
	if status, _ := sendWebhook("issue_comment", map[string]any{
		"action":       "created",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"issue":        map[string]any{"number": 31, "state": "open", "pull_request": map[string]any{"url": "https://api.github.com/repos/acme/parity/pulls/31"}},
		"comment": map[string]any{
			"body":               "@hexu-other close",
			"author_association": "OWNER",
			"user":               map[string]any{"login": "octocat", "type": "User"},
		},
	}); status != "ignored" {
		t.Fatalf("expected @hexu-other prefix mismatch ignored, got status=%q", status)
	}

	// 4. @hexu: rebase updates PR #31 in place and posts a reply comment.
	mu.Lock()
	beforePatches := prPatchCount
	mu.Unlock()
	if status, detail := sendWebhook("issue_comment", map[string]any{
		"action":       "created",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"issue":        map[string]any{"number": 31, "state": "open", "pull_request": map[string]any{"url": "https://api.github.com/repos/acme/parity/pulls/31"}},
		"comment": map[string]any{
			"body":               "@hexu: rebase",
			"author_association": "OWNER",
			"user":               map[string]any{"login": "octocat", "type": "User"},
		},
	}); status != "processed" {
		t.Fatalf("expected @hexu: rebase processed, got status=%q detail=%q", status, detail)
	}
	mu.Lock()
	if prPatchCount <= beforePatches || len(commentsByNumber[31]) == 0 || !strings.Contains(commentsByNumber[31][len(commentsByNumber[31])-1], "Rebased against") {
		mu.Unlock()
		t.Fatalf("expected rebase PATCH + reply comment on PR #31, patches=%d->%d comments=%v", beforePatches, prPatchCount, commentsByNumber[31])
	}
	mu.Unlock()

	// 5. Resolving the finding via patched OSV re-scan auto-closes unmerged PR #31, deletes its branch, and closes Issue #32.
	time.Sleep(15 * time.Millisecond)
	osvPatched.Store(true)
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("patched performProjectQuickScan: %v", err)
	}
	mu.Lock()
	if items[31].state != "closed" || items[32].state != "closed" || branchDeletedCount != 1 {
		mu.Unlock()
		t.Fatalf("expected PR #31 and Issue #32 auto-closed + branch deleted, got pr=%+v issue=%+v deleted=%d", items[31], items[32], branchDeletedCount)
	}
	mu.Unlock()
	dbPR31, err := st.GitHubAutomationItemByExternalNumber(ctx, owner.OrgID, project.ID, "pull_request", 31)
	if err != nil || dbPR31.Status != "closed" {
		t.Fatalf("expected DB PR #31 closed, got %+v err=%v", dbPR31, err)
	}

	// 6. pull_request and issues webhooks synchronize reopened/merged/closed status in DB.
	if status, detail := sendWebhook("pull_request", map[string]any{
		"action":       "reopened",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"pull_request": map[string]any{"number": 31, "state": "open", "merged": false},
	}); status != "processed" {
		t.Fatalf("pull_request reopened status=%q detail=%q", status, detail)
	}
	dbPR31, _ = st.GitHubAutomationItemByExternalNumber(ctx, owner.OrgID, project.ID, "pull_request", 31)
	if dbPR31.Status != "open" {
		t.Fatalf("expected DB PR #31 reopened to open, got %q", dbPR31.Status)
	}
	if status, detail := sendWebhook("pull_request", map[string]any{
		"action":       "closed",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"pull_request": map[string]any{"number": 31, "state": "closed", "merged": true},
	}); status != "processed" {
		t.Fatalf("pull_request merged status=%q detail=%q", status, detail)
	}
	dbPR31, _ = st.GitHubAutomationItemByExternalNumber(ctx, owner.OrgID, project.ID, "pull_request", 31)
	mu.Lock()
	if dbPR31.Status != "merged" || branchDeletedCount != 2 {
		mu.Unlock()
		t.Fatalf("expected DB PR #31 merged + branch cleanup, got status=%q deleted=%d", dbPR31.Status, branchDeletedCount)
	}
	mu.Unlock()

	if status, detail := sendWebhook("issues", map[string]any{
		"action":       "reopened",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"issue":        map[string]any{"number": 32, "state": "open"},
	}); status != "processed" {
		t.Fatalf("issues reopened status=%q detail=%q", status, detail)
	}
	dbIssue32, _ := st.GitHubAutomationItemByExternalNumber(ctx, owner.OrgID, project.ID, "issue", 32)
	if dbIssue32.Status != "open" {
		t.Fatalf("expected DB Issue #32 reopened, got %q", dbIssue32.Status)
	}

	findOpenNumber := func(kind string) int {
		mu.Lock()
		defer mu.Unlock()
		maxNum := 0
		for _, it := range items {
			if it.kind == kind && it.state == "open" && it.number > maxNum {
				maxNum = it.number
			}
		}
		return maxNum
	}

	// 7. Re-introduce unpatched OSV scan -> opens new PR, test @hexu close -> then re-open new PR and test @hexu ignore -> OpenVEX not_affected.
	osvPatched.Store(false)
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("re-unpatched performProjectQuickScan: %v", err)
	}
	closePRNum := findOpenNumber("pull_request")
	if closePRNum == 0 {
		t.Fatalf("expected fresh open PR after PR #31 was merged")
	}

	if status, detail := sendWebhook("issue_comment", map[string]any{
		"action":       "created",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"issue":        map[string]any{"number": closePRNum, "state": "open", "pull_request": map[string]any{"url": fmt.Sprintf("https://api.github.com/repos/acme/parity/pulls/%d", closePRNum)}},
		"comment": map[string]any{
			"body":               "@hexu close",
			"author_association": "MEMBER",
			"user":               map[string]any{"login": "maintainer", "type": "User"},
		},
	}); status != "processed" {
		t.Fatalf("@hexu close status=%q detail=%q", status, detail)
	}
	mu.Lock()
	if items[closePRNum].state != "closed" || branchDeletedCount != 3 {
		mu.Unlock()
		t.Fatalf("expected PR #%d closed and branch deleted via @hexu close, got state=%q deleted=%d", closePRNum, items[closePRNum].state, branchDeletedCount)
	}
	mu.Unlock()

	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("fourth performProjectQuickScan: %v", err)
	}
	ignorePRNum := findOpenNumber("pull_request")
	if ignorePRNum == 0 || ignorePRNum == closePRNum {
		t.Fatalf("expected fresh open PR after PR #%d closed, got %d", closePRNum, ignorePRNum)
	}

	ignoreComment := func(login string) (string, string) {
		return sendWebhook("issue_comment", map[string]any{
			"action":       "created",
			"installation": map[string]any{"id": 888003},
			"repository":   map[string]any{"full_name": "acme/parity"},
			"issue":        map[string]any{"number": ignorePRNum, "state": "open", "pull_request": map[string]any{"url": fmt.Sprintf("https://api.github.com/repos/acme/parity/pulls/%d", ignorePRNum)}},
			"comment": map[string]any{
				"body":               "@hexu-parity-test[bot] ignore",
				"author_association": "COLLABORATOR",
				"user":               map[string]any{"login": login, "type": "User"},
			},
		})
	}
	// author_association is not a permission: a read-only COLLABORATOR must not
	// close PRs, and write access is not enough to accept risk.
	if status, detail := sendWebhook("issue_comment", map[string]any{
		"action":       "created",
		"installation": map[string]any{"id": 888003},
		"repository":   map[string]any{"full_name": "acme/parity"},
		"issue":        map[string]any{"number": ignorePRNum, "state": "open", "pull_request": map[string]any{"url": fmt.Sprintf("https://api.github.com/repos/acme/parity/pulls/%d", ignorePRNum)}},
		"comment": map[string]any{
			"body":               "@hexu close",
			"author_association": "COLLABORATOR",
			"user":               map[string]any{"login": "reader", "type": "User"},
		},
	}); status != "ignored" || !strings.Contains(detail, "write") {
		t.Fatalf("expected read-only collaborator close rejected, got status=%q detail=%q", status, detail)
	}
	if status, detail := ignoreComment("collab"); status != "ignored" || !strings.Contains(detail, "maintain") {
		t.Fatalf("expected write-only collaborator ignore rejected, got status=%q detail=%q", status, detail)
	}
	mu.Lock()
	if items[ignorePRNum].state != "open" {
		mu.Unlock()
		t.Fatalf("rejected commands must leave PR #%d open, got %q", ignorePRNum, items[ignorePRNum].state)
	}
	mu.Unlock()

	if status, detail := ignoreComment("maintainer"); status != "processed" {
		t.Fatalf("@hexu ignore status=%q detail=%q", status, detail)
	}
	mu.Lock()
	if items[ignorePRNum].state != "closed" || branchDeletedCount != 4 || len(commentsByNumber[ignorePRNum]) == 0 || !strings.Contains(commentsByNumber[ignorePRNum][len(commentsByNumber[ignorePRNum])-1], "`affected`") {
		mu.Unlock()
		t.Fatalf("expected PR #%d deferred + closed + commented, state=%q deleted=%d comments=%v", ignorePRNum, items[ignorePRNum].state, branchDeletedCount, commentsByNumber[ignorePRNum])
	}
	mu.Unlock()

	assessments, err := st.FindingAssessments(ctx, owner.OrgID, project.ID)
	if err != nil || len(assessments) != 1 || assessments[0].State != "affected" || assessments[0].Justification != "" ||
		assessments[0].ExpiresAt == nil || assessments[0].ActionStatement == "" {
		t.Fatalf("expected 1 time-boxed OpenVEX affected deferral recorded by @hexu ignore, got %+v err=%v", assessments, err)
	}

	// The deferral suppresses automation: a fresh scan must not reopen a PR.
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("post-ignore performProjectQuickScan: %v", err)
	}
	if reopened := findOpenNumber("pull_request"); reopened != 0 {
		t.Fatalf("expected no PR while findings are deferred, got #%d", reopened)
	}
}
