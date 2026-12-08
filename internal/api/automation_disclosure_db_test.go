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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

type recordedGitHubRequest struct {
	Method string
	Path   string
	Body   string
}

// TestConfidentialDisclosurePublicRepositoryDB checks that HEXU writes no
// vulnerability detail to a public repository under the default policy:
// fix PRs read as dependency bumps, tracking issues are refused, and an
// issue opened before the policy existed is rewritten and closed.
func TestConfidentialDisclosurePublicRepositoryDB(t *testing.T) {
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
				Queries []json.RawMessage `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if strings.Contains(string(q), "pgx/v5@v5.7.6") {
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-9jj7-4m8r-rfcm"}}}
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
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "5.9.0"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvMock.Close()

	goModContent := "module github.com/acme/open\n\ngo 1.25\n\nrequire github.com/jackc/pgx/v5 v5.7.6\n"
	// The fix target must already have go.sum checksums, or HEXU refuses the Go bump.
	goSumContent := "github.com/jackc/pgx/v5 v5.9.0 h1:pgxzip=\ngithub.com/jackc/pgx/v5 v5.9.0/go.mod h1:pgxmod=\n"
	goModBytes := []byte(goModContent)
	blobHash := sha1.New()
	_, _ = fmt.Fprintf(blobHash, "blob %d\x00", len(goModBytes))
	_, _ = blobHash.Write(goModBytes)
	goModBlobSHA := hex.EncodeToString(blobHash.Sum(nil))

	var mu sync.Mutex
	var requests []recordedGitHubRequest
	branches := map[string]bool{}
	prTitle := ""
	issueState := "open"
	// Pre-confidential PRs and issues, keyed by number: their current
	// title and state on GitHub.
	legacy := map[string]map[string]any{
		"pulls/30": {"number": 30, "state": "open", "merged": false},
		"pulls/29": {"number": 29, "state": "closed", "merged": true},
		"issues/6": {"number": 6, "state": "closed"},
	}
	var deletedRefs []string
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, recordedGitHubRequest{Method: r.Method, Path: r.URL.Path, Body: string(body)})
		w.Header().Set("Content-Type", "application/json")
		const repo = "/repos/acme/open"
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/888101/access_tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_disclosure", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case r.Method == http.MethodGet && r.URL.Path == repo+"/contents/go.mod":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path": "go.mod", "sha": "gomodsha", "size": len(goModContent), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString(goModBytes),
			})
		case r.Method == http.MethodGet && r.URL.Path == repo+"/contents/go.sum":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path": "go.sum", "sha": "gosumsha", "size": len(goSumContent), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString([]byte(goSumContent)),
			})
		case r.Method == http.MethodGet && r.URL.Path == repo+"/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": strings.Repeat("a", 40)}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, repo+"/git/ref/heads/"):
			name := strings.TrimPrefix(r.URL.Path, repo+"/git/ref/heads/")
			if !branches[name] {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/" + name, "object": map[string]string{"type": "commit", "sha": strings.Repeat("b", 40)}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, repo+"/git/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": strings.Repeat("a", 40), "tree": map[string]string{"sha": strings.Repeat("c", 40)}})
		case r.Method == http.MethodPost && r.URL.Path == repo+"/git/blobs":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("d", 40)})
		case r.Method == http.MethodPost && r.URL.Path == repo+"/git/trees":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("e", 40)})
		case r.Method == http.MethodPost && r.URL.Path == repo+"/git/commits":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("b", 40)})
		case r.Method == http.MethodPost && r.URL.Path == repo+"/git/refs":
			var ref struct {
				Ref string `json:"ref"`
			}
			_ = json.Unmarshal(body, &ref)
			branches[strings.TrimPrefix(ref.Ref, "refs/heads/")] = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": ref.Ref, "object": map[string]string{"type": "commit", "sha": strings.Repeat("b", 40)}})
		case r.Method == http.MethodPost && r.URL.Path == repo+"/labels":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == repo+"/pulls":
			if prTitle == "" {
				_ = json.NewEncoder(w).Encode([]any{})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{"number": 31, "state": "open", "title": prTitle, "html_url": "https://github.com/acme/open/pull/31"}})
		case r.Method == http.MethodPost && r.URL.Path == repo+"/pulls":
			var pr struct {
				Title string `json:"title"`
			}
			_ = json.Unmarshal(body, &pr)
			prTitle = pr.Title
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 31, "state": "open", "title": prTitle, "html_url": "https://github.com/acme/open/pull/31"})
		case r.Method == http.MethodGet && r.URL.Path == repo+"/pulls/31":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 31, "state": "open", "merged": false, "title": prTitle})
		case r.Method == http.MethodGet && r.URL.Path == repo+"/issues/7":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "state": issueState, "html_url": "https://github.com/acme/open/issues/7"})
		case r.Method == http.MethodPatch && r.URL.Path == repo+"/issues/7":
			var patch map[string]string
			_ = json.Unmarshal(body, &patch)
			if patch["state"] != "" {
				issueState = patch["state"]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "state": issueState, "title": patch["title"]})
		case strings.HasPrefix(r.URL.Path, repo+"/issues/") && strings.Contains(r.URL.Path, "/labels"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("[]"))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, repo+"/issues/") && strings.HasSuffix(r.URL.Path, "/comments"):
			w.WriteHeader(http.StatusCreated)
		case legacy[strings.TrimPrefix(r.URL.Path, repo+"/")] != nil && (r.Method == http.MethodGet || r.Method == http.MethodPatch):
			state := legacy[strings.TrimPrefix(r.URL.Path, repo+"/")]
			var patch map[string]string
			_ = json.Unmarshal(body, &patch)
			for k, v := range patch {
				state[k] = v
			}
			_ = json.NewEncoder(w).Encode(state)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, repo+"/git/refs/heads/"):
			deletedRefs = append(deletedRefs, strings.TrimPrefix(r.URL.Path, repo+"/git/refs/heads/"))
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected GitHub request: %s %s", r.Method, r.URL.String())
			http.Error(w, "unexpected", http.StatusTeapot)
		}
	}))
	defer ghMock.Close()

	pemCT, pemN, _ := cipher.Encrypt(pemText)
	secCT, secN, _ := cipher.Encrypt("webhook-secret")
	ghApp, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: owner.OrgID, AppID: 6099211, Slug: "hexu-disclosure-test", Name: "HEXU Disclosure Test",
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN, CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	conn, err := st.UpsertInstallationConnection(ctx, owner.OrgID, ghApp.ID, 888101, "acme", "Organization", "selected", []byte(`{"permissions":{"contents":"write","pull_requests":"write","issues":"write"}}`))
	if err != nil {
		t.Fatalf("UpsertInstallationConnection: %v", err)
	}
	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, ConnectionID: &conn.ID, Slug: "acme-open", Name: "open",
		Provider: "github", RepoFullName: "acme/open", RepoURL: "https://github.com/acme/open", DefaultBranch: "main",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}

	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: owner.OrgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("1", 40), TreeSHA: strings.Repeat("2", 40),
	}, []store.RepositoryFileEntry{{
		Path: "go.mod", EntryType: "blob", Mode: "100644", BlobSHA: goModBlobSHA, Ecosystem: "go", FileKind: "manifest",
	}})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
	if err != nil || len(entries) != 1 {
		t.Fatalf("RepositoryDependencyEntries: %d %v", len(entries), err)
	}
	blob, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID: owner.OrgID, Provider: "github", BlobSHA: entries[0].BlobSHA, SizeBytes: int64(len(goModBytes)),
		Content: goModBytes, ContentSHA256: blobintegrity.ContentSHA256(goModBytes), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("PutRepositoryBlob: %v", err)
	}
	ing, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
		OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: entries[0].ID, RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1048576,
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
		Env: "development", SecretKey: secretKey, SessionTTL: time.Hour, PublicBaseURL: "https://hexu.example",
		GitHubAPIURL: ghMock.URL, OSVBaseURL: osvMock.URL,
	}, st, cipher, zap.NewNop(), artStore)
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("performProjectQuickScan: %v", err)
	}
	sess := sessionCookieFromLogin(t, srv, owner.Email, password)
	policyPath := "/api/v1/projects/" + project.ID.String() + "/automation/policy"

	readEffective := func() string {
		t.Helper()
		rec := doJSONRequest(srv, http.MethodGet, policyPath, nil, nil, sess)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET policy status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Policy              store.GitHubAutomationPolicy `json:"policy"`
			EffectiveDisclosure string                       `json:"effective_disclosure"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return resp.Policy.Disclosure + "/" + resp.EffectiveDisclosure
	}
	if got := readEffective(); got != "auto/confidential" {
		t.Fatalf("public repository under the default policy = %q, want auto/confidential", got)
	}

	// A tracking issue HEXU opened before the policy existed.
	if _, err := st.UpsertGitHubAutomationItem(ctx, store.GitHubAutomationItem{
		OrgID: owner.OrgID, ProjectID: project.ID, Kind: "issue", DedupKey: "digest:high", Status: "open",
		Title: "[HEXU][CRITICAL] Security advisories for acme/open (1 active findings)", ExternalNumber: 7,
		ExternalURL: "https://github.com/acme/open/issues/7", PackageName: "portfolio-digest", Ecosystem: "multi",
		MaxSeverity: "CRITICAL", FindingCount: 1, VulnerabilityIDs: []string{"GHSA-9jj7-4m8r-rfcm"},
	}); err != nil {
		t.Fatalf("seed legacy issue: %v", err)
	}
	closedAt := time.Now().Add(-48 * time.Hour).UTC()
	for _, seed := range []store.GitHubAutomationItem{
		{
			Kind: "issue", DedupKey: "digest:critical", Status: "closed", ClosedAt: &closedAt,
			Title: "[HEXU][HIGH] Security advisories for acme/open (3 active findings)", ExternalNumber: 6,
			PackageName: "portfolio-digest", Ecosystem: "multi", MaxSeverity: "HIGH", VulnerabilityIDs: []string{"CVE-2025-0001"},
		},
		{
			Kind: "pull_request", DedupKey: "pr:golang:github.com/old/pkg:go.mod", Status: "open",
			Title: "[HEXU][CRITICAL] fix(security): bump github.com/old/pkg to 1.2.0 (GHSA-aaaa-bbbb-cccc)", ExternalNumber: 30,
			BranchName: "hexu/security/github.com-old-pkg", PackageName: "github.com/old/pkg", Ecosystem: "golang",
			SourcePath: "go.mod", TargetVersion: "1.2.0", MaxSeverity: "CRITICAL", VulnerabilityIDs: []string{"GHSA-aaaa-bbbb-cccc"},
		},
		{
			Kind: "pull_request", DedupKey: "pr:golang:github.com/older/pkg:go.mod", Status: "merged", ClosedAt: &closedAt,
			Title: "[HEXU][HIGH] fix(security): bump github.com/older/pkg to 2.0.1 (CVE-2025-0001)", ExternalNumber: 29,
			BranchName: "hexu/security/github.com-older-pkg", PackageName: "github.com/older/pkg", Ecosystem: "golang",
			SourcePath: "go.mod", TargetVersion: "2.0.1", MaxSeverity: "HIGH", VulnerabilityIDs: []string{"CVE-2025-0001"},
		},
	} {
		seed.OrgID, seed.ProjectID = owner.OrgID, project.ID
		seed.ExternalURL = fmt.Sprintf("https://github.com/acme/open/%d", seed.ExternalNumber)
		if _, err := st.UpsertGitHubAutomationItem(ctx, seed); err != nil {
			t.Fatalf("seed %s #%d: %v", seed.Kind, seed.ExternalNumber, err)
		}
	}

	prRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/open-pr", map[string]any{
		"package_name": "github.com/jackc/pgx/v5", "ecosystem": "golang", "source_path": "go.mod",
	}, nil, sess)
	if prRec.Code != http.StatusCreated {
		t.Fatalf("open-pr status=%d body=%s", prRec.Code, prRec.Body.String())
	}
	var prResp struct {
		Item store.GitHubAutomationItem `json:"item"`
	}
	_ = json.Unmarshal(prRec.Body.Bytes(), &prResp)
	if prResp.Item.BranchName != "hexu/deps/github.com-jackc-pgx-v5" {
		t.Fatalf("branch = %q, want hexu/deps/github.com-jackc-pgx-v5", prResp.Item.BranchName)
	}
	if prTitle != "chore(deps): bump github.com/jackc/pgx/v5 from v5.7.6 to v5.9.0" {
		t.Fatalf("PR title = %q", prTitle)
	}
	// HEXU still records why the PR exists.
	if prResp.Item.MaxSeverity != "CRITICAL" || len(prResp.Item.VulnerabilityIDs) != 1 {
		t.Fatalf("automation item lost its evidence: %+v", prResp.Item)
	}

	issRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/open-issue", map[string]any{"mode": "digest"}, nil, sess)
	if issRec.Code != http.StatusConflict || !strings.Contains(issRec.Body.String(), "disclosure_confidential") {
		t.Fatalf("open-issue on a public repository status=%d body=%s", issRec.Code, issRec.Body.String())
	}

	if rec := doJSONRequest(srv, http.MethodPut, policyPath, map[string]any{"auto_pr_enabled": true, "auto_issue_enabled": true}, nil, sess); rec.Code != http.StatusOK {
		t.Fatalf("PUT policy status=%d body=%s", rec.Code, rec.Body.String())
	}
	recRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/reconcile", map[string]any{}, nil, sess)
	if recRec.Code != http.StatusOK {
		t.Fatalf("reconcile status=%d body=%s", recRec.Code, recRec.Body.String())
	}
	if issueState != "closed" {
		t.Fatalf("legacy public issue state = %q, want closed", issueState)
	}
	legacyIssue, err := st.GitHubAutomationItemByDedupKey(ctx, owner.OrgID, project.ID, "issue", "digest:high")
	if err != nil || legacyIssue.Status != "closed" {
		t.Fatalf("legacy issue item = %+v, %v", legacyIssue, err)
	}

	// The open PR on a security-named branch gets a neutral title, is
	// closed, and loses its branch, so the update can reopen on hexu/deps/.
	mu.Lock()
	pr30, pr29, iss6 := legacy["pulls/30"], legacy["pulls/29"], legacy["issues/6"]
	refs := append([]string(nil), deletedRefs...)
	mu.Unlock()
	if pr30["state"] != "closed" || !strings.HasPrefix(fmt.Sprint(pr30["title"]), confidentialTitlePrefix) {
		t.Fatalf("legacy open PR on GitHub = %v, want a neutral title and closed", pr30)
	}
	if len(refs) != 1 || refs[0] != "hexu/security/github.com-old-pkg" {
		t.Fatalf("deleted refs = %v, want the legacy security branch", refs)
	}
	superseded, err := st.GitHubAutomationItemByDedupKey(ctx, owner.OrgID, project.ID, "pull_request", "pr:golang:github.com/old/pkg:go.mod")
	if err != nil || superseded.Status != "closed" || !strings.HasPrefix(superseded.Title, confidentialTitlePrefix) {
		t.Fatalf("superseded PR item = %+v, %v", superseded, err)
	}
	// Merged PRs and closed issues are rewritten too, and keep their state.
	if pr29["state"] != "closed" || !strings.HasPrefix(fmt.Sprint(pr29["title"]), confidentialTitlePrefix) {
		t.Fatalf("legacy merged PR on GitHub = %v, want a neutral title", pr29)
	}
	mergedItem, err := st.GitHubAutomationItemByDedupKey(ctx, owner.OrgID, project.ID, "pull_request", "pr:golang:github.com/older/pkg:go.mod")
	if err != nil || mergedItem.Status != "merged" || !strings.HasPrefix(mergedItem.Title, confidentialTitlePrefix) {
		t.Fatalf("merged PR item = %+v, %v", mergedItem, err)
	}
	if iss6["title"] != redactedIssueTitle {
		t.Fatalf("legacy closed issue on GitHub = %v, want the neutral title", iss6)
	}

	// Redaction is idempotent: a second reconcile rewrites nothing.
	mu.Lock()
	before := len(requests)
	mu.Unlock()
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/reconcile", map[string]any{}, nil, sess); rec.Code != http.StatusOK {
		t.Fatalf("second reconcile status=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	for _, req := range requests[before:] {
		if req.Method == http.MethodPatch || req.Method == http.MethodDelete {
			t.Errorf("second reconcile sent %s %s", req.Method, req.Path)
		}
	}
	sent := append([]recordedGitHubRequest(nil), requests...)
	mu.Unlock()
	for _, req := range sent {
		// Reads and label removals carry nothing new to the repository.
		if req.Method == http.MethodGet || req.Method == http.MethodDelete {
			continue
		}
		lower := strings.ToLower(req.Path + " " + req.Body)
		for _, leak := range []string{"ghsa-", "cve-", "critical", "severity", "kev", "epss", "vulnerab", "advisor", "security"} {
			if strings.Contains(lower, leak) {
				t.Errorf("%s %s sent %q to a public repository: %s", req.Method, req.Path, leak, req.Body)
			}
		}
		if req.Method == http.MethodPost && strings.HasSuffix(req.Path, "/issues") {
			t.Errorf("HEXU opened a GitHub issue on a public repository: %s", req.Body)
		}
	}

	// An explicit public policy restores full detail.
	if rec := doJSONRequest(srv, http.MethodPut, policyPath, map[string]any{"disclosure": "public"}, nil, sess); rec.Code != http.StatusOK {
		t.Fatalf("PUT public policy status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := readEffective(); got != "public/public" {
		t.Fatalf("explicit public policy = %q", got)
	}
	if rec := doJSONRequest(srv, http.MethodPut, policyPath, map[string]any{"disclosure": "secret"}, nil, sess); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid disclosure status=%d body=%s", rec.Code, rec.Body.String())
	}
}
