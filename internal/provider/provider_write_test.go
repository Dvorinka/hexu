package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dvorinka/hexu/internal/github"
)

var (
	testCommitSHA = strings.Repeat("a1", 20)
	testTreeSHA   = strings.Repeat("b2", 20)
	testBlobSHA   = strings.Repeat("c3", 20)
)

func TestGitHubPATClientReadAndWrite(t *testing.T) {
	var statusBody map[string]any
	var issueCreated bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghp_pat" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "hexu-bot", "type": "User"})
		case r.URL.Path == "/user/repos":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": 1, "name": "app", "full_name": "acme/app", "html_url": "https://github.com/acme/app",
				"default_branch": "main", "private": true,
			}})
		case r.URL.Path == "/repos/acme/app":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "name": "app", "full_name": "acme/app", "default_branch": "main", "private": true})
		case r.URL.Path == "/repos/acme/app/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "commit": map[string]any{"sha": testCommitSHA, "commit": map[string]any{"tree": map[string]any{"sha": testTreeSHA}}}})
		case r.URL.Path == "/repos/acme/app/git/commits/"+testCommitSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": testCommitSHA, "tree": map[string]any{"sha": testTreeSHA}})
		case r.URL.Path == "/repos/acme/app/git/trees/"+testTreeSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": testTreeSHA, "tree": []map[string]any{{"path": "go.mod", "mode": "100644", "type": "blob", "sha": testBlobSHA}}})
		case r.URL.Path == "/repos/acme/app/git/blobs/"+testBlobSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": testBlobSHA, "size": 9, "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("module x\n"))})
		case r.URL.Path == "/repos/acme/app/tarball/"+testCommitSHA:
			_, _ = w.Write([]byte("tarball-bytes"))
		case r.URL.Path == "/repos/acme/app/statuses/"+testCommitSHA && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&statusBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": statusBody["state"], "sha": testCommitSHA})
		case r.URL.Path == "/repos/acme/app/issues" && r.Method == http.MethodPost:
			issueCreated = true
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 42, "title": "t", "state": "open", "html_url": "https://github.com/acme/app/issues/42"})
		case r.URL.Path == "/repos/acme/app/contents/go.mod":
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "go.mod", "sha": testBlobSHA, "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("module x\n"))})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client, err := NewGitHubPATClient(srv.URL, "ghp_pat", "")
	if err != nil {
		t.Fatalf("NewGitHubPATClient: %v", err)
	}
	id, _, err := VerifyCredentials(ctx, ProviderGitHubPAT, srv.URL, "ghp_pat", "", false)
	if err != nil || id.Login != "hexu-bot" {
		t.Fatalf("VerifyCredentials = %+v, %v", id, err)
	}
	repos, err := client.ListInstallationRepositories(ctx)
	if err != nil || len(repos) != 1 || repos[0].FullName != "acme/app" {
		t.Fatalf("ListInstallationRepositories = %+v, %v", repos, err)
	}
	branch, err := client.GetBranch(ctx, "acme", "app", "main")
	if err != nil || branch.Commit.SHA != testCommitSHA {
		t.Fatalf("GetBranch = %+v, %v", branch, err)
	}
	tree, err := client.GetRecursiveTree(ctx, "acme", "app", testTreeSHA)
	if err != nil || len(tree.Entries) != 1 {
		t.Fatalf("GetRecursiveTree = %+v, %v", tree, err)
	}
	blob, err := client.GetBlob(ctx, "acme", "app", testBlobSHA)
	if err != nil || blob.Encoding != "base64" {
		t.Fatalf("GetBlob = %+v, %v", blob, err)
	}
	archive, err := client.DownloadTarball(ctx, "acme", "app", testCommitSHA, 1<<20)
	if err != nil || string(archive) != "tarball-bytes" {
		t.Fatalf("DownloadTarball = %q, %v", archive, err)
	}
	if err := client.CreateCommitStatus(ctx, CommitStatusInput{Owner: "acme", Repo: "app", SHA: testCommitSHA, State: "success", TargetURL: "https://hexu.example/scan/1", Description: "clean", Context: "hexu/security-scan"}); err != nil {
		t.Fatalf("CreateCommitStatus: %v", err)
	}
	if statusBody["state"] != "success" || statusBody["context"] != "hexu/security-scan" {
		t.Fatalf("status body = %+v", statusBody)
	}
	iss, err := client.CreateIssue(ctx, IssueInput{Owner: "acme", Repo: "app", Title: "t", Body: "b"})
	if err != nil || !issueCreated || iss.Number != 42 {
		t.Fatalf("CreateIssue = %+v, %v created=%v", iss, err, issueCreated)
	}
	text, err := client.GetFileContent(ctx, "acme", "app", "go.mod", "main")
	if err != nil || text != "module x\n" {
		t.Fatalf("GetFileContent = %q, %v", text, err)
	}
}

func TestBitbucketCloudClient(t *testing.T) {
	var archiveServed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/2.0/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"uuid": "{u1}", "nickname": "hexu-bot"})
		case p == "/2.0/workspaces/acme-ws":
			_ = json.NewEncoder(w).Encode(map[string]any{"uuid": "{ws}"})
		case p == "/2.0/repositories/acme-ws":
			_ = json.NewEncoder(w).Encode(map[string]any{"values": []map[string]any{{
				"name": "app", "slug": "app", "full_name": "acme-ws/app", "is_private": true,
				"mainbranch": map[string]any{"name": "main"},
				"links":      map[string]any{"html": map[string]any{"href": "https://bitbucket.org/acme-ws/app"}},
			}}})
		case p == "/2.0/repositories/acme-ws/app":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "app", "slug": "app", "full_name": "acme-ws/app", "is_private": true, "mainbranch": map[string]any{"name": "main"}})
		case strings.HasPrefix(p, "/2.0/repositories/acme-ws/app/refs/branches/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "target": map[string]any{"hash": testCommitSHA}})
		case strings.HasPrefix(p, "/2.0/repositories/acme-ws/app/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"hash": testCommitSHA})
		case strings.HasSuffix(p, "/src/"+testCommitSHA):
			_ = json.NewEncoder(w).Encode(map[string]any{"values": []map[string]any{{"path": "go.mod", "type": "blob"}}})
		case strings.HasSuffix(p, "/src/"+testCommitSHA+"/go.mod"):
			_, _ = w.Write([]byte("module cloud\n"))
		case strings.HasSuffix(p, "/get/"+testCommitSHA+".tar.gz"):
			archiveServed.Store(true)
			_, _ = w.Write([]byte("cloud-archive"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	base := srv.URL + "/2.0"
	id, _, err := VerifyCredentials(ctx, ProviderBitbucket, base, "app-pass", "acme-ws", false)
	if err != nil || id.Login != "acme-ws" {
		t.Fatalf("VerifyCredentials = %+v, %v", id, err)
	}
	client, err := NewBitbucketClient(base, "app-pass", "acme-ws")
	if err != nil {
		t.Fatal(err)
	}
	repos, err := client.ListInstallationRepositories(ctx)
	if err != nil || len(repos) != 1 || repos[0].FullName != "acme-ws/app" {
		t.Fatalf("repos = %+v, %v", repos, err)
	}
	branch, err := client.GetBranch(ctx, "acme-ws", "app", "main")
	if err != nil || branch.Commit.SHA != testCommitSHA {
		t.Fatalf("branch = %+v, %v", branch, err)
	}
	tree, err := client.GetRecursiveTree(ctx, "acme-ws", "app", testCommitSHA)
	if err != nil || len(tree.Entries) != 1 || tree.Entries[0].Path != "go.mod" {
		t.Fatalf("tree = %+v, %v", tree, err)
	}
	blob, err := client.GetBlob(ctx, "acme-ws", "app", tree.Entries[0].SHA)
	if err != nil {
		t.Fatalf("GetBlob: %v", err)
	}
	decoded, _ := base64.StdEncoding.DecodeString(blob.Content)
	if string(decoded) != "module cloud\n" {
		t.Fatalf("blob content = %q", decoded)
	}
	archive, err := client.DownloadTarball(ctx, "acme-ws", "app", testCommitSHA, 1<<20)
	if err != nil || string(archive) != "cloud-archive" || !archiveServed.Load() {
		t.Fatalf("archive = %q, %v", archive, err)
	}
}

func TestBitbucketDataCenterClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/rest/api/1.0/users/me":
			_ = json.NewEncoder(w).Encode(map[string]any{"slug": "hexu-bot", "name": "bot"})
		case p == "/rest/api/1.0/projects/PRJ/repos":
			_ = json.NewEncoder(w).Encode(map[string]any{"values": []map[string]any{{
				"id": 9, "slug": "app", "name": "App", "public": false, "defaultBranch": "main",
				"project": map[string]any{"key": "PRJ"},
			}}, "isLastPage": true})
		case p == "/rest/api/1.0/projects/PRJ/repos/app":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 9, "slug": "app", "defaultBranch": "main", "project": map[string]any{"key": "PRJ"}})
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/branches/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"latestCommit": testCommitSHA})
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": testCommitSHA})
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/files"):
			_ = json.NewEncoder(w).Encode(map[string]any{"values": []map[string]any{{"path": "go.mod"}}})
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/raw/go.mod"):
			_, _ = w.Write([]byte("module dc\n"))
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/archive"):
			_, _ = w.Write([]byte("dc-zip"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	id, _, err := VerifyCredentials(ctx, ProviderBitbucket, srv.URL, "dc-pat", "PRJ", false)
	if err != nil || id.Login != "PRJ" {
		t.Fatalf("VerifyCredentials = %+v, %v", id, err)
	}
	client, err := NewBitbucketClient(srv.URL, "dc-pat", "PRJ")
	if err != nil || !client.isDC {
		t.Fatalf("client DC = %+v, %v", client, err)
	}
	repos, err := client.ListInstallationRepositories(ctx)
	if err != nil || len(repos) != 1 || repos[0].FullName != "PRJ/app" {
		t.Fatalf("repos = %+v, %v", repos, err)
	}
	tree, err := client.GetRecursiveTree(ctx, "PRJ", "app", testCommitSHA)
	if err != nil || len(tree.Entries) != 1 {
		t.Fatalf("tree = %+v, %v", tree, err)
	}
	blob, err := client.GetBlob(ctx, "PRJ", "app", tree.Entries[0].SHA)
	if err != nil {
		t.Fatalf("GetBlob: %v", err)
	}
	if decoded, _ := base64.StdEncoding.DecodeString(blob.Content); string(decoded) != "module dc\n" {
		t.Fatalf("blob = %q", decoded)
	}
	archive, err := client.DownloadTarball(ctx, "PRJ", "app", testCommitSHA, 1<<20)
	if err != nil || string(archive) != "dc-zip" {
		t.Fatalf("archive = %q, %v", archive, err)
	}
}

func TestAzureDevOpsClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(":azure-pat"))
		if r.Header.Get("Authorization") != wantAuth {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/acme/_apis/projects":
			_ = json.NewEncoder(w).Encode(map[string]any{"count": 1, "value": []map[string]any{{"name": "Web"}}})
		case p == "/acme/Web/_apis/git/repositories":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{
				"id": "r1", "name": "app", "defaultBranch": "refs/heads/main",
				"remoteUrl": "https://dev.azure.com/acme/Web/_git/app",
				"project":   map[string]any{"name": "Web"},
			}}})
		case p == "/acme/Web/_apis/git/repositories/app":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "app", "defaultBranch": "refs/heads/main", "project": map[string]any{"name": "Web"}})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/refs"):
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"name": "refs/heads/main", "objectId": testCommitSHA}}})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"commitId": testCommitSHA})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/items"):
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{
				{"path": "/", "objectId": testTreeSHA, "objectType": "tree", "isFolder": true},
				{"path": "/go.mod", "objectId": testBlobSHA, "objectType": "blob"},
			}})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/blobs/"+testBlobSHA):
			_ = json.NewEncoder(w).Encode(map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("module az\n")), "contentEncoding": "base64", "fileSize": 10})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/archives"):
			_, _ = w.Write([]byte("azure-zip"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	id, _, err := VerifyCredentials(ctx, ProviderAzureDevOps, srv.URL+"/acme", "azure-pat", "", false)
	if err != nil || id.Login != "acme" {
		t.Fatalf("VerifyCredentials = %+v, %v", id, err)
	}
	client, err := NewAzureDevOpsClient(srv.URL+"/acme", "azure-pat", "")
	if err != nil {
		t.Fatal(err)
	}
	repos, err := client.ListInstallationRepositories(ctx)
	if err != nil || len(repos) != 1 || repos[0].FullName != "Web/app" {
		t.Fatalf("repos = %+v, %v", repos, err)
	}
	branch, err := client.GetBranch(ctx, "Web", "app", "main")
	if err != nil || branch.Commit.SHA != testCommitSHA {
		t.Fatalf("branch = %+v, %v", branch, err)
	}
	tree, err := client.GetRecursiveTree(ctx, "Web", "app", testCommitSHA)
	if err != nil || len(tree.Entries) != 1 || tree.Entries[0].SHA != testBlobSHA {
		t.Fatalf("tree = %+v, %v", tree, err)
	}
	blob, err := client.GetBlob(ctx, "Web", "app", testBlobSHA)
	if err != nil {
		t.Fatalf("GetBlob: %v", err)
	}
	if decoded, _ := base64.StdEncoding.DecodeString(blob.Content); string(decoded) != "module az\n" {
		t.Fatalf("blob content = %q enc=%s", decoded, blob.Encoding)
	}
	archive, err := client.DownloadTarball(ctx, "Web", "app", testCommitSHA, 1<<20)
	if err != nil || string(archive) != "azure-zip" {
		t.Fatalf("archive = %q, %v", archive, err)
	}
}

type fakeGitRunner struct{ sawShallowClone atomic.Bool }

func (f *fakeGitRunner) Run(_ context.Context, _ string, args ...string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("no args")
	}
	switch args[0] {
	case "clone":
		f.sawShallowClone.Store(true)
		for _, a := range args {
			if a == "--depth=1" {
				return "", nil
			}
		}
		return "", fmt.Errorf("clone missing --depth=1: %v", args)
	case "rev-parse":
		last := args[len(args)-1]
		if strings.HasSuffix(last, "^{tree}") {
			return testTreeSHA + "\n", nil
		}
		return testCommitSHA + "\n", nil
	case "symbolic-ref":
		return "main\n", nil
	case "ls-tree":
		return "100644 blob " + testBlobSHA + "\tgo.mod\x00", nil
	case "cat-file":
		return "module git\n", nil
	case "archive":
		return "git-tarball", nil
	default:
		return "", fmt.Errorf("unexpected git args %v", args)
	}
}

func TestGenericGitClientWithFakeRunner(t *testing.T) {
	ctx := context.Background()
	client, err := NewGenericGitClient("https://git.example.com/acme/app.git", "secret-token", "bot", "")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeGitRunner{}
	client.SetRunnerForTest(fake)

	id, err := client.VerifyIdentity(ctx)
	if err != nil || id.Login != "acme/app" {
		t.Fatalf("VerifyIdentity = %+v, %v", id, err)
	}
	repos, err := client.ListInstallationRepositories(ctx)
	if err != nil || len(repos) != 1 || repos[0].DefaultBranch != "main" {
		t.Fatalf("repos = %+v, %v", repos, err)
	}
	branch, err := client.GetBranch(ctx, "acme", "app", "main")
	if err != nil || branch.Commit.SHA != testCommitSHA {
		t.Fatalf("branch = %+v, %v", branch, err)
	}
	tree, err := client.GetRecursiveTree(ctx, "acme", "app", testCommitSHA)
	if err != nil || len(tree.Entries) != 1 || tree.Entries[0].Path != "go.mod" {
		t.Fatalf("tree = %+v, %v", tree, err)
	}
	blob, err := client.GetBlob(ctx, "acme", "app", testBlobSHA)
	if err != nil {
		t.Fatalf("GetBlob: %v", err)
	}
	if decoded, _ := base64.StdEncoding.DecodeString(blob.Content); string(decoded) != "module git\n" {
		t.Fatalf("blob = %q", decoded)
	}
	archive, err := client.DownloadTarball(ctx, "acme", "app", testCommitSHA, 1<<20)
	if err != nil || string(archive) != "git-tarball" {
		t.Fatalf("archive = %q, %v", archive, err)
	}
	if !fake.sawShallowClone.Load() {
		t.Fatal("expected a shallow clone invocation")
	}
	// Clone URL embeds credentials without leaking them into identity.
	if strings.Contains(client.cloneURL(), "secret-token") != true {
		t.Fatal("expected credentialed clone URL")
	}
}

func TestOCIClientBearerExchangeAndDigest(t *testing.T) {
	const digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			if r.Header.Get("Authorization") == "Bearer good-token" {
				_ = json.NewEncoder(w).Encode(map[string]any{})
				return
			}
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:library/app:pull"`, srv.URL))
			w.WriteHeader(http.StatusUnauthorized)
		case "/token":
			user, pass, ok := r.BasicAuth()
			if !ok || user != "robot" || pass != "s3cret" {
				http.Error(w, "bad creds", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "good-token"})
		case "/v2/library/app/manifests/latest":
			if r.Header.Get("Authorization") != "Bearer good-token" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:library/app:pull"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", digest)
			_, _ = w.Write([]byte(`{"schemaVersion":2}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client, err := NewOCIClient(srv.URL, "robot", "s3cret", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Verify(ctx); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	got, err := client.ResolveDigest(ctx, "library/app", "latest")
	if err != nil || got != digest {
		t.Fatalf("ResolveDigest = %q, %v", got, err)
	}
	bad, err := NewOCIClient(srv.URL, "robot", "wrong", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Verify(ctx); err == nil {
		t.Fatal("expected verification failure with wrong secret")
	}
}

func TestGitLabWrites(t *testing.T) {
	var statusState, commitActions string
	var mrCreated, issueCreated bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gl-pat" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/api/v4/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "bot"})
		case strings.Contains(p, "/repository/branches/") && r.Method == http.MethodGet:
			http.NotFound(w, r)
		case strings.HasSuffix(p, "/repository/branches") && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "hexu/security/app"})
		case strings.HasSuffix(p, "/repository/commits") && r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			commitActions = string(body)
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": testCommitSHA}})
		case strings.Contains(p, "/merge_requests") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.HasSuffix(p, "/merge_requests") && r.Method == http.MethodPost:
			mrCreated = true
			_ = json.NewEncoder(w).Encode(map[string]any{"iid": 7, "title": "fix", "web_url": srvURLForTest(r) + "/mr/7", "state": "opened"})
		case strings.Contains(p, "/repository/files/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("module gl\n")), "encoding": "base64"})
		case strings.HasSuffix(p, "/issues") && r.Method == http.MethodPost:
			issueCreated = true
			_ = json.NewEncoder(w).Encode(map[string]any{"iid": 3, "title": "sec", "description": "b", "state": "opened", "web_url": "https://gitlab.example.com/acme/app/-/issues/3"})
		case strings.Contains(p, "/statuses/") && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			statusState, _ = body["state"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": statusState})
		default:
			t.Logf("unexpected gitlab request %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client, err := NewGitLabClient(srv.URL, "gl-pat", "")
	if err != nil {
		t.Fatal(err)
	}
	text, err := client.GetFileContent(ctx, "acme", "app", "go.mod", "main")
	if err != nil || text != "module gl\n" {
		t.Fatalf("GetFileContent = %q, %v", text, err)
	}
	cr, updated, err := client.CreateOrUpdateChangeRequest(ctx, ChangeRequestInput{
		Owner: "acme", Repo: "app", BaseBranch: "main", Branch: "hexu/security/app",
		Title: "fix", Body: "body", CommitMessage: "fix",
		Files: map[string]string{"go.mod": "module gl2\n"},
	})
	if err != nil || updated || cr.Number != 7 || !mrCreated {
		t.Fatalf("CreateOrUpdateChangeRequest = %+v updated=%v err=%v", cr, updated, err)
	}
	if !strings.Contains(commitActions, `"action":"update"`) || !strings.Contains(commitActions, "go.mod") {
		t.Fatalf("commit body = %s", commitActions)
	}
	iss, err := client.CreateIssue(ctx, IssueInput{Owner: "acme", Repo: "app", Title: "sec", Body: "b", Labels: []string{"hexu"}})
	if err != nil || !issueCreated || iss.Number != 3 {
		t.Fatalf("CreateIssue = %+v, %v", iss, err)
	}
	if err := client.CreateCommitStatus(ctx, CommitStatusInput{Owner: "acme", Repo: "app", SHA: testCommitSHA, State: "failure", TargetURL: "https://hexu.example/scan/1", Description: "bad"}); err != nil {
		t.Fatalf("CreateCommitStatus: %v", err)
	}
	if statusState != "failed" {
		t.Fatalf("gitlab status state = %q, want failed", statusState)
	}
}

func srvURLForTest(r *http.Request) string {
	return "http://" + r.Host
}

func TestGiteaWritesAndNamespaceVerification(t *testing.T) {
	var statusState string
	var putContents bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "hexu-bot"})
		case p == "/api/v1/orgs/acme":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "acme"})
		case p == "/api/v1/orgs/acme/members/hexu-bot":
			w.WriteHeader(http.StatusNoContent)
		case p == "/api/v1/orgs/acme/repos":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"name": "app", "full_name": "acme/app", "default_branch": "main", "private": true}})
		case strings.Contains(p, "/contents/go.mod") && r.Method == http.MethodGet:
			ref := r.URL.Query().Get("ref")
			if ref == "main" {
				_ = json.NewEncoder(w).Encode(map[string]any{"path": "go.mod", "sha": "f1", "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("module gt\n"))})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"path": "go.mod", "sha": "f2", "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("module gt\n"))})
			}
		case strings.Contains(p, "/contents/go.mod") && r.Method == http.MethodPut:
			putContents = true
			_ = json.NewEncoder(w).Encode(map[string]any{"content": map[string]any{"sha": "f3"}})
		case strings.Contains(p, "/branches/") && r.Method == http.MethodGet:
			http.NotFound(w, r)
		case strings.HasSuffix(p, "/branches") && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "hexu/security/app"})
		case strings.HasSuffix(p, "/pulls") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.HasSuffix(p, "/pulls") && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 5, "title": "fix", "html_url": "https://gitea.example.com/acme/app/pulls/5", "state": "open"})
		case strings.HasSuffix(p, "/issues") && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 9, "title": "sec", "body": "b", "state": "open", "html_url": "https://gitea.example.com/acme/app/issues/9"})
		case strings.Contains(p, "/statuses/") && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			statusState, _ = body["state"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": statusState})
		default:
			t.Logf("unexpected gitea request %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	id, _, err := VerifyCredentials(ctx, ProviderGitea, srv.URL, "tok", "acme", false)
	if err != nil || id.Login != "acme" || id.AccountType != "Organization" {
		t.Fatalf("VerifyCredentials(namespace) = %+v, %v", id, err)
	}
	client, err := NewGiteaClient(ProviderGitea, srv.URL, "tok", "acme", false)
	if err != nil {
		t.Fatal(err)
	}
	text, err := client.GetFileContent(ctx, "acme", "app", "go.mod", "main")
	if err != nil || text != "module gt\n" {
		t.Fatalf("GetFileContent = %q, %v", text, err)
	}
	cr, updated, err := client.CreateOrUpdateChangeRequest(ctx, ChangeRequestInput{
		Owner: "acme", Repo: "app", BaseBranch: "main", Branch: "hexu/security/app",
		Title: "fix", Body: "body", Files: map[string]string{"go.mod": "module gt2\n"},
	})
	if err != nil || updated || cr.Number != 5 || !putContents {
		t.Fatalf("CR = %+v updated=%v err=%v put=%v", cr, updated, err, putContents)
	}
	iss, err := client.CreateIssue(ctx, IssueInput{Owner: "acme", Repo: "app", Title: "sec", Body: "b"})
	if err != nil || iss.Number != 9 {
		t.Fatalf("CreateIssue = %+v, %v", iss, err)
	}
	if err := client.CreateCommitStatus(ctx, CommitStatusInput{Owner: "acme", Repo: "app", SHA: testCommitSHA, State: "pending", TargetURL: "https://hexu.example/scan/1"}); err != nil {
		t.Fatalf("CreateCommitStatus: %v", err)
	}
	if statusState != "pending" {
		t.Fatalf("status state = %q", statusState)
	}
}

func TestGiteaNamespaceMembershipRequired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "outsider"})
		case "/api/v1/orgs/acme":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "acme"})
		case "/api/v1/orgs/acme/members/outsider":
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if _, _, err := VerifyCredentials(context.Background(), ProviderForgejo, srv.URL, "tok", "acme", false); err == nil {
		t.Fatal("expected namespace membership verification to fail")
	}
}

func TestProviderWriteCapabilityMatrix(t *testing.T) {
	for _, p := range []string{ProviderGitHub, ProviderGitHubPAT, ProviderGitLab, ProviderGitea, ProviderForgejo} {
		if !WriteSupportedProvider(p) {
			t.Fatalf("%s should be write-supported", p)
		}
	}
	for _, p := range []string{ProviderBitbucket, ProviderAzureDevOps, ProviderGit} {
		if WriteSupportedProvider(p) {
			t.Fatalf("%s should be read-only for now", p)
		}
		if !ValidTokenProvider(p) || !SupportedProvider(p) {
			t.Fatalf("%s should be a supported token provider", p)
		}
	}
	if _, err := NormalizeCommitStatusState("bogus"); err == nil {
		t.Fatal("expected invalid commit status state rejection")
	}
	if _, err := NormalizeCheckRunConclusion("pending"); err == nil {
		t.Fatal("expected invalid check-run conclusion rejection")
	}
	if s, err := CheckRunConclusionCommitStatus("action_required"); err != nil || s != "success" {
		t.Fatalf("action_required maps to %q, %v; want success", s, err)
	}
	if s, err := CheckRunConclusionCommitStatus("failure"); err != nil || s != "failure" {
		t.Fatalf("failure maps to %q, %v; want failure", s, err)
	}
	if s, err := NormalizeCommitStatusState("SUCCESS"); err != nil || s != "success" {
		t.Fatalf("NormalizeCommitStatusState = %q, %v", s, err)
	}
}

func TestGitLabCheckRunTranslatesToCommitStatusAndComment(t *testing.T) {
	var statusBody map[string]any
	var commentBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/statuses/") && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&statusBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": statusBody["state"]})
		case strings.Contains(r.URL.Path, "/merge_requests/7/notes") && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			commentBody, _ = body["body"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "body": commentBody})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client, err := NewGitLabClient(srv.URL, "gl-pat", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.CreateOrUpdateCheckRun(context.Background(), CheckRunInput{
		Owner: "acme", Repo: "app", Name: "hexu/policy-gate", SHA: testCommitSHA,
		Conclusion: "failure", Title: "HEXU policy gate: fail", Summary: "bad", Text: "details",
	})
	if err != nil || res.Conclusion != "failure" || res.Status != "completed" {
		t.Fatalf("CreateOrUpdateCheckRun = %+v, %v", res, err)
	}
	if statusBody["state"] != "failed" || statusBody["context"] != "hexu/policy-gate" || statusBody["description"] != "bad" {
		t.Fatalf("gitlab status body = %+v", statusBody)
	}
	if err := client.CreateChangeRequestComment(context.Background(), "acme", "app", 7, "gate: fail"); err != nil {
		t.Fatal(err)
	}
	if commentBody != "gate: fail" {
		t.Fatalf("comment body = %q", commentBody)
	}
	var _ CheckRunWriter = client
}

func TestGiteaCheckRunTranslatesToCommitStatusAndComment(t *testing.T) {
	var statusBody map[string]any
	var commentBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/statuses/") && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&statusBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": statusBody["state"]})
		case strings.Contains(r.URL.Path, "/issues/5/comments") && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			commentBody, _ = body["body"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client, err := NewGiteaClient(ProviderGitea, srv.URL, "tok", "acme", false)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.CreateOrUpdateCheckRun(context.Background(), CheckRunInput{
		Owner: "acme", Repo: "app", Name: "hexu/policy-gate", SHA: testCommitSHA,
		Conclusion: "success", Title: "HEXU policy gate: pass", Summary: "ok",
	})
	if err != nil || res.Conclusion != "success" {
		t.Fatalf("CreateOrUpdateCheckRun = %+v, %v", res, err)
	}
	if statusBody["state"] != "success" || statusBody["context"] != "hexu/policy-gate" {
		t.Fatalf("gitea status body = %+v", statusBody)
	}
	if err := client.CreateChangeRequestComment(context.Background(), "acme", "app", 5, "gate: pass"); err != nil {
		t.Fatal(err)
	}
	if commentBody != "gate: pass" {
		t.Fatalf("comment body = %q", commentBody)
	}
	var _ CheckRunWriter = client
}

func TestGitHubCreateCheckRunViaPATUnderlyingClient(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/repos/acme/app/check-runs" && r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 99, "name": body["name"], "status": body["status"], "conclusion": body["conclusion"],
				"head_sha": body["head_sha"], "html_url": "https://github.com/acme/app/checks/99",
				"output": body["output"],
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	client, err := NewGitHubPATClient(srv.URL, "ghp_pat", "")
	if err != nil {
		t.Fatal(err)
	}
	cr, err := client.Client().CreateCheckRun(context.Background(), "acme", "app", github.CheckRunInput{
		Name: "hexu/policy-gate", HeadSHA: testCommitSHA, Status: "completed", Conclusion: "action_required",
		Output: github.CheckRunOutput{Title: "HEXU policy gate: warn", Summary: "warn", Text: "details"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cr.ID != 99 || cr.Conclusion != "action_required" || cr.HTMLURL == "" {
		t.Fatalf("check run = %+v", cr)
	}
	output, _ := body["output"].(map[string]any)
	if body["name"] != "hexu/policy-gate" || body["head_sha"] != testCommitSHA ||
		body["status"] != "completed" || output["title"] != "HEXU policy gate: warn" {
		t.Fatalf("check-runs body = %+v", body)
	}
}
