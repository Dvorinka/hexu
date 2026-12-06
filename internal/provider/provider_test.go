package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestNormalizeBaseURLPolicy(t *testing.T) {
	valid := []struct {
		provider string
		raw      string
		want     string
	}{
		{ProviderGitLab, "", "https://gitlab.com"},
		{ProviderGitLab, "https://gitlab.example.com/", "https://gitlab.example.com"},
		{ProviderGitea, "http://127.0.0.1:3000/sub/", "http://127.0.0.1:3000/sub"},
		{ProviderForgejo, "https://codeberg.org", "https://codeberg.org"},
	}
	for _, tc := range valid {
		got, _, err := NormalizeBaseURL(tc.provider, tc.raw)
		if err != nil {
			t.Fatalf("NormalizeBaseURL(%q, %q) unexpected error: %v", tc.provider, tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeBaseURL(%q, %q) = %q, want %q", tc.provider, tc.raw, got, tc.want)
		}
	}

	rejected := []struct {
		provider string
		raw      string
	}{
		{ProviderGitea, ""},
		{ProviderGitLab, "http://gitlab.example.com"},
		{ProviderGitLab, "https://user:pass@gitlab.example.com"},
		{ProviderForgejo, "http://169.254.169.254"},
		{ProviderGitea, "http://metadata.google.internal"},
		{ProviderGitLab, "https://gitlab.example.com?foo=bar"},
		{ProviderGitLab, "https://gitlab.example.com#frag"},
		{ProviderGitea, "ftp://127.0.0.1"},
	}
	for _, tc := range rejected {
		if got, _, err := NormalizeBaseURL(tc.provider, tc.raw); err == nil {
			t.Fatalf("expected error for (%q, %q), got %q", tc.provider, tc.raw, got)
		}
	}
}

func TestSplitRepoFullName(t *testing.T) {
	owner, repo, ok := SplitRepoFullName("group/sub/project")
	if !ok || owner != "group/sub" || repo != "project" {
		t.Fatalf("unexpected subgroup split: ok=%v owner=%q repo=%q", ok, owner, repo)
	}
	owner, repo, ok = SplitRepoFullName("acme/web")
	if !ok || owner != "acme" || repo != "web" {
		t.Fatalf("unexpected owner/repo split: ok=%v owner=%q repo=%q", ok, owner, repo)
	}
	if _, _, ok := SplitRepoFullName("noslash"); ok {
		t.Fatal("expected single-segment repo path to fail")
	}
}

func TestWebhookVerification(t *testing.T) {
	if !ValidGitLabToken("secret-1", "secret-1") {
		t.Fatal("expected valid gitlab token")
	}
	if ValidGitLabToken("secret-1", "secret-2") || ValidGitLabToken("", "a") || ValidGitLabToken("a", "") {
		t.Fatal("expected invalid gitlab token rejection")
	}

	body := []byte(`{"ref":"refs/heads/main","after":"` + strings.Repeat("a", 40) + `"}`)
	mac := hmac.New(sha256.New, []byte("gitea-sec"))
	_, _ = mac.Write(body)
	sig := hex.EncodeToString(mac.Sum(nil))
	if !ValidGiteaSignature("gitea-sec", body, sig) {
		t.Fatal("expected raw hex HMAC signature to verify")
	}
	if !ValidGiteaSignature("gitea-sec", body, "sha256="+sig) {
		t.Fatal("expected sha256= prefixed HMAC signature to verify")
	}
	if ValidGiteaSignature("gitea-sec", body, "bad") || ValidGiteaSignature("wrong", body, sig) {
		t.Fatal("expected forged signature rejection")
	}
}

func TestOAuthStateRoundTrip(t *testing.T) {
	secret := []byte("01234567890123456789012345678901")
	orgID := uuid.New()
	now := time.Now().UTC()
	state := SignOAuthState(secret, orgID, ProviderGitLab, now)
	gotOrg, gotProvider, err := VerifyOAuthState(secret, state, now.Add(time.Minute), 10*time.Minute)
	if err != nil {
		t.Fatalf("VerifyOAuthState failed: %v", err)
	}
	if gotOrg != orgID || gotProvider != ProviderGitLab {
		t.Fatalf("got (%s, %s), want (%s, %s)", gotOrg, gotProvider, orgID, ProviderGitLab)
	}
	if _, _, err := VerifyOAuthState(secret, state+"x", now, 10*time.Minute); err == nil {
		t.Fatal("expected tampered state error")
	}
	if _, _, err := VerifyOAuthState(secret, state, now.Add(15*time.Minute), 10*time.Minute); err == nil {
		t.Fatal("expected expired state error")
	}
}

func TestGitLabClientIntegration(t *testing.T) {
	commitSHA := strings.Repeat("1a", 20)
	blobSHA := strings.Repeat("2b", 20)
	content := base64.StdEncoding.EncodeToString([]byte("module example.com/sub\n\ngo 1.24.0\n"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gl-pat-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v4/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "gl-admin"})
		case "/api/v4/groups/acme/sub/projects":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": 7, "path": "service", "path_with_namespace": "acme/sub/service",
				"web_url": "https://gitlab.example.com/acme/sub/service", "default_branch": "main",
				"visibility": "private", "archived": false,
			}})
		case "/api/v4/projects/acme/sub/service":
			if !strings.Contains(r.URL.EscapedPath(), "acme%2Fsub%2Fservice") {
				t.Errorf("expected URL-escaped subgroup path in %q", r.URL.EscapedPath())
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 7, "path": "service", "path_with_namespace": "acme/sub/service",
				"web_url": "https://gitlab.example.com/acme/sub/service", "default_branch": "main",
				"visibility": "private",
			})
		case "/api/v4/projects/acme/sub/service/repository/branches/main":
			if !strings.Contains(r.URL.EscapedPath(), "acme%2Fsub%2Fservice") {
				t.Errorf("expected URL-escaped subgroup path in %q", r.URL.EscapedPath())
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   "main",
				"commit": map[string]any{"id": commitSHA},
			})
		case "/api/v4/projects/acme/sub/service/repository/commits/" + commitSHA:
			if !strings.Contains(r.URL.EscapedPath(), "acme%2Fsub%2Fservice") {
				t.Errorf("expected URL-escaped subgroup path in %q", r.URL.EscapedPath())
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": commitSHA})
		case "/api/v4/projects/acme/sub/service/repository/tree":
			if !strings.Contains(r.URL.EscapedPath(), "acme%2Fsub%2Fservice") {
				t.Errorf("expected URL-escaped subgroup path in %q", r.URL.EscapedPath())
			}
			w.Header().Set("X-Next-Page", "")
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": blobSHA, "name": "go.mod", "type": "blob", "path": "go.mod", "mode": "100644",
			}})
		case "/api/v4/projects/acme/sub/service/repository/blobs/" + blobSHA:
			if !strings.Contains(r.URL.EscapedPath(), "acme%2Fsub%2Fservice") {
				t.Errorf("expected URL-escaped subgroup path in %q", r.URL.EscapedPath())
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": blobSHA, "size": 29, "encoding": "base64", "content": content,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	id, client, err := VerifyCredentials(ctx, ProviderGitLab, srv.URL, "gl-pat-123", "acme/sub", false)
	if err != nil {
		t.Fatalf("VerifyCredentials: %v", err)
	}
	if id.Login != "acme/sub" || id.AccountType != "Group" {
		t.Fatalf("unexpected identity: %+v", id)
	}
	repos, err := client.ListInstallationRepositories(ctx)
	if err != nil || len(repos) != 1 || repos[0].FullName != "acme/sub/service" {
		t.Fatalf("ListInstallationRepositories: %v %+v", err, repos)
	}
	owner, repoName, _ := SplitRepoFullName(repos[0].FullName)
	branch, err := client.GetBranch(ctx, owner, repoName, "main")
	if err != nil || branch.Commit.SHA != commitSHA || branch.Commit.Commit.Tree.SHA != commitSHA {
		t.Fatalf("GetBranch: %v %+v", err, branch)
	}
	tree, err := client.GetRecursiveTree(ctx, owner, repoName, branch.Commit.Commit.Tree.SHA)
	if err != nil || len(tree.Entries) != 1 || tree.Entries[0].Path != "go.mod" {
		t.Fatalf("GetRecursiveTree: %v %+v", err, tree)
	}
	blob, err := client.GetBlob(ctx, owner, repoName, blobSHA)
	if err != nil || blob.Content != content {
		t.Fatalf("GetBlob: %v %+v", err, blob)
	}
}

func TestGiteaAndForgejoClientIntegration(t *testing.T) {
	commitSHA := strings.Repeat("3c", 20)
	treeSHA := strings.Repeat("4d", 20)
	blobSHA := strings.Repeat("5e", 20)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token gitea-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "forge-user"})
		case "/api/v1/user/repos":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": 9, "name": "app", "full_name": "forge-user/app",
				"html_url": "https://codeberg.org/forge-user/app", "default_branch": "main",
				"private": false, "archived": false,
			}})
		case "/api/v1/repos/forge-user/app":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 9, "name": "app", "full_name": "forge-user/app",
				"html_url": "https://codeberg.org/forge-user/app", "default_branch": "main",
			})
		case "/api/v1/repos/forge-user/app/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   "main",
				"commit": map[string]any{"id": commitSHA},
			})
		case "/api/v1/repos/forge-user/app/git/trees/" + commitSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": treeSHA, "truncated": false, "total_count": 1,
				"tree": []map[string]any{{"path": "Cargo.toml", "mode": "100644", "type": "blob", "sha": blobSHA, "size": 12}},
			})
		case "/api/v1/repos/forge-user/app/git/blobs/" + blobSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": blobSHA, "size": 12, "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("[package]\n\n")),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	for _, p := range []string{ProviderGitea, ProviderForgejo} {
		ctx := context.Background()
		id, client, err := VerifyCredentials(ctx, p, srv.URL, "gitea-tok", "", false)
		if err != nil || id.Login != "forge-user" {
			t.Fatalf("%s VerifyCredentials: %v %+v", p, err, id)
		}
		repos, err := client.ListInstallationRepositories(ctx)
		if err != nil || len(repos) != 1 || repos[0].FullName != "forge-user/app" {
			t.Fatalf("%s ListInstallationRepositories: %v %+v", p, err, repos)
		}
		branch, err := client.GetBranch(ctx, "forge-user", "app", "main")
		if err != nil || branch.Commit.SHA != commitSHA {
			t.Fatalf("%s GetBranch: %v %+v", p, err, branch)
		}
		tree, err := client.GetRecursiveTree(ctx, "forge-user", "app", branch.Commit.Commit.Tree.SHA)
		if err != nil || len(tree.Entries) != 1 || tree.Entries[0].Path != "Cargo.toml" {
			t.Fatalf("%s GetRecursiveTree: %v %+v", p, err, tree)
		}
		blob, err := client.GetBlob(ctx, "forge-user", "app", blobSHA)
		if err != nil || blob.SHA != blobSHA {
			t.Fatalf("%s GetBlob: %v %+v", p, err, blob)
		}
	}
}
