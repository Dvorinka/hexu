package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRepositoryBranchAndRecursiveTree(t *testing.T) {
	const (
		repoPath   = "/repos/o%20wner/re%2Fpo"
		branchPath = "/repos/o%20wner/re%2Fpo/branches/feature%2Finventory+x"
		treePath   = "/repos/o%20wner/re%2Fpo/git/trees/treesha"
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer installation-token" {
			t.Errorf("Authorization=%q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.EscapedPath() {
		case repoPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"default_branch": "feature/inventory+x"})
		case branchPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "feature/inventory+x",
				"commit": map[string]any{
					"sha":    "commitsha",
					"commit": map[string]any{"tree": map[string]any{"sha": "treesha"}},
				},
			})
		case "/repos/o%20wner/re%2Fpo/git/commits/exactcommitsha":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":  "exactcommitsha",
				"tree": map[string]any{"sha": "exacttreesha"},
			})
		case treePath:
			if r.URL.Query().Get("recursive") != "1" {
				t.Errorf("recursive query=%q", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":       "treesha",
				"truncated": true,
				"tree": []map[string]any{
					{"path": "package.json", "mode": "100644", "type": "blob", "sha": "blobsha", "size": 42},
					{"path": "src", "mode": "040000", "type": "tree", "sha": "subdirsha"},
				},
			})
		case "/repos/o%20wner/re%2Fpo/git/blobs/blobsha":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": "blobsha", "size": 4, "encoding": "base64", "content": "aGVsb\u000a",
			})
		default:
			t.Errorf("unexpected escaped path %q", r.URL.EscapedPath())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := New(server.URL, "installation-token")
	repo, err := client.GetRepository(context.Background(), "o wner", "re/po")
	if err != nil {
		t.Fatal(err)
	}
	if repo.DefaultBranch != "feature/inventory+x" {
		t.Fatalf("default branch=%q", repo.DefaultBranch)
	}
	branch, err := client.GetBranch(context.Background(), "o wner", "re/po", repo.DefaultBranch)
	if err != nil {
		t.Fatal(err)
	}
	if branch.Commit.SHA != "commitsha" || branch.Commit.Commit.Tree.SHA != "treesha" {
		t.Fatalf("branch commit mismatch: %+v", branch.Commit)
	}
	commit, err := client.GetGitCommit(context.Background(), "o wner", "re/po", "exactcommitsha")
	if err != nil {
		t.Fatal(err)
	}
	if commit.SHA != "exactcommitsha" || commit.Tree.SHA != "exacttreesha" {
		t.Fatalf("git commit mismatch: %+v", commit)
	}
	tree, err := client.GetRecursiveTree(context.Background(), "o wner", "re/po", branch.Commit.Commit.Tree.SHA)
	if err != nil {
		t.Fatal(err)
	}
	if !tree.Truncated {
		t.Fatal("truncated flag was not captured")
	}
	if len(tree.Entries) != 2 {
		t.Fatalf("len(entries)=%d want 2", len(tree.Entries))
	}
	if tree.Entries[0].Size == nil || *tree.Entries[0].Size != 42 {
		t.Fatalf("blob size mismatch: %+v", tree.Entries[0].Size)
	}
	if tree.Entries[1].Size != nil {
		t.Fatalf("tree entry unexpectedly has size: %+v", tree.Entries[1].Size)
	}
	blob, err := client.GetBlob(context.Background(), "o wner", "re/po", "blobsha")
	if err != nil {
		t.Fatal(err)
	}
	if blob.SHA != "blobsha" || blob.Encoding != "base64" || blob.Size != 4 || blob.Content == "" {
		t.Fatalf("blob mismatch: %+v", blob)
	}
}

func TestScopedInstallationTokenMintAndRevoke(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	var mintCalls, revokeCalls int
	var gotBodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/99/access_tokens":
			authHeader := r.Header.Get("Authorization")
			if !strings.HasPrefix(authHeader, "Bearer ") {
				t.Fatalf("missing bearer JWT: %q", authHeader)
			}
			jwtParts := strings.Split(strings.TrimPrefix(authHeader, "Bearer "), ".")
			if len(jwtParts) != 3 {
				t.Fatalf("expected 3 JWT parts, got %d", len(jwtParts))
			}
			hdrBytes, err := base64.RawURLEncoding.DecodeString(jwtParts[0])
			if err != nil {
				t.Fatalf("decode JWT header: %v", err)
			}
			var hdr map[string]string
			if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr["alg"] != "RS256" || hdr["typ"] != "JWT" {
				t.Fatalf("unexpected JWT header %s (err=%v)", hdrBytes, err)
			}
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode token request body: %v", err)
			}
			gotBodies = append(gotBodies, body)
			mintCalls++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      fmt.Sprintf("ghs_scoped_%d", mintCalls),
				"expires_at": time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
			if got := r.Header.Get("Authorization"); got != "Bearer ghs_scoped_1" {
				t.Fatalf("revoke Authorization=%q, want Bearer ghs_scoped_1", got)
			}
			revokeCalls++
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	app, err := NewApp("12345", string(pemBytes), server.URL)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}

	// Reject forbidden scopes and bad repo names before touching HTTP.
	for _, perm := range []string{"workflows", "actions", "administration", "secrets", "organization_secrets", "environments"} {
		if _, err := app.CreateScopedInstallationToken(context.Background(), 99, "octo-repo", map[string]string{perm: "write"}); err == nil {
			t.Fatalf("expected forbidden permission %q to fail", perm)
		}
	}
	for _, badRepo := range []string{"", "org/octo-repo", "..", "repo with spaces"} {
		if _, err := app.CreateScopedInstallationToken(context.Background(), 99, badRepo, map[string]string{"contents": "read"}); err == nil {
			t.Fatalf("expected invalid repo %q to fail", badRepo)
		}
	}
	if mintCalls != 0 {
		t.Fatalf("expected 0 HTTP calls on validation errors, got %d", mintCalls)
	}

	tok1, err := app.CreateScopedInstallationToken(context.Background(), 99, "octo-repo", map[string]string{"contents": "write", "pull_requests": "write"})
	if err != nil {
		t.Fatalf("CreateScopedInstallationToken #1: %v", err)
	}
	tok2, err := app.CreateScopedInstallationToken(context.Background(), 99, "octo-repo", map[string]string{"contents": "read"})
	if err != nil {
		t.Fatalf("CreateScopedInstallationToken #2: %v", err)
	}
	if mintCalls != 2 || tok1.Token == tok2.Token || tok1.Token != "ghs_scoped_1" {
		t.Fatalf("expected uncached distinct scoped tokens, got calls=%d tok1=%q tok2=%q", mintCalls, tok1.Token, tok2.Token)
	}
	repos, _ := gotBodies[0]["repositories"].([]any)
	perms, _ := gotBodies[0]["permissions"].(map[string]any)
	if len(repos) != 1 || repos[0] != "octo-repo" || perms["contents"] != "write" || perms["pull_requests"] != "write" {
		t.Fatalf("unexpected scoped token payload: %#v", gotBodies[0])
	}

	if err := RevokeInstallationToken(context.Background(), server.URL, tok1.Token); err != nil {
		t.Fatalf("RevokeInstallationToken: %v", err)
	}
	if revokeCalls != 1 {
		t.Fatalf("expected 1 revoke call, got %d", revokeCalls)
	}
}

func TestDownloadTarballStripsAuthOnRedirectAndEnforcesBounds(t *testing.T) {
	commit := strings.Repeat("a", 40)
	payload := []byte("fake-targz-bytes-0123456789")
	var codeloadAuthSeen string
	codeload := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		codeloadAuthSeen = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer codeload.Close()

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/octo/repo/tarball/"+commit {
			t.Fatalf("unexpected tarball path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer inst-tok" {
			t.Fatalf("missing bearer on primary API host: %q", r.Header.Get("Authorization"))
		}
		http.Redirect(w, r, codeload.URL+"/archive.tar.gz", http.StatusFound)
	}))
	defer apiServer.Close()

	client := New(apiServer.URL, "inst-tok")
	got, err := client.DownloadTarball(context.Background(), "octo", "repo", commit, 1024)
	if err != nil {
		t.Fatalf("DownloadTarball: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("tarball bytes = %q, want %q", got, payload)
	}
	if codeloadAuthSeen != "" {
		t.Fatalf("Authorization leaked across host redirect: %q", codeloadAuthSeen)
	}

	if _, err := client.DownloadTarball(context.Background(), "octo", "repo", commit, int64(len(payload)-1)); !errors.Is(err, ErrTarballTooLarge) {
		t.Fatalf("expected ErrTarballTooLarge, got %v", err)
	}
	if _, err := client.DownloadTarball(context.Background(), "octo", "repo", "main", 1024); err == nil {
		t.Fatal("expected mutable branch ref to fail commit validation")
	}
}

func TestAppGetMetadataAndPaginatedInstallations(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		if !strings.HasPrefix(authz, "Bearer ") || strings.Count(authz, ".") != 2 {
			t.Fatalf("expected App JWT bearer token, got %q", authz)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/app":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                  6077904,
				"slug":                "hexu-control-plane",
				"name":                "HEXU Control Plane",
				"description":         "Self-hosted dependency intelligence",
				"html_url":            "https://github.com/apps/hexu-control-plane",
				"external_url":        "https://hexu.example.invalid",
				"permissions":         map[string]string{"contents": "read", "metadata": "read"},
				"events":              []string{"push", "repository"},
				"installations_count": 101,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/app/installations":
			page := r.URL.Query().Get("page")
			switch page {
			case "1":
				batch := make([]map[string]any, 0, 100)
				for i := 1; i <= 100; i++ {
					batch = append(batch, map[string]any{
						"id":                   9000 + i,
						"repository_selection": "all",
						"permissions":          map[string]string{"contents": "read"},
						"events":               []string{"push"},
						"account":              map[string]string{"login": fmt.Sprintf("org-%d", i), "type": "Organization"},
					})
				}
				_ = json.NewEncoder(w).Encode(batch)
			case "2":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"id":                   9999,
					"repository_selection": "selected",
					"permissions":          map[string]string{"contents": "read", "metadata": "read"},
					"events":               []string{"push", "repository"},
					"account":              map[string]string{"login": "Dvorinka", "type": "User"},
				}})
			default:
				t.Fatalf("unexpected page %q", page)
			}
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()

	app, err := NewApp("6077904", string(pemBytes), server.URL)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}

	meta, err := app.GetMetadata(context.Background())
	if err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if meta.ID != 6077904 || meta.Slug != "hexu-control-plane" || meta.InstallationsCount != 101 {
		t.Fatalf("unexpected metadata: %+v", meta)
	}

	installs, err := app.ListInstallations(context.Background())
	if err != nil {
		t.Fatalf("ListInstallations: %v", err)
	}
	if len(installs) != 101 || installs[100].ID != 9999 || installs[100].Account.Login != "Dvorinka" {
		t.Fatalf("unexpected paginated installations: count=%d last=%+v", len(installs), installs[len(installs)-1])
	}
}

func TestGetInstallationAndUserOAuthOwnership(t *testing.T) {
	if got := OAuthBaseURL(""); got != "https://github.com" {
		t.Fatalf("OAuthBaseURL empty = %q, want https://github.com", got)
	}
	if got := OAuthBaseURL("https://api.github.com/"); got != "https://github.com" {
		t.Fatalf("OAuthBaseURL api.github.com = %q, want https://github.com", got)
	}
	if got := OAuthBaseURL("https://ghe.example.com/api/v3/"); got != "https://ghe.example.com" {
		t.Fatalf("OAuthBaseURL GHE = %q, want https://ghe.example.com", got)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/app/installations/189957639":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                   189957639,
				"repository_selection": "selected",
				"permissions":          map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"},
				"events":               []string{"push", "repository"},
				"account":              map[string]string{"login": "Dvorinka", "type": "User"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/login/oauth/access_token":
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			if vals.Get("client_id") != "Iv123" || vals.Get("client_secret") != "sec456" {
				t.Fatalf("unexpected oauth client creds: %v", vals)
			}
			if vals.Get("code") == "bad_code" {
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error":             "bad_verification_code",
					"error_description": "The code passed is incorrect or expired.",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "ghu_verified_user_tok"})
		case r.Method == http.MethodGet && r.URL.Path == "/user/installations":
			if r.Header.Get("Authorization") != "Bearer ghu_verified_user_tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			switch r.URL.Query().Get("page") {
			case "1":
				batch := make([]map[string]any, 0, 100)
				for i := 1; i <= 100; i++ {
					batch = append(batch, map[string]any{"id": 1000 + i})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 101, "installations": batch})
			case "2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"total_count":   101,
					"installations": []map[string]any{{"id": 189957639}},
				})
			default:
				t.Fatalf("unexpected page %q", r.URL.Query().Get("page"))
			}
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()

	app, err := NewApp("6077904", string(pemBytes), server.URL)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	inst, err := app.GetInstallation(context.Background(), 189957639)
	if err != nil {
		t.Fatalf("GetInstallation: %v", err)
	}
	if inst.Account.Login != "Dvorinka" || inst.Permissions["pull_requests"] != "write" {
		t.Fatalf("unexpected installation: %+v", inst)
	}

	if _, err := ExchangeUserOAuthCode(context.Background(), server.URL, "Iv123", "sec456", "bad_code", ""); err == nil {
		t.Fatal("expected error for bad_code")
	}
	userTok, err := ExchangeUserOAuthCode(context.Background(), server.URL, "Iv123", "sec456", "good_code", "https://hexu.example/callback")
	if err != nil {
		t.Fatalf("ExchangeUserOAuthCode: %v", err)
	}
	if userTok != "ghu_verified_user_tok" {
		t.Fatalf("userTok = %q, want ghu_verified_user_tok", userTok)
	}

	ok, err := UserCanAccessInstallation(context.Background(), server.URL, userTok, 189957639)
	if err != nil || !ok {
		t.Fatalf("UserCanAccessInstallation(189957639) = (%v, %v), want (true, nil)", ok, err)
	}
	denied, err := UserCanAccessInstallation(context.Background(), server.URL, userTok, 999999999)
	if err != nil || denied {
		t.Fatalf("UserCanAccessInstallation(999999999) = (%v, %v), want (false, nil)", denied, err)
	}
}

func TestAutomationGitDataPullRequestsAndIssues(t *testing.T) {
	encodedGoMod := base64.StdEncoding.EncodeToString([]byte("module ex\n\ngo 1.25\n\nrequire github.com/pkg/errors v0.8.0\n"))
	wrappedGoMod := encodedGoMod[:8] + "\n" + encodedGoMod[8:]

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/contents/apps/backend/go.mod":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path":     "apps/backend/go.mod",
				"sha":      "origsha",
				"size":     48,
				"encoding": "base64",
				"content":  wrappedGoMod,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ref":    "refs/heads/main",
				"object": map[string]string{"type": "commit", "sha": "basecommitsha"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/git/blobs":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "newblobsha"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/git/trees":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "newtreesha"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/git/commits":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "newcommitsha"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/git/refs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ref":    "refs/heads/hexu/security/errors",
				"object": map[string]string{"type": "commit", "sha": "newcommitsha"},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/git/refs/heads/hexu/security/errors":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ref":    "refs/heads/hexu/security/errors",
				"object": map[string]string{"type": "commit", "sha": "newcommitsha"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/labels":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["name"] == "existing-label" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"code": "already_exists"}}})
				return
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/pulls":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   42,
				"state":    "open",
				"title":    "chore(security): bump errors",
				"html_url": "https://github.com/acme/app/pull/42",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/pulls/42":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   42,
				"state":    "closed",
				"title":    "chore(security): bump errors",
				"html_url": "https://github.com/acme/app/pull/42",
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/repos/acme/app/git/refs/heads/hexu/security/errors":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/repos/acme/app/git/refs/heads/hexu/security/missing":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
		case r.Method == http.MethodDelete && r.URL.Path == "/repos/acme/app/git/refs/heads/hexu/security/gone":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "Reference does not exist"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues/42/labels":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"number": 42, "state": "open", "title": "PR disguised as issue", "pull_request": map[string]string{"url": "https://api.github.com/..."}},
				{"number": 7, "state": "open", "title": "Real issue", "html_url": "https://github.com/acme/app/issues/7"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   8,
				"state":    "open",
				"title":    "Security advisory",
				"html_url": "https://github.com/acme/app/issues/8",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/issues/8":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   8,
				"state":    "closed",
				"title":    "Security advisory",
				"html_url": "https://github.com/acme/app/issues/8",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues/8/comments":
			w.WriteHeader(http.StatusCreated)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()

	cl := New(server.URL, "inst-tok")
	fc, err := cl.GetFileContent(context.Background(), "acme", "app", "apps/backend/go.mod", "main")
	if err != nil || !strings.Contains(fc.DecodedText, "github.com/pkg/errors v0.8.0") {
		t.Fatalf("GetFileContent failed: fc=%+v err=%v", fc, err)
	}
	baseRef, err := cl.GetRef(context.Background(), "acme", "app", "heads/main")
	if err != nil || baseRef.Object.SHA != "basecommitsha" {
		t.Fatalf("GetRef failed: %+v %v", baseRef, err)
	}
	blobSHA, err := cl.CreateBlob(context.Background(), "acme", "app", "updated go.mod")
	if err != nil || blobSHA != "newblobsha" {
		t.Fatalf("CreateBlob failed: %q %v", blobSHA, err)
	}
	treeSHA, err := cl.CreateTree(context.Background(), "acme", "app", "basetree", []GitTreeUpdateEntry{{Path: "apps/backend/go.mod", SHA: blobSHA}})
	if err != nil || treeSHA != "newtreesha" {
		t.Fatalf("CreateTree failed: %q %v", treeSHA, err)
	}
	commitSHA, err := cl.CreateCommit(context.Background(), "acme", "app", "msg", treeSHA, []string{"basecommitsha"})
	if err != nil || commitSHA != "newcommitsha" {
		t.Fatalf("CreateCommit failed: %q %v", commitSHA, err)
	}
	if _, err := cl.CreateRef(context.Background(), "acme", "app", "heads/hexu/security/errors", commitSHA); err != nil {
		t.Fatalf("CreateRef: %v", err)
	}
	if _, err := cl.UpdateRef(context.Background(), "acme", "app", "heads/hexu/security/errors", commitSHA, true); err != nil {
		t.Fatalf("UpdateRef: %v", err)
	}
	if err := cl.EnsureLabel(context.Background(), "acme", "app", "existing-label", "111111", ""); err != nil {
		t.Fatalf("EnsureLabel 422 idempotency failed: %v", err)
	}
	if err := cl.EnsureLabel(context.Background(), "acme", "app", "hexu", "0052cc", "HEXU"); err != nil {
		t.Fatalf("EnsureLabel failed: %v", err)
	}
	pr, err := cl.CreatePullRequest(context.Background(), "acme", "app", CreatePullRequestInput{
		Title: "chore(security): bump errors", Head: "hexu/security/errors", Base: "main", Body: "body",
	})
	if err != nil || pr.Number != 42 {
		t.Fatalf("CreatePullRequest: %+v %v", pr, err)
	}
	if err := cl.AddLabels(context.Background(), "acme", "app", pr.Number, []string{"hexu"}); err != nil {
		t.Fatalf("AddLabels: %v", err)
	}
	closedPR, err := cl.ClosePullRequest(context.Background(), "acme", "app", pr.Number)
	if err != nil || closedPR.State != "closed" {
		t.Fatalf("ClosePullRequest: %+v %v", closedPR, err)
	}
	if err := cl.DeleteRef(context.Background(), "acme", "app", "heads/hexu/security/errors"); err != nil {
		t.Fatalf("DeleteRef existing failed: %v", err)
	}
	if err := cl.DeleteRef(context.Background(), "acme", "app", "refs/heads/hexu/security/missing"); err != nil {
		t.Fatalf("DeleteRef 404 tolerance failed: %v", err)
	}
	if err := cl.DeleteRef(context.Background(), "acme", "app", "heads/hexu/security/gone"); err != nil {
		t.Fatalf("DeleteRef 422 tolerance failed: %v", err)
	}
	issues, err := cl.ListIssues(context.Background(), "acme", "app", "hexu", "open")
	if err != nil || len(issues) != 1 || issues[0].Number != 7 {
		t.Fatalf("ListIssues must filter out pull requests: %+v %v", issues, err)
	}
	iss, err := cl.CreateIssue(context.Background(), "acme", "app", "Security advisory", "details", []string{"hexu"})
	if err != nil || iss.Number != 8 {
		t.Fatalf("CreateIssue: %+v %v", iss, err)
	}
	if err := cl.CreateIssueComment(context.Background(), "acme", "app", iss.Number, "resolved"); err != nil {
		t.Fatalf("CreateIssueComment: %v", err)
	}
	closedIss, err := cl.UpdateIssue(context.Background(), "acme", "app", iss.Number, "", "", "closed")
	if err != nil || closedIss.State != "closed" {
		t.Fatalf("UpdateIssue close: %+v %v", closedIss, err)
	}
}
