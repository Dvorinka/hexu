//go:build dbtest

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func TestWave3AMultiForgeConnectionsRegistriesAndWritesDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	commitSHA := strings.Repeat("a1", 20)
	treeSHA := strings.Repeat("b2", 20)
	goMod := []byte("module example.com/w3a\n\ngo 1.24.0\n")
	goModSHA := gitObjectBlobSHA(goMod)
	blobB64 := base64.StdEncoding.EncodeToString(goMod)

	// --- GitHub PAT mock ---
	ghPATMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "hexu-bot", "type": "User"})
		case r.URL.Path == "/user/repos":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 11, "name": "app", "full_name": "acme/app", "html_url": "https://github.com/acme/app", "default_branch": "main", "private": true}})
		case r.URL.Path == "/repos/acme/app":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 11, "name": "app", "full_name": "acme/app", "default_branch": "main", "private": true})
		case r.URL.Path == "/repos/acme/app/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "commit": map[string]any{"sha": commitSHA, "commit": map[string]any{"tree": map[string]any{"sha": treeSHA}}}})
		case r.URL.Path == "/repos/acme/app/git/commits/"+commitSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": commitSHA, "tree": map[string]any{"sha": treeSHA}})
		case r.URL.Path == "/repos/acme/app/git/trees/"+treeSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": treeSHA, "tree": []map[string]any{{"path": "go.mod", "mode": "100644", "type": "blob", "sha": goModSHA}}})
		case r.URL.Path == "/repos/acme/app/git/blobs/"+goModSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": goModSHA, "size": len(goMod), "encoding": "base64", "content": blobB64})
		case strings.HasPrefix(r.URL.Path, "/repos/acme/app/tarball/"):
			_, _ = w.Write([]byte("tarball"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghPATMock.Close()

	// --- Bitbucket Data Center mock ---
	bbMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/rest/api/1.0/users/me":
			_ = json.NewEncoder(w).Encode(map[string]any{"slug": "hexu-bot"})
		case p == "/rest/api/1.0/projects/PRJ/repos":
			_ = json.NewEncoder(w).Encode(map[string]any{"values": []map[string]any{{"id": 21, "slug": "app", "defaultBranch": "main", "public": false, "project": map[string]any{"key": "PRJ"}}}, "isLastPage": true})
		case p == "/rest/api/1.0/projects/PRJ/repos/app":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 21, "slug": "app", "defaultBranch": "main", "project": map[string]any{"key": "PRJ"}})
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/branches/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"latestCommit": commitSHA})
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": commitSHA})
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/files"):
			_ = json.NewEncoder(w).Encode(map[string]any{"values": []map[string]any{{"path": "go.mod"}}})
		case strings.HasPrefix(p, "/rest/api/1.0/projects/PRJ/repos/app/raw/go.mod"):
			_, _ = w.Write(goMod)
		default:
			http.NotFound(w, r)
		}
	}))
	defer bbMock.Close()

	// --- Azure DevOps mock ---
	azMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/acme/_apis/projects":
			_ = json.NewEncoder(w).Encode(map[string]any{"count": 1, "value": []map[string]any{{"name": "Web"}}})
		case p == "/acme/Web/_apis/git/repositories":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"id": "r1", "name": "app", "defaultBranch": "refs/heads/main", "remoteUrl": "https://dev.azure.com/acme/Web/_git/app", "project": map[string]any{"name": "Web"}}}})
		case p == "/acme/Web/_apis/git/repositories/app":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "r1", "name": "app", "defaultBranch": "refs/heads/main", "remoteUrl": "https://dev.azure.com/acme/Web/_git/app", "project": map[string]any{"name": "Web"}})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/refs"):
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"objectId": commitSHA}}})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"commitId": commitSHA})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/items"):
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"path": "/go.mod", "objectId": goModSHA, "objectType": "blob"}}})
		case strings.HasPrefix(p, "/acme/Web/_apis/git/repositories/app/blobs/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"content": blobB64, "contentEncoding": "base64", "fileSize": len(goMod)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer azMock.Close()

	// --- GitLab mock (reads + write surfaces) ---
	var glStatusState string
	glMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/api/v4/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "gl-bot"})
		case p == "/api/v4/projects":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 31, "path": "svc", "path_with_namespace": "acme/svc", "web_url": "https://gitlab.example.com/acme/svc", "default_branch": "main", "visibility": "private"}})
		case p == "/api/v4/projects/acme/svc":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 31, "path": "svc", "path_with_namespace": "acme/svc", "web_url": "https://gitlab.example.com/acme/svc", "default_branch": "main", "visibility": "private"})
		case strings.HasSuffix(p, "/repository/branches/main"):
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "commit": map[string]any{"id": commitSHA}})
		case strings.HasPrefix(p, "/api/v4/projects/acme/svc/repository/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": commitSHA})
		case strings.HasSuffix(p, "/repository/tree"):
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": goModSHA, "name": "go.mod", "type": "blob", "path": "go.mod", "mode": "100644"}})
		case strings.HasSuffix(p, "/repository/blobs/"+goModSHA):
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": goModSHA, "size": len(goMod), "encoding": "base64", "content": blobB64})
		case strings.Contains(p, "/statuses/") && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			glStatusState, _ = body["state"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": glStatusState})
		default:
			t.Logf("unexpected gitlab mock request %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	}))
	defer glMock.Close()

	// --- OCI registry mock ---
	const wantDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	var ociSrv *httptest.Server
	ociSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			if r.Header.Get("Authorization") == "Bearer oci-token" {
				_ = json.NewEncoder(w).Encode(map[string]any{})
				return
			}
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:library/app:pull"`, ociSrv.URL))
			w.WriteHeader(http.StatusUnauthorized)
		case "/token":
			user, pass, ok := r.BasicAuth()
			if !ok || user != "robot" || pass != "oci-secret" {
				http.Error(w, "bad creds", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "oci-token"})
		case "/v2/library/app/manifests/latest":
			if r.Header.Get("Authorization") != "Bearer oci-token" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:library/app:pull"`, ociSrv.URL))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", wantDigest)
			_, _ = w.Write([]byte(`{"schemaVersion":2}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ociSrv.Close()

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	cfg := &config.Config{
		Env: "development", SessionTTL: time.Hour, ManifestMaxBytes: 4 << 20,
		PublicBaseURL: "http://localhost:18080",
		SecretKey:     []byte("01234567890123456789012345678901"),
	}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	connect := func(body map[string]any) (map[string]any, int) {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/provider", body, nil, cookie)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out, rec.Code
	}

	// 1. GitHub PAT connection + sync.
	ghOut, code := connect(map[string]any{"provider": "github-pat", "base_url": ghPATMock.URL, "token": "ghp_pat"})
	if code != http.StatusCreated {
		t.Fatalf("connect github-pat = %d: %v", code, ghOut)
	}
	if ghOut["webhook_url"] != "http://localhost:18080/api/v1/webhooks/github-pat" {
		t.Fatalf("github-pat webhook_url = %v", ghOut["webhook_url"])
	}

	// 2. Bitbucket DC connection.
	bbOut, code := connect(map[string]any{"provider": "bitbucket", "base_url": bbMock.URL, "token": "dc-pat", "external_namespace": "PRJ"})
	if code != http.StatusCreated {
		t.Fatalf("connect bitbucket = %d: %v", code, bbOut)
	}
	if bbOut["webhook_url"] != "http://localhost:18080/api/v1/webhooks/bitbucket" {
		t.Fatalf("bitbucket webhook_url = %v", bbOut["webhook_url"])
	}

	// 3. Azure DevOps connection.
	azOut, code := connect(map[string]any{"provider": "azuredevops", "base_url": azMock.URL + "/acme", "token": "azure-pat"})
	if code != http.StatusCreated {
		t.Fatalf("connect azuredevops = %d: %v", code, azOut)
	}

	// 4. GitLab connection (for write-path coverage below).
	glOut, code := connect(map[string]any{"provider": "gitlab", "base_url": glMock.URL, "token": "gl-pat"})
	if code != http.StatusCreated {
		t.Fatalf("connect gitlab = %d: %v", code, glOut)
	}
	_ = glOut

	drainOrgJobs(t, ctx, st, srv, owner.OrgID)

	ghProject, err := st.ProjectByRepo(ctx, owner.OrgID, "github-pat", "acme/app")
	if err != nil {
		t.Fatalf("github-pat project missing: %v", err)
	}
	bbProject, err := st.ProjectByRepo(ctx, owner.OrgID, "bitbucket", "PRJ/app")
	if err != nil {
		t.Fatalf("bitbucket project missing: %v", err)
	}
	azProject, err := st.ProjectByRepo(ctx, owner.OrgID, "azuredevops", "Web/app")
	if err != nil {
		t.Fatalf("azuredevops project missing: %v", err)
	}
	glProject, err := st.ProjectByRepo(ctx, owner.OrgID, "gitlab", "acme/svc")
	if err != nil {
		t.Fatalf("gitlab project missing: %v", err)
	}
	_ = azProject

	// 5. Force-flag inventory re-fetch runs cleanly through ExecuteJob.
	if err := srv.enqueueInventoryTargetForce(ctx, owner.OrgID, ghProject.ID, "", true); err != nil {
		t.Fatalf("enqueue force inventory: %v", err)
	}
	drainOrgJobs(t, ctx, st, srv, owner.OrgID)

	// 6. Read-only provider write attempt -> typed 409.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+bbProject.ID.String()+"/automation/open-pr", map[string]any{
		"package_name": "example.com/x", "source_path": "go.mod",
	}, nil, cookie)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "provider_write_unsupported") {
		t.Fatalf("bitbucket open-pr = %d, want 409 provider_write_unsupported: %s", rec.Code, rec.Body.String())
	}

	// 7. Commit status publishing: GitLab succeeds, Bitbucket is typed-unsupported.
	if err := srv.PublishCommitStatusForScan(ctx, owner.OrgID, glProject.ID, commitSHA, "success", "scan clean", "https://hexu.example/scan/1"); err != nil {
		t.Fatalf("PublishCommitStatusForScan(gitlab): %v", err)
	}
	if glStatusState != "success" {
		t.Fatalf("gitlab status state = %q", glStatusState)
	}
	err = srv.PublishCommitStatusForScan(ctx, owner.OrgID, bbProject.ID, commitSHA, "success", "x", "https://hexu.example/scan/1")
	if !provider.IsWriteUnsupported(err) {
		t.Fatalf("PublishCommitStatusForScan(bitbucket) err = %v, want write-unsupported", err)
	}

	// 8. Registry connection lifecycle + digest-addressed container scan.
	createRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/registries", map[string]any{
		"name": "test-registry", "registry_url": ociSrv.URL, "username": "robot", "secret": "oci-secret",
	}, nil, cookie)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create registry = %d: %s", createRec.Code, createRec.Body.String())
	}
	if strings.Contains(createRec.Body.String(), "oci-secret") {
		t.Fatalf("registry response leaked secret: %s", createRec.Body.String())
	}
	var regOut struct {
		Connection struct {
			ID          uuid.UUID `json:"id"`
			RegistryURL string    `json:"registry_url"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &regOut); err != nil || regOut.Connection.ID == uuid.Nil {
		t.Fatalf("registry response: %v %s", err, createRec.Body.String())
	}

	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/connections/registries", nil, nil, cookie)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "test-registry") || strings.Contains(listRec.Body.String(), "oci-secret") {
		t.Fatalf("list registries = %d: %s", listRec.Code, listRec.Body.String())
	}

	resolveRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/registries/"+regOut.Connection.ID.String()+"/resolve", map[string]any{
		"repository": "library/app", "tag": "latest", "project_id": ghProject.ID.String(),
	}, nil, cookie)
	if resolveRec.Code != http.StatusOK {
		t.Fatalf("resolve registry = %d: %s", resolveRec.Code, resolveRec.Body.String())
	}
	if !strings.Contains(resolveRec.Body.String(), wantDigest) {
		t.Fatalf("resolve response missing digest: %s", resolveRec.Body.String())
	}
	var scanReqID string
	var scanCount int
	if err := st.Pool().QueryRow(ctx, `
		SELECT count(*) FROM scan_requests
		WHERE org_id=$1 AND project_id=$2 AND scan_type='container-vulnerabilities'
		  AND target->>'reference'=$3`, owner.OrgID, ghProject.ID, wantDigest).Scan(&scanCount); err != nil {
		t.Fatalf("count container scans: %v", err)
	}
	if scanCount != 1 {
		t.Fatalf("expected 1 queued container scan for digest, got %d (scanReqID=%s)", scanCount, scanReqID)
	}
	var targetKind string
	if err := st.Pool().QueryRow(ctx, `
		SELECT target->>'kind' FROM scan_requests WHERE org_id=$1 AND project_id=$2 AND scan_type='container-vulnerabilities' LIMIT 1`,
		owner.OrgID, ghProject.ID).Scan(&targetKind); err != nil {
		t.Fatalf("scan target kind: %v", err)
	}
	if targetKind != "container-image" {
		t.Fatalf("scan target kind = %q, want container-image", targetKind)
	}

	delRec := doJSONRequest(srv, http.MethodDelete, "/api/v1/connections/registries/"+regOut.Connection.ID.String(), nil, nil, cookie)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete registry = %d: %s", delRec.Code, delRec.Body.String())
	}
	listRec2 := doJSONRequest(srv, http.MethodGet, "/api/v1/connections/registries", nil, nil, cookie)
	if strings.Contains(listRec2.Body.String(), "test-registry") {
		t.Fatalf("registry still listed after delete: %s", listRec2.Body.String())
	}

	// 9. Store-level persistence sanity for the registry table columns.
	var persisted int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM registry_connections WHERE org_id=$1`, owner.OrgID).Scan(&persisted); err != nil {
		t.Fatalf("count registry_connections: %v", err)
	}
	if persisted != 0 {
		t.Fatalf("expected 0 registry rows after delete, got %d", persisted)
	}
	_ = io.Discard
	_ = context.Background
	_ = store.ErrNotFound
}
