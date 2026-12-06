//go:build dbtest

package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func gitObjectBlobSHA(content []byte) string {
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(content))
	_, _ = h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

func drainOrgJobs(t *testing.T, ctx context.Context, st *store.Store, srv *Server, orgID uuid.UUID) {
	t.Helper()
	for round := 0; round < 30; round++ {
		jobs, err := st.Jobs(ctx, orgID, 50)
		if err != nil {
			t.Fatalf("list jobs: %v", err)
		}
		var queued []store.Job
		for i := len(jobs) - 1; i >= 0; i-- {
			if jobs[i].Status == "queued" {
				queued = append(queued, jobs[i])
			}
		}
		if len(queued) == 0 {
			return
		}
		for _, job := range queued {
			if _, err := st.Pool().Exec(ctx, `UPDATE jobs SET status='running', started_at=now(), attempts=attempts+1, updated_at=now() WHERE id=$1`, job.ID); err != nil {
				t.Fatalf("mark job running: %v", err)
			}
			runErr := srv.ExecuteJob(ctx, job)
			if runErr != nil {
				_, _ = st.Pool().Exec(ctx, `UPDATE jobs SET status='failed', error=$2, completed_at=now(), updated_at=now() WHERE id=$1`, job.ID, runErr.Error())
				t.Fatalf("ExecuteJob(%s %s): %v", job.Type, job.ID, runErr)
			}
			if _, err := st.Pool().Exec(ctx, `UPDATE jobs SET status='succeeded', error='', completed_at=now(), updated_at=now() WHERE id=$1`, job.ID); err != nil {
				t.Fatalf("mark job succeeded: %v", err)
			}
		}
	}
	t.Fatal("drainOrgJobs exceeded 30 rounds")
}

func TestMultiProviderAdaptersWebhooksAndOAuthDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	goModV1 := []byte("module example.com/sub\n\ngo 1.24.0\n\nrequire github.com/google/uuid v1.6.0\n")
	goModV1SHA := gitObjectBlobSHA(goModV1)
	goModV2 := []byte("module example.com/sub\n\ngo 1.24.0\n\nrequire github.com/google/uuid v1.6.0\n")
	goModV2SHA := gitObjectBlobSHA(goModV2)

	commitGL1 := strings.Repeat("a1", 20)
	commitGL2 := strings.Repeat("b2", 20)
	glHead := commitGL1

	gitlabMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gl-oauth-tok"})
			return
		}
		authz := r.Header.Get("Authorization")
		if authz != "Bearer gl-pat-token" && authz != "Bearer gl-oauth-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v4/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "gl-operator"})
		case "/api/v4/groups/acme/sub/projects", "/api/v4/projects":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": 101, "path": "svc", "path_with_namespace": "acme/sub/svc",
				"web_url": "https://gitlab.example.com/acme/sub/svc", "default_branch": "main",
				"visibility": "private",
			}})
		case "/api/v4/projects/acme/sub/svc":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 101, "path": "svc", "path_with_namespace": "acme/sub/svc",
				"web_url": "https://gitlab.example.com/acme/sub/svc", "default_branch": "main",
				"visibility": "private",
			})
		case "/api/v4/projects/acme/sub/svc/repository/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "commit": map[string]any{"id": glHead}})
		case "/api/v4/projects/acme/sub/svc/repository/commits/" + commitGL1:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": commitGL1})
		case "/api/v4/projects/acme/sub/svc/repository/commits/" + commitGL2:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": commitGL2})
		case "/api/v4/projects/acme/sub/svc/repository/tree":
			sha := goModV1SHA
			if r.URL.Query().Get("ref") == commitGL2 {
				sha = goModV2SHA
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": sha, "name": "go.mod", "type": "blob", "path": "go.mod", "mode": "100644",
			}})
		case "/api/v4/projects/acme/sub/svc/repository/blobs/" + goModV1SHA:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": goModV1SHA, "size": len(goModV1), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString(goModV1),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gitlabMock.Close()

	pkgJSON := []byte("{\"name\":\"demo\",\"version\":\"1.0.0\",\"dependencies\":{\"lodash\":\"^4.17.21\"}}\n")
	pkgSHA := gitObjectBlobSHA(pkgJSON)
	commitGT := strings.Repeat("c3", 20)
	treeGT := strings.Repeat("d4", 20)

	giteaMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token gitea-pat" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "forge-bot"})
		case "/api/v1/user/repos":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id": 202, "name": "demo", "full_name": "forge-bot/demo",
				"html_url": "https://codeberg.org/forge-bot/demo", "default_branch": "main",
				"private": false, "archived": false,
			}})
		case "/api/v1/repos/forge-bot/demo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 202, "name": "demo", "full_name": "forge-bot/demo",
				"html_url": "https://codeberg.org/forge-bot/demo", "default_branch": "main",
			})
		case "/api/v1/repos/forge-bot/demo/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "commit": map[string]any{"id": commitGT}})
		case "/api/v1/repos/forge-bot/demo/git/commits/" + commitGT:
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": commitGT, "tree": map[string]any{"sha": treeGT}})
		case "/api/v1/repos/forge-bot/demo/git/trees/" + commitGT, "/api/v1/repos/forge-bot/demo/git/trees/" + treeGT:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": treeGT, "truncated": false, "total_count": 1,
				"tree": []map[string]any{{"path": "package.json", "mode": "100644", "type": "blob", "sha": pkgSHA, "size": len(pkgJSON)}},
			})
		case "/api/v1/repos/forge-bot/demo/git/blobs/" + pkgSHA:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": pkgSHA, "size": len(pkgJSON), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString(pkgJSON),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer giteaMock.Close()

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	cfg := &config.Config{
		Env:                "development",
		SessionTTL:         time.Hour,
		ManifestMaxBytes:   4 << 20,
		PublicBaseURL:      "http://localhost:18080",
		SecretKey:          []byte("01234567890123456789012345678901"),
		GitLabBaseURL:      gitlabMock.URL,
		GitLabClientID:     "gl-client-id",
		GitLabClientSecret: "gl-client-secret",
	}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	// Mint write-scoped token to ensure non-admin tokens are denied admin endpoints.
	writeTokRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "write-only", "scopes": []string{"write"},
	}, nil, cookie)
	if writeTokRec.Code != http.StatusCreated {
		t.Fatalf("mint write token: %d %s", writeTokRec.Code, writeTokRec.Body.String())
	}
	var writeTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(writeTokRec.Body.Bytes(), &writeTok)
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/provider", map[string]any{
		"provider": "gitlab", "base_url": gitlabMock.URL, "token": "gl-pat-token",
	}, map[string]string{"Authorization": "Bearer " + writeTok.Token}); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin connectProvider status = %d, want 403", rec.Code)
	}

	// SSRF base_url check must fail closed.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/provider", map[string]any{
		"provider": "gitea", "base_url": "http://169.254.169.254", "token": "gitea-pat",
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("metadata base_url status = %d, want 400", rec.Code)
	}

	// 1. Connect GitLab (nested subgroup) & Forgejo.
	type connectResp struct {
		Connection struct {
			ID               uuid.UUID `json:"id"`
			Provider         string    `json:"provider"`
			AccountLogin     string    `json:"account_login"`
			HasWebhookSecret bool      `json:"has_webhook_secret"`
		} `json:"connection"`
		WebhookURL    string `json:"webhook_url"`
		WebhookSecret string `json:"webhook_secret"`
	}

	glRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/provider", map[string]any{
		"provider":           "gitlab",
		"base_url":           gitlabMock.URL,
		"token":              "gl-pat-token",
		"external_namespace": "acme/sub",
	}, nil, cookie)
	if glRec.Code != http.StatusCreated {
		t.Fatalf("connect gitlab status = %d, want 201: %s", glRec.Code, glRec.Body.String())
	}
	var glConn connectResp
	if err := json.Unmarshal(glRec.Body.Bytes(), &glConn); err != nil || glConn.WebhookSecret == "" || !glConn.Connection.HasWebhookSecret {
		t.Fatalf("invalid gitlab connect response: %v %s", err, glRec.Body.String())
	}

	fjRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/provider", map[string]any{
		"provider": "forgejo",
		"base_url": giteaMock.URL,
		"token":    "gitea-pat",
	}, nil, cookie)
	if fjRec.Code != http.StatusCreated {
		t.Fatalf("connect forgejo status = %d, want 201: %s", fjRec.Code, fjRec.Body.String())
	}
	var fjConn connectResp
	if err := json.Unmarshal(fjRec.Body.Bytes(), &fjConn); err != nil || fjConn.WebhookSecret == "" {
		t.Fatalf("invalid forgejo connect response: %v %s", err, fjRec.Body.String())
	}

	// GET /connections never exposes raw tokens or webhook secrets.
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/connections", nil, nil, cookie)
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), "gl-pat-token") || strings.Contains(listRec.Body.String(), glConn.WebhookSecret) {
		t.Fatalf("connections leaked secret material or failed: %d %s", listRec.Code, listRec.Body.String())
	}

	// 2. Run sync -> inventory -> dependency parse jobs end-to-end.
	drainOrgJobs(t, ctx, st, srv, owner.OrgID)

	projects, err := st.Projects(ctx, owner.OrgID)
	if err != nil || len(projects) != 2 {
		t.Fatalf("Projects = %d, err=%v", len(projects), err)
	}
	glProject, err := st.ProjectByRepo(ctx, owner.OrgID, "gitlab", "acme/sub/svc")
	if err != nil {
		t.Fatalf("gitlab project missing: %v", err)
	}
	snap, err := st.LatestRepositorySnapshot(ctx, owner.OrgID, glProject.ID)
	if err != nil || snap.CommitSHA != commitGL1 {
		t.Fatalf("gitlab snapshot: err=%v snap=%+v", err, snap)
	}

	// 3. Deliver forged and valid GitLab + Forgejo push webhooks.
	glPushBody, _ := json.Marshal(map[string]any{
		"object_kind": "push",
		"ref":         "refs/heads/main",
		"after":       commitGL2,
		"project":     map[string]any{"path_with_namespace": "acme/sub/svc", "default_branch": "main"},
	})
	forgedReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/gitlab", bytes.NewReader(glPushBody))
	forgedReq.Header.Set("Content-Type", "application/json")
	forgedReq.Header.Set("X-Gitlab-Event", "Push Hook")
	forgedReq.Header.Set("X-Gitlab-Token", "wrong-secret")
	forgedRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(forgedRec, forgedReq)
	if forgedRec.Code != http.StatusUnauthorized {
		t.Fatalf("forged gitlab webhook = %d, want 401", forgedRec.Code)
	}

	glWebhookReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/gitlab", bytes.NewReader(glPushBody))
	glWebhookReq.Header.Set("Content-Type", "application/json")
	glWebhookReq.Header.Set("X-Gitlab-Event", "Push Hook")
	glWebhookReq.Header.Set("X-Gitlab-Event-UUID", "gl-evt-"+uuid.NewString())
	glWebhookReq.Header.Set("X-Gitlab-Token", glConn.WebhookSecret)
	glWebhookRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(glWebhookRec, glWebhookReq)
	if glWebhookRec.Code != http.StatusAccepted {
		t.Fatalf("valid gitlab webhook = %d, want 202: %s", glWebhookRec.Code, glWebhookRec.Body.String())
	}

	// Replay same delivery UUID -> duplicate: true
	glDupReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/gitlab", bytes.NewReader(glPushBody))
	glDupReq.Header.Set("Content-Type", "application/json")
	glDupReq.Header.Set("X-Gitlab-Event", "Push Hook")
	glDupReq.Header.Set("X-Gitlab-Event-UUID", glWebhookReq.Header.Get("X-Gitlab-Event-UUID"))
	glDupReq.Header.Set("X-Gitlab-Token", glConn.WebhookSecret)
	glDupRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(glDupRec, glDupReq)
	if glDupRec.Code != http.StatusAccepted || !strings.Contains(glDupRec.Body.String(), `"duplicate":true`) {
		t.Fatalf("duplicate gitlab webhook = %d %s, want duplicate:true", glDupRec.Code, glDupRec.Body.String())
	}

	fjPushBody, _ := json.Marshal(map[string]any{
		"ref":        "refs/heads/main",
		"after":      commitGT,
		"repository": map[string]any{"full_name": "forge-bot/demo", "default_branch": "main"},
	})
	mac := hmac.New(sha256.New, []byte(fjConn.WebhookSecret))
	_, _ = mac.Write(fjPushBody)
	fjSig := hex.EncodeToString(mac.Sum(nil))
	fjWebhookReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/forgejo", bytes.NewReader(fjPushBody))
	fjWebhookReq.Header.Set("Content-Type", "application/json")
	fjWebhookReq.Header.Set("X-Forgejo-Event", "push")
	fjWebhookReq.Header.Set("X-Forgejo-Delivery", "fj-evt-"+uuid.NewString())
	fjWebhookReq.Header.Set("X-Forgejo-Signature", fjSig)
	fjWebhookRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(fjWebhookRec, fjWebhookReq)
	if fjWebhookRec.Code != http.StatusAccepted {
		t.Fatalf("valid forgejo webhook = %d, want 202: %s", fjWebhookRec.Code, fjWebhookRec.Body.String())
	}

	glHead = commitGL2
	drainOrgJobs(t, ctx, st, srv, owner.OrgID)
	snap2, err := st.LatestRepositorySnapshot(ctx, owner.OrgID, glProject.ID)
	if err != nil || snap2.CommitSHA != commitGL2 {
		t.Fatalf("expected updated commitGL2 snapshot, got %+v err=%v", snap2, err)
	}

	// 4. OAuth2 provider discovery + signed state + callback exchange.
	oauthList := doJSONRequest(srv, http.MethodGet, "/api/v1/oauth/providers", nil, nil, cookie)
	if oauthList.Code != http.StatusOK || !strings.Contains(oauthList.Body.String(), `"configured":true`) {
		t.Fatalf("GET /oauth/providers = %d %s", oauthList.Code, oauthList.Body.String())
	}
	oauthStart := doJSONRequest(srv, http.MethodGet, "/api/v1/oauth/gitlab/start", nil, nil, cookie)
	if oauthStart.Code != http.StatusFound {
		t.Fatalf("GET /oauth/gitlab/start = %d, want 302", oauthStart.Code)
	}
	loc := oauthStart.Header().Get("Location")
	if !strings.Contains(loc, "client_id=gl-client-id") || !strings.Contains(loc, "state=") {
		t.Fatalf("unexpected oauth redirect location: %q", loc)
	}
	statePart := strings.Split(loc, "state=")[1]
	if amp := strings.Index(statePart, "&"); amp >= 0 {
		statePart = statePart[:amp]
	}

	tampered := doJSONRequest(srv, http.MethodGet, "/api/v1/oauth/gitlab/callback?code=abc&state=tampered", nil, nil, cookie)
	if tampered.Code != http.StatusBadRequest {
		t.Fatalf("tampered oauth state = %d, want 400", tampered.Code)
	}
	oauthCB := doJSONRequest(srv, http.MethodGet, "/api/v1/oauth/gitlab/callback?code=valid-code&state="+statePart, nil, nil, cookie)
	if oauthCB.Code != http.StatusFound || !strings.Contains(oauthCB.Header().Get("Location"), "/integrations?connected=gitlab") {
		t.Fatalf("valid oauth callback = %d loc=%q body=%s", oauthCB.Code, oauthCB.Header().Get("Location"), oauthCB.Body.String())
	}

	// 5. Disconnect wipes stored ciphertext and invalidates future webhooks.
	delRec := doJSONRequest(srv, http.MethodDelete, "/api/v1/connections/"+glConn.Connection.ID.String(), nil, nil, cookie)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE connection = %d, want 204", delRec.Code)
	}
	var tokLen, secLen int
	if err := st.Pool().QueryRow(ctx, `SELECT octet_length(token_ciphertext), octet_length(webhook_secret_ciphertext) FROM connections WHERE id=$1`, glConn.Connection.ID).Scan(&tokLen, &secLen); err != nil {
		t.Fatalf("inspect disconnected secrets: %v", err)
	}
	if tokLen != 0 || secLen != 0 {
		t.Fatalf("expected disconnected secrets wiped, got tokLen=%d secLen=%d", tokLen, secLen)
	}
	afterDelReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/gitlab", bytes.NewReader(glPushBody))
	afterDelReq.Header.Set("Content-Type", "application/json")
	afterDelReq.Header.Set("X-Gitlab-Event", "Push Hook")
	afterDelReq.Header.Set("X-Gitlab-Token", glConn.WebhookSecret)
	afterDelRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(afterDelRec, afterDelReq)
	if afterDelRec.Code != http.StatusUnauthorized {
		t.Fatalf("webhook after disconnect = %d, want 401", afterDelRec.Code)
	}
}
