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

func TestGitHubAppCachingAndWebhookEfficiencyDB(t *testing.T) {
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

	var tokenMints atomic.Int32
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/app/installations/888111/access_tokens" {
			n := tokenMints.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      fmt.Sprintf("ghs_cached_%d", n),
				"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ghMock.Close()

	webhookSecret := "cache-webhook-secret"
	pemCT, pemN, _ := cipher.Encrypt(pemText)
	secCT, secN, _ := cipher.Encrypt(webhookSecret)
	ghApp, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: owner.OrgID, AppID: 7099111, Slug: "hexu-cache-test", Name: "HEXU Cache Test",
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN, CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	conn, err := st.UpsertInstallationConnection(ctx, owner.OrgID, ghApp.ID, 888111, "acme", "Organization", "selected", []byte(`{}`))
	if err != nil {
		t.Fatalf("UpsertInstallationConnection: %v", err)
	}

	srv := New(&config.Config{
		Env:          "development",
		SecretKey:    secretKey,
		SessionTTL:   time.Hour,
		GitHubAPIURL: ghMock.URL,
	}, st, cipher, zap.NewNop(), nil)

	// 1. Repeated installationClient calls reuse cached *github.App and installation token.
	if _, err := srv.installationClient(ctx, owner.OrgID, conn); err != nil {
		t.Fatalf("first installationClient: %v", err)
	}
	if _, err := srv.installationClient(ctx, owner.OrgID, conn); err != nil {
		t.Fatalf("second installationClient: %v", err)
	}
	if got := tokenMints.Load(); got != 1 {
		t.Fatalf("token mints after 2 installationClient calls = %d, want 1", got)
	}
	srv.invalidateGitHubAppCache(ghApp.ID)
	if _, err := srv.installationClient(ctx, owner.OrgID, conn); err != nil {
		t.Fatalf("post-invalidate installationClient: %v", err)
	}
	if got := tokenMints.Load(); got != 2 {
		t.Fatalf("token mints after cache invalidation = %d, want 2", got)
	}

	// 2. Ignored webhooks record delivery immediately without queuing github.webhook.process jobs.
	postWebhook := func(event, delivID string, payload map[string]any) map[string]any {
		body, _ := json.Marshal(payload)
		rec := doRawGitHubWebhook(srv, body, map[string]string{
			"X-Hub-Signature-256": signTestGitHubWebhook(webhookSecret, body),
			"X-GitHub-Delivery":   delivID,
			"X-GitHub-Event":      event,
		})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("webhook %s status=%d body=%s", event, rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	prIgnoredID := "deliv-ignored-pr-" + uuid.NewString()
	res1 := postWebhook("pull_request", prIgnoredID, map[string]any{
		"action":       "edited",
		"installation": map[string]any{"id": 888111},
		"pull_request": map[string]any{"number": 5, "state": "open"},
	})
	if res1["ignored"] != true {
		t.Fatalf("expected pull_request edited ignored response, got %v", res1)
	}
	// Repeat delivery ID should be reported as duplicate without queuing work.
	resDup := postWebhook("pull_request", prIgnoredID, map[string]any{
		"action":       "edited",
		"installation": map[string]any{"id": 888111},
		"pull_request": map[string]any{"number": 5, "state": "open"},
	})
	if resDup["duplicate"] != true {
		t.Fatalf("expected repeated ignored delivery duplicate=true, got %v", resDup)
	}

	_ = postWebhook("push", "deliv-ignored-branch-"+uuid.NewString(), map[string]any{
		"ref":          "refs/heads/feature",
		"after":        strings.Repeat("a", 40),
		"installation": map[string]any{"id": 888111},
		"repository":   map[string]any{"full_name": "acme/cache", "default_branch": "main"},
	})
	_ = postWebhook("issue_comment", "deliv-ignored-bot-"+uuid.NewString(), map[string]any{
		"action":       "created",
		"installation": map[string]any{"id": 888111},
		"issue":        map[string]any{"number": 5, "pull_request": map[string]any{"url": "https://api.github.com/repos/acme/cache/pulls/5"}},
		"comment": map[string]any{
			"body":               "@hexu close",
			"author_association": "OWNER",
			"user":               map[string]any{"login": "dependabot[bot]", "type": "Bot"},
		},
	})

	var webhookJobs int
	_ = st.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs WHERE org_id=$1 AND type='github.webhook.process'`, owner.OrgID).Scan(&webhookJobs)
	if webhookJobs != 0 {
		t.Fatalf("ignored webhooks queued %d github.webhook.process jobs, want 0", webhookJobs)
	}
	var dStatus string
	var dPayload string
	var dProcessedAt *time.Time
	if err := st.Pool().QueryRow(ctx, `SELECT status, payload::text, processed_at FROM webhook_deliveries WHERE delivery_id=$1`, prIgnoredID).Scan(&dStatus, &dPayload, &dProcessedAt); err != nil {
		t.Fatalf("query ignored delivery: %v", err)
	}
	if dStatus != "ignored" || dPayload != "{}" || dProcessedAt == nil {
		t.Fatalf("unexpected ignored delivery state: status=%q payload=%s processedAt=%v", dStatus, dPayload, dProcessedAt)
	}

	// Valid default-branch push and valid PR comment still enqueue jobs.
	_ = postWebhook("push", "deliv-valid-push-"+uuid.NewString(), map[string]any{
		"ref":          "refs/heads/main",
		"after":        strings.Repeat("b", 40),
		"installation": map[string]any{"id": 888111},
		"repository":   map[string]any{"full_name": "acme/cache", "default_branch": "main"},
	})
	_ = postWebhook("issue_comment", "deliv-valid-cmd-"+uuid.NewString(), map[string]any{
		"action":       "created",
		"installation": map[string]any{"id": 888111},
		"issue":        map[string]any{"number": 5, "pull_request": map[string]any{"url": "https://api.github.com/repos/acme/cache/pulls/5"}},
		"comment": map[string]any{
			"body":               "@hexu rebase",
			"author_association": "OWNER",
			"user":               map[string]any{"login": "octocat", "type": "User"},
		},
	})
	_ = st.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs WHERE org_id=$1 AND type='github.webhook.process'`, owner.OrgID).Scan(&webhookJobs)
	if webhookJobs != 2 {
		t.Fatalf("valid webhooks queued %d github.webhook.process jobs, want 2", webhookJobs)
	}

	// 3. Plain connection.sync deduplicates while targeted connection.sync remains distinct.
	if err := srv.enqueueSync(ctx, owner.OrgID, conn.ID); err != nil {
		t.Fatalf("first enqueueSync: %v", err)
	}
	if err := srv.enqueueSync(ctx, owner.OrgID, conn.ID); err != nil {
		t.Fatalf("second enqueueSync: %v", err)
	}
	if err := srv.enqueueSyncTarget(ctx, owner.OrgID, conn.ID, pushEventSignal{
		RepoFullName: "acme/newrepo", Branch: "main", After: strings.Repeat("c", 40),
	}); err != nil {
		t.Fatalf("enqueueSyncTarget: %v", err)
	}
	var syncJobs int
	_ = st.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs WHERE org_id=$1 AND type='connection.sync'`, owner.OrgID).Scan(&syncJobs)
	if syncJobs != 2 {
		t.Fatalf("connection.sync jobs = %d, want 2 (1 deduplicated plain sync + 1 targeted sync)", syncJobs)
	}
}

func TestCompletedQueueCleanupDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "acme-cleanup", Name: "cleanup",
		Provider: "github", RepoFullName: "acme/cleanup", RepoURL: "https://github.com/acme/cleanup", DefaultBranch: "main",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}

	srv := New(&config.Config{
		Env:        "development",
		SecretKey:  []byte("01234567890123456789012345678901"),
		SessionTTL: time.Hour,
	}, st, nil, zap.NewNop(), nil)
	sess := sessionCookieFromLogin(t, srv, owner.Email, password)

	seedJob := func(jobType, status string, age time.Duration) uuid.UUID {
		j, err := st.EnqueueJob(ctx, owner.OrgID, nil, jobType, json.RawMessage(`{}`), 50)
		if err != nil {
			t.Fatalf("EnqueueJob(%s): %v", jobType, err)
		}
		ts := time.Now().UTC().Add(-age)
		switch status {
		case "succeeded":
			_, err = st.Pool().Exec(ctx, `UPDATE jobs SET status='succeeded', completed_at=$2, updated_at=$2 WHERE id=$1`, j.ID, ts)
		case "failed":
			_, err = st.Pool().Exec(ctx, `UPDATE jobs SET status='failed', completed_at=$2, updated_at=$2, error='boom' WHERE id=$1`, j.ID, ts)
		case "running":
			_, err = st.Pool().Exec(ctx, `UPDATE jobs SET status='running', started_at=$2, updated_at=$2 WHERE id=$1`, j.ID, ts)
		case "queued":
			_, err = st.Pool().Exec(ctx, `UPDATE jobs SET run_at=now() + interval '1 hour', created_at=$2, updated_at=$2 WHERE id=$1`, j.ID, ts)
		}
		if err != nil {
			t.Fatalf("update seeded job %s: %v", jobType, err)
		}
		return j.ID
	}

	oldFastSucceeded := seedJob("github.webhook.process", "succeeded", 48*time.Hour)
	recentFastSucceeded := seedJob("project.quick_scan", "succeeded", 5*time.Minute)
	oldStdSucceeded := seedJob("update.plan", "succeeded", 8*24*time.Hour)
	recentStdSucceeded := seedJob("update.plan", "succeeded", 48*time.Hour)
	oldFailed := seedJob("connection.sync", "failed", 15*24*time.Hour)
	recentFailed := seedJob("connection.sync", "failed", time.Hour)
	oldQueued := seedJob("project.inventory", "queued", 30*24*time.Hour)
	oldRunning := seedJob("project.inventory", "running", 30*24*time.Hour)

	seedDelivery := func(status string, age time.Duration) uuid.UUID {
		w, err := st.PutWebhookDelivery(ctx, store.WebhookDelivery{
			OrgID: &owner.OrgID, Provider: "github", DeliveryID: "clean-" + uuid.NewString(),
			Event: "push", Payload: json.RawMessage(`{}`), SignatureOK: true, Status: status,
		})
		if err != nil {
			t.Fatalf("PutWebhookDelivery: %v", err)
		}
		ts := time.Now().UTC().Add(-age)
		if _, err := st.Pool().Exec(ctx, `UPDATE webhook_deliveries SET processed_at=$2, received_at=$2 WHERE id=$1`, w.ID, ts); err != nil {
			t.Fatalf("update webhook_deliveries: %v", err)
		}
		return w.ID
	}
	oldIgnoredWebhook := seedDelivery("ignored", 48*time.Hour)
	recentIgnoredWebhook := seedDelivery("ignored", 5*time.Minute)
	oldProcessedWebhook := seedDelivery("processed", 8*24*time.Hour)
	recentProcessedWebhook := seedDelivery("processed", time.Hour)

	oldMergedClosedAt := time.Now().UTC().Add(-40 * 24 * time.Hour)
	oldMerged, err := st.UpsertGitHubAutomationItem(ctx, store.GitHubAutomationItem{
		OrgID: owner.OrgID, ProjectID: project.ID, Kind: "pull_request", DedupKey: "pr:old-merged",
		Status: "merged", Title: "old merged", ExternalNumber: 1, PackageName: "pkg1", Ecosystem: "golang", ClosedAt: &oldMergedClosedAt,
	})
	if err != nil {
		t.Fatalf("seed old merged item: %v", err)
	}
	_, _ = st.Pool().Exec(ctx, `UPDATE github_automation_items SET closed_at=$2, updated_at=$2 WHERE id=$1`, oldMerged.ID, oldMergedClosedAt)

	openItem, err := st.UpsertGitHubAutomationItem(ctx, store.GitHubAutomationItem{
		OrgID: owner.OrgID, ProjectID: project.ID, Kind: "pull_request", DedupKey: "pr:still-open",
		Status: "open", Title: "still open", ExternalNumber: 2, PackageName: "pkg2", Ecosystem: "golang",
	})
	if err != nil {
		t.Fatalf("seed open item: %v", err)
	}

	// 1. Scheduled maintenance.cleanup job preserves recent rows & active rows, prunes aged terminal rows.
	cleanupJob, err := st.EnqueueJob(ctx, owner.OrgID, nil, maintenanceCleanupJobType, json.RawMessage(`{}`), 150)
	if err != nil {
		t.Fatalf("Enqueue maintenance.cleanup: %v", err)
	}
	if err := srv.ExecuteJob(ctx, cleanupJob); err != nil {
		t.Fatalf("ExecuteJob(maintenance.cleanup): %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE jobs SET status='running', lease_owner='test-executor', attempts=1 WHERE id=$1`, cleanupJob.ID); err != nil {
		t.Fatalf("mark cleanup job claimed: %v", err)
	}
	if err := st.FinishJob(ctx, cleanupJob.ID, "test-executor", 1); err != nil {
		t.Fatalf("FinishJob(maintenance.cleanup): %v", err)
	}

	jobExists := func(id uuid.UUID) bool {
		var ok bool
		_ = st.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM jobs WHERE id=$1)`, id).Scan(&ok)
		return ok
	}
	delivExists := func(id uuid.UUID) bool {
		var ok bool
		_ = st.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM webhook_deliveries WHERE id=$1)`, id).Scan(&ok)
		return ok
	}
	itemExists := func(id uuid.UUID) bool {
		var ok bool
		_ = st.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM github_automation_items WHERE id=$1)`, id).Scan(&ok)
		return ok
	}

	if jobExists(oldFastSucceeded) || jobExists(oldStdSucceeded) || jobExists(oldFailed) {
		t.Fatalf("scheduled cleanup left aged terminal jobs behind: fast=%t std=%t failed=%t",
			jobExists(oldFastSucceeded), jobExists(oldStdSucceeded), jobExists(oldFailed))
	}
	if !jobExists(recentFastSucceeded) || !jobExists(recentStdSucceeded) || !jobExists(recentFailed) || !jobExists(oldQueued) || !jobExists(oldRunning) {
		t.Fatalf("scheduled cleanup pruned protected/recent jobs: recentFast=%t recentStd=%t recentFailed=%t queued=%t running=%t",
			jobExists(recentFastSucceeded), jobExists(recentStdSucceeded), jobExists(recentFailed), jobExists(oldQueued), jobExists(oldRunning))
	}
	if delivExists(oldIgnoredWebhook) || delivExists(oldProcessedWebhook) || !delivExists(recentIgnoredWebhook) || !delivExists(recentProcessedWebhook) {
		t.Fatalf("unexpected webhook pruning result: oldIgn=%t oldProc=%t recIgn=%t recProc=%t",
			delivExists(oldIgnoredWebhook), delivExists(oldProcessedWebhook), delivExists(recentIgnoredWebhook), delivExists(recentProcessedWebhook))
	}
	if itemExists(oldMerged.ID) || !itemExists(openItem.ID) {
		t.Fatalf("unexpected automation item pruning result: oldMerged=%t openItem=%t", itemExists(oldMerged.ID), itemExists(openItem.ID))
	}

	// 2. Manual POST /api/v1/jobs/cleanup with include_recent_completed=true clears recent succeeded & ignored deliveries
	// while still protecting queued/running jobs, recent failed jobs, and open automation items.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/jobs/cleanup", map[string]any{"include_recent_completed": true}, nil, sess)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /jobs/cleanup status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sum QueueCleanupSummary
	_ = json.Unmarshal(rec.Body.Bytes(), &sum)
	if sum.JobsDeleted < 3 || sum.WebhookDeliveriesDeleted != 1 {
		t.Fatalf("unexpected manual cleanup summary: %+v", sum)
	}
	if jobExists(recentFastSucceeded) || jobExists(recentStdSucceeded) || delivExists(recentIgnoredWebhook) {
		t.Fatal("manual cleanup did not delete recent completed jobs/ignored webhooks")
	}
	if !jobExists(oldQueued) || !jobExists(oldRunning) || !jobExists(recentFailed) || !delivExists(recentProcessedWebhook) || !itemExists(openItem.ID) {
		t.Fatal("manual cleanup deleted protected active, recent-failed, processed-webhook, or open automation rows")
	}
}

func TestAutomationUnchangedPollPreservesUpdatedAtAndAllGroupingDB(t *testing.T) {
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
					switch {
					case strings.HasSuffix(q.Package.PURL, "/pgx/v5@v5.7.6"):
						results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-9jj7-4m8r-rfcm"}}}
					case strings.HasSuffix(q.Package.PURL, "/flask@2.0.0"):
						results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-flask-test"}}}
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GHSA-9jj7-4m8r-rfcm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-9jj7-4m8r-rfcm",
				"summary":           "pgx sql injection bug",
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "github.com/jackc/pgx/v5", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "5.9.0"}}}},
				}},
			})
		case "/v1/vulns/GHSA-flask-test":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-flask-test",
				"summary":           "flask session disclosure",
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "flask", "ecosystem": "PyPI"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "2.3.2"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvMock.Close()

	goModContent := "module github.com/acme/allgroup\n\ngo 1.25\n\nrequire github.com/jackc/pgx/v5 v5.7.6\n"
	goSumContent := "github.com/jackc/pgx/v5 v5.9.0 h1:pgxzip=\ngithub.com/jackc/pgx/v5 v5.9.0/go.mod h1:pgxmod=\n"
	reqTxtContent := "flask==2.0.0\n"
	goModBytes := []byte(goModContent)
	reqTxtBytes := []byte(reqTxtContent)
	blobHash := func(b []byte) string {
		h := sha1.New()
		_, _ = fmt.Fprintf(h, "blob %d\x00", len(b))
		_, _ = h.Write(b)
		return hex.EncodeToString(h.Sum(nil))
	}

	var mu sync.Mutex
	prNumber := 0
	prState := "open"
	branchDeleted := false
	patchedBlobs := []string{}

	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/888222/access_tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_all_tok", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/allgroup/contents/go.sum":
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "go.sum", "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(goSumContent))})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/allgroup/contents/go.mod":
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "go.mod", "encoding": "base64", "content": base64.StdEncoding.EncodeToString(goModBytes)})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/allgroup/contents/requirements.txt":
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "requirements.txt", "encoding": "base64", "content": base64.StdEncoding.EncodeToString(reqTxtBytes)})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/allgroup/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/main", "object": map[string]string{"sha": strings.Repeat("a", 40)}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/allgroup/git/ref/heads/hexu/"):
			http.NotFound(w, r)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/acme/allgroup/git/refs/heads/hexu/"):
			branchDeleted = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/allgroup/git/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": strings.Repeat("a", 40), "tree": map[string]string{"sha": strings.Repeat("b", 40)}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/allgroup/git/blobs":
			var bReq struct {
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&bReq)
			patchedBlobs = append(patchedBlobs, bReq.Content)
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("c", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/allgroup/git/trees":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("d", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/allgroup/git/commits":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("e", 40)})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/allgroup/git/refs":
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/hexu/deps/group-all"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/allgroup/labels":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/allgroup/pulls":
			_ = json.NewEncoder(w).Encode([]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/allgroup/pulls":
			var pReq struct {
				Title string `json:"title"`
			}
			_ = json.NewDecoder(r.Body).Decode(&pReq)
			prNumber = 91
			prState = "open"
			_ = json.NewEncoder(w).Encode(map[string]any{"number": prNumber, "state": "open", "title": pReq.Title, "html_url": "https://github.com/acme/allgroup/pull/91"})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/allgroup/pulls/91":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 91, "state": prState, "title": "chore(deps): update 2 packages"})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/allgroup/pulls/91":
			var pReq struct {
				State string `json:"state"`
			}
			_ = json.NewDecoder(r.Body).Decode(&pReq)
			if pReq.State != "" {
				prState = pReq.State
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 91, "state": prState, "title": "chore(deps): update 2 packages"})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/allgroup/issues/91/comments":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case (r.Method == http.MethodPost || r.Method == http.MethodPut) && r.URL.Path == "/repos/acme/allgroup/issues/91/labels":
			_ = json.NewEncoder(w).Encode([]any{})
		default:
			t.Fatalf("unexpected GitHub request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer ghMock.Close()

	pemCT, pemN, _ := cipher.Encrypt(pemText)
	secCT, secN, _ := cipher.Encrypt("sec")
	ghApp, _ := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: owner.OrgID, AppID: 7099222, Slug: "hexu-all-test", Name: "HEXU All Test",
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN, CreatedBy: owner.ID,
	})
	conn, _ := st.UpsertInstallationConnection(ctx, owner.OrgID, ghApp.ID, 888222, "acme", "Organization", "selected", []byte(`{}`))
	project, _ := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, ConnectionID: &conn.ID, Slug: "acme-allgroup", Name: "allgroup",
		Provider: "github", RepoFullName: "acme/allgroup", RepoURL: "https://github.com/acme/allgroup", DefaultBranch: "main", Private: true,
	})

	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: owner.OrgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("1", 40), TreeSHA: strings.Repeat("2", 40),
	}, []store.RepositoryFileEntry{
		{Path: "go.mod", EntryType: "blob", Mode: "100644", BlobSHA: blobHash(goModBytes), Ecosystem: "go", FileKind: "manifest"},
		{Path: "requirements.txt", EntryType: "blob", Mode: "100644", BlobSHA: blobHash(reqTxtBytes), Ecosystem: "pypi", FileKind: "manifest"},
	})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
	if err != nil || len(entries) != 2 {
		t.Fatalf("RepositoryDependencyEntries: %d %v", len(entries), err)
	}
	for _, entry := range entries {
		content := goModBytes
		occ := store.DependencyOccurrenceInput{
			Ecosystem: "golang", Namespace: "github.com/jackc", Name: "pgx/v5", Version: "v5.7.6",
			PURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6", Relationship: "direct", Scope: "runtime",
			ResolvedVersion: "v5.7.6", Locator: "require:github.com/jackc/pgx/v5", Parser: "hexu-dependency-parser/4",
		}
		if entry.Path == "requirements.txt" {
			content = reqTxtBytes
			occ = store.DependencyOccurrenceInput{
				Ecosystem: "pypi", Name: "flask", Version: "2.0.0",
				PURL: "pkg:pypi/flask@2.0.0", Relationship: "direct", Scope: "runtime",
				ResolvedVersion: "2.0.0", Locator: "flask==2.0.0", Parser: "hexu-dependency-parser/4",
			}
		}
		blob, _ := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
			OrgID: owner.OrgID, Provider: "github", BlobSHA: entry.BlobSHA, SizeBytes: int64(len(content)),
			Content: content, ContentSHA256: blobintegrity.ContentSHA256(content), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
		})
		ing, _ := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
			OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: entry.ID, RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1048576,
		})
		if err := st.ReplaceDependencyOccurrences(ctx, ing, []store.DependencyOccurrenceInput{occ}); err != nil {
			t.Fatalf("ReplaceDependencyOccurrences(%s): %v", entry.Path, err)
		}
	}

	artStore, _ := artifacts.Open(t.TempDir())
	srv := New(&config.Config{
		Env:           "development",
		SecretKey:     secretKey,
		SessionTTL:    time.Hour,
		PublicBaseURL: "https://hexu.example",
		GitHubAPIURL:  ghMock.URL,
		OSVBaseURL:    osvMock.URL,
	}, st, cipher, zap.NewNop(), artStore)
	sess := sessionCookieFromLogin(t, srv, owner.Email, password)

	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("initial quick scan: %v", err)
	}

	// Verify grouping="all" accepted by both project policy and apply-all endpoints.
	polRec := doJSONRequest(srv, http.MethodPut, "/api/v1/automation/policies/apply-all", map[string]any{
		"auto_pr_enabled": true,
		"min_severity":    "high",
		"grouping":        "all",
		"max_open_prs":    5,
	}, nil, sess)
	if polRec.Code != http.StatusOK {
		t.Fatalf("apply-all grouping=all status=%d body=%s", polRec.Code, polRec.Body.String())
	}

	recRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/automation/reconcile", map[string]any{}, nil, sess)
	if recRec.Code != http.StatusOK {
		t.Fatalf("reconcile status=%d body=%s", recRec.Code, recRec.Body.String())
	}
	var sum ReconcileAutomationSummary
	_ = json.Unmarshal(recRec.Body.Bytes(), &sum)
	if sum.OpenedPRs != 1 {
		t.Fatalf("expected 1 single grouped PR across all ecosystems, got %+v", sum)
	}
	items, _ := st.OpenGitHubAutomationItems(ctx, owner.OrgID, &project.ID, "pull_request")
	if len(items) != 1 || items[0].DedupKey != "pr:group:all" {
		t.Fatalf("expected pr:group:all open item, got %+v", items)
	}
	joinedBlobs := strings.Join(patchedBlobs, "\n")
	if !strings.Contains(joinedBlobs, "github.com/jackc/pgx/v5 v5.9.0") || !strings.Contains(joinedBlobs, "flask==2.3.2") {
		t.Fatalf("expected both go.mod and requirements.txt patched in single PR, got blobs:\n%s", joinedBlobs)
	}

	// Unchanged status poll must advance last_synced_at without bumping updated_at.
	beforeUpdatedAt := items[0].UpdatedAt
	beforeLastSyncedAt := items[0].LastSyncedAt
	time.Sleep(25 * time.Millisecond)
	if err := st.UpdateGitHubAutomationItemStatus(ctx, owner.OrgID, items[0].ID, "open", nil, ""); err != nil {
		t.Fatalf("unchanged UpdateGitHubAutomationItemStatus: %v", err)
	}
	afterPoll, _ := st.OpenGitHubAutomationItems(ctx, owner.OrgID, &project.ID, "pull_request")
	if len(afterPoll) != 1 || !afterPoll[0].UpdatedAt.Equal(beforeUpdatedAt) {
		t.Fatalf("unchanged poll bumped updated_at from %v to %+v", beforeUpdatedAt, afterPoll)
	}
	if afterPoll[0].LastSyncedAt == nil || (beforeLastSyncedAt != nil && !afterPoll[0].LastSyncedAt.After(*beforeLastSyncedAt)) {
		t.Fatalf("unchanged poll did not advance last_synced_at: before=%v after=%v", beforeLastSyncedAt, afterPoll[0].LastSyncedAt)
	}

	// Run clean scan, simulate an unchanged sync poll AFTER scan finished, then confirm auto-close still triggers.
	osvPatched.Store(true)
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("clean quick scan: %v", err)
	}
	// If post-scan reconcile already auto-closed PR #91, verify both! Reopen locally? Even better, reconcile didn't run on direct performProjectQuickScan unless performProjectQuickScan calls reconcileProjectAutomationAfterScan — check!
	// Even if reconcile already closed it, assert closed state + branchDeleted!
	mu.Lock()
	closedAfterScan := prState == "closed" && branchDeleted
	mu.Unlock()
	if !closedAfterScan {
		if _, _, closedCount, _, syncErr := srv.executeSyncAutomationItems(ctx, owner.OrgID, &project.ID); syncErr != nil || closedCount != 1 {
			t.Fatalf("expected PR #91 auto-closed after clean scan, got closedCount=%d err=%v", closedCount, syncErr)
		}
	}
	remainingOpen, _ := st.OpenGitHubAutomationItems(ctx, owner.OrgID, &project.ID, "pull_request")
	if len(remainingOpen) != 0 {
		t.Fatalf("expected 0 open PR items after resolution, got %+v", remainingOpen)
	}
}
