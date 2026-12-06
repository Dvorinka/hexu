//go:build dbtest

package api

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/blobintegrity"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/updatecontract"
)

type monorepoFileFixture struct {
	Path      string
	Ecosystem string
	Content   []byte
}

func seedMonorepoSnapshot(t *testing.T, st *store.Store, user store.User, proj store.Project, commitSHA string, files []monorepoFileFixture) store.RepositorySnapshot {
	t.Helper()
	ctx := t.Context()

	entries := make([]store.RepositoryFileEntry, 0, len(files))
	blobIDBySHA := make(map[string]uuid.UUID, len(files))
	for _, f := range files {
		blobSHA := gitBlobSHA1(f.Content)
		sz := int64(len(f.Content))
		entries = append(entries, store.RepositoryFileEntry{
			Path:      f.Path,
			EntryType: "blob",
			Mode:      "100644",
			SizeBytes: &sz,
			BlobSHA:   blobSHA,
			Ecosystem: f.Ecosystem,
			FileKind:  "manifest",
		})
		blobRow, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
			OrgID:         user.OrgID,
			Provider:      "github",
			BlobSHA:       blobSHA,
			SizeBytes:     sz,
			Content:       f.Content,
			ContentSHA256: blobintegrity.ContentSHA256(f.Content),
			Encoding:      "base64",
			FetchedAt:     time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("PutRepositoryBlob %s: %v", f.Path, err)
		}
		blobIDBySHA[blobSHA] = blobRow.ID
	}

	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID:         user.OrgID,
		ProjectID:     proj.ID,
		Provider:      "github",
		DefaultBranch: "main",
		CommitSHA:     commitSHA,
		TreeSHA:       "tree-" + uuid.NewString()[:8],
	}, entries)
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	storedEntries, err := st.RepositoryDependencyEntries(ctx, user.OrgID, snap.ID)
	if err != nil {
		t.Fatalf("RepositoryDependencyEntries: %v", err)
	}
	for _, entry := range storedEntries {
		bid := blobIDBySHA[entry.BlobSHA]
		if _, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
			OrgID:            user.OrgID,
			SnapshotID:       snap.ID,
			FileEntryID:      entry.ID,
			RepositoryBlobID: &bid,
			Status:           "fetched",
			MaxBytes:         1024 * 1024,
		}); err != nil {
			t.Fatalf("PutManifestFileIngestion %s: %v", entry.Path, err)
		}
	}
	return snap
}

func tarFileNames(t *testing.T, data []byte) []string {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(data))
	var names []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar entry: %v", err)
		}
		names = append(names, hdr.Name)
	}
	return names
}

func completeMockUpdatePlan(t *testing.T, srv *Server, workerToken string, work updatecontract.WorkEnvelope, candidate updatecontract.PlanCandidate) {
	t.Helper()
	plan := updatecontract.PlanArtifact{
		Schema:     updatecontract.PlanArtifactSchema,
		Candidates: []updatecontract.PlanCandidate{candidate},
	}
	digest, err := plan.ComputePlanDigest()
	if err != nil {
		t.Fatalf("ComputePlanDigest: %v", err)
	}
	now := time.Now().UTC()
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+work.UpdateRunID.String()+"/result", map[string]any{
		"contract":          updatecontract.Version,
		"update_request_id": work.UpdateRequestID,
		"update_run_id":     work.UpdateRunID,
		"org_id":            work.OrgID,
		"phase":             updatecontract.PhasePlan,
		"input_digest":      work.InputDigest,
		"status":            updatecontract.ResultSucceeded,
		"engine":            work.Engine,
		"started_at":        now.Add(-time.Second),
		"finished_at":       now,
		"plan_digest":       digest,
		"plan":              plan,
	}, map[string]string{"Authorization": "Bearer " + workerToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("complete plan = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPortfolioMonorepoIncrementalPlanningDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	wRec := doJSONRequest(srv, http.MethodPost, "/api/v1/update-workers", map[string]any{
		"name":         "mono-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"phases": []string{"plan"}},
	}, nil, cookie)
	if wRec.Code != http.StatusCreated {
		t.Fatalf("create worker = %d: %s", wRec.Code, wRec.Body.String())
	}
	var wBody struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(wRec.Body.Bytes(), &wBody)

	createProj := func(prefix string) store.Project {
		slug := prefix + "-" + uuid.NewString()[:8]
		p, err := st.UpsertProject(ctx, store.Project{
			OrgID: user.OrgID, Slug: slug, Name: slug, Provider: "github",
			RepoFullName: "octo/" + slug, DefaultBranch: "main", Status: "active",
		})
		if err != nil {
			t.Fatalf("UpsertProject %s: %v", prefix, err)
		}
		return p
	}

	mono := createProj("monorepo")
	unchangedProj := createProj("unchanged")
	noSnapProj := createProj("nosnap")

	webPkg1 := []byte(`{"name":"@mono/web","version":"1.0.0","dependencies":{"express":"4.18.0"}}`)
	apiMod1 := []byte("module example.com/api\n\ngo 1.24\n")
	rootPkg1 := []byte(`{"name":"mono-root","private":true,"workspaces":["apps/*","services/*"]}`)

	seedMonorepoSnapshot(t, st, user, mono, strings.Repeat("1", 40), []monorepoFileFixture{
		{Path: "package.json", Ecosystem: "npm", Content: rootPkg1},
		{Path: "apps/web/package.json", Ecosystem: "npm", Content: webPkg1},
		{Path: "services/api/go.mod", Ecosystem: "go", Content: apiMod1},
	})
	seedMonorepoSnapshot(t, st, user, unchangedProj, strings.Repeat("2", 40), []monorepoFileFixture{
		{Path: "package.json", Ecosystem: "npm", Content: []byte(`{"name":"unchanged","version":"1.0.0"}`)},
	})

	// 1. Workspaces endpoint lists all 3 workspace dirs initially marked changed.
	wsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+mono.ID.String()+"/workspaces", nil, nil, cookie)
	if wsRec.Code != http.StatusOK {
		t.Fatalf("GET workspaces = %d: %s", wsRec.Code, wsRec.Body.String())
	}
	var wsBody struct {
		Workspaces []store.WorkspaceSummary `json:"workspaces"`
	}
	if err := json.Unmarshal(wsRec.Body.Bytes(), &wsBody); err != nil {
		t.Fatalf("decode workspaces: %v", err)
	}
	if len(wsBody.Workspaces) != 3 {
		t.Fatalf("expected 3 workspaces, got %+v", wsBody.Workspaces)
	}
	for _, ws := range wsBody.Workspaces {
		if !ws.ChangedSinceLastPlan {
			t.Fatalf("initial workspace %s should be marked changed", ws.Path)
		}
	}

	// Complete a baseline full plan on unchangedProj so it is marked unchanged on current snapshot.
	upRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+unchangedProj.ID.String()+"/updates/plan", map[string]any{
		"grouping": "ecosystem",
	}, nil, cookie)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("queue unchanged baseline = %d: %s", upRec.Code, upRec.Body.String())
	}
	var c1 struct {
		Work *updatecontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wBody.Token}).Body.Bytes(), &c1)
	completeMockUpdatePlan(t, srv, wBody.Token, *c1.Work, updatecontract.PlanCandidate{
		PackageName: "lodash", Ecosystem: "npm", FromVersion: "4.17.20", ToVersion: "4.17.21",
		UpdateType: "patch", Branch: "renovate/npm-dependencies", SourcePath: "package.json", GroupName: "npm-dependencies",
	})

	// 2. Scoped target_paths=["apps/web"]: materialized tar contains only apps/web/package.json;
	// out-of-scope candidate rejects with 409 result_mismatch; in-scope candidate succeeds.
	scopedRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+mono.ID.String()+"/updates/plan", map[string]any{
		"target_paths": []string{"./apps/web/"},
	}, nil, cookie)
	if scopedRec.Code != http.StatusCreated {
		t.Fatalf("scoped queue = %d: %s", scopedRec.Code, scopedRec.Body.String())
	}
	var cScoped struct {
		Work *updatecontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wBody.Token}).Body.Bytes(), &cScoped)
	if cScoped.Work == nil || len(cScoped.Work.TargetPaths) != 1 || cScoped.Work.TargetPaths[0] != "apps/web" {
		t.Fatalf("claimed work target_paths = %+v, want [apps/web]", cScoped.Work)
	}
	matRec := doJSONRequest(srv, http.MethodGet, "/api/v1/update-worker/runs/"+cScoped.Work.UpdateRunID.String()+"/materialize", nil, map[string]string{"Authorization": "Bearer " + wBody.Token})
	if matRec.Code != http.StatusOK {
		t.Fatalf("scoped materialize = %d: %s", matRec.Code, matRec.Body.String())
	}
	names := tarFileNames(t, matRec.Body.Bytes())
	if len(names) != 1 || names[0] != "apps/web/package.json" {
		t.Fatalf("scoped tar files = %v, want [apps/web/package.json]", names)
	}

	// Out-of-scope candidate rejected 409.
	badPlan := updatecontract.PlanArtifact{
		Schema: updatecontract.PlanArtifactSchema,
		Candidates: []updatecontract.PlanCandidate{{
			PackageName: "github.com/gin-gonic/gin", Ecosystem: "go", FromVersion: "v1.10.0", ToVersion: "v1.11.0",
			UpdateType: "minor", Branch: "renovate/go", SourcePath: "services/api/go.mod",
		}},
	}
	badDigest, _ := badPlan.ComputePlanDigest()
	badRes := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+cScoped.Work.UpdateRunID.String()+"/result", map[string]any{
		"contract": updatecontract.Version, "update_request_id": cScoped.Work.UpdateRequestID, "update_run_id": cScoped.Work.UpdateRunID,
		"org_id": cScoped.Work.OrgID, "phase": updatecontract.PhasePlan, "input_digest": cScoped.Work.InputDigest,
		"status": updatecontract.ResultSucceeded, "engine": cScoped.Work.Engine,
		"started_at": time.Now().UTC().Add(-time.Second), "finished_at": time.Now().UTC(),
		"plan_digest": badDigest, "plan": badPlan,
	}, map[string]string{"Authorization": "Bearer " + wBody.Token})
	if badRes.Code != http.StatusConflict || apiErrorCode(t, badRes) != "result_mismatch" {
		t.Fatalf("out-of-scope candidate = %d (%s), want 409 result_mismatch", badRes.Code, badRes.Body.String())
	}

	// In-scope candidate succeeds.
	completeMockUpdatePlan(t, srv, wBody.Token, *cScoped.Work, updatecontract.PlanCandidate{
		PackageName: "express", Ecosystem: "npm", FromVersion: "4.18.0", ToVersion: "4.19.0",
		UpdateType: "minor", Branch: "renovate/express", SourcePath: "apps/web/package.json",
	})

	// 3. Snapshot 2 updates only services/api/go.mod -> only services/api changed -> portfolio sweep
	// queues mono scoped to ["services/api"], skips unchangedProj, skips noSnapProj.
	apiMod2 := []byte("module example.com/api\n\ngo 1.25\n")
	seedMonorepoSnapshot(t, st, user, mono, strings.Repeat("3", 40), []monorepoFileFixture{
		{Path: "package.json", Ecosystem: "npm", Content: rootPkg1},
		{Path: "apps/web/package.json", Ecosystem: "npm", Content: webPkg1},
		{Path: "services/api/go.mod", Ecosystem: "go", Content: apiMod2},
	})

	ws2Rec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+mono.ID.String()+"/workspaces", nil, nil, cookie)
	var ws2Body struct {
		Workspaces []store.WorkspaceSummary `json:"workspaces"`
	}
	_ = json.Unmarshal(ws2Rec.Body.Bytes(), &ws2Body)
	changedByPath := map[string]bool{}
	for _, ws := range ws2Body.Workspaces {
		changedByPath[ws.Path] = ws.ChangedSinceLastPlan
	}
	if changedByPath["."] || changedByPath["apps/web"] || !changedByPath["services/api"] {
		t.Fatalf("unexpected workspace change map: %+v", changedByPath)
	}

	sweepRec := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/plan", map[string]any{
		"name":        "weekly-sweep",
		"project_ids": []string{mono.ID.String(), unchangedProj.ID.String(), noSnapProj.ID.String()},
		"grouping":    "ecosystem",
		"incremental": true,
	}, nil, cookie)
	if sweepRec.Code != http.StatusCreated {
		t.Fatalf("portfolio plan = %d: %s", sweepRec.Code, sweepRec.Body.String())
	}
	var sweepBody struct {
		Campaign  store.PortfolioUpdateCampaign `json:"campaign"`
		Decisions []portfolioProjectDecision    `json:"decisions"`
	}
	_ = json.Unmarshal(sweepRec.Body.Bytes(), &sweepBody)
	if sweepBody.Campaign.QueuedCount != 1 || sweepBody.Campaign.SkippedUnchangedCount != 1 || sweepBody.Campaign.SkippedIneligibleCount != 1 {
		t.Fatalf("unexpected campaign counts: %+v decisions=%+v", sweepBody.Campaign, sweepBody.Decisions)
	}
	for _, dec := range sweepBody.Decisions {
		if dec.ProjectID == mono.ID {
			if dec.Outcome != "queued" || len(dec.TargetPaths) != 1 || dec.TargetPaths[0] != "services/api" {
				t.Fatalf("unexpected mono decision: %+v", dec)
			}
		}
	}

	// Claim and complete the incremental sweep plan -> verify 2nd incremental on same snapshot 409s.
	var cInc struct {
		Work *updatecontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wBody.Token}).Body.Bytes(), &cInc)
	if cInc.Work == nil || len(cInc.Work.TargetPaths) != 1 || cInc.Work.TargetPaths[0] != "services/api" {
		t.Fatalf("expected incremental claim scoped to [services/api], got %+v", cInc.Work)
	}
	completeMockUpdatePlan(t, srv, wBody.Token, *cInc.Work, updatecontract.PlanCandidate{
		PackageName: "github.com/gin-gonic/gin", Ecosystem: "go", FromVersion: "v1.10.0", ToVersion: "v1.12.0",
		UpdateType: "minor", Branch: "renovate/go-dependencies", SourcePath: "services/api/go.mod", GroupName: "go-dependencies",
	})

	repeatRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+mono.ID.String()+"/updates/plan", map[string]any{
		"incremental": true,
	}, nil, cookie)
	if repeatRec.Code != http.StatusConflict || apiErrorCode(t, repeatRec) != "no_changed_workspaces" {
		t.Fatalf("repeat incremental on unchanged snapshot = %d (%s), want 409 no_changed_workspaces", repeatRec.Code, repeatRec.Body.String())
	}

	campRec := doJSONRequest(srv, http.MethodGet, "/api/v1/updates/portfolio/campaigns?limit=10", nil, nil, cookie)
	if campRec.Code != http.StatusOK {
		t.Fatalf("GET campaigns = %d: %s", campRec.Code, campRec.Body.String())
	}
	var campBody struct {
		Campaigns []store.PortfolioUpdateCampaignView `json:"campaigns"`
	}
	_ = json.Unmarshal(campRec.Body.Bytes(), &campBody)
	if len(campBody.Campaigns) == 0 || campBody.Campaigns[0].ProposedRequests != 1 {
		t.Fatalf("expected campaign rollup proposed_requests=1, got %+v", campBody.Campaigns)
	}
}

func TestZeroWipeSyncGuardAndExactRepoRemovalDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)

	// Mock Gitea/Forgejo returning 0 repositories (empty transient sync listing).
	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/user":
			_, _ = w.Write([]byte(`{"username":"octo","is_admin":true}`))
		case "/api/v1/user/repos":
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockProv.Close()

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	tokenCT, tokenNonce, _ := cipher.Encrypt("tok-secret")
	secCT, secNonce, _ := cipher.Encrypt("wh-secret")
	conn, err := st.UpsertProviderConnection(ctx, store.Connection{
		OrgID: user.OrgID, Provider: provider.ProviderGitea, Status: "connected",
		AccountLogin: "octo-" + uuid.NewString()[:6], AccountType: "User",
		RepositorySelection: "all", Capabilities: json.RawMessage(`{"mode":"token"}`),
		BaseURL: mockProv.URL, TokenCiphertext: tokenCT, TokenNonce: tokenNonce,
		WebhookSecretCT: secCT, WebhookSecretNonce: secNonce,
	})
	if err != nil {
		t.Fatalf("UpsertProviderConnection: %v", err)
	}
	keepProj, err := st.UpsertProject(ctx, store.Project{
		OrgID: user.OrgID, ConnectionID: &conn.ID, Slug: "keep-" + uuid.NewString()[:6],
		Name: "keep", Provider: provider.ProviderGitea, RepoFullName: "octo/keep", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject keep: %v", err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, cipher, zap.NewNop(), nil)

	// Empty sync must NOT wipe keepProj.
	if err := srv.performConnectionSync(ctx, user.OrgID, conn.ID, nil); err != nil {
		t.Fatalf("performConnectionSync empty: %v", err)
	}
	afterEmpty, err := st.ProjectByID(ctx, user.OrgID, keepProj.ID)
	if err != nil || afterEmpty.Status != "active" {
		t.Fatalf("zero-wipe guard failed: status=%q err=%v", afterEmpty.Status, err)
	}

	// Explicit installation_repositories.removed webhook must mark target project removed.
	instID := time.Now().UnixNano()
	ghApp, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: user.OrgID, AppID: time.Now().UnixNano(), Slug: "gh-" + uuid.NewString()[:6], Name: "GH",
		PEMCiphertext: []byte("p"), PEMNonce: []byte("n"), SecretCiphertext: []byte("s"), SecretNonce: []byte("n"),
		HTMLURL: "https://github.com/apps/test", CreatedBy: user.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	ghConn, err := st.UpsertInstallationConnection(ctx, user.OrgID, ghApp.ID, instID, "octo", "User", "selected", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("UpsertInstallationConnection: %v", err)
	}
	remProj, err := st.UpsertProject(ctx, store.Project{
		OrgID: user.OrgID, ConnectionID: &ghConn.ID, Slug: "rem-" + uuid.NewString()[:6],
		Name: "rem", Provider: "github", RepoFullName: "octo/rem", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject rem: %v", err)
	}
	whBody, _ := json.Marshal(map[string]any{
		"action":               "removed",
		"installation":         map[string]any{"id": instID},
		"repositories_removed": []map[string]any{{"full_name": "octo/rem"}},
	})
	stCode, detail := srv.processInstallationRepositoriesEvent(ctx, user.OrgID, whBody)
	if stCode != "processed" {
		t.Fatalf("processInstallationRepositoriesEvent = %s (%s)", stCode, detail)
	}
	afterRem, err := st.ProjectByID(ctx, user.OrgID, remProj.ID)
	if err != nil || afterRem.Status != "removed" {
		t.Fatalf("explicit repo removal failed: status=%q err=%v", afterRem.Status, err)
	}
}
