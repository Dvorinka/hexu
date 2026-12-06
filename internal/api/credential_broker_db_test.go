//go:build dbtest

package api

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/blobintegrity"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/updatecontract"
)

func gitBlobSHA1(content []byte) string {
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(content))
	_, _ = h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

func TestCredentialBrokerAndUpdateMaterializationDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	pemCT, pemNonce, err := cipher.Encrypt(pemText)
	if err != nil {
		t.Fatalf("encrypt pem: %v", err)
	}
	secCT, secNonce, err := cipher.Encrypt("webhook-secret")
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}

	type mintRecord struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	var mu sync.Mutex
	var mints []mintRecord
	var revokedTokens []string
	tokenSeq := 0
	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/777/access_tokens":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var rec mintRecord
			if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mints = append(mints, rec)
			tokenSeq++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      fmt.Sprintf("ghs_broker_tok_%d", tokenSeq),
				"expires_at": time.Now().UTC().Add(20 * time.Minute).Format(time.RFC3339),
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			revokedTokens = append(revokedTokens, tok)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockGH.Close()

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}
	defer func() { _ = artStore.Close() }()
	srv := New(&config.Config{
		Env:          "development",
		SessionTTL:   time.Hour,
		GitHubAPIURL: mockGH.URL,
	}, st, cipher, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	appRow, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: user.OrgID, AppID: 77701, Slug: "hexu-broker-" + uuid.NewString()[:6],
		Name: "HEXU Broker Test", PEMCiphertext: pemCT, PEMNonce: pemNonce,
		SecretCiphertext: secCT, SecretNonce: secNonce, HTMLURL: mockGH.URL, CreatedBy: user.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	instID := int64(777)
	conn, err := st.UpsertConnection(ctx, store.Connection{
		OrgID: user.OrgID, Provider: "github", Status: "connected", GitHubAppID: &appRow.ID,
		InstallationID: &instID, AccountLogin: "octo", AccountType: "Organization",
		RepositorySelection: "selected", Capabilities: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("UpsertConnection: %v", err)
	}
	slug := "broker-repo-" + uuid.NewString()[:6]
	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID: user.OrgID, ConnectionID: &conn.ID, Slug: slug, Name: slug, Provider: "github",
		RepoFullName: "octo/" + slug, DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}

	manifestBytes := []byte(`{"name":"broker-test","version":"1.0.0"}`)
	blobSHA := gitBlobSHA1(manifestBytes)
	manifestSize := int64(len(manifestBytes))
	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: user.OrgID, ProjectID: proj.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("d", 40), TreeSHA: "tree-" + uuid.NewString()[:8],
	}, []store.RepositoryFileEntry{
		{
			Path: "package.json", EntryType: "blob", Mode: "100644", SizeBytes: &manifestSize,
			BlobSHA: blobSHA, Ecosystem: "npm", FileKind: "manifest",
		},
	})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	blobRow, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID: user.OrgID, Provider: "github", BlobSHA: blobSHA, SizeBytes: manifestSize,
		Content: manifestBytes, ContentSHA256: blobintegrity.ContentSHA256(manifestBytes),
		Encoding: "base64", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("PutRepositoryBlob: %v", err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, user.OrgID, snap.ID)
	if err != nil || len(entries) != 1 {
		t.Fatalf("RepositoryDependencyEntries = %+v err=%v", entries, err)
	}
	if _, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
		OrgID: user.OrgID, SnapshotID: snap.ID, FileEntryID: entries[0].ID,
		RepositoryBlobID: &blobRow.ID, Status: "fetched", MaxBytes: 1024 * 1024,
	}); err != nil {
		t.Fatalf("PutManifestFileIngestion: %v", err)
	}

	// Register two update workers + one scan worker.
	wRec := doJSONRequest(srv, http.MethodPost, "/api/v1/update-workers", map[string]any{
		"name": "upd-a-" + uuid.NewString()[:6], "capabilities": map[string]any{"phases": []string{"plan", "apply"}},
	}, nil, cookie)
	if wRec.Code != http.StatusCreated {
		t.Fatalf("create update worker A = %d: %s", wRec.Code, wRec.Body.String())
	}
	var wBodyA struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(wRec.Body.Bytes(), &wBodyA)

	wRecB := doJSONRequest(srv, http.MethodPost, "/api/v1/update-workers", map[string]any{
		"name": "upd-b-" + uuid.NewString()[:6], "capabilities": map[string]any{"phases": []string{"plan"}},
	}, nil, cookie)
	var wBodyB struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(wRecB.Body.Bytes(), &wBodyB)

	swRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name": "scan-w-" + uuid.NewString()[:6], "capabilities": map[string]any{"scan_types": []string{"dependency-vulnerabilities"}},
	}, nil, cookie)
	if swRec.Code != http.StatusCreated {
		t.Fatalf("create scan worker = %d: %s", swRec.Code, swRec.Body.String())
	}
	var swBody struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(swRec.Body.Bytes(), &swBody)

	// 1. Queue update plan and claim with worker A.
	qRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/updates/plan", map[string]any{"policy": map[string]any{}}, nil, cookie)
	if qRec.Code != http.StatusCreated {
		t.Fatalf("queue plan = %d: %s", qRec.Code, qRec.Body.String())
	}
	claimPlanRec := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	var claimPlan struct {
		Work *updatecontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(claimPlanRec.Body.Bytes(), &claimPlan)
	if claimPlan.Work == nil || claimPlan.Work.Phase != updatecontract.PhasePlan {
		t.Fatalf("expected claimed plan work, got %s", claimPlanRec.Body.String())
	}
	planRunID := claimPlan.Work.UpdateRunID

	// 2. Update worker materialize streams deterministic tar and rejects worker B.
	matRec := doJSONRequest(srv, http.MethodGet, "/api/v1/update-worker/runs/"+planRunID.String()+"/materialize", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	if matRec.Code != http.StatusOK || matRec.Header().Get("Content-Type") != "application/x-tar" {
		t.Fatalf("materialize = %d ct=%q body=%s", matRec.Code, matRec.Header().Get("Content-Type"), matRec.Body.String())
	}
	tarSum := sha256.Sum256(matRec.Body.Bytes())
	if got := matRec.Header().Get("X-Hexu-Materialization-SHA256"); got != hex.EncodeToString(tarSum[:]) {
		t.Fatalf("materialize sha256 header=%q, computed=%s", got, hex.EncodeToString(tarSum[:]))
	}
	if matRec.Header().Get("X-Hexu-Materialization-Files") != "1" {
		t.Fatalf("materialize files=%q, want 1", matRec.Header().Get("X-Hexu-Materialization-Files"))
	}
	tr := tar.NewReader(bytes.NewReader(matRec.Body.Bytes()))
	hdr, err := tr.Next()
	if err != nil || hdr.Name != "package.json" {
		t.Fatalf("unexpected tar header %+v err=%v", hdr, err)
	}
	gotContent, _ := io.ReadAll(tr)
	if !bytes.Equal(gotContent, manifestBytes) {
		t.Fatalf("materialized content = %q, want %q", gotContent, manifestBytes)
	}
	if crossMat := doJSONRequest(srv, http.MethodGet, "/api/v1/update-worker/runs/"+planRunID.String()+"/materialize", nil, map[string]string{"Authorization": "Bearer " + wBodyB.Token}); crossMat.Code != http.StatusConflict {
		t.Fatalf("cross-worker materialize status = %d, want 409", crossMat.Code)
	}

	// 3. Plan phase MUST reject brokered credentials (403) with zero GitHub calls.
	if credPlan := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+planRunID.String()+"/credentials", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token}); credPlan.Code != http.StatusForbidden || apiErrorCode(t, credPlan) != "plan_credentials_forbidden" {
		t.Fatalf("plan credential mint = %d (%s), want 403 plan_credentials_forbidden", credPlan.Code, credPlan.Body.String())
	}
	mu.Lock()
	if len(mints) != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 GitHub mints during plan phase, got %d", len(mints))
	}
	mu.Unlock()

	// 4. Complete plan -> approve -> claim apply -> mint scoped PR-write token -> revoke explicitly.
	cands := []updatecontract.PlanCandidate{
		{PackageName: "lodash", Ecosystem: "npm", FromVersion: "4.17.20", ToVersion: "4.17.21", UpdateType: "patch", Branch: "renovate/lodash", SourcePath: "package.json"},
	}
	planArt := updatecontract.PlanArtifact{Schema: updatecontract.PlanArtifactSchema, Candidates: cands}
	planDigest, _ := planArt.ComputePlanDigest()
	now := time.Now().UTC()
	completePlan := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+planRunID.String()+"/result", updatecontract.ResultEnvelope{
		Contract: updatecontract.Version, UpdateRequestID: claimPlan.Work.UpdateRequestID, UpdateRunID: planRunID,
		OrgID: user.OrgID, Phase: updatecontract.PhasePlan, InputDigest: claimPlan.Work.InputDigest,
		Status: updatecontract.ResultSucceeded, Engine: claimPlan.Work.Engine, StartedAt: now.Add(-time.Second), FinishedAt: now,
		PlanDigest: planDigest, Plan: &planArt,
	}, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	if completePlan.Code != http.StatusOK {
		t.Fatalf("complete plan = %d: %s", completePlan.Code, completePlan.Body.String())
	}
	if appRec := doJSONRequest(srv, http.MethodPost, "/api/v1/update-requests/"+claimPlan.Work.UpdateRequestID.String()+"/approve", map[string]any{"plan_digest": planDigest}, nil, cookie); appRec.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", appRec.Code, appRec.Body.String())
	}
	claimApplyRec := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	var claimApply struct {
		Work *updatecontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(claimApplyRec.Body.Bytes(), &claimApply)
	if claimApply.Work == nil || claimApply.Work.Phase != updatecontract.PhaseApply {
		t.Fatalf("expected apply work, got %s", claimApplyRec.Body.String())
	}
	applyRunID := claimApply.Work.UpdateRunID

	credApply := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+applyRunID.String()+"/credentials", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	if credApply.Code != http.StatusCreated {
		t.Fatalf("apply credential mint = %d: %s", credApply.Code, credApply.Body.String())
	}
	var issuedApply struct {
		Grant       store.CredentialGrant `json:"grant"`
		Token       string                `json:"token"`
		Repository  string                `json:"repository"`
		Permissions map[string]string     `json:"permissions"`
	}
	_ = json.Unmarshal(credApply.Body.Bytes(), &issuedApply)
	if issuedApply.Token != "ghs_broker_tok_1" || issuedApply.Repository != proj.RepoFullName ||
		issuedApply.Permissions["contents"] != "write" || issuedApply.Permissions["pull_requests"] != "write" ||
		issuedApply.Permissions["workflows"] != "" {
		t.Fatalf("unexpected apply issued credential: %+v", issuedApply)
	}
	// Duplicate mint while active -> 409.
	if dup := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+applyRunID.String()+"/credentials", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token}); dup.Code != http.StatusConflict || apiErrorCode(t, dup) != "credential_grant_exists" {
		t.Fatalf("duplicate mint = %d (%s), want 409 credential_grant_exists", dup.Code, dup.Body.String())
	}
	// Explicit worker revoke calls DELETE /installation/token and wipes DB ciphertext.
	revRec := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+applyRunID.String()+"/credentials/revoke", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	if revRec.Code != http.StatusOK || !strings.Contains(revRec.Body.String(), `"revoked":true`) {
		t.Fatalf("explicit revoke = %d: %s", revRec.Code, revRec.Body.String())
	}
	var ctLen int
	if err := st.Pool().QueryRow(ctx, `SELECT octet_length(token_ciphertext) FROM credential_grants WHERE id=$1`, issuedApply.Grant.ID).Scan(&ctLen); err != nil || ctLen != 0 {
		t.Fatalf("ciphertext not wiped on explicit revoke: ctLen=%d err=%v", ctLen, err)
	}

	// Cancel first apply request so second test request can run cleanly.
	_ = doJSONRequest(srv, http.MethodPost, "/api/v1/update-requests/"+claimApply.Work.UpdateRequestID.String()+"/cancel", map[string]any{"reason": "done"}, nil, cookie)

	// 5. Operator cancel auto-revokes active update credential grant.
	q2 := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/updates/plan", map[string]any{"policy": map[string]any{}}, nil, cookie)
	var q2Body struct {
		UpdateRequest store.UpdateRequest `json:"update_request"`
	}
	_ = json.Unmarshal(q2.Body.Bytes(), &q2Body)
	cp2 := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	var cw2 struct {
		Work *updatecontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(cp2.Body.Bytes(), &cw2)
	_ = doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+cw2.Work.UpdateRunID.String()+"/result", updatecontract.ResultEnvelope{
		Contract: updatecontract.Version, UpdateRequestID: cw2.Work.UpdateRequestID, UpdateRunID: cw2.Work.UpdateRunID,
		OrgID: user.OrgID, Phase: updatecontract.PhasePlan, InputDigest: cw2.Work.InputDigest,
		Status: updatecontract.ResultSucceeded, Engine: cw2.Work.Engine, StartedAt: now, FinishedAt: now.Add(time.Second),
		PlanDigest: planDigest, Plan: &planArt,
	}, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	_ = doJSONRequest(srv, http.MethodPost, "/api/v1/update-requests/"+cw2.Work.UpdateRequestID.String()+"/approve", map[string]any{"plan_digest": planDigest}, nil, cookie)
	ca2 := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	var ca2W struct {
		Work *updatecontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(ca2.Body.Bytes(), &ca2W)
	c2Mint := doJSONRequest(srv, http.MethodPost, "/api/v1/update-worker/runs/"+ca2W.Work.UpdateRunID.String()+"/credentials", nil, map[string]string{"Authorization": "Bearer " + wBodyA.Token})
	if c2Mint.Code != http.StatusCreated {
		t.Fatalf("mint 2 = %d: %s", c2Mint.Code, c2Mint.Body.String())
	}
	var c2Body struct {
		Grant store.CredentialGrant `json:"grant"`
	}
	_ = json.Unmarshal(c2Mint.Body.Bytes(), &c2Body)
	if canRec := doJSONRequest(srv, http.MethodPost, "/api/v1/update-requests/"+cw2.Work.UpdateRequestID.String()+"/cancel", map[string]any{"reason": "abort apply"}, nil, cookie); canRec.Code != http.StatusOK {
		t.Fatalf("cancel apply = %d: %s", canRec.Code, canRec.Body.String())
	}
	var revReason string
	if err := st.Pool().QueryRow(ctx, `SELECT revoke_reason FROM credential_grants WHERE id=$1`, c2Body.Grant.ID).Scan(&revReason); err != nil || revReason != "request_cancelled" {
		t.Fatalf("cancel did not auto-revoke update grant: reason=%q err=%v", revReason, err)
	}

	// 6. Scan worker credential tests: none fails 403; brokered-read-only mints contents:read and auto-revokes on cancel.
	createScanReq := func(credMode string) uuid.UUID {
		iso := scancontract.IsolationPolicy{
			DisposableWorkspace: true, NetworkPolicy: "controlled-egress", CredentialMode: credMode,
			AllowedEgress: []string{"api.osv.dev"}, ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 512, MaxPIDs: 64,
			MaxCPUMillicores: 1000, MaxDiskMiB: 256,
		}
		target := scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snap.ID, Reference: snap.CommitSHA}
		engine := scancontract.EngineSpec{Name: "osv-scanner", Version: "2.3.1", ConfigSHA256: strings.Repeat("c", 64)}
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-requests", map[string]any{
			"project_id": proj.ID, "scan_type": "dependency-vulnerabilities", "target": target,
			"engine": engine, "input_artifacts": []any{}, "isolation": iso,
			"timeout_seconds": 120, "priority": 50, "idempotency_key": "scan-cred-" + uuid.NewString(),
		}, nil, cookie)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create scan request (%s) = %d: %s", credMode, rec.Code, rec.Body.String())
		}
		var body struct {
			ScanRequest store.ScanRequest `json:"scan_request"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return body.ScanRequest.ID
	}

	_ = createScanReq("none")
	claimS1 := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{"Authorization": "Bearer " + swBody.Token})
	var s1W struct {
		Work *scancontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(claimS1.Body.Bytes(), &s1W)
	if s1W.Work == nil {
		t.Fatalf("expected claimed scan 1")
	}
	if s1Cred := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+s1W.Work.ScanRunID.String()+"/credentials", nil, map[string]string{"Authorization": "Bearer " + swBody.Token}); s1Cred.Code != http.StatusForbidden || apiErrorCode(t, s1Cred) != "credential_mode_forbidden" {
		t.Fatalf("scan none mode credential = %d (%s), want 403 credential_mode_forbidden", s1Cred.Code, s1Cred.Body.String())
	}
	_ = doJSONRequest(srv, http.MethodPost, "/api/v1/scan-requests/"+s1W.Work.ScanRequestID.String()+"/cancel", nil, nil, cookie)
	if termS1 := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+s1W.Work.ScanRunID.String()+"/result", scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: s1W.Work.ScanRequestID, ScanRunID: s1W.Work.ScanRunID,
		OrgID: s1W.Work.OrgID, InputDigest: s1W.Work.InputDigest, Status: scancontract.ResultCancelled,
		Engine:             scancontract.EngineEvidence{Name: s1W.Work.Engine.Name, Version: s1W.Work.Engine.Version, ConfigSHA256: s1W.Work.Engine.ConfigSHA256},
		StartedAt:          time.Now().UTC(),
		FinishedAt:         time.Now().UTC(),
		CancellationReason: "cancelled after 403 check",
	}, map[string]string{"Authorization": "Bearer " + swBody.Token}); termS1.Code != http.StatusOK {
		t.Fatalf("complete cancelled scan 1 = %d: %s", termS1.Code, termS1.Body.String())
	}

	s2ReqID := createScanReq("brokered-read-only")
	claimS2 := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{"Authorization": "Bearer " + swBody.Token})
	var s2W struct {
		Work *scancontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(claimS2.Body.Bytes(), &s2W)
	if s2W.Work == nil || s2W.Work.ScanRequestID != s2ReqID {
		t.Fatalf("expected claimed scan 2, got %s", claimS2.Body.String())
	}
	s2Cred := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+s2W.Work.ScanRunID.String()+"/credentials", nil, map[string]string{"Authorization": "Bearer " + swBody.Token})
	if s2Cred.Code != http.StatusCreated {
		t.Fatalf("scan brokered-read-only mint = %d: %s", s2Cred.Code, s2Cred.Body.String())
	}
	var s2Issued struct {
		Grant       store.CredentialGrant `json:"grant"`
		Token       string                `json:"token"`
		Permissions map[string]string     `json:"permissions"`
	}
	_ = json.Unmarshal(s2Cred.Body.Bytes(), &s2Issued)
	if s2Issued.Permissions["contents"] != "read" || len(s2Issued.Permissions) != 1 {
		t.Fatalf("expected contents:read only on scan token, got %+v", s2Issued.Permissions)
	}
	_ = doJSONRequest(srv, http.MethodPost, "/api/v1/scan-requests/"+s2ReqID.String()+"/cancel", nil, nil, cookie)
	if err := st.Pool().QueryRow(ctx, `SELECT revoke_reason FROM credential_grants WHERE id=$1`, s2Issued.Grant.ID).Scan(&revReason); err != nil || revReason != "request_cancelled" {
		t.Fatalf("scan cancel did not auto-revoke grant: reason=%q err=%v", revReason, err)
	}

	mu.Lock()
	if len(mints) != 3 || len(revokedTokens) != 3 {
		mu.Unlock()
		t.Fatalf("expected 3 mints and 3 GitHub revocations, got mints=%d revocations=%d", len(mints), len(revokedTokens))
	}
	mu.Unlock()

	// 7. GET /credential-grants returns secret-free audit records.
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/credential-grants?worker_kind=update&limit="+strconv.Itoa(20), nil, nil, cookie)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /credential-grants = %d: %s", listRec.Code, listRec.Body.String())
	}
	bodyStr := listRec.Body.String()
	for _, secretTerm := range []string{"ghs_broker_tok", "token_sha256", "token_ciphertext", `"token":`} {
		if strings.Contains(bodyStr, secretTerm) {
			t.Fatalf("GET /credential-grants leaked %q: %s", secretTerm, bodyStr)
		}
	}
}
