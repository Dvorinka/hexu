//go:build dbtest

package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func makeDBTestArchive(t *testing.T, gzipped bool, entries []struct {
	name     string
	typeflag byte
	body     string
	linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Typeflag: tf, Linkname: e.linkname}
		if tf == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = tw.Close()
	if !gzipped {
		return buf.Bytes()
	}
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write(buf.Bytes())
	_ = gw.Close()
	return gz.Bytes()
}

func TestFullRepositoryArchiveAndGitHubTarballScansDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM scan_runs WHERE org_id=$1`, user.OrgID)
	})

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	pemCT, pemNonce, _ := cipher.Encrypt(pemText)
	secCT, secNonce, _ := cipher.Encrypt("webhook-secret")

	commitSHA := strings.Repeat("f", 40)
	var mu sync.Mutex
	codeloadAuthSeen := "unset"
	ghArchive := makeDBTestArchive(t, true, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "octo-fullrepo-" + commitSHA + "/.git/HEAD", body: "ref: refs/heads/main\n"},
		{name: "octo-fullrepo-" + commitSHA + "/infra/main.tf", body: "resource \"aws_s3_bucket\" \"b\" {}\n"},
	})
	codeloadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		codeloadAuthSeen = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ghArchive)
	}))
	defer codeloadSrv.Close()

	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/888/access_tokens":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_tarball_secret",
				"expires_at": time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/octo/") && strings.HasSuffix(r.URL.Path, "/tarball/"+commitSHA):
			if r.Header.Get("Authorization") != "Bearer ghs_tarball_secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, codeloadSrv.URL+"/archive.tar.gz", http.StatusFound)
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
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, GitHubAPIURL: mockGH.URL}, st, cipher, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	appRow, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: user.OrgID, AppID: 88801, Slug: "hexu-full-" + uuid.NewString()[:6],
		Name: "HEXU FullRepo Test", PEMCiphertext: pemCT, PEMNonce: pemNonce,
		SecretCiphertext: secCT, SecretNonce: secNonce, HTMLURL: mockGH.URL, CreatedBy: user.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	instID := int64(888)
	conn, err := st.UpsertConnection(ctx, store.Connection{
		OrgID: user.OrgID, Provider: "github", Status: "connected", GitHubAppID: &appRow.ID,
		InstallationID: &instID, AccountLogin: "octo", AccountType: "Organization",
		RepositorySelection: "selected", Capabilities: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("UpsertConnection: %v", err)
	}
	slug := "fullrepo-" + uuid.NewString()[:6]
	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID: user.OrgID, ConnectionID: &conn.ID, Slug: slug, Name: slug, Provider: "github",
		RepoFullName: "octo/" + slug, DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	pkgSize := int64(2)
	if _, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: user.OrgID, ProjectID: proj.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: commitSHA, TreeSHA: strings.Repeat("e", 40),
	}, []store.RepositoryFileEntry{
		{Path: "package.json", EntryType: "blob", Mode: "100644", SizeBytes: &pkgSize, BlobSHA: strings.Repeat("1", 40), Ecosystem: "npm", FileKind: "manifest"},
	}); err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}

	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "fullrepo-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"scan_types": []string{"secret-detection", "misconfiguration-detection"}},
	}, nil, cookie)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register worker = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)

	// 1. Unsafe traversal archive must fail 400 invalid_archive.
	badArchive := makeDBTestArchive(t, false, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{{name: "../evil.env", body: "x"}})
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans/archive?scan_type=secret-detection", bytes.NewReader(badArchive))
	badReq.AddCookie(cookie)
	badRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest || apiErrorCode(t, badRec) != "invalid_archive" {
		t.Fatalf("traversal archive = %d: %s", badRec.Code, badRec.Body.String())
	}

	// 2. Valid .tar.gz upload sanitizes symlinks/.git and queues filesystem-archive secret scan.
	goodArchive := makeDBTestArchive(t, true, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: ".git/HEAD", body: "ref: refs/heads/main\n"},
		{name: "docs/sym", typeflag: tar.TypeSymlink, linkname: "../README.md"},
		{name: "src/app.env", body: "SECRET_KEY=dbtest_secret_fixture\n"},
	})
	upReq := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans/archive?scan_type=secret-detection", bytes.NewReader(goodArchive))
	upReq.AddCookie(cookie)
	upRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("archive scan upload = %d: %s", upRec.Code, upRec.Body.String())
	}
	var upResp struct {
		ScanRequest store.ScanRequest `json:"scan_request"`
		Archive     struct {
			SHA256          string `json:"sha256"`
			FileCount       int    `json:"file_count"`
			SkippedSpecial  int    `json:"skipped_special"`
			SkippedMetadata int    `json:"skipped_metadata"`
		} `json:"archive"`
	}
	_ = json.Unmarshal(upRec.Body.Bytes(), &upResp)
	if upResp.Archive.FileCount != 1 || upResp.Archive.SkippedSpecial != 1 || upResp.Archive.SkippedMetadata != 1 {
		t.Fatalf("unexpected archive summary: %+v", upResp.Archive)
	}

	// Worker claims filesystem-archive work and downloads input archive via /artifacts/input.
	claimRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{
		"Authorization": "Bearer " + regResp.Token,
	})
	if claimRec.Code != http.StatusOK {
		t.Fatalf("claim = %d: %s", claimRec.Code, claimRec.Body.String())
	}
	var claimed struct {
		Work *scancontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(claimRec.Body.Bytes(), &claimed)
	work := claimed.Work
	if work.Target.Kind != scancontract.TargetFilesystemArchive || len(work.InputArtifacts) != 1 || work.InputArtifacts[0].SHA256 != upResp.Archive.SHA256 {
		t.Fatalf("unexpected filesystem-archive work envelope: %+v", work)
	}

	dlIn := doJSONRequest(srv, http.MethodGet,
		fmt.Sprintf("/api/v1/scan-worker/runs/%s/artifacts/input?key=%s&sha256=%s",
			work.ScanRunID, url.QueryEscape(work.InputArtifacts[0].Key), url.QueryEscape(work.InputArtifacts[0].SHA256)),
		nil, map[string]string{"Authorization": "Bearer " + regResp.Token})
	if dlIn.Code != http.StatusOK || dlIn.Body.Len() == 0 {
		t.Fatalf("download leased archive = %d", dlIn.Code)
	}
	inSum := sha256.Sum256(dlIn.Body.Bytes())
	if hex.EncodeToString(inSum[:]) != upResp.Archive.SHA256 {
		t.Fatalf("downloaded archive digest mismatch")
	}

	// Submitting narrow manifest scope against filesystem-archive must reject 422.
	uploadOne := func(runID uuid.UUID, kind scancontract.ArtifactKind, filename, schema string, payload []byte) scancontract.ArtifactRef {
		sum := sha256.Sum256(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/scan-worker/runs/"+runID.String()+"/artifacts", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+regResp.Token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Hexu-Artifact-Kind", string(kind))
		req.Header.Set("X-Hexu-Artifact-Key", artifacts.RunKeyPrefix(user.OrgID, runID)+filename)
		req.Header.Set("X-Hexu-Artifact-SHA256", hex.EncodeToString(sum[:]))
		req.Header.Set("X-Hexu-Artifact-Size-Bytes", strconv.Itoa(len(payload)))
		if schema != "" {
			req.Header.Set("X-Hexu-Artifact-Schema", schema)
		}
		rec := httptest.NewRecorder()
		srv.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("upload artifact %s = %d: %s", filename, rec.Code, rec.Body.String())
		}
		var out struct {
			Artifact scancontract.ArtifactRef `json:"artifact"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Artifact
	}

	narrowNorm, _ := json.Marshal(evidence.NormalizedObservations{
		Schema: evidence.ObservationsSchema, ScanType: string(scancontract.ScanSecretDetection),
		InputScope: evidence.InputScopeDependencyAndRecognizedConfig, Observations: []evidence.NormalizedObservation{},
	})
	rawBytes := []byte(`{"SchemaVersion":2,"Results":[]}`)
	nRawRef := uploadOne(work.ScanRunID, scancontract.ArtifactRawOutput, "raw.json", "trivy-json/v2-secret-redacted", rawBytes)
	nNormRef := uploadOne(work.ScanRunID, scancontract.ArtifactNormalizedOutput, "norm-narrow.json", evidence.ObservationsSchema, narrowNorm)
	badScopeRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/result", scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: work.ScanRequestID, ScanRunID: work.ScanRunID, OrgID: work.OrgID,
		InputDigest: work.InputDigest, Status: scancontract.ResultSucceeded,
		Engine:    scancontract.EngineEvidence{Name: work.Engine.Name, Version: work.Engine.Version, ConfigSHA256: work.Engine.ConfigSHA256},
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(),
		RawOutput: &nRawRef, NormalizedOutput: &nNormRef, Summary: scancontract.ScanSummary{},
	}, map[string]string{"Authorization": "Bearer " + regResp.Token})
	if badScopeRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched narrow scope on filesystem-archive = %d: %s, want 422", badScopeRec.Code, badScopeRec.Body.String())
	}

	// Submitting full-repository scope succeeds and persists evidence.input_scope="full-repository".
	fullNorm, _ := json.Marshal(evidence.NormalizedObservations{
		Schema: evidence.ObservationsSchema, ScanType: string(scancontract.ScanSecretDetection),
		InputScope: evidence.InputScopeFullRepository,
		Observations: []evidence.NormalizedObservation{{
			ID: "generic-api-key", Kind: "secret", Category: "Generic", Title: "Generic Secret",
			Severity: "HIGH", SourcePath: "src/app.env", StartLine: 1, EndLine: 1, Offset: 10, RedactedMatch: "[redacted]",
		}},
	})
	fNormRef := uploadOne(work.ScanRunID, scancontract.ArtifactNormalizedOutput, "norm-full.json", evidence.ObservationsSchema, fullNorm)
	okResRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/result", scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: work.ScanRequestID, ScanRunID: work.ScanRunID, OrgID: work.OrgID,
		InputDigest: work.InputDigest, Status: scancontract.ResultSucceeded,
		Engine:    scancontract.EngineEvidence{Name: work.Engine.Name, Version: work.Engine.Version, ConfigSHA256: work.Engine.ConfigSHA256},
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(),
		RawOutput: &nRawRef, NormalizedOutput: &fNormRef, Summary: scancontract.ScanSummary{FindingCount: 1},
	}, map[string]string{"Authorization": "Bearer " + regResp.Token})
	if okResRec.Code != http.StatusOK {
		t.Fatalf("complete archive scan = %d: %s", okResRec.Code, okResRec.Body.String())
	}

	obsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests/"+work.ScanRequestID.String()+"/observations", nil, nil, cookie)
	if obsRec.Code != http.StatusOK {
		t.Fatalf("GET observations = %d: %s", obsRec.Code, obsRec.Body.String())
	}
	var obsResp struct {
		Evidence store.ScanEvidence `json:"evidence"`
	}
	_ = json.Unmarshal(obsRec.Body.Bytes(), &obsResp)
	if obsResp.Evidence.InputScope != evidence.InputScopeFullRepository || obsResp.Evidence.FindingCount != 1 {
		t.Fatalf("unexpected persisted archive scan evidence: %+v", obsResp.Evidence)
	}

	// 3. GitHub tarball full-repository trigger downloads tarball via installation token, strips Auth across host redirect, and queues filesystem-archive misconfig scan.
	ghReqRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans?scan_type=misconfiguration-detection&scope=full-repository", nil, nil, cookie)
	if ghReqRec.Code != http.StatusCreated {
		t.Fatalf("POST /scans?scope=full-repository = %d: %s", ghReqRec.Code, ghReqRec.Body.String())
	}
	var ghScanResp struct {
		ScanRequest store.ScanRequest `json:"scan_request"`
	}
	_ = json.Unmarshal(ghReqRec.Body.Bytes(), &ghScanResp)
	if !strings.Contains(string(ghScanResp.ScanRequest.Target), string(scancontract.TargetFilesystemArchive)) {
		t.Fatalf("expected filesystem-archive target in GitHub full-repo scan: %s", ghScanResp.ScanRequest.Target)
	}
	mu.Lock()
	seenAuth := codeloadAuthSeen
	mu.Unlock()
	if seenAuth != "" {
		t.Fatalf("Authorization header leaked to codeload redirect server: %q", seenAuth)
	}

	// Reject snapshot-target secret scan submitting full-repository scope (422).
	snapScanRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans?scan_type=secret-detection", nil, nil, cookie)
	if snapScanRec.Code != http.StatusCreated {
		t.Fatalf("start snapshot secret scan = %d: %s", snapScanRec.Code, snapScanRec.Body.String())
	}
	var snapClaimResp struct {
		Work *scancontract.WorkEnvelope `json:"work"`
	}
	snapClaimRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{
		"Authorization": "Bearer " + regResp.Token,
	})
	_ = json.Unmarshal(snapClaimRec.Body.Bytes(), &snapClaimResp)
	// Queue order: misconfig (GH) was queued before snap secret; clear that single-slot run cleanly before claiming snap secret.
	if snapClaimResp.Work != nil && snapClaimResp.Work.ScanType == scancontract.ScanMisconfiguration {
		mw := snapClaimResp.Work
		if clearRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+mw.ScanRunID.String()+"/result", scancontract.ResultEnvelope{
			Contract: scancontract.Version, ScanRequestID: mw.ScanRequestID, ScanRunID: mw.ScanRunID, OrgID: mw.OrgID,
			InputDigest: mw.InputDigest, Status: scancontract.ResultFailed,
			Engine:    scancontract.EngineEvidence{Name: mw.Engine.Name, Version: mw.Engine.Version, ConfigSHA256: mw.Engine.ConfigSHA256},
			StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(),
			Errors: []scancontract.ScanError{{Code: "test_clear_slot", Message: "clear single-slot worker", Retryable: false}},
		}, map[string]string{"Authorization": "Bearer " + regResp.Token}); clearRec.Code != http.StatusOK {
			t.Fatalf("clear misconfig slot = %d: %s", clearRec.Code, clearRec.Body.String())
		}
		snapClaimRec = doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{
			"Authorization": "Bearer " + regResp.Token,
		})
		_ = json.Unmarshal(snapClaimRec.Body.Bytes(), &snapClaimResp)
	}
	if snapClaimResp.Work == nil || snapClaimResp.Work.Target.Kind != scancontract.TargetRepositorySnapshot {
		t.Fatalf("expected snapshot-target claim, got %+v", snapClaimResp.Work)
	}
	snapWork := snapClaimResp.Work
	sRawRef := uploadOne(snapWork.ScanRunID, scancontract.ArtifactRawOutput, "raw.json", "trivy-json/v2-secret-redacted", rawBytes)
	sBadNorm := uploadOne(snapWork.ScanRunID, scancontract.ArtifactNormalizedOutput, "norm-bad-full.json", evidence.ObservationsSchema, fullNorm)
	snapRejectRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+snapWork.ScanRunID.String()+"/result", scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: snapWork.ScanRequestID, ScanRunID: snapWork.ScanRunID, OrgID: snapWork.OrgID,
		InputDigest: snapWork.InputDigest, Status: scancontract.ResultSucceeded,
		Engine:    scancontract.EngineEvidence{Name: snapWork.Engine.Name, Version: snapWork.Engine.Version, ConfigSHA256: snapWork.Engine.ConfigSHA256},
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(),
		RawOutput: &sRawRef, NormalizedOutput: &sBadNorm, Summary: scancontract.ScanSummary{FindingCount: 1},
	}, map[string]string{"Authorization": "Bearer " + regResp.Token})
	if snapRejectRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("repository-snapshot accepting full-repository scope = %d: %s, want 422", snapRejectRec.Code, snapRejectRec.Body.String())
	}
}
