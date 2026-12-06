//go:build dbtest

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

type dbTestS3Server struct {
	server *httptest.Server
	bucket string
	mu     sync.Mutex
	objs   map[string][]byte
}

func newDBTestS3Server(t *testing.T, bucket string) *dbTestS3Server {
	t.Helper()
	m := &dbTestS3Server{bucket: bucket, objs: make(map[string][]byte)}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") || r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		prefix := "/" + m.bucket + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, prefix)
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != r.Header.Get("X-Amz-Content-Sha256") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		m.mu.Lock()
		defer m.mu.Unlock()
		switch r.Method {
		case http.MethodHead:
			data, ok := m.objs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := m.objs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case http.MethodPut:
			if r.Header.Get("If-None-Match") == "*" {
				if _, exists := m.objs[key]; exists {
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
			}
			m.objs[key] = append([]byte(nil), body...)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func TestObjectStoreArtifactBackendEndToEndAndMigrationDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM scan_runs WHERE org_id=$1`, user.OrgID)
	})

	s3Mock := newDBTestS3Server(t, "hexu-dbtest-bucket")
	s3Cfg := &artifacts.S3Config{
		Endpoint:          s3Mock.server.URL,
		Bucket:            "hexu-dbtest-bucket",
		Region:            "us-east-1",
		AccessKeyID:       "DBTESTKEY",
		SecretAccessKey:   "dbtest-secret-key-0123456789",
		KeyPrefix:         "hexu/dbtest",
		PathStyle:         true,
		AllowInsecureHTTP: true,
	}
	s3Only, err := artifacts.OpenWithConfig(artifacts.Config{
		DefaultStorage: artifacts.StorageObjectStore,
		S3:             s3Cfg,
	})
	if err != nil {
		t.Fatalf("OpenWithConfig object-store only: %v", err)
	}
	defer func() { _ = s3Only.Close() }()

	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, OTELServiceName: "hexu-api"}, st, nil, zap.NewNop(), s3Only)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)
	proj := seedUpdateProjectWithSnapshot(t, st, user, "s3-art", false)

	// Register worker for sbom-analysis + dependency-vulnerabilities.
	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "s3-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"scan_types": []string{"dependency-vulnerabilities", "sbom-analysis"}},
	}, nil, cookie)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register scan worker = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)

	// Seed an object-store input artifact directly via s3Only.
	inputBytes := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`)
	inputSum := sha256.Sum256(inputBytes)
	inputKey := artifacts.OrgKeyPrefix(user.OrgID) + "inputs/" + uuid.NewString() + "-sbom.cdx.json"
	inputRef := scancontract.ArtifactRef{
		Kind:      scancontract.ArtifactInputSBOM,
		Storage:   artifacts.StorageObjectStore,
		Key:       inputKey,
		SHA256:    hex.EncodeToString(inputSum[:]),
		SizeBytes: int64(len(inputBytes)),
		MediaType: "application/json",
	}
	if _, _, err := s3Only.Put(ctx, inputRef, bytes.NewReader(inputBytes)); err != nil {
		t.Fatalf("Put object-store input: %v", err)
	}

	engine := scancontract.EngineSpec{Name: "osv-scanner", Version: "2.3.1", ConfigSHA256: strings.Repeat("a", 64)}
	target := scancontract.ScanTarget{Kind: scancontract.TargetSBOM, Reference: inputRef.SHA256}
	iso := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "artifact-only", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 32, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
	}

	// Unconfigured control-plane input storage must reject cleanly with 400.
	cpBad := inputRef
	cpBad.Storage = artifacts.StorageControlPlane
	badReqRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-requests", map[string]any{
		"project_id": proj.ID, "scan_type": "dependency-vulnerabilities",
		"target": target, "engine": engine, "isolation": iso,
		"input_artifacts": []scancontract.ArtifactRef{cpBad},
		"idempotency_key": "s3-cp-bad-" + uuid.NewString(), "priority": 100, "timeout_seconds": 120,
	}, nil, cookie)
	if badReqRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unconfigured control-plane input, got %d: %s", badReqRec.Code, badReqRec.Body.String())
	}

	// Valid object-store input request queues cleanly.
	okReqRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-requests", map[string]any{
		"project_id": proj.ID, "scan_type": "dependency-vulnerabilities",
		"target": target, "engine": engine, "isolation": iso,
		"input_artifacts": []scancontract.ArtifactRef{inputRef},
		"idempotency_key": "s3-ok-" + uuid.NewString(), "priority": 100, "timeout_seconds": 120,
	}, nil, cookie)
	if okReqRec.Code != http.StatusCreated {
		t.Fatalf("create object-store scan request = %d: %s", okReqRec.Code, okReqRec.Body.String())
	}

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

	// Worker downloads leased input artifact served from S3.
	inDL := doJSONRequest(srv, http.MethodGet,
		fmt.Sprintf("/api/v1/scan-worker/runs/%s/artifacts/input?key=%s&sha256=%s", work.ScanRunID, inputRef.Key, inputRef.SHA256),
		nil, map[string]string{"Authorization": "Bearer " + regResp.Token})
	if inDL.Code != http.StatusOK || !bytes.Equal(inDL.Body.Bytes(), inputBytes) {
		t.Fatalf("download leased S3 input = %d body=%q", inDL.Code, inDL.Body.String())
	}

	// Explicit unconfigured X-Hexu-Artifact-Storage: control-plane fails 501.
	badUploadReq := httptest.NewRequest(http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/artifacts", bytes.NewReader([]byte(`{}`)))
	badUploadReq.Header.Set("Authorization", "Bearer "+regResp.Token)
	badUploadReq.Header.Set("Content-Type", "application/json")
	badUploadReq.Header.Set("X-Hexu-Artifact-Kind", "raw-output")
	badUploadReq.Header.Set("X-Hexu-Artifact-Storage", "control-plane")
	badUploadReq.Header.Set("X-Hexu-Artifact-Key", artifacts.RunKeyPrefix(user.OrgID, work.ScanRunID)+"raw.json")
	emptySum := sha256.Sum256([]byte(`{}`))
	badUploadReq.Header.Set("X-Hexu-Artifact-SHA256", hex.EncodeToString(emptySum[:]))
	badUploadReq.Header.Set("X-Hexu-Artifact-Size-Bytes", "2")
	badUploadRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(badUploadRec, badUploadReq)
	if badUploadRec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 for unconfigured X-Hexu-Artifact-Storage, got %d: %s", badUploadRec.Code, badUploadRec.Body.String())
	}

	// Upload raw and normalized artifacts (defaulting to server's object-store) and complete run.
	rawData := []byte(`{"scanner":"s3-proof"}`)
	normData, _ := json.Marshal(evidence.NormalizedOutput{
		Schema:    evidence.NormalizedSchema,
		ScanType:  string(scancontract.ScanDependencyVulnerabilities),
		Packages:  []evidence.NormalizedPackage{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", SourcePath: "package.json", SourceType: "lockfile"}},
		Findings:  []evidence.NormalizedFinding{},
		Truncated: false,
	})
	rawRef, normRef := uploadScanArtifactsForTest(t, srv, regResp.Token, work.ScanRunID, work.OrgID, rawData, normData)
	if rawRef.Storage != artifacts.StorageObjectStore || normRef.Storage != artifacts.StorageObjectStore {
		t.Fatalf("expected worker uploads to use object-store, got raw=%q norm=%q", rawRef.Storage, normRef.Storage)
	}

	resRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/result", scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: work.ScanRequestID, ScanRunID: work.ScanRunID, OrgID: work.OrgID,
		InputDigest: work.InputDigest, Status: scancontract.ResultSucceeded,
		Engine:    scancontract.EngineEvidence{Name: engine.Name, Version: engine.Version, ConfigSHA256: engine.ConfigSHA256},
		StartedAt: time.Now().UTC().Add(-time.Second), FinishedAt: time.Now().UTC(),
		RawOutput: &rawRef, NormalizedOutput: &normRef,
		Summary: scancontract.ScanSummary{PackageCount: 1},
	}, map[string]string{"Authorization": "Bearer " + regResp.Token})
	if resRec.Code != http.StatusOK {
		t.Fatalf("complete S3 scan run = %d: %s", resRec.Code, resRec.Body.String())
	}

	// Import external CycloneDX SBOM -> persisted under object-store.
	sbomBody := []byte(`{
		"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
		"metadata":{"component":{"type":"application","name":"s3-app","version":"1.0.0","purl":"pkg:generic/s3-app@1.0.0"}},
		"components":[{"type":"library","name":"express","version":"4.21.0","purl":"pkg:npm/express@4.21.0"}]
	}`)
	importReq := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/sboms/import", bytes.NewReader(sbomBody))
	importReq.AddCookie(cookie)
	importRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(importRec, importReq)
	if importRec.Code != http.StatusCreated {
		t.Fatalf("SBOM import to object-store = %d: %s", importRec.Code, importRec.Body.String())
	}
	var importedResp struct {
		ScanRequest struct {
			ID uuid.UUID `json:"id"`
		} `json:"scan_request"`
	}
	_ = json.Unmarshal(importRec.Body.Bytes(), &importedResp)
	importedArts, err := st.ScanArtifacts(ctx, user.OrgID, importedResp.ScanRequest.ID)
	if err != nil || len(importedArts) < 2 {
		t.Fatalf("imported artifacts = %v, err=%v", importedArts, err)
	}
	for _, a := range importedArts {
		if a.Storage != artifacts.StorageObjectStore {
			t.Fatalf("imported SBOM artifact %s stored in %q, want object-store", a.Key, a.Storage)
		}
	}

	// Operator download streams verified S3 bytes, then fails closed 400 when S3 bytes are tampered.
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests/"+work.ScanRequestID.String(), nil, nil, cookie)
	var detail struct {
		Artifacts []struct {
			ID      uuid.UUID `json:"id"`
			Storage string    `json:"storage"`
			Key     string    `json:"key"`
			SHA256  string    `json:"sha256"`
		} `json:"artifacts"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &detail)
	var rawArtID uuid.UUID
	for _, a := range detail.Artifacts {
		if a.Key == rawRef.Key {
			rawArtID = a.ID
		}
	}
	if rawArtID == uuid.Nil {
		t.Fatalf("raw object-store artifact missing in detail response: %+v", detail.Artifacts)
	}
	dlPath := "/api/v1/scan-requests/" + work.ScanRequestID.String() + "/artifacts/" + rawArtID.String() + "/content"
	dlRec := doJSONRequest(srv, http.MethodGet, dlPath, nil, nil, cookie)
	if dlRec.Code != http.StatusOK || !bytes.Equal(dlRec.Body.Bytes(), rawData) || dlRec.Header().Get("X-HEXU-Artifact-SHA256") != rawRef.SHA256 {
		t.Fatalf("download object-store artifact = %d sha=%q body=%q", dlRec.Code, dlRec.Header().Get("X-HEXU-Artifact-SHA256"), dlRec.Body.String())
	}

	// Tamper underlying S3 bytes -> download fails closed 400 artifact_integrity.
	s3Mock.mu.Lock()
	s3Mock.objs["hexu/dbtest/"+rawRef.Key] = bytes.Repeat([]byte("X"), len(rawData))
	s3Mock.mu.Unlock()
	tamperRec := doJSONRequest(srv, http.MethodGet, dlPath, nil, nil, cookie)
	if tamperRec.Code != http.StatusBadRequest || apiErrorCode(t, tamperRec) != "artifact_integrity" {
		t.Fatalf("tampered download = %d: %s, want 400 artifact_integrity", tamperRec.Code, tamperRec.Body.String())
	}

	// Restore S3 bytes and prove dual-backend migration store reads BOTH control-plane and object-store.
	s3Mock.mu.Lock()
	s3Mock.objs["hexu/dbtest/"+rawRef.Key] = rawData
	s3Mock.mu.Unlock()
	dualStore, err := artifacts.OpenWithConfig(artifacts.Config{
		DefaultStorage: artifacts.StorageObjectStore,
		LocalDir:       t.TempDir(),
		S3:             s3Cfg,
	})
	if err != nil {
		t.Fatalf("OpenWithConfig dual: %v", err)
	}
	defer func() { _ = dualStore.Close() }()
	cpInput := []byte(`{"legacy":"local"}`)
	cpSum := sha256.Sum256(cpInput)
	cpRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactInput, Storage: artifacts.StorageControlPlane,
		Key: artifacts.OrgKeyPrefix(user.OrgID) + "legacy/in.json", SHA256: hex.EncodeToString(cpSum[:]),
		SizeBytes: int64(len(cpInput)), MediaType: "application/json",
	}
	if _, _, err := dualStore.Put(ctx, cpRef, bytes.NewReader(cpInput)); err != nil {
		t.Fatalf("Put legacy control-plane ref: %v", err)
	}
	dualSrv := New(&config.Config{Env: "development", SessionTTL: time.Hour, OTELServiceName: "hexu-api"}, st, nil, zap.NewNop(), dualStore)
	if err := dualStore.Verify(ctx, cpRef); err != nil {
		t.Fatalf("dualStore Verify control-plane: %v", err)
	}
	dualDL := doJSONRequest(dualSrv, http.MethodGet, dlPath, nil, nil, cookie)
	if dualDL.Code != http.StatusOK || !bytes.Equal(dualDL.Body.Bytes(), rawData) {
		t.Fatalf("dualSrv download object-store = %d", dualDL.Code)
	}

	// Observability status and Prometheus /metrics expose object-store backend without credential leakage.
	obsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/observability/status", nil, nil, cookie)
	if obsRec.Code != http.StatusOK {
		t.Fatalf("observability status = %d: %s", obsRec.Code, obsRec.Body.String())
	}
	if strings.Contains(obsRec.Body.String(), s3Cfg.AccessKeyID) || strings.Contains(obsRec.Body.String(), s3Cfg.SecretAccessKey) {
		t.Fatal("observability status leaked S3 credentials")
	}
	var obsBody struct {
		Observability struct {
			Backend    string `json:"artifact_storage_backend"`
			CPEnabled  bool   `json:"artifact_control_plane_enabled"`
			S3Enabled  bool   `json:"artifact_object_store_enabled"`
			S3Endpoint string `json:"artifact_object_store_endpoint"`
			S3Bucket   string `json:"artifact_object_store_bucket"`
		} `json:"observability"`
	}
	_ = json.Unmarshal(obsRec.Body.Bytes(), &obsBody)
	if obsBody.Observability.Backend != "object-store" || obsBody.Observability.CPEnabled || !obsBody.Observability.S3Enabled || obsBody.Observability.S3Bucket != "hexu-dbtest-bucket" {
		t.Fatalf("unexpected observability artifact state: %+v", obsBody.Observability)
	}

	metricsRec := doJSONRequest(dualSrv, http.MethodGet, "/metrics", nil, nil)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("/metrics = %d", metricsRec.Code)
	}
	mText := metricsRec.Body.String()
	if strings.Contains(mText, s3Cfg.SecretAccessKey) || strings.Contains(mText, s3Cfg.AccessKeyID) {
		t.Fatal("/metrics leaked S3 credentials")
	}
	for _, want := range []string{
		`hexu_artifact_storage_info{backend="object-store",control_plane_enabled="true",object_store_enabled="true"} 1`,
		`hexu_scan_artifacts_by_storage{storage="object-store"}`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/metrics missing %q:\n%s", want, mText)
		}
	}
}
