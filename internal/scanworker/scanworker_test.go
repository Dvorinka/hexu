package scanworker

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

func tarBytes(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := tar.NewWriter(&out)
	for name, body := range entries {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestExtractManifestTarWritesExactRegularFiles(t *testing.T) {
	dir := t.TempDir()
	archive := tarBytes(t, map[string]string{"package-lock.json": "lock", "services/api/go.mod": "mod"})
	count, err := extractManifestTar(archive, dir, 1024)
	if err != nil {
		t.Fatalf("extract manifest tar: %v", err)
	}
	if count != 2 {
		t.Fatalf("extracted %d files, want 2", count)
	}
	for name, want := range map[string]string{"package-lock.json": "lock", "services/api/go.mod": "mod"} {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil || string(got) != want {
			t.Fatalf("file %s = %q, %v; want %q", name, got, err, want)
		}
	}
}

func TestExtractManifestTarRejectsTraversalAndDuplicates(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries map[string]string
	}{
		{"traversal", map[string]string{"../escape": "bad"}},
		{"absolute", map[string]string{"/tmp/escape": "bad"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := extractManifestTar(tarBytes(t, tc.entries), t.TempDir(), 1024); err == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
	var out bytes.Buffer
	writer := tar.NewWriter(&out)
	for i := 0; i < 2; i++ {
		_ = writer.WriteHeader(&tar.Header{Name: "go.mod", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)})
		_, _ = writer.Write([]byte("x"))
	}
	_ = writer.Close()
	if _, err := extractManifestTar(out.Bytes(), t.TempDir(), 1024); err == nil {
		t.Fatal("duplicate archive path accepted")
	}
}

func TestVerifyOSVVersionRequiresExactMatch(t *testing.T) {
	dir := t.TempDir()
	engine := filepath.Join(dir, "osv-scanner")
	script := "#!/bin/sh\nprintf 'osv-scanner version: 2.3.1\\nosv-scalibr version: test\\n'\n"
	if err := os.WriteFile(engine, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifyOSVVersion(context.Background(), engine, "2.3.1"); err != nil {
		t.Fatalf("exact version rejected: %v", err)
	}
	if err := verifyOSVVersion(context.Background(), engine, "2.3.0"); err == nil {
		t.Fatal("mismatched version accepted")
	}
}

func TestCappedBufferBoundsOutput(t *testing.T) {
	var buffer cappedBuffer
	buffer.limit = 4
	_, _ = buffer.Write([]byte("123456"))
	if buffer.String() != "1234" || !buffer.exceeded {
		t.Fatalf("capped buffer = %q exceeded=%t", buffer.String(), buffer.exceeded)
	}
}

func TestScannerExitScanErrorMakesNoPackageSourcesNonRetryable(t *testing.T) {
	err := scannerExitScanError(128, "scanning\nNo package sources found, --help for usage information.\n")
	if err.Code != "scanner_no_package_sources" || err.Retryable {
		t.Fatalf("exit 128 classification incorrect: %+v", err)
	}
	err = scannerExitScanError(2, "other failure")
	if err.Code != "scanner_exit" || !err.Retryable {
		t.Fatalf("ordinary exit classification incorrect: %+v", err)
	}
}

func TestReadRawOutputBoundsOversizedAndMissingFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "raw.json")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, code, err := readRawOutput(path, 5, 5)
	if err != nil || code != "" || string(data) != "12345" {
		t.Fatalf("exact-size raw output rejected: data=%q code=%q err=%v", data, code, err)
	}
	if _, code, err = readRawOutput(path, 4, 5); err == nil || code != "raw_output_too_large" {
		t.Fatalf("max_output oversize accepted: code=%q err=%v", code, err)
	}
	if _, code, err = readRawOutput(path, 5, 4); err == nil || code != "raw_output_too_large" {
		t.Fatalf("max_artifact oversize accepted: code=%q err=%v", code, err)
	}
	if _, code, err = readRawOutput(filepath.Join(dir, "missing.json"), 5, 5); err == nil || code != "raw_output_missing" {
		t.Fatalf("missing output classification incorrect: code=%q err=%v", code, err)
	}
}

func TestLoadConfigDefaultsToBubblewrapIsolation(t *testing.T) {
	t.Setenv("HEXU_SCAN_WORKER_TOKEN", "test-token")
	t.Setenv("HEXU_SCAN_WORKER_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("HEXU_SCAN_WORKER_ISOLATION_BACKEND", "")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig default failed: %v", err)
	}
	if cfg.IsolationBackend != "bubblewrap" {
		t.Fatalf("default IsolationBackend = %q, want bubblewrap", cfg.IsolationBackend)
	}

	t.Setenv("HEXU_SCAN_WORKER_ISOLATION_BACKEND", "development")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig development failed: %v", err)
	}
	if cfg.IsolationBackend != "development" {
		t.Fatalf("explicit IsolationBackend = %q, want development", cfg.IsolationBackend)
	}

	t.Setenv("HEXU_SCAN_WORKER_ISOLATION_BACKEND", "unsupported")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("expected unsupported isolation backend rejection")
	}
}

func TestClientUploadArtifactAdoptsServerStorageAndRejectsMismatches(t *testing.T) {
	runID := uuid.New()
	orgID := uuid.New()
	payload := []byte(`{"ok":true}`)
	sum := sha256.Sum256(payload)
	key := "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/raw/osv.json"
	ref := scancontract.ArtifactRef{
		Kind:      scancontract.ArtifactRawOutput,
		Storage:   "control-plane",
		Key:       key,
		SHA256:    hex.EncodeToString(sum[:]),
		SizeBytes: int64(len(payload)),
		MediaType: "application/json",
		Schema:    "osv-json/v1",
	}

	var returnStorage string
	var tamperKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hexu-Artifact-Storage") != "" {
			t.Errorf("worker should let server choose storage, got %q", r.Header.Get("X-Hexu-Artifact-Storage"))
		}
		resp := ref
		resp.Storage = returnStorage
		if tamperKey != "" {
			resp.Key = tamperKey
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"artifact": resp})
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "worker-tok")
	returnStorage = "object-store"
	got, err := client.UploadArtifact(context.Background(), runID, ref, payload)
	if err != nil {
		t.Fatalf("UploadArtifact object-store adoption failed: %v", err)
	}
	if got.Storage != "object-store" || got.Key != ref.Key || got.SHA256 != ref.SHA256 {
		t.Fatalf("unexpected adopted ArtifactRef: %+v", got)
	}

	returnStorage = "unknown"
	if _, err := client.UploadArtifact(context.Background(), runID, ref, payload); err == nil {
		t.Fatal("expected unsupported storage value from server to fail")
	}

	returnStorage = "object-store"
	tamperKey = key + "-tampered"
	if _, err := client.UploadArtifact(context.Background(), runID, ref, payload); err == nil {
		t.Fatal("expected mismatched key from server to fail")
	}
}

func TestDownloadInputArtifactAndFullRepoAdapterScopes(t *testing.T) {
	runID := uuid.New()
	orgID := uuid.New()
	archive := tarBytes(t, map[string]string{"src/app.env": "SECRET=placeholder\n"})
	sum := sha256.Sum256(archive)
	ref := scancontract.ArtifactRef{
		Kind:      scancontract.ArtifactInput,
		Storage:   "object-store",
		Key:       "orgs/" + orgID.String() + "/archives/repo.tar",
		SHA256:    hex.EncodeToString(sum[:]),
		SizeBytes: int64(len(archive)),
		MediaType: "application/x-tar",
	}

	serveBytes := archive
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != ref.Key || r.URL.Query().Get("sha256") != ref.SHA256 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write(serveBytes)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "worker-tok")
	got, err := client.DownloadInputArtifact(context.Background(), runID, ref, 1<<20)
	if err != nil || !bytes.Equal(got, archive) {
		t.Fatalf("DownloadInputArtifact mismatch: err=%v len=%d", err, len(got))
	}

	serveBytes = append([]byte("X"), archive[1:]...)
	if _, err := client.DownloadInputArtifact(context.Background(), runID, ref, 1<<20); err == nil {
		t.Fatal("expected digest mismatch rejection")
	}
	serveBytes = append(archive, '!')
	if _, err := client.DownloadInputArtifact(context.Background(), runID, ref, 1<<20); err == nil {
		t.Fatal("expected size mismatch rejection")
	}

	secWork := scancontract.WorkEnvelope{
		ScanType: scancontract.ScanSecretDetection,
		Target:   scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: ref.SHA256},
	}
	secOut, _, err := (trivySecretAdapter{}).Normalize(secWork, []byte(`{"SchemaVersion":2,"Results":[]}`), "")
	if err != nil {
		t.Fatalf("trivySecretAdapter archive normalize: %v", err)
	}
	if secOut.(evidence.NormalizedObservations).InputScope != evidence.InputScopeFullRepository {
		t.Fatalf("unexpected secret InputScope: %+v", secOut)
	}

	misWork := scancontract.WorkEnvelope{
		ScanType: scancontract.ScanMisconfiguration,
		Target:   scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: ref.SHA256},
	}
	misOut, _, err := (trivyMisconfigAdapter{}).Normalize(misWork, []byte(`{"SchemaVersion":2,"Results":[]}`), "")
	if err != nil {
		t.Fatalf("trivyMisconfigAdapter archive normalize: %v", err)
	}
	if misOut.(evidence.NormalizedObservations).InputScope != evidence.InputScopeFullRepository {
		t.Fatalf("unexpected misconfig InputScope: %+v", misOut)
	}
}

func TestServeConcurrentSlotsExecuteInParallel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fakeScript := t.TempDir() + "/osv-fake.sh"
	if err := os.WriteFile(fakeScript, []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"osv-scanner version: 2.3.1\"\n  exit 0\nfi\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--output\" ]; then\n    out=\"$2\"\n    shift 2\n    continue\n  fi\n  shift\ndone\nprintf '{\"results\":[]}\\n' > \"$out\"\nexit 0\n"), 0o700); err != nil {
		t.Fatalf("write fake engine: %v", err)
	}

	archive := tarBytes(t, map[string]string{"package-lock.json": `{"lockfileVersion":3}`})
	orgID := uuid.New()
	projID := uuid.New()
	reqID1, reqID2 := uuid.New(), uuid.New()
	runID1, runID2 := uuid.New(), uuid.New()

	makeWork := func(reqID, runID uuid.UUID) scancontract.WorkEnvelope {
		w := scancontract.WorkEnvelope{
			Contract:       scancontract.Version,
			ScanRequestID:  reqID,
			ScanRunID:      runID,
			OrgID:          orgID,
			ProjectID:      projID,
			IdempotencyKey: "conc-" + reqID.String(),
			ScanType:       scancontract.ScanDependencyVulnerabilities,
			Engine:         scancontract.EngineSpec{Name: "osv-scanner", Version: "2.3.1", ConfigSHA256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
			Target:         scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &reqID, Reference: "1111111111111111111111111111111111111111"},
			Isolation: scancontract.IsolationPolicy{
				DisposableWorkspace: true, NetworkPolicy: "controlled-egress", AllowedEgress: []string{"api.osv.dev"},
				CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
				MaxOutputBytes: 4 << 20, MaxArtifactBytes: 4 << 20, MaxMemoryMiB: 512, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
			},
			Lease:          scancontract.Lease{ID: uuid.New(), ExpiresAt: time.Now().Add(2 * time.Minute), HeartbeatIntervalSeconds: 30},
			TimeoutSeconds: 120, Priority: 100, Attempt: 1,
		}
		if err := w.SealInputDigest(); err != nil {
			t.Fatalf("SealInputDigest: %v", err)
		}
		return w
	}

	var mu sync.Mutex
	queue := []scancontract.WorkEnvelope{makeWork(reqID1, runID1), makeWork(reqID2, runID2)}
	inBarrier := 0
	allInBarrier := make(chan struct{})
	completedRuns := map[string]bool{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/scan-worker/claim":
			mu.Lock()
			var next *scancontract.WorkEnvelope
			if len(queue) > 0 {
				item := queue[0]
				queue = queue[1:]
				next = &item
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if next == nil {
				_, _ = w.Write([]byte(`{"work":null}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"work": next})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/materialize"):
			mu.Lock()
			inBarrier++
			both := inBarrier == 2
			mu.Unlock()
			if both {
				close(allInBarrier)
			}
			select {
			case <-allInBarrier:
			case <-ctx.Done():
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			_, _ = w.Write(archive)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/artifacts"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"artifact": scancontract.ArtifactRef{
					Kind:      scancontract.ArtifactKind(r.Header.Get("X-Hexu-Artifact-Kind")),
					Storage:   "control-plane",
					Key:       r.Header.Get("X-Hexu-Artifact-Key"),
					SHA256:    r.Header.Get("X-Hexu-Artifact-SHA256"),
					SizeBytes: r.ContentLength,
					MediaType: r.Header.Get("Content-Type"),
					Schema:    r.Header.Get("X-Hexu-Artifact-Schema"),
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/result"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/scan-worker/runs/"), "/")
			mu.Lock()
			completedRuns[parts[0]] = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := Config{
		Server:           srv.URL,
		Token:            "worker-tok",
		EnginePath:       fakeScript,
		IsolationBackend: "development",
		WorkDir:          t.TempDir(),
		PollInterval:     time.Second,
		Concurrency:      2,
		Once:             true,
	}
	if err := NewRunner(cfg, nil).Serve(ctx); err != nil {
		t.Fatalf("Serve concurrent slots: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !completedRuns[runID1.String()] || !completedRuns[runID2.String()] {
		t.Fatalf("expected both concurrent runs to report results, got %v", completedRuns)
	}
}

func TestEngineVersionCacheAvoidsRespawn(t *testing.T) {
	dir := t.TempDir()
	counter := filepath.Join(dir, "count")
	engine := filepath.Join(dir, "osv-scanner")
	script := "#!/bin/sh\n" +
		"echo call >> " + counter + "\n" +
		"printf 'osv-scanner version: 2.3.1\\n'\n"
	if err := os.WriteFile(engine, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	atomic.StoreInt64(&versionProbeCount, 0)
	if err := verifyOSVVersion(context.Background(), engine, "2.3.1"); err != nil {
		t.Fatal(err)
	}
	if err := verifyOSVVersion(context.Background(), engine, "2.3.1"); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&versionProbeCount); got != 1 {
		t.Fatalf("expected 1 version probe for cached binary, got %d", got)
	}
	// Mismatch against cached version must not respawn either.
	if err := verifyOSVVersion(context.Background(), engine, "9.9.9"); err == nil {
		t.Fatal("cached mismatch accepted")
	}
	if got := atomic.LoadInt64(&versionProbeCount); got != 1 {
		t.Fatalf("mismatch respawned version probe, count=%d", got)
	}
	// Changing the binary (size) invalidates the cache key.
	if err := os.WriteFile(engine, []byte(script+"# changed\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifyOSVVersion(context.Background(), engine, "2.3.1"); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&versionProbeCount); got != 2 {
		t.Fatalf("expected re-probe after binary change, count=%d", got)
	}
}

func TestDownloadInputArtifactToFileStreamsAndVerifies(t *testing.T) {
	runID := uuid.New()
	archive := tarBytes(t, map[string]string{"package-lock.json": "lock"})
	sum := sha256.Sum256(archive)
	ref := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactInput, Storage: "object-store",
		Key: "orgs/x/archives/repo.tar", SHA256: hex.EncodeToString(sum[:]),
		SizeBytes: int64(len(archive)), MediaType: "application/x-tar",
	}
	serve := archive
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(serve)
	}))
	defer srv.Close()
	client := NewClient(srv.URL, "tok")
	file, err := client.DownloadInputArtifactToFile(context.Background(), runID, ref, 1<<20)
	if err != nil {
		t.Fatalf("DownloadInputArtifactToFile: %v", err)
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	data, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(data, archive) {
		t.Fatalf("spooled bytes mismatch: err=%v len=%d", err, len(data))
	}
	serve = append([]byte("X"), archive[1:]...)
	if _, err := client.DownloadInputArtifactToFile(context.Background(), runID, ref, 1<<20); err == nil {
		t.Fatal("digest mismatch accepted for streamed download")
	}
}

func containerWorkForPrepare(t *testing.T, withArtifact, withImageName bool) scancontract.WorkEnvelope {
	t.Helper()
	now := time.Now().Add(10 * time.Minute)
	digestHex := strings.Repeat("a", 64)
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: uuid.MustParse("11111111-1111-1111-1111-111111111111"), ScanRunID: uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID: uuid.MustParse("33333333-3333-3333-3333-333333333333"), ProjectID: uuid.MustParse("44444444-4444-4444-4444-444444444444"), IdempotencyKey: "container-prepare-test",
		ScanType: scancontract.ScanContainerVulnerabilities, Engine: scancontract.EngineSpec{Name: "grype", Version: "0.122.1", ConfigSHA256: strings.Repeat("0", 64)},
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetContainerImage, Reference: "sha256:" + digestHex},
		Isolation:      scancontract.IsolationPolicy{DisposableWorkspace: true, NetworkPolicy: "controlled-egress", CredentialMode: "none", AllowedEgress: []string{"ghcr.io"}, ReadOnlyRootFilesystem: true, NoNewPrivileges: true, MaxOutputBytes: 1024 * 1024, MaxArtifactBytes: 1024 * 1024, MaxMemoryMiB: 512, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256},
		TimeoutSeconds: 300, Lease: scancontract.Lease{ID: uuid.MustParse("66666666-6666-6666-6666-666666666666"), ExpiresAt: now, HeartbeatIntervalSeconds: 15}, Priority: 100, Attempt: 1,
	}
	if withImageName {
		work.Target.ImageName = "ghcr.io/library/nginx"
	}
	if withArtifact {
		work.InputArtifacts = []scancontract.ArtifactRef{{Kind: scancontract.ArtifactInput, Storage: "control-plane", Key: "orgs/x/image.tar", SHA256: digestHex, SizeBytes: 4, MediaType: "application/x-tar"}}
		work.Isolation.NetworkPolicy = "artifact-only"
		work.Isolation.AllowedEgress = nil
	}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	return work
}

func TestPrepareScanInputContainerRemoteAndMissing(t *testing.T) {
	runner := &Runner{client: NewClient("http://127.0.0.1:1", "hexu_scanworker_test")}
	root := t.TempDir()
	// Remote digest-pinned pull: no download, explicit image@digest string.
	work := containerWorkForPrepare(t, false, true)
	input, _, _, _, err := runner.prepareScanInput(context.Background(), work, root, filepath.Join(root, "input"), false)
	if err != nil {
		t.Fatalf("remote prepare: %v", err)
	}
	want := "ghcr.io/library/nginx@sha256:" + strings.Repeat("a", 64)
	if input != want {
		t.Fatalf("remote input = %q, want %q", input, want)
	}
	if got := scanImageTarPath(root, true); got != "/work/image.tar" {
		t.Fatalf("sandbox tar path = %q", got)
	}
	// Neither tarball nor image name: fail closed.
	none := containerWorkForPrepare(t, false, false)
	if _, _, code, _, err := runner.prepareScanInput(context.Background(), none, root, filepath.Join(root, "input"), false); err == nil || code != "input_artifact_missing" {
		t.Fatalf("missing input prepare err=%v code=%q, want input_artifact_missing", err, code)
	}
	// Floating reference is rejected even before artifact lookup.
	bad := containerWorkForPrepare(t, false, true)
	bad.Target.Reference = "latest"
	if err := bad.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := runner.prepareScanInput(context.Background(), bad, root, filepath.Join(root, "input"), false); err == nil {
		t.Fatal("floating reference accepted by prepareScanInput")
	}
	// Artifact matching by trimmed digest is recognized without extraction.
	tarWork := containerWorkForPrepare(t, true, false)
	ref, ok := matchingContainerArtifact(tarWork)
	if !ok || ref.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("matchingContainerArtifact = %+v ok=%t", ref, ok)
	}
	fullWork := containerWorkForPrepare(t, false, false)
	fullWork.InputArtifacts = []scancontract.ArtifactRef{{Kind: scancontract.ArtifactInput, Storage: "control-plane", Key: "orgs/x/image.tar", SHA256: fullWork.Target.Reference, SizeBytes: 4, MediaType: "application/x-tar"}}
	if _, ok := matchingContainerArtifact(fullWork); !ok {
		t.Fatal("artifact matched by full sha256: reference not found")
	}
}
