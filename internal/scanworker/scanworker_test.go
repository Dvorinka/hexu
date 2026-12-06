package scanworker

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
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
