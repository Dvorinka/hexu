package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func refFor(key string, data []byte) scancontract.ArtifactRef {
	sum := sha256.Sum256(data)
	return scancontract.ArtifactRef{
		Kind: scancontract.ArtifactRawOutput, Storage: "control-plane", Key: key,
		SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(data)), MediaType: "application/octet-stream",
	}
}

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "artifacts"))
	if err != nil {
		t.Fatalf("open artifact store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, filepath.Join(dir, "artifacts")
}

func TestPutVerifyOpenRoundTrip(t *testing.T) {
	store, root := openTestStore(t)
	data := []byte(`{"scanner":"evidence"}`)
	ref := refFor("orgs/11111111-1111-1111-1111-111111111111/scan-runs/22222222-2222-2222-2222-222222222222/raw/osv.json", data)
	digest, size, err := store.Put(context.Background(), ref, bytes.NewReader(data))
	if err != nil {
		t.Fatalf("put artifact: %v", err)
	}
	if digest != ref.SHA256 || size != ref.SizeBytes {
		t.Fatalf("put returned %s/%d, want %s/%d", digest, size, ref.SHA256, ref.SizeBytes)
	}
	if err := store.Verify(context.Background(), ref); err != nil {
		t.Fatalf("verify artifact: %v", err)
	}
	reader, err := store.Open(context.Background(), ref)
	if err != nil {
		t.Fatalf("open artifact: %v", err)
	}
	defer func() { _ = reader.Close() }()
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("read bytes differ")
	}
	info, err := os.Stat(filepath.Join(root, filepath.FromSlash(ref.Key)))
	if err != nil {
		t.Fatalf("stat stored object: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("stored object mode %o, want 600", info.Mode().Perm())
	}
}

func TestPutRejectsDigestMismatch(t *testing.T) {
	store, root := openTestStore(t)
	data := []byte("actual bytes")
	ref := refFor("orgs/o/raw/output.bin", data)
	ref.SHA256 = strings.Repeat("0", 64)
	_, _, err := store.Put(context.Background(), ref, bytes.NewReader(data))
	if !errors.Is(err, ErrIntegrity) {
		t.Fatalf("put error %v, want ErrIntegrity", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, filepath.FromSlash(ref.Key))); !os.IsNotExist(statErr) {
		t.Fatalf("mismatched object was committed")
	}
}

func TestPutRejectsSizeMismatchAndOversizedStream(t *testing.T) {
	store, root := openTestStore(t)
	data := []byte("12345678")

	short := refFor("orgs/o/raw/short.bin", data)
	short.SizeBytes++
	if _, _, err := store.Put(context.Background(), short, bytes.NewReader(data)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("short stream error %v, want ErrIntegrity", err)
	}

	oversized := refFor("orgs/o/raw/oversized.bin", data)
	longInput := append(bytes.Repeat([]byte("x"), len(data)*4), data...)
	if _, _, err := store.Put(context.Background(), oversized, bytes.NewReader(longInput)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("oversized stream error %v, want ErrIntegrity", err)
	}
	for _, key := range []string{short.Key, oversized.Key} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(key))); !os.IsNotExist(err) {
			t.Fatalf("rejected object %q was committed", key)
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, "orgs", "o", "raw"))
	if err != nil {
		t.Fatalf("read artifact directory: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary upload file leaked: %s", entry.Name())
		}
	}
}

func TestPutRejectsTraversalAndUnsafeKeys(t *testing.T) {
	store, root := openTestStore(t)
	outside := filepath.Join(filepath.Dir(root), "escaped.bin")
	keys := []string{
		"../escaped.bin",
		"/tmp/escaped.bin",
		"orgs/../escaped.bin",
		"orgs//escaped.bin",
		"orgs/UPPER/raw.bin",
		`orgs\\evil.bin`,
	}
	for _, key := range keys {
		ref := refFor(key, []byte("bad"))
		if _, _, err := store.Put(context.Background(), ref, bytes.NewReader([]byte("bad"))); err == nil {
			t.Fatalf("unsafe key %q was accepted", key)
		}
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatalf("traversal write escaped the artifact root")
	}
}

func TestOverwriteIsIdempotentOnlyForIdenticalBytes(t *testing.T) {
	store, root := openTestStore(t)
	key := "orgs/o/scan-runs/r/raw/output.json"
	first := []byte("first immutable bytes")
	second := []byte("second differing bytes")
	ref := refFor(key, first)
	if _, _, err := store.Put(context.Background(), ref, bytes.NewReader(first)); err != nil {
		t.Fatalf("initial put: %v", err)
	}
	if _, _, err := store.Put(context.Background(), ref, bytes.NewReader(first)); err != nil {
		t.Fatalf("identical rewrite should be idempotent: %v", err)
	}
	other := refFor(key, second)
	if _, _, err := store.Put(context.Background(), other, bytes.NewReader(second)); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting rewrite error %v, want ErrConflict", err)
	}
	got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(key)))
	if err != nil {
		t.Fatalf("read preserved object: %v", err)
	}
	if !bytes.Equal(got, first) {
		t.Fatalf("immutable object was replaced")
	}
}

func TestMissingObjectAndTamperDetection(t *testing.T) {
	store, root := openTestStore(t)
	data := []byte("evidence")
	ref := refFor("orgs/o/raw/missing.bin", data)
	if err := store.Verify(context.Background(), ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("verify missing error %v, want ErrNotFound", err)
	}
	if _, err := store.Open(context.Background(), ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("open missing error %v, want ErrNotFound", err)
	}
	if _, _, err := store.Put(context.Background(), ref, bytes.NewReader(data)); err != nil {
		t.Fatalf("put artifact: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(ref.Key)), []byte("tampered!"), 0o600); err != nil {
		t.Fatalf("tamper fixture: %v", err)
	}
	if err := store.Verify(context.Background(), ref); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("verify tampered error %v, want ErrIntegrity", err)
	}
}

func TestUnsupportedStorageBackend(t *testing.T) {
	store, _ := openTestStore(t)
	data := []byte("bytes")
	ref := refFor("orgs/o/raw/object.bin", data)
	ref.Storage = "object-store"
	if _, _, err := store.Put(context.Background(), ref, bytes.NewReader(data)); !errors.Is(err, ErrUnsupportedStorage) {
		t.Fatalf("put object-store error %v, want ErrUnsupportedStorage", err)
	}
}
