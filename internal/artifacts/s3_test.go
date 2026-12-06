package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func TestSigV4OfficialGETObjectVector(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Range", "bytes=0-9")
	fixedTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	signS3Request(req, s3Credentials{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}, "us-east-1", emptyPayloadSHA256, fixedTime)

	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, want)
	}
}

type mockS3Server struct {
	server           *httptest.Server
	bucket           string
	region           string
	creds            s3Credentials
	pathStyle        bool
	requireToken     bool
	mu               sync.Mutex
	objects          map[string][]byte
	putCount         int
	forceStatus      int
	forceRedirectURL string
	raceBeforePutKey string
	raceBeforePutVal []byte
}

func newMockS3Server(t *testing.T, bucket, region string, creds s3Credentials, pathStyle bool) *mockS3Server {
	t.Helper()
	m := &mockS3Server{
		bucket:       bucket,
		region:       region,
		creds:        creds,
		pathStyle:    pathStyle,
		requireToken: creds.SessionToken != "",
		objects:      make(map[string][]byte),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	if m.forceRedirectURL != "" {
		http.Redirect(w, r, m.forceRedirectURL, http.StatusTemporaryRedirect)
		return
	}
	if m.forceStatus != 0 {
		w.WriteHeader(m.forceStatus)
		_, _ = fmt.Fprintf(w, "Error %s access failed", m.creds.AccessKeyID)
		return
	}

	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	bodySum := sha256.Sum256(rawBody)
	bodyHex := hex.EncodeToString(bodySum[:])
	wantSHA := r.Header.Get("X-Amz-Content-Sha256")
	if wantSHA == "" || wantSHA != bodyHex {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("X-Amz-Content-Sha256 mismatch"))
		return
	}
	if m.requireToken && r.Header.Get("X-Amz-Security-Token") != m.creds.SessionToken {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	amzDate, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	verifyReq := r.Clone(r.Context())
	verifyReq.Header = r.Header.Clone()
	verifyReq.Host = r.Host
	signS3Request(verifyReq, m.creds, m.region, wantSHA, amzDate)
	if verifyReq.Header.Get("Authorization") != r.Header.Get("Authorization") {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("SignatureDoesNotMatch"))
		return
	}

	var key string
	if m.pathStyle {
		prefix := "/" + m.bucket + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		key = strings.TrimPrefix(r.URL.Path, prefix)
	} else {
		if !strings.HasPrefix(r.Host, m.bucket+".") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		key = strings.TrimPrefix(r.URL.Path, "/")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if r.Method == http.MethodPut && m.raceBeforePutKey == key {
		m.objects[key] = append([]byte(nil), m.raceBeforePutVal...)
		m.raceBeforePutKey = ""
	}

	switch r.Method {
	case http.MethodHead:
		data, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		data, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	case http.MethodPut:
		if r.Header.Get("If-None-Match") == "*" {
			if _, exists := m.objects[key]; exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		m.putCount++
		m.objects[key] = append([]byte(nil), rawBody...)
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func s3RefFor(key string, data []byte) scancontract.ArtifactRef {
	sum := sha256.Sum256(data)
	return scancontract.ArtifactRef{
		Kind:      scancontract.ArtifactRawOutput,
		Storage:   StorageObjectStore,
		Key:       key,
		SHA256:    hex.EncodeToString(sum[:]),
		SizeBytes: int64(len(data)),
		MediaType: "application/json",
	}
}

func TestS3PutVerifyOpenRoundTripEmptyAndPrefix(t *testing.T) {
	creds := s3Credentials{
		AccessKeyID:     "HEXUTESTKEY",
		SecretAccessKey: "hexu-test-secret-key-0123456789",
		SessionToken:    "hexu-session-tok",
	}
	mock := newMockS3Server(t, "hexu-artifacts", "eu-central-1", creds, true)
	store, err := OpenWithConfig(Config{
		DefaultStorage: StorageObjectStore,
		S3: &S3Config{
			Endpoint:          mock.server.URL,
			Bucket:            "hexu-artifacts",
			Region:            "eu-central-1",
			AccessKeyID:       creds.AccessKeyID,
			SecretAccessKey:   creds.SecretAccessKey,
			SessionToken:      creds.SessionToken,
			KeyPrefix:         "prod/hexu",
			PathStyle:         true,
			AllowInsecureHTTP: true,
		},
	})
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	defer func() { _ = store.Close() }()

	if store.DefaultStorage() != StorageObjectStore {
		t.Fatalf("DefaultStorage = %q, want object-store", store.DefaultStorage())
	}
	if store.Supports(StorageControlPlane) || !store.Supports(StorageObjectStore) {
		t.Fatalf("unexpected Supports state: cp=%v s3=%v", store.Supports(StorageControlPlane), store.Supports(StorageObjectStore))
	}

	// Reject control-plane ref when local dir was not opened.
	cpRef := refFor("orgs/11111111-1111-1111-1111-111111111111/raw.json", []byte("local"))
	if _, _, err := store.Put(context.Background(), cpRef, bytes.NewReader([]byte("local"))); !errors.Is(err, ErrUnsupportedStorage) {
		t.Fatalf("control-plane Put error = %v, want ErrUnsupportedStorage", err)
	}

	// 0-byte and normal object round-trip.
	for _, tc := range []struct {
		key  string
		body []byte
	}{
		{"orgs/11111111-1111-1111-1111-111111111111/scan-runs/22222222-2222-2222-2222-222222222222/raw/empty.bin", []byte{}},
		{"orgs/11111111-1111-1111-1111-111111111111/scan-runs/22222222-2222-2222-2222-222222222222/raw/osv.json", []byte(`{"results":[]}`)},
	} {
		ref := s3RefFor(tc.key, tc.body)
		digest, size, err := store.Put(context.Background(), ref, bytes.NewReader(tc.body))
		if err != nil {
			t.Fatalf("Put %s: %v", tc.key, err)
		}
		if digest != ref.SHA256 || size != ref.SizeBytes {
			t.Fatalf("Put returned %s/%d, want %s/%d", digest, size, ref.SHA256, ref.SizeBytes)
		}
		if err := store.Verify(context.Background(), ref); err != nil {
			t.Fatalf("Verify %s: %v", tc.key, err)
		}
		reader, err := store.Open(context.Background(), ref)
		if err != nil {
			t.Fatalf("Open %s: %v", tc.key, err)
		}
		got, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil || !bytes.Equal(got, tc.body) {
			t.Fatalf("Open read mismatch for %s: err=%v len=%d", tc.key, err, len(got))
		}
		mock.mu.Lock()
		_, storedAtPrefixedKey := mock.objects["prod/hexu/"+tc.key]
		mock.mu.Unlock()
		if !storedAtPrefixedKey {
			t.Fatalf("object missing at prefixed key prod/hexu/%s", tc.key)
		}
	}
}

func TestS3LargeSpoolCleanupAndIntegrityChecks(t *testing.T) {
	creds := s3Credentials{AccessKeyID: "HEXULARGEKEY", SecretAccessKey: "hexu-large-secret"}
	mock := newMockS3Server(t, "hexu-artifacts", "us-east-1", creds, true)
	spoolDir := t.TempDir()
	t.Setenv("TMPDIR", spoolDir)

	store, err := OpenWithConfig(Config{
		DefaultStorage: StorageObjectStore,
		S3: &S3Config{
			Endpoint:          mock.server.URL,
			Bucket:            "hexu-artifacts",
			AccessKeyID:       creds.AccessKeyID,
			SecretAccessKey:   creds.SecretAccessKey,
			PathStyle:         true,
			AllowInsecureHTTP: true,
		},
	})
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	defer func() { _ = store.Close() }()

	// >8 MiB exercises temp-file spooling and verifies cleanup.
	large := bytes.Repeat([]byte("A"), 9<<20)
	ref := s3RefFor("orgs/o/scan-runs/r/raw/large.bin", large)
	if _, _, err := store.Put(context.Background(), ref, bytes.NewReader(large)); err != nil {
		t.Fatalf("Put large artifact: %v", err)
	}
	if err := store.Verify(context.Background(), ref); err != nil {
		t.Fatalf("Verify large artifact: %v", err)
	}
	entries, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatalf("ReadDir spoolDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("spool temp files leaked: %v", entries)
	}

	// Mismatched digest and oversized stream must reject BEFORE issuing S3 PUT.
	beforePuts := mock.putCount
	bad := s3RefFor("orgs/o/scan-runs/r/raw/bad.bin", []byte("actual"))
	bad.SHA256 = strings.Repeat("0", 64)
	if _, _, err := store.Put(context.Background(), bad, bytes.NewReader([]byte("actual"))); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("digest mismatch error = %v, want ErrIntegrity", err)
	}
	oversized := s3RefFor("orgs/o/scan-runs/r/raw/oversized.bin", []byte("1234"))
	if _, _, err := store.Put(context.Background(), oversized, bytes.NewReader([]byte("123456"))); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("oversized error = %v, want ErrIntegrity", err)
	}
	if mock.putCount != beforePuts {
		t.Fatalf("S3 PUT invoked despite client-side integrity error: before=%d after=%d", beforePuts, mock.putCount)
	}
}

func TestS3ImmutabilityRaceTamperAndSecurityGuards(t *testing.T) {
	creds := s3Credentials{AccessKeyID: "HEXUIMMUTKEY", SecretAccessKey: "hexu-immut-secret"}
	mock := newMockS3Server(t, "hexu-artifacts", "us-east-1", creds, true)
	store, err := OpenWithConfig(Config{
		DefaultStorage: StorageObjectStore,
		S3: &S3Config{
			Endpoint:          mock.server.URL,
			Bucket:            "hexu-artifacts",
			AccessKeyID:       creds.AccessKeyID,
			SecretAccessKey:   creds.SecretAccessKey,
			PathStyle:         true,
			AllowInsecureHTTP: true,
		},
	})
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	defer func() { _ = store.Close() }()

	first := []byte("immutable-v1")
	second := []byte("immutable-v2-different")
	ref1 := s3RefFor("orgs/o/scan-runs/r/raw/immut.json", first)
	if _, _, err := store.Put(context.Background(), ref1, bytes.NewReader(first)); err != nil {
		t.Fatalf("initial Put: %v", err)
	}
	// Identical retry is idempotent without issuing another PUT.
	beforePuts := mock.putCount
	if _, _, err := store.Put(context.Background(), ref1, bytes.NewReader(first)); err != nil {
		t.Fatalf("idempotent Put: %v", err)
	}
	if mock.putCount != beforePuts {
		t.Fatalf("idempotent Put issued extra S3 PUT")
	}
	// Differing bytes at same key fail with ErrConflict.
	ref2 := s3RefFor(ref1.Key, second)
	if _, _, err := store.Put(context.Background(), ref2, bytes.NewReader(second)); !errors.Is(err, ErrConflict) {
		t.Fatalf("overwrite error = %v, want ErrConflict", err)
	}

	// Simulate 412 race during concurrent PUT with identical vs differing bytes.
	raceBytes := []byte("raced-bytes")
	raceRef := s3RefFor("orgs/o/scan-runs/r/raw/race-same.json", raceBytes)
	mock.mu.Lock()
	mock.raceBeforePutKey = raceRef.Key
	mock.raceBeforePutVal = raceBytes
	mock.mu.Unlock()
	if _, _, err := store.Put(context.Background(), raceRef, bytes.NewReader(raceBytes)); err != nil {
		t.Fatalf("concurrent identical race Put failed: %v", err)
	}
	diffRace := s3RefFor("orgs/o/scan-runs/r/raw/race-diff.json", raceBytes)
	mock.mu.Lock()
	mock.raceBeforePutKey = diffRace.Key
	mock.raceBeforePutVal = []byte("other-writer-won")
	mock.mu.Unlock()
	if _, _, err := store.Put(context.Background(), diffRace, bytes.NewReader(raceBytes)); !errors.Is(err, ErrConflict) {
		t.Fatalf("concurrent differing race error = %v, want ErrConflict", err)
	}

	// Missing object -> ErrNotFound; tampered object -> ErrIntegrity.
	missing := s3RefFor("orgs/o/scan-runs/r/raw/missing.json", []byte("x"))
	if err := store.Verify(context.Background(), missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Verify error = %v, want ErrNotFound", err)
	}
	mock.mu.Lock()
	mock.objects[ref1.Key] = []byte("tampered-v1!")
	mock.mu.Unlock()
	if err := store.Verify(context.Background(), ref1); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered Verify error = %v, want ErrIntegrity", err)
	}

	// 403/500 responses never leak credentials and redirects are refused.
	mock.forceStatus = http.StatusForbidden
	_, _, err = store.Put(context.Background(), s3RefFor("orgs/o/scan-runs/r/raw/denied.json", []byte("z")), bytes.NewReader([]byte("z")))
	if err == nil || strings.Contains(err.Error(), creds.AccessKeyID) || strings.Contains(err.Error(), creds.SecretAccessKey) {
		t.Fatalf("403 Put error invalid or leaked credentials: %v", err)
	}
	mock.forceStatus = 0
	mock.forceRedirectURL = "https://evil.example.invalid/leak"
	_, err = store.Open(context.Background(), ref1)
	if err == nil {
		t.Fatal("expected redirect refusal on S3 Open")
	}

	// Plain HTTP S3 endpoint must fail closed unless AllowInsecureHTTP is true.
	if _, err := OpenWithConfig(Config{
		DefaultStorage: StorageObjectStore,
		S3: &S3Config{
			Endpoint:        "http://127.0.0.1:9000",
			Bucket:          "hexu-artifacts",
			AccessKeyID:     "k",
			SecretAccessKey: "s",
			PathStyle:       true,
		},
	}); err == nil {
		t.Fatal("expected insecure HTTP S3 endpoint without AllowInsecureHTTP to be rejected")
	}
}

func TestVirtualHostedAndDualBackendMigrationStore(t *testing.T) {
	creds := s3Credentials{AccessKeyID: "HEXUVHOSTKEY", SecretAccessKey: "hexu-vhost-secret"}
	var seenHost string
	mock := newMockS3Server(t, "hexu-vhost", "us-west-2", creds, false)
	origClient := mock.server.Client()
	// Route example-bucket-host.example to the httptest listener cleanly while keeping Host header virtual-hosted.
	transport := &hostRewriteRoundTripper{
		targetAddr: strings.TrimPrefix(mock.server.URL, "http://"),
		next:       origClient.Transport,
		onHost:     func(h string) { seenHost = h },
	}
	localDir := filepath.Join(t.TempDir(), "local")
	store, err := OpenWithConfig(Config{
		DefaultStorage: StorageObjectStore,
		LocalDir:       localDir,
		S3: &S3Config{
			Endpoint:          "http://s3.local:9000",
			Bucket:            "hexu-vhost",
			Region:            "us-west-2",
			AccessKeyID:       creds.AccessKeyID,
			SecretAccessKey:   creds.SecretAccessKey,
			PathStyle:         false,
			AllowInsecureHTTP: true,
			HTTPClient:        &http.Client{Transport: transport},
		},
	})
	if err != nil {
		t.Fatalf("OpenWithConfig dual: %v", err)
	}
	defer func() { _ = store.Close() }()

	if !store.Supports(StorageControlPlane) || !store.Supports(StorageObjectStore) {
		t.Fatal("dual backend should support both control-plane and object-store")
	}
	st := store.Status()
	if st.DefaultBackend != StorageObjectStore || st.ObjectStoreEndpoint != "http://s3.local:9000" {
		t.Fatalf("unexpected status: %+v", st)
	}

	cpData := []byte("legacy-control-plane-bytes")
	cpRef := refFor("orgs/o/scan-runs/r/raw/legacy.json", cpData)
	if _, _, err := store.Put(context.Background(), cpRef, bytes.NewReader(cpData)); err != nil {
		t.Fatalf("Put control-plane in dual store: %v", err)
	}
	s3Data := []byte("new-object-store-bytes")
	s3Ref := s3RefFor("orgs/o/scan-runs/r/raw/new.json", s3Data)
	if _, _, err := store.Put(context.Background(), s3Ref, bytes.NewReader(s3Data)); err != nil {
		t.Fatalf("Put object-store in dual store: %v", err)
	}
	if seenHost != "hexu-vhost.s3.local:9000" {
		t.Fatalf("virtual-hosted Host = %q, want hexu-vhost.s3.local:9000", seenHost)
	}
	if err := store.Verify(context.Background(), cpRef); err != nil {
		t.Fatalf("Verify legacy control-plane ref: %v", err)
	}
	if err := store.Verify(context.Background(), s3Ref); err != nil {
		t.Fatalf("Verify new object-store ref: %v", err)
	}
}

type hostRewriteRoundTripper struct {
	targetAddr string
	next       http.RoundTripper
	onHost     func(string)
}

func (rt *hostRewriteRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.onHost != nil {
		rt.onHost(req.Host)
	}
	cloned := req.Clone(req.Context())
	cloned.URL.Host = rt.targetAddr
	cloned.Host = req.Host
	if rt.next == nil {
		return http.DefaultTransport.RoundTrip(cloned)
	}
	return rt.next.RoundTrip(cloned)
}
