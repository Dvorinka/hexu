//go:build dbtest

package api

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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

// TestQuickScanUsesLocalOSVMirror proves a mirror-covered ecosystem is
// matched locally: the same affected id the OSV API would return, zero
// outbound OSV calls, and the hexu-osv-mirror engine recorded. The fixture
// record lists exact versions without ranges, exercising the declared-
// version confirmation in evidence.EvaluateAffected.
func TestQuickScanUsesLocalOSVMirror(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	secretKey := []byte("01234567890123456789012345678901")
	cipher, err := secrets.New(secretKey)
	if err != nil {
		t.Fatal(err)
	}

	var osvCalls atomic.Int32
	osvMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
	}))
	defer osvMock.Close()

	slug := "mirror-" + uuid.NewString()[:8]
	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: slug, Name: slug,
		Provider: "github", RepoFullName: "acme/" + slug, RepoURL: "https://github.com/acme/" + slug,
		DefaultBranch: "main", Private: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	lockContent := []byte(`{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)
	gitHash := sha1.New()
	_, _ = fmt.Fprintf(gitHash, "blob %d\x00", len(lockContent))
	_, _ = gitHash.Write(lockContent)
	blobSHA := hex.EncodeToString(gitHash.Sum(nil))
	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: owner.OrgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("3", 40), TreeSHA: strings.Repeat("4", 40),
	}, []store.RepositoryFileEntry{{
		Path: "package-lock.json", EntryType: "blob", Mode: "100644", BlobSHA: blobSHA,
		Ecosystem: "npm", FileKind: "lockfile",
	}})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%d err=%v", len(entries), err)
	}
	blob, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID: owner.OrgID, Provider: "github", BlobSHA: entries[0].BlobSHA,
		SizeBytes: int64(len(lockContent)), Content: lockContent,
		ContentSHA256: blobintegrity.ContentSHA256(lockContent), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ing, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
		OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: entries[0].ID,
		RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1048576,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceDependencyOccurrences(ctx, ing, []store.DependencyOccurrenceInput{{
		Ecosystem: "npm", Name: "lodash", Version: "4.17.20",
		PURL: "pkg:npm/lodash@4.17.20", Relationship: "direct", Scope: "unknown",
		Locator: "node_modules/lodash", Parser: "hexu-dependency-parser/1",
	}}); err != nil {
		t.Fatal(err)
	}

	// Seed the local mirror: one npm record, versions-only (no ranges).
	modified := time.Now().UTC().Truncate(time.Second)
	record := map[string]any{
		"id":                "GHSA-test-mirror-1",
		"modified":          modified.Format(time.RFC3339),
		"summary":           "Prototype pollution in lodash",
		"aliases":           []string{"CVE-2026-10001"},
		"database_specific": map[string]string{"severity": "HIGH"},
		"affected": []map[string]any{{
			"package":  map[string]string{"name": "lodash", "ecosystem": "npm"},
			"versions": []string{"4.17.20"},
		}},
	}
	raw, _ := json.Marshal(record)
	sum := sha256.Sum256(raw)
	seenAt := time.Now().UTC()
	if err := st.UpsertOSVRecords(ctx, "npm", []store.OSVRecordRow{{
		ID: "GHSA-test-mirror-1", Modified: modified, Raw: raw,
		SHA256: hex.EncodeToString(sum[:]), Names: []string{"lodash"},
	}}, seenAt); err != nil {
		t.Fatalf("seed mirror record: %v", err)
	}
	if _, err := st.OSVMirrorEcosystem(ctx, "npm"); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishOSVMirrorSync(ctx, "npm", store.OSVMirrorSyncResult{
		Cursor: &modified, Bootstrapped: true, Recount: true,
	}); err != nil {
		t.Fatalf("finish mirror sync: %v", err)
	}

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{
		Env: "development", SecretKey: secretKey, SessionTTL: time.Hour,
		PublicBaseURL: "https://hexu.example", OSVBaseURL: osvMock.URL,
	}, st, cipher, zap.NewNop(), artStore)

	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("performProjectQuickScan: %v", err)
	}
	if calls := osvCalls.Load(); calls != 0 {
		t.Fatalf("quick scan made %d outbound OSV calls for a mirror-covered ecosystem", calls)
	}

	var engine string
	if err := st.Pool().QueryRow(ctx, `SELECT engine->>'name' FROM scan_requests WHERE org_id=$1 ORDER BY created_at DESC LIMIT 1`, owner.OrgID).Scan(&engine); err != nil {
		t.Fatalf("read scan engine: %v", err)
	}
	if engine != "hexu-osv-mirror" {
		t.Fatalf("recorded engine = %q, want hexu-osv-mirror", engine)
	}

	sess := sessionCookieFromLogin(t, srv, owner.Email, password)
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings?severity=HIGH", nil, nil, sess)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /findings status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Findings []store.PortfolioFinding `json:"findings"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	found := false
	for _, f := range resp.Findings {
		if f.VulnerabilityID == "GHSA-test-mirror-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("mirror finding GHSA-test-mirror-1 missing from findings: %+v", resp.Findings)
	}
}
