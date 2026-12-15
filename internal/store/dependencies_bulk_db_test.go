//go:build dbtest

package store

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/hexu/internal/blobintegrity"
	"github.com/dvorinka/hexu/internal/deps"
)

// TestReplaceDependencyOccurrencesBulkDB exercises the set-based staging
// persistence with a large batch, duplicate PURLs/locators, integrity and
// license evidence, and idempotent replacement.
func TestReplaceDependencyOccurrencesBulkDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "bulk-deps-"+fmt.Sprint(time.Now().UnixNano()), "active")

	content := []byte("bulk fixture\n")
	size := int64(len(content))
	snap, err := st.PutRepositorySnapshot(ctx, RepositorySnapshot{
		OrgID: orgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("b", 40), TreeSHA: strings.Repeat("c", 40),
	}, []RepositoryFileEntry{{
		Path: "package-lock.json", EntryType: "blob", Mode: "100644", SizeBytes: &size,
		BlobSHA: gitBlobSHA(content), Ecosystem: "npm", FileKind: "lockfile",
	}})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	stored, err := st.RepositoryDependencyEntries(ctx, orgID, snap.ID)
	if err != nil || len(stored) != 1 {
		t.Fatalf("RepositoryDependencyEntries=%v err=%v", stored, err)
	}
	blob, err := st.PutRepositoryBlob(ctx, RepositoryBlob{
		OrgID: orgID, Provider: "github", BlobSHA: stored[0].BlobSHA, SizeBytes: int64(len(content)),
		Content: content, ContentSHA256: blobintegrity.ContentSHA256(content), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("PutRepositoryBlob: %v", err)
	}
	ing, err := st.PutManifestFileIngestion(ctx, ManifestFileIngestion{
		OrgID: orgID, SnapshotID: snap.ID, FileEntryID: stored[0].ID, RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("PutManifestFileIngestion: %v", err)
	}

	const total = 500
	inputs := make([]DependencyOccurrenceInput, 0, total+2)
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("pkg-%04d", i%250) // 250 distinct PURLs, two occurrences each
		version := "1.0.0"
		purl := "pkg:npm/" + name + "@" + version
		depth := i % 3
		inputs = append(inputs, DependencyOccurrenceInput{
			Ecosystem: "npm", Name: name, Version: version, PURL: purl,
			Relationship: "direct", Scope: "runtime", Requirement: "^1.0.0", ResolvedVersion: version,
			Integrity: "sha512-bulk", Locator: fmt.Sprintf("loc-%04d", i),
			ParentLocator: "loc-0000", Depth: &depth, Parser: deps.ParserVersion,
			Evidence: map[string]string{"license": "MIT", "format": "bulk-test"},
		})
	}
	// Duplicate locator: the last declaration must win.
	inputs = append(inputs, DependencyOccurrenceInput{
		Ecosystem: "npm", Name: "pkg-0000", Version: "1.0.0", PURL: "pkg:npm/pkg-0000@1.0.0",
		Relationship: "transitive", Scope: "development", Requirement: "", ResolvedVersion: "1.0.0",
		Integrity: "sha512-last", Locator: "loc-0000", Parser: deps.ParserVersion,
		Evidence: map[string]string{"license": "Apache-2.0"},
	})

	if err := st.ReplaceDependencyOccurrences(ctx, ing, inputs); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences bulk: %v", err)
	}
	occs, count, err := st.DependenciesForSnapshot(ctx, orgID, project.ID, snap.ID, 500, 0)
	if err != nil {
		t.Fatalf("DependenciesForSnapshot: %v", err)
	}
	if count != total {
		t.Fatalf("occurrence count=%d want %d", count, total)
	}
	var last *DependencyOccurrence
	for i := range occs {
		if occs[i].Locator == "loc-0000" {
			last = &occs[i]
		}
		if len(occs[i].Evidence) == 0 {
			t.Fatalf("occurrence %s lost evidence", occs[i].Locator)
		}
	}
	if last == nil || last.Integrity != "sha512-last" || last.Relationship != "transitive" || !strings.Contains(string(last.Evidence), "Apache-2.0") {
		t.Fatalf("duplicate locator last-wins mismatch: %+v evidence=%s", last, func() string {
			if last != nil {
				return string(last.Evidence)
			}
			return ""
		}())
	}

	// Idempotent replacement with the same batch keeps counts identical.
	if err := st.ReplaceDependencyOccurrences(ctx, ing, inputs); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences repeat: %v", err)
	}
	_, count, err = st.DependenciesForSnapshot(ctx, orgID, project.ID, snap.ID, 1, 0)
	if err != nil || count != total {
		t.Fatalf("after repeat count=%d err=%v want %d", count, err, total)
	}

	// Replacement with an empty batch clears the ingestion's occurrences.
	if err := st.ReplaceDependencyOccurrences(ctx, ing, nil); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences empty: %v", err)
	}
	_, count, err = st.DependenciesForSnapshot(ctx, orgID, project.ID, snap.ID, 1, 0)
	if err != nil || count != 0 {
		t.Fatalf("after empty count=%d err=%v want 0", count, err)
	}
}
