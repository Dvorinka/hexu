//go:build dbtest

package store

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/hexu/internal/blobintegrity"
	"github.com/dvorinka/hexu/internal/deps"
)

// Quick scans read packages through SnapshotPackagesWithPaths. yarn.lock and
// Cargo.lock record no scope, so the snapshot path must derive it from the
// lockfile graph and the ingested manifests.
func TestSnapshotPackagesDeriveLockfileGraphScopesDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "graph-scope-"+fmt.Sprint(time.Now().UnixNano()), "active")

	files := map[string]struct{ ecosystem, kind, content string }{
		"package.json": {"npm", "manifest", `{"dependencies": {"express": "^4.17.0"}, "devDependencies": {"vite": "^5.0.0"}}`},
		"yarn.lock": {"npm", "lockfile", `# yarn lockfile v1

express@^4.17.0:
  version "4.17.1"
  resolved "https://registry.yarnpkg.com/express/-/express-4.17.1.tgz"
  dependencies:
    debug "2.6.9"

debug@2.6.9:
  version "2.6.9"
  resolved "https://registry.yarnpkg.com/debug/-/debug-2.6.9.tgz"

vite@^5.0.0:
  version "5.0.0"
  resolved "https://registry.yarnpkg.com/vite/-/vite-5.0.0.tgz"
  dependencies:
    esbuild "^0.19.3"

esbuild@^0.19.3:
  version "0.19.12"
  resolved "https://registry.yarnpkg.com/esbuild/-/esbuild-0.19.12.tgz"
`},
		"service/Cargo.toml": {"cargo", "manifest", "[package]\nname = \"service\"\nversion = \"0.1.0\"\n\n[dependencies]\ntokio = \"1\"\n\n[dev-dependencies]\ncriterion = \"0.5\"\n"},
		"service/Cargo.lock": {"cargo", "lockfile", `version = 3

[[package]]
name = "service"
version = "0.1.0"
dependencies = ["criterion", "tokio"]

[[package]]
name = "criterion"
version = "0.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tokio"
version = "1.37.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`},
	}
	var entries []RepositoryFileEntry
	for p, f := range files {
		size := int64(len(f.content))
		entries = append(entries, RepositoryFileEntry{
			Path: p, EntryType: "blob", Mode: "100644", SizeBytes: &size,
			BlobSHA: gitBlobSHA([]byte(f.content)), Ecosystem: f.ecosystem, FileKind: f.kind,
		})
	}
	snap, err := st.PutRepositorySnapshot(ctx, RepositorySnapshot{
		OrgID: orgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("d", 40), TreeSHA: strings.Repeat("e", 40),
	}, entries)
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	stored, err := st.RepositoryDependencyEntries(ctx, orgID, snap.ID)
	if err != nil || len(stored) != len(files) {
		t.Fatalf("RepositoryDependencyEntries count=%d err=%v", len(stored), err)
	}
	for _, e := range stored {
		content := []byte(files[e.Path].content)
		blob, err := st.PutRepositoryBlob(ctx, RepositoryBlob{
			OrgID: orgID, Provider: "github", BlobSHA: e.BlobSHA, SizeBytes: int64(len(content)),
			Content: content, ContentSHA256: blobintegrity.ContentSHA256(content), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("PutRepositoryBlob(%s): %v", e.Path, err)
		}
		ing, err := st.PutManifestFileIngestion(ctx, ManifestFileIngestion{
			OrgID: orgID, SnapshotID: snap.ID, FileEntryID: e.ID, RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1 << 20,
		})
		if err != nil {
			t.Fatalf("PutManifestFileIngestion(%s): %v", e.Path, err)
		}
		parsed, err := deps.Parse(e.Path, content)
		if err != nil {
			t.Fatalf("deps.Parse(%s): %v", e.Path, err)
		}
		var inputs []DependencyOccurrenceInput
		for _, d := range parsed.Dependencies {
			inputs = append(inputs, DependencyOccurrenceInput{
				Ecosystem: d.Ecosystem, Namespace: d.Namespace, Name: d.Name, Version: d.Version, PURL: d.PURL,
				Relationship: d.Relationship, Scope: d.Scope, Requirement: d.Requirement, ResolvedVersion: d.ResolvedVersion,
				Integrity: d.Integrity, Locator: d.Locator, Depth: d.Depth, Parser: deps.ParserVersion, Evidence: d.Evidence,
			})
		}
		if err := st.ReplaceDependencyOccurrences(ctx, ing, inputs); err != nil {
			t.Fatalf("ReplaceDependencyOccurrences(%s): %v", e.Path, err)
		}
	}

	refs, err := st.SnapshotPackagesWithPaths(ctx, orgID, project.ID, snap.ID)
	if err != nil {
		t.Fatalf("SnapshotPackagesWithPaths: %v", err)
	}
	got := map[string][]string{}
	for _, r := range refs {
		got[r.SourcePath+" "+r.Name+"@"+r.Version] = r.DependencyGroups
	}
	want := map[string]string{
		"yarn.lock express@4.17.1":           deps.ScopeRuntime,
		"yarn.lock debug@2.6.9":              deps.ScopeRuntime,
		"yarn.lock vite@5.0.0":               deps.ScopeDevelopment,
		"yarn.lock esbuild@0.19.12":          deps.ScopeDevelopment,
		"service/Cargo.lock tokio@1.37.0":    deps.ScopeRuntime,
		"service/Cargo.lock criterion@0.5.1": deps.ScopeDevelopment,
	}
	for key, scope := range want {
		if groups := got[key]; len(groups) != 1 || groups[0] != scope {
			t.Errorf("%s: groups %v, want [%s] (all: %v)", key, groups, scope, got)
		}
	}
}

func gitBlobSHA(content []byte) string {
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(content))
	_, _ = h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}
