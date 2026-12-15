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

// TestParserVocabularyConstraintsDB is the regression test for migration
// 0054: the Wave 2 parsers emit nuget/pub/docker/githubactions/terraform
// ecosystems and the docker-compose config type, which violated the
// pre-0054 CHECK constraints and failed production inventory/parse jobs
// with SQLSTATE 23514. Both persistence paths must accept the full emitted
// vocabulary.
func TestParserVocabularyConstraintsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "vocab-"+fmt.Sprint(time.Now().UnixNano()), "active")

	composeContent := []byte("services:\n  api:\n    image: alpine:latest\n")
	composeSize := int64(len(composeContent))
	nugetContent := []byte("<?xml version=\"1.0\"?><packages><package id=\"Newtonsoft.Json\" version=\"13.0.3\" /></packages>\n")
	nugetSize := int64(len(nugetContent))
	snap, err := st.PutRepositorySnapshot(ctx, RepositorySnapshot{
		OrgID: orgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("d", 40), TreeSHA: strings.Repeat("e", 40),
	}, []RepositoryFileEntry{
		{
			Path: "docker-compose.yml", EntryType: "blob", Mode: "100644", SizeBytes: &composeSize,
			BlobSHA: gitBlobSHA(composeContent), Ecosystem: "docker", FileKind: "config", ConfigType: "docker-compose",
		},
		{
			Path: "packages.config", EntryType: "blob", Mode: "100644", SizeBytes: &nugetSize,
			BlobSHA: gitBlobSHA(nugetContent), Ecosystem: "nuget", FileKind: "manifest",
		},
	})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot with docker-compose config type: %v", err)
	}
	stored, err := st.RepositoryDependencyEntries(ctx, orgID, snap.ID)
	if err != nil {
		t.Fatalf("RepositoryDependencyEntries: %v", err)
	}
	var nugetEntry *RepositoryFileEntry
	for i := range stored {
		if stored[i].Path == "packages.config" {
			nugetEntry = &stored[i]
		}
	}
	if nugetEntry == nil {
		t.Fatalf("packages.config entry missing from %v", stored)
	}
	blob, err := st.PutRepositoryBlob(ctx, RepositoryBlob{
		OrgID: orgID, Provider: "github", BlobSHA: nugetEntry.BlobSHA, SizeBytes: int64(len(nugetContent)),
		Content: nugetContent, ContentSHA256: blobintegrity.ContentSHA256(nugetContent), Encoding: "utf-8", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("PutRepositoryBlob: %v", err)
	}
	ing, err := st.PutManifestFileIngestion(ctx, ManifestFileIngestion{
		OrgID: orgID, SnapshotID: snap.ID, FileEntryID: nugetEntry.ID, RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("PutManifestFileIngestion: %v", err)
	}

	inputs := []DependencyOccurrenceInput{
		{Ecosystem: "nuget", Name: "Newtonsoft.Json", Version: "13.0.3", PURL: "pkg:nuget/Newtonsoft.Json@13.0.3", Relationship: "direct", Scope: "runtime", Requirement: "13.0.3", ResolvedVersion: "13.0.3", Locator: "nuget:0", Parser: deps.ParserVersion},
		{Ecosystem: "pub", Name: "http", Version: "1.2.0", PURL: "pkg:pub/http@1.2.0", Relationship: "direct", Scope: "runtime", Requirement: "^1.2.0", ResolvedVersion: "1.2.0", Locator: "pub:0", Parser: deps.ParserVersion},
		{Ecosystem: "docker", Name: "alpine", Version: "latest", PURL: "pkg:docker/library/alpine@latest", Relationship: "direct", Scope: "runtime", Requirement: "latest", ResolvedVersion: "latest", Locator: "docker:0", Parser: deps.ParserVersion},
		{Ecosystem: "githubactions", Namespace: "actions", Name: "checkout", Version: "v4", PURL: "pkg:githubactions/actions/checkout@v4", Relationship: "direct", Scope: "runtime", Requirement: "v4", ResolvedVersion: "v4", Locator: "gha:0", Parser: deps.ParserVersion},
		{Ecosystem: "terraform", Namespace: "hashicorp", Name: "aws", Version: "5.0.0", PURL: "pkg:terraform/hashicorp/aws@5.0.0", Relationship: "direct", Scope: "runtime", Requirement: "~> 5.0", ResolvedVersion: "5.0.0", Locator: "tf:0", Parser: deps.ParserVersion},
	}
	if err := st.ReplaceDependencyOccurrences(ctx, ing, inputs); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences with Wave2 ecosystems: %v", err)
	}
	_, count, err := st.DependenciesForSnapshot(ctx, orgID, project.ID, snap.ID, 10, 0)
	if err != nil {
		t.Fatalf("DependenciesForSnapshot: %v", err)
	}
	if count != len(inputs) {
		t.Fatalf("occurrence count=%d want %d", count, len(inputs))
	}
}
