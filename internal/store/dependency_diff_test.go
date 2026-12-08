package store

import (
	"encoding/json"
	"testing"
)

func diffRow(ecosystem, namespace, name, path, version string, occurrences int) DependencySnapshotPackage {
	purl := "pkg:" + ecosystem + "/" + name + "@" + version
	return DependencySnapshotPackage{
		Ecosystem: ecosystem, Namespace: namespace, Name: name, SourcePath: path,
		Versions: []string{version}, PURLs: []string{purl}, Relationships: []string{"direct"},
		Scopes: []string{"runtime"}, Occurrences: occurrences,
	}
}

func TestDiffDependencySnapshotPackages(t *testing.T) {
	base := []DependencySnapshotPackage{
		diffRow("npm", "", "same", "package-lock.json", "1.0.0", 1),
		diffRow("npm", "", "remove", "package-lock.json", "1.0.0", 1),
		diffRow("golang", "example.com", "change", "go.mod", "v1.0.0", 1),
	}
	head := []DependencySnapshotPackage{
		diffRow("npm", "", "same", "package-lock.json", "1.0.0", 1),
		diffRow("npm", "", "add", "package-lock.json", "2.0.0", 1),
		diffRow("golang", "example.com", "change", "go.mod", "v1.1.0", 1),
	}
	diff := DiffDependencySnapshotPackages(base, head, 10)
	if diff.AddedTotal != 1 || diff.RemovedTotal != 1 || diff.ChangedTotal != 1 || diff.UnchangedTotal != 1 {
		t.Fatalf("wrong totals: %+v", diff)
	}
	if diff.Added[0].Name != "add" || diff.Removed[0].Name != "remove" || diff.Changed[0].Name != "change" {
		t.Fatalf("wrong rows: %+v", diff)
	}
	if diff.Changed[0].BaseVersions[0] != "v1.0.0" || diff.Changed[0].HeadVersions[0] != "v1.1.0" {
		t.Fatalf("version change not paired: %+v", diff.Changed[0])
	}
}

func TestDiffDependencySnapshotPackagesCapsListsNotTotals(t *testing.T) {
	var base, head []DependencySnapshotPackage
	for i := 0; i < 3; i++ {
		head = append(head, diffRow("npm", "", string(rune('a'+i)), "package-lock.json", "1.0.0", 1))
	}
	diff := DiffDependencySnapshotPackages(base, head, 2)
	if diff.AddedTotal != 3 || len(diff.Added) != 2 {
		t.Fatalf("cap wrong: total=%d len=%d", diff.AddedTotal, len(diff.Added))
	}
}

func TestFilterAuthoritativeSnapshotPackages(t *testing.T) {
	refs := []SnapshotPackageRef{
		{Ecosystem: "golang", Name: "golang.org/x/crypto", Version: "v0.60.0", SourcePath: "apps/api/go.mod"},
		{Ecosystem: "golang", Name: "golang.org/x/crypto", Version: "v0.48.0", SourcePath: "apps/api/go.sum"},
		{Ecosystem: "golang", Name: "github.com/standalone/only", Version: "v1.0.0", SourcePath: "tools/go.sum"},
		{Ecosystem: "npm", Name: "react", Version: "19.3.1", SourcePath: "apps/web/package.json"},
		{Ecosystem: "npm", Name: "react", Version: "19.3.1", SourcePath: "apps/web/pnpm-lock.yaml"},
		{Ecosystem: "npm", Name: "axios", Version: "1.7.0", SourcePath: "apps/worker/package.json"},
		{Ecosystem: "cargo", Name: "serde", Version: "1.0.0", SourcePath: "Cargo.toml"},
		{Ecosystem: "cargo", Name: "serde", Version: "1.0.219", SourcePath: "Cargo.lock"},
		{Ecosystem: "pypi", Name: "httpx", Version: "0.27.2", SourcePath: "pyproject.toml"},
		{Ecosystem: "pypi", Name: "httpx", Version: "0.28.1", SourcePath: "uv.lock"},
	}
	got := FilterAuthoritativeSnapshotPackages(refs)
	if len(got) != 6 {
		t.Fatalf("expected 6 authoritative refs after dropping redundant go.sum/manifests, got %d: %+v", len(got), got)
	}
	for _, r := range got {
		if r.SourcePath == "apps/api/go.sum" || r.SourcePath == "apps/web/package.json" || r.SourcePath == "Cargo.toml" || r.SourcePath == "pyproject.toml" {
			t.Fatalf("redundant file %q should have been dropped by sibling authoritative lockfile", r.SourcePath)
		}
	}
}

func TestExtractIntelSeverity(t *testing.T) {
	if got := extractIntelSeverity("Severity: moderate. Details.", json.RawMessage(`{"ghsa_id":"GHSA-x"}`)); got != "MEDIUM" {
		t.Fatalf("expected MEDIUM from GHSA moderate note, got %q", got)
	}
	if got := extractIntelSeverity("CVSS 7.5 HIGH (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N) Desc", json.RawMessage(`{"cvss":"CVSS 7.5 HIGH (CVSS:3.1/...)"}`)); got != "HIGH" {
		t.Fatalf("expected HIGH from NVD CVSS note, got %q", got)
	}
	if got := extractIntelSeverity("", json.RawMessage(`{"severity":"critical"}`)); got != "CRITICAL" {
		t.Fatalf("expected CRITICAL from raw JSON severity, got %q", got)
	}
}

func TestDiffDependencySnapshotPackagesJSONArraysNonNull(t *testing.T) {
	cases := []struct {
		name string
		base []DependencySnapshotPackage
		head []DependencySnapshotPackage
	}{
		{name: "empty"},
		{
			name: "identical snapshots",
			base: []DependencySnapshotPackage{diffRow("npm", "", "same", "package-lock.json", "1.0.0", 1)},
			head: []DependencySnapshotPackage{diffRow("npm", "", "same", "package-lock.json", "1.0.0", 1)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diff := DiffDependencySnapshotPackages(tc.base, tc.head, 0)
			raw, err := json.Marshal(diff)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			for _, field := range []string{"added", "removed", "changed"} {
				arr, ok := decoded[field].([]any)
				if !ok || arr == nil {
					t.Fatalf("expected %q to serialize as JSON array, got %#v (%s)", field, decoded[field], raw)
				}
			}
		})
	}
}
