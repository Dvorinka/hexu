package store

import "testing"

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
