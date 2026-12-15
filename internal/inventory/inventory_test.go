package inventory

import (
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/github"
)

func TestClassifyPath(t *testing.T) {
	tests := []struct {
		path      string
		ecosystem string
		manifest  bool
		lockfile  bool
	}{
		{"package.json", "npm", true, false},
		{"web/package-lock.json", "npm", false, true},
		{"pnpm-lock.yaml", "npm", false, true},
		{"yarn.lock", "npm", false, true},
		{"bun.lock", "npm", false, true},
		{"bun.lockb", "npm", false, true},
		{"go.mod", "go", true, false},
		{"cmd/api/go.sum", "go", false, true},
		{"Cargo.toml", "cargo", true, false},
		{"crates/core/Cargo.lock", "cargo", false, true},
		{"requirements.txt", "pypi", true, false},
		{"requirements-dev.txt", "pypi", true, false},
		{"pyproject.toml", "pypi", true, false},
		{"Pipfile", "pypi", true, false},
		{"Pipfile.lock", "pypi", false, true},
		{"poetry.lock", "pypi", false, true},
		{"uv.lock", "pypi", false, true},
		{"pubspec.yaml", "pub", true, false},
		{"pubspec.lock", "pub", false, true},
		{"pom.xml", "maven", true, false},
		{"build.gradle.kts", "maven", true, false},
		{"gradle/libs.versions.toml", "maven", true, false},
		{"gradle.lockfile", "maven", false, true},
		{"Gemfile", "rubygems", true, false},
		{"Gemfile.lock", "rubygems", false, true},
		{"example.gemspec", "rubygems", true, false},
		{"composer.json", "composer", true, false},
		{"composer.lock", "composer", false, true},
		{"src/App/App.csproj", "nuget", true, false},
		{"Directory.Packages.props", "nuget", true, false},
		{"packages.lock.json", "nuget", false, true},
		{"paket.dependencies", "nuget", true, false},
		{"paket.lock", "nuget", false, true},
	}
	for _, test := range tests {
		got := ClassifyPath(test.path)
		if got.Ecosystem != test.ecosystem || got.Manifest != test.manifest || got.Lockfile != test.lockfile {
			t.Errorf("ClassifyPath(%q)=%+v, want ecosystem=%q manifest=%v lockfile=%v",
				test.path, got, test.ecosystem, test.manifest, test.lockfile)
		}
	}
}

func TestClassifyPathUnknown(t *testing.T) {
	for _, filePath := range []string{"README.md", "src/main.go", "random.toml", "package.json5"} {
		if got := ClassifyPath(filePath); got.Ecosystem != "" || got.Manifest || got.Lockfile || got.Config || got.Kind() != "other" {
			t.Fatalf("ClassifyPath(%q) unexpectedly classified as %+v", filePath, got)
		}
	}
}

func TestClassifyPathDockerfiles(t *testing.T) {
	for _, filePath := range []string{
		"Dockerfile", "dockerfile", "deploy/Dockerfile.api",
		"deployments/runner.Dockerfile", "Containerfile", "infra/dev.Containerfile",
	} {
		got := ClassifyPath(filePath)
		if !got.Config || got.ConfigType != ConfigTypeDockerfile || got.Kind() != "config" || got.Manifest || got.Lockfile {
			t.Fatalf("ClassifyPath(%q)=%+v, want dockerfile config-only classification", filePath, got)
		}
	}
}

func TestClassifyPathIgnoresVendoredBuildAndFixtures(t *testing.T) {
	for _, filePath := range []string{
		"node_modules/vite/package.json",
		"vendor/github.com/pkg/errors/go.mod",
		"testdata/fixtures/Dockerfile",
		"apps/web/.next/package.json",
		"fixtures/repo/Cargo.lock",
		"__fixtures__/sample/pyproject.toml",
	} {
		got := ClassifyPath(filePath)
		if got.Kind() != "other" || got.Ecosystem != "" || got.Manifest || got.Lockfile || got.Config || got.ConfigCandidate {
			t.Fatalf("ClassifyPath(%q)=%+v, want ignored empty Classification", filePath, got)
		}
	}
}

func TestClassifyPathIaCInputs(t *testing.T) {
	confirmed := map[string]string{
		"infra/main.tf":             ConfigTypeTerraform,
		"module/networking.tf.json": ConfigTypeTerraform,
		"Dockerfile":                ConfigTypeDockerfile,
		"deploy/Dockerfile.api":     ConfigTypeDockerfile,
	}
	for filePath, wantType := range confirmed {
		got := ClassifyPath(filePath)
		if !got.Config || got.ConfigType != wantType || got.Kind() != "config" {
			t.Fatalf("ClassifyPath(%q)=%+v, want confirmed %s config", filePath, got, wantType)
		}
	}
	candidates := []string{
		"k8s/app.yaml", "kubernetes/prod.yml", "manifests/app.json", "cloudformation/template.yaml",
		"cfn/stack.json", "infra/deploy.yaml", "deployment.yaml", "app-deployment.yaml", "serviceaccount.yaml",
	}
	for _, filePath := range candidates {
		got := ClassifyPath(filePath)
		if !got.ConfigCandidate || got.Config || got.Kind() != "config-candidate" {
			t.Fatalf("ClassifyPath(%q)=%+v, want config candidate", filePath, got)
		}
	}
	for _, filePath := range []string{"src/config.yaml", "docs/example.yml", "random.json", "values.yaml"} {
		if got := ClassifyPath(filePath); got.ConfigCandidate || got.Config {
			t.Fatalf("ClassifyPath(%q)=%+v, want no config classification", filePath, got)
		}
	}
}

func TestClassifyPathWave1BEcosystems(t *testing.T) {
	for _, filePath := range []string{
		".github/workflows/ci.yml", ".github/workflows/release.yaml",
		"action.yml", "tools/setup/action.yaml", "repo/.github/workflows/build.YML",
	} {
		got := ClassifyPath(filePath)
		if got.Ecosystem != EcosystemGitHubActions || !got.Manifest || got.SourceType != SourceTypeGitHubActions || got.Kind() != "manifest" {
			t.Fatalf("ClassifyPath(%q)=%+v, want github-actions manifest", filePath, got)
		}
	}
	got := ClassifyPath("infra/.terraform.lock.hcl")
	if got.Ecosystem != EcosystemTerraform || !got.Lockfile || got.SourceType != SourceTypeTerraformLock || got.Kind() != "lockfile" {
		t.Fatalf("ClassifyPath(terraform lock)=%+v, want terraform lockfile", got)
	}
	for _, filePath := range []string{
		"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml", "docker-compose.prod.yml",
	} {
		got := ClassifyPath(filePath)
		if got.Ecosystem != EcosystemDocker || !got.Manifest || got.SourceType != SourceTypeDockerCompose || got.ConfigType != ConfigTypeDockerCompose {
			t.Fatalf("ClassifyPath(%q)=%+v, want docker-compose manifest", filePath, got)
		}
	}
	for _, filePath := range []string{"Dockerfile", "deploy/Dockerfile.api"} {
		got := ClassifyPath(filePath)
		if got.SourceType != SourceTypeDockerfile || got.ConfigType != ConfigTypeDockerfile || got.Kind() != "config" {
			t.Fatalf("ClassifyPath(%q)=%+v, want preserved dockerfile config", filePath, got)
		}
	}
	// A non-workflow YAML that merely mentions actions stays unclassified.
	if got := ClassifyPath("docs/action.yml.backup"); got.Ecosystem == EcosystemGitHubActions {
		t.Fatalf("backup file misclassified: %+v", got)
	}
}

func TestClassificationKindSupportsBoth(t *testing.T) {
	if got := (Classification{Ecosystem: "test", Manifest: true, Lockfile: true}).Kind(); got != "both" {
		t.Fatalf("kind=%q want both", got)
	}
}

func TestNormalizeTreeEntries(t *testing.T) {
	size := int64(128)
	entries, err := NormalizeTreeEntries([]github.GitTreeEntry{
		{Path: "package.json", Mode: "100644", Type: "blob", SHA: "blobsha", Size: &size},
		{Path: "src", Mode: "040000", Type: "tree", SHA: "treesha"},
		{Path: "vendor/module", Mode: "160000", Type: "commit", SHA: "submodulesha"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("len(entries)=%d want 3", len(entries))
	}
	manifest := entries[0]
	if manifest.BlobSHA != "blobsha" || manifest.Ecosystem != "npm" || manifest.FileKind != "manifest" {
		t.Fatalf("manifest entry mismatch: %+v", manifest)
	}
	if manifest.SizeBytes == nil || *manifest.SizeBytes != size {
		t.Fatalf("size mismatch: %+v", manifest.SizeBytes)
	}
	if entries[1].BlobSHA != "" || entries[1].FileKind != "other" {
		t.Fatalf("tree entry must not expose a blob sha or dependency classification: %+v", entries[1])
	}
	if entries[2].BlobSHA != "" || entries[2].FileKind != "other" {
		t.Fatalf("subcommit entry must not expose a blob sha or dependency classification: %+v", entries[2])
	}
}

func TestNormalizeTreeEntriesRejectsUnsafeMetadata(t *testing.T) {
	tests := []struct {
		name  string
		entry github.GitTreeEntry
		want  string
	}{
		{"empty", github.GitTreeEntry{Path: "", Type: "blob"}, "empty"},
		{"absolute", github.GitTreeEntry{Path: "/etc/passwd", Type: "blob"}, "absolute"},
		{"dotdot", github.GitTreeEntry{Path: "../secret", Type: "blob"}, "unsafe"},
		{"nul", github.GitTreeEntry{Path: "a\x00b", Type: "blob"}, "NUL"},
		{"type", github.GitTreeEntry{Path: "file", Type: "symlink"}, "unsupported type"},
	}
	for _, test := range tests {
		_, err := NormalizeTreeEntries([]github.GitTreeEntry{test.entry})
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: err=%v want substring %q", test.name, err, test.want)
		}
	}
}
