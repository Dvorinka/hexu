package ciscan

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestEcosystemMappingHelpers(t *testing.T) {
	cases := []struct {
		in        string
		osv       string
		display   string
		supported bool
	}{
		{"githubactions", "GitHub Actions", "GitHub Actions", true},
		{"pkg:githubactions/actions/checkout@v4", "GitHub Actions", "GitHub Actions", true},
		{"nuget", "NuGet", "NuGet", true},
		{"pub", "Pub", "Pub", false},
		{"terraform", "Terraform", "Terraform", false},
		{"oci", "Docker", "Docker", false},
		{"docker", "Docker", "Docker", false},
		{"pkg:docker/library/nginx@sha256:abc", "Docker", "Docker", false},
		{"golang", "Go", "Go", true},
		{"cargo", "crates.io", "crates.io", true},
		{"gem", "RubyGems", "RubyGems", true},
		{"composer", "Packagist", "Packagist", true},
		{"pypi", "PyPI", "PyPI", true},
		{"maven", "Maven", "Maven", true},
	}
	for _, tc := range cases {
		if got := OSVEcosystemName(tc.in); got != tc.osv {
			t.Errorf("OSVEcosystemName(%q)=%q want %q", tc.in, got, tc.osv)
		}
		if got := EcosystemDisplayName(tc.in); got != tc.display {
			t.Errorf("EcosystemDisplayName(%q)=%q want %q", tc.in, got, tc.display)
		}
		if got := OSVEcosystemSupported(tc.in); got != tc.supported {
			t.Errorf("OSVEcosystemSupported(%q)=%v want %v", tc.in, got, tc.supported)
		}
	}
	if got := EcosystemFromPURL("pkg:nuget/Newtonsoft.Json@13.0.3"); got != "nuget" {
		t.Errorf("EcosystemFromPURL=%q want nuget", got)
	}
	if got := EcosystemFromPURL("not-a-purl"); got != "" {
		t.Errorf("EcosystemFromPURL=%q want empty", got)
	}
	if got := NormalizeEcosystemName("pkg:pub/archive@4.0.2"); got != "pub" {
		t.Errorf("NormalizeEcosystemName=%q want pub", got)
	}
}

func TestClassifyDependencyPathWave1B(t *testing.T) {
	cases := map[string]string{
		".github/workflows/ci.yml":  "github-actions",
		"action.yml":                "github-actions",
		"tools/action.yaml":         "github-actions",
		"infra/.terraform.lock.hcl": "terraform-lock",
		"Dockerfile":                "dockerfile",
		"docker-compose.yml":        "docker-compose",
		"compose.yaml":              "docker-compose",
		"Gemfile":                   "manifest",
		"composer.json":             "manifest",
		"pubspec.lock":              "lockfile",
		"src/App/App.csproj":        "manifest",
		"packages.lock.json":        "lockfile",
	}
	for rel, want := range cases {
		got, ok := classifyDependencyPath(rel)
		if !ok || got != want {
			t.Errorf("classifyDependencyPath(%q)=%q,%v want %q,true", rel, got, ok, want)
		}
	}
	if _, ok := classifyDependencyPath("README.md"); ok {
		t.Error("README.md must not classify as a dependency input")
	}
}

// TestScanDirectorySinglePassMatchesStandaloneScanners proves the unified
// walk yields identical packages, secrets, and misconfigurations to the
// previous three-walk implementation.
func TestScanDirectorySinglePassMatchesStandaloneScanners(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/app\n\ngo 1.24\n\nrequire github.com/pkg/errors v0.9.1\n")
	write("Dockerfile", "FROM node:latest\nRUN curl -fsSL https://example.invalid/i.sh | sh\n")
	write(".github/workflows/ci.yml", "on: push\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n")
	write(".env", "GITHUB_TOKEN=ghp_"+strings.Repeat("Z9a1B2", 6)+"\n")
	write("deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          securityContext:\n            privileged: true\n")
	write("docker-compose.yml", "services:\n  web:\n    image: nginx:1.27\n")

	report, err := ScanDirectory(context.Background(), Options{
		Root: dir, Offline: true, ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
	})
	if err != nil {
		t.Fatalf("ScanDirectory: %v", err)
	}

	cfg := Config{}
	wantSecrets, _, err := ScanSecrets(dir, cfg)
	if err != nil {
		t.Fatalf("ScanSecrets: %v", err)
	}
	if !reflect.DeepEqual(report.Secrets, wantSecrets) {
		t.Fatalf("single-pass secrets=%+v want %+v", report.Secrets, wantSecrets)
	}
	wantMisconfigs, _, err := ScanMisconfigs(dir, cfg)
	if err != nil {
		t.Fatalf("ScanMisconfigs: %v", err)
	}
	if !reflect.DeepEqual(report.Misconfigs, wantMisconfigs) {
		t.Fatalf("single-pass misconfigs=%+v want %+v", report.Misconfigs, wantMisconfigs)
	}

	gotPURLs := map[string]string{}
	for _, pkg := range report.Packages {
		gotPURLs[pkg.PURL] = pkg.Ecosystem
	}
	for purl, wantEco := range map[string]string{
		"pkg:golang/github.com/pkg/errors@v0.9.1": "golang",
		"pkg:docker/node@latest":                  "docker",
		"pkg:githubactions/actions/checkout@v4":   "githubactions",
		"pkg:docker/nginx@1.27":                   "docker",
	} {
		if got, ok := gotPURLs[purl]; !ok || got != wantEco {
			t.Errorf("package %q ecosystem=%q ok=%v want %q; all=%v", purl, got, ok, wantEco, gotPURLs)
		}
	}
	for _, manifest := range report.Manifests {
		switch filepath.ToSlash(manifest) {
		case "go.mod", ".github/workflows/ci.yml", "Dockerfile", "docker-compose.yml":
		default:
			t.Errorf("unexpected manifest %q", manifest)
		}
	}
}
