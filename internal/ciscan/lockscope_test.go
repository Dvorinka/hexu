package ciscan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The CI scan derives yarn.lock and Cargo.lock scopes from the lockfile graph
// and the manifests, instead of calling every yarn package runtime and every
// Cargo package unknown.
func TestScanDirectoryDerivesLockfileGraphScopes(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("web/package.json", `{"dependencies": {"express": "^4.17.0"}, "devDependencies": {"vite": "^5.0.0"}}`)
	write("web/yarn.lock", `# yarn lockfile v1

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
    debug "2.6.9"

esbuild@^0.19.3:
  version "0.19.12"
  resolved "https://registry.yarnpkg.com/esbuild/-/esbuild-0.19.12.tgz"
`)
	write("Cargo.toml", "[workspace]\nmembers = [\"app\"]\n")
	write("app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ntokio = \"1\"\n\n[dev-dependencies]\ncriterion = \"0.5\"\n")
	write("Cargo.lock", `version = 3

[[package]]
name = "app"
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
`)

	rep, err := ScanDirectory(context.Background(), Options{Root: dir, Offline: true, ScanVulns: true})
	if err != nil {
		t.Fatalf("ScanDirectory: %v", err)
	}
	got := map[string][]string{}
	for _, p := range rep.Packages {
		got[p.SourcePath+" "+p.Name+"@"+p.Version] = p.DependencyGroups
	}
	want := map[string]string{
		"web/yarn.lock express@4.17.1":  "runtime",
		"web/yarn.lock debug@2.6.9":     "runtime",
		"web/yarn.lock vite@5.0.0":      "development",
		"web/yarn.lock esbuild@0.19.12": "development",
		"Cargo.lock tokio@1.37.0":       "runtime",
		"Cargo.lock criterion@0.5.1":    "development",
	}
	for key, scope := range want {
		if groups := got[key]; len(groups) != 1 || groups[0] != scope {
			t.Errorf("%s: groups %v, want [%s] (all packages: %v)", key, groups, scope, got)
		}
	}
}
