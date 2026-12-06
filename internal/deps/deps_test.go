package deps

import (
	"strings"
	"testing"
	"unicode/utf8"

	packageurl "github.com/package-url/packageurl-go"
)

func dependencyNames(result Result) []string {
	names := make([]string, 0, len(result.Dependencies))
	for _, dep := range result.Dependencies {
		names = append(names, dep.Name+"@"+dep.Version+":"+dep.Relationship+":"+dep.Scope)
	}
	return names
}

func findDependency(t *testing.T, result Result, name string) ParsedDependency {
	t.Helper()
	for _, dep := range result.Dependencies {
		if dep.Name == name {
			return dep
		}
	}
	t.Fatalf("dependency %q missing in %#v", name, dependencyNames(result))
	return ParsedDependency{}
}

func TestParseNPMLockPackages(t *testing.T) {
	content := []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"dependencies":{"react":"^19.0.0"},"devDependencies":{"vite":"^8.0.0"}},
			"node_modules/react": {"version":"19.0.0","integrity":"sha512-react","license":" MIT "},
			"node_modules/vite": {"version":"8.0.0","dev":true,"license":"bad\nlicense"},
			"node_modules/vite/node_modules/rollup": {"version":"4.0.0","dev":true},
			"node_modules/@scope/pkg": {"version":"2.1.0","optional":true},
			"node_modules/workspace-pkg": {"resolved":"file:../workspace-pkg"},
			"node_modules/tarball": {"version":"1.0.0","resolved":"https://example.invalid/tarball.tgz"}
		}
	}`)
	result, err := Parse("frontend/package-lock.json", content)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Supported {
		t.Fatal("package-lock must be supported")
	}
	react := findDependency(t, result, "react")
	if react.Relationship != RelationshipDirect || react.Requirement != "^19.0.0" || react.Version != "19.0.0" || react.Evidence["license"] != "MIT" {
		t.Fatalf("react mismatch: %+v", react)
	}
	vite := findDependency(t, result, "vite")
	if vite.Scope != ScopeDevelopment || vite.Relationship != RelationshipDirect {
		t.Fatalf("vite mismatch: %+v", vite)
	}
	if _, hasLicense := vite.Evidence["license"]; hasLicense {
		t.Fatalf("control-char license must be omitted: %+v", vite.Evidence)
	}
	rollup := findDependency(t, result, "rollup")
	if rollup.Relationship != RelationshipTransitive || rollup.ParentLocator != "node_modules/vite" || rollup.Depth == nil || *rollup.Depth != 1 {
		t.Fatalf("rollup mismatch: %+v", rollup)
	}
	if _, hasLicense := rollup.Evidence["license"]; hasLicense {
		t.Fatalf("undeclared license must never be fabricated: %+v", rollup.Evidence)
	}
	scoped := findDependency(t, result, "pkg")
	if scoped.Namespace != "@scope" || !strings.Contains(scoped.PURL, "pkg:npm/") || scoped.Scope != ScopeOptional {
		t.Fatalf("scoped mismatch: %+v", scoped)
	}
	for _, dep := range result.Dependencies {
		if dep.Name == "workspace-pkg" || dep.Name == "tarball" {
			t.Fatalf("non-registry npm package must be skipped: %+v", dep)
		}
	}
}

func TestParsePackageJSON(t *testing.T) {
	content := []byte(`{
		"dependencies":{"react":"^19.0.0","exact":"1.2.3","bad-git":"git+https://example.invalid/repo.git"},
		"devDependencies":{"@types/react":"^19.0.0"},
		"peerDependencies":{"typescript":">=5"}
	}`)
	result, err := Parse("package.json", content)
	if err != nil {
		t.Fatal(err)
	}
	react := findDependency(t, result, "react")
	if react.Version != "" || react.Requirement != "^19.0.0" || react.Relationship != RelationshipDirect {
		t.Fatalf("react mismatch: %+v", react)
	}
	exact := findDependency(t, result, "exact")
	if exact.Version != "1.2.3" || exact.PURL != "pkg:npm/exact@1.2.3" {
		t.Fatalf("exact mismatch: %+v", exact)
	}
	for _, dep := range result.Dependencies {
		if dep.Name == "bad-git" {
			t.Fatalf("git requirement must be skipped: %+v", dep)
		}
	}
	if len(result.Warnings) == 0 {
		t.Fatal("expected warning for skipped git requirement")
	}
}

func TestParseGoModAndGoSum(t *testing.T) {
	mod := []byte("module example.com/app\n\ngo 1.24\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n\tgolang.org/x/mod v0.20.0 // indirect\n)\n")
	result, err := Parse("go.mod", mod)
	if err != nil {
		t.Fatal(err)
	}
	errorsDep := findDependency(t, result, "errors")
	if errorsDep.Relationship != RelationshipDirect || errorsDep.Scope != ScopeUnknown || errorsDep.Depth == nil || errorsDep.Version != "v0.9.1" || errorsDep.Namespace != "github.com/pkg" {
		t.Fatalf("go.mod direct mismatch: %+v", errorsDep)
	}
	modDep := findDependency(t, result, "mod")
	if modDep.Relationship != RelationshipTransitive || modDep.Depth != nil {
		t.Fatalf("go.mod indirect mismatch: %+v", modDep)
	}

	sum := []byte("github.com/pkg/errors v0.9.1 h1:module=\ngithub.com/pkg/errors v0.9.1/go.mod h1:gomod=\n")
	result, err = Parse("go.sum", sum)
	if err != nil {
		t.Fatal(err)
	}
	sumDep := findDependency(t, result, "errors")
	if sumDep.Relationship != RelationshipUnknown || sumDep.Integrity != "h1:module=" || sumDep.Evidence["go_mod_sum"] != "h1:gomod=" {
		t.Fatalf("go.sum mismatch: %+v", sumDep)
	}
	if len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "not a dependency graph") {
		t.Fatalf("expected relationship warning, got %#v", result.Warnings)
	}
}

func TestParseRequirements(t *testing.T) {
	content := []byte(`# comment
requests[security]==2.31.0 ; python_version >= "3.10" --hash=sha256:abc
flask>=3,<4
-r other-requirements.txt
git+https://user:token@example.invalid/repo.git
`)
	result, err := Parse("requirements-dev.txt", content)
	if err != nil {
		t.Fatal(err)
	}
	requests := findDependency(t, result, "requests")
	if requests.Version != "2.31.0" || requests.Scope != ScopeDevelopment || requests.Integrity != "sha256:abc" || requests.Evidence["environment_marker"] == "" {
		t.Fatalf("requests mismatch: %+v", requests)
	}
	flask := findDependency(t, result, "flask")
	if flask.Version != "" || flask.Requirement != "flask>=3,<4" {
		t.Fatalf("flask mismatch: %+v", flask)
	}
	if len(result.Warnings) < 2 {
		t.Fatalf("expected skipped include/direct warnings, got %#v", result.Warnings)
	}
}

func TestParsePythonLocks(t *testing.T) {
	pipfile := []byte(`{"default":{"requests":{"version":"==2.31.0","hashes":["sha256:abc"]},"gitdep":{"version":"==1.0.0","git":"https://example.invalid/repo.git"}},"develop":{"pytest":{"version":"==8.0.0"}}}`)
	result, err := Parse("Pipfile.lock", pipfile)
	if err != nil {
		t.Fatal(err)
	}
	if dep := findDependency(t, result, "pytest"); dep.Scope != ScopeDevelopment || dep.Version != "8.0.0" {
		t.Fatalf("Pipfile lock mismatch: %+v", dep)
	}
	for _, dep := range result.Dependencies {
		if dep.Name == "gitdep" {
			t.Fatalf("git-backed Pipfile entry must be skipped: %+v", dep)
		}
	}

	poetry := []byte("[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\ncategory = \"main\"\n\n[[package]]\nname = \"pytest\"\nversion = \"8.0.0\"\ncategory = \"dev\"\n")
	result, err = Parse("poetry.lock", poetry)
	if err != nil {
		t.Fatal(err)
	}
	if dep := findDependency(t, result, "pytest"); dep.Scope != ScopeDevelopment || dep.Relationship != RelationshipUnknown {
		t.Fatalf("poetry lock mismatch: %+v", dep)
	}
}

func TestParseCargo(t *testing.T) {
	manifest := []byte(`[package]
name = "app"
version = "0.1.0"

[dependencies]
serde = { version = "=1.0.0", features = ["derive"] }
tokio = "1"
local-crate = { path = "../local" }

[dev-dependencies]
assert_cmd = "2"
`)
	result, err := Parse("Cargo.toml", manifest)
	if err != nil {
		t.Fatal(err)
	}
	serde := findDependency(t, result, "serde")
	if serde.Version != "1.0.0" || serde.Requirement != "=1.0.0" || serde.Relationship != RelationshipDirect {
		t.Fatalf("serde mismatch: %+v", serde)
	}
	tokio := findDependency(t, result, "tokio")
	if tokio.Version != "" || tokio.Requirement != "1" {
		t.Fatalf("tokio mismatch: %+v", tokio)
	}
	for _, dep := range result.Dependencies {
		if dep.Name == "local-crate" {
			t.Fatalf("path dependency must be skipped: %+v", dep)
		}
	}

	lock := []byte("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n")
	result, err = Parse("Cargo.lock", lock)
	if err != nil {
		t.Fatal(err)
	}
	serdeLock := findDependency(t, result, "serde")
	if serdeLock.Integrity != "abc" || serdeLock.Relationship != RelationshipUnknown {
		t.Fatalf("cargo lock mismatch: %+v", serdeLock)
	}
	for _, dep := range result.Dependencies {
		if dep.Name == "app" {
			t.Fatalf("local root package must not become a dependency: %+v", dep)
		}
	}
}

func TestUnsupportedFormatIsHonest(t *testing.T) {
	result, err := Parse("bun.lockb", []byte("binary"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Supported {
		t.Fatal("bun.lockb must remain unsupported until a parser exists")
	}
	if len(result.Warnings) == 0 {
		t.Fatal("unsupported parser outcome must explain itself")
	}
}

func TestParsePNPMLockV6AndV9(t *testing.T) {
	v9 := []byte(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react:
        specifier: ^19.0.0
        version: 19.0.0
    devDependencies:
      '@types/react':
        specifier: ^19.0.0
        version: 19.0.1
packages:
  react@19.0.0:
    resolution: {integrity: sha512-react}
  '@types/react@19.0.1':
    resolution: {integrity: sha512-types}
  lodash@4.17.21:
    resolution: {integrity: sha512-lodash}
  local-pkg@1.0.0:
    resolution: {type: directory, directory: packages/local}
`)
	resV9, err := Parse("apps/web/pnpm-lock.yaml", v9)
	if err != nil || !resV9.Supported {
		t.Fatalf("parse pnpm v9 failed: supported=%t err=%v", resV9.Supported, err)
	}
	react := findDependency(t, resV9, "react")
	if react.Relationship != RelationshipDirect || react.Scope != ScopeRuntime || react.PURL != "pkg:npm/react@19.0.0" {
		t.Fatalf("pnpm v9 react mismatch: %+v", react)
	}
	typesReact := findDependency(t, resV9, "react")
	_ = typesReact
	var foundTypes bool
	for _, d := range resV9.Dependencies {
		if d.Namespace == "@types" && d.Name == "react" {
			foundTypes = true
			if d.Scope != ScopeDevelopment || d.Relationship != RelationshipDirect {
				t.Fatalf("pnpm v9 scoped dev dep mismatch: %+v", d)
			}
		}
		if d.Name == "local-pkg" {
			t.Fatalf("directory resolution must be skipped: %+v", d)
		}
	}
	if !foundTypes {
		t.Fatal("missing @types/react in pnpm v9")
	}
	lodash := findDependency(t, resV9, "lodash")
	if lodash.Relationship != RelationshipTransitive || lodash.PURL != "pkg:npm/lodash@4.17.21" {
		t.Fatalf("pnpm v9 lodash mismatch: %+v", lodash)
	}

	v6 := []byte(`lockfileVersion: '6.0'
dependencies:
  axios:
    specifier: ^1.6.0
    version: 1.6.8
packages:
  /axios@1.6.8:
    resolution: {integrity: sha512-axios}
  /@babel/core@7.24.0(@types/node@20.0.0):
    resolution: {integrity: sha512-babel1}
    dev: true
  /@babel/core@7.24.0(@types/node@22.0.0):
    resolution: {integrity: sha512-babel2}
    dev: true
`)
	resV6, err := Parse("pnpm-lock.yaml", v6)
	if err != nil || !resV6.Supported {
		t.Fatalf("parse pnpm v6 failed: supported=%t err=%v", resV6.Supported, err)
	}
	axios := findDependency(t, resV6, "axios")
	if axios.Relationship != RelationshipDirect || axios.Version != "1.6.8" {
		t.Fatalf("pnpm v6 axios mismatch: %+v", axios)
	}
	babel := findDependency(t, resV6, "core")
	if babel.Namespace != "@babel" || babel.Version != "7.24.0" || babel.Scope != ScopeDevelopment {
		t.Fatalf("pnpm v6 scoped peer-stripped pkg mismatch: %+v", babel)
	}
}

func TestMakePURLValidation(t *testing.T) {
	purl, err := MakePURL(packageurl.TypeNPM, "@scope", "pkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if purl != "pkg:npm/%40scope/pkg@1.0.0" {
		t.Fatalf("purl=%q", purl)
	}
}

func TestParseErrorRetainsParserVersion(t *testing.T) {
	result, err := Parse("go.mod", []byte("not a module file"))
	if err == nil {
		t.Fatal("expected malformed go.mod parse error")
	}
	if result.Parser != ParserVersion {
		t.Fatalf("parse error lost parser identity: %+v", result)
	}
}

func TestCapEvidenceStringPreservesUTF8(t *testing.T) {
	value := strings.Repeat("é", 20)
	capped := capEvidenceString(value, 7)
	if len(capped) > 7 || !utf8.ValidString(capped) {
		t.Fatalf("invalid capped string %q bytes=%d", capped, len(capped))
	}
}
