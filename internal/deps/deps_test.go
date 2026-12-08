package deps

import (
	"os"
	"path/filepath"
	"slices"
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
	if errorsDep.Relationship != RelationshipDirect || errorsDep.Scope != ScopeRuntime || errorsDep.Depth == nil || errorsDep.Version != "v0.9.1" || errorsDep.Namespace != "github.com/pkg" {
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

func TestParseYarnClassicAndBerryLock(t *testing.T) {
	classic := []byte(`# yarn lockfile v1

"@scope/pkg@^2.0.0", "@scope/pkg@^2.1.0":
  version "2.1.4"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-2.1.4.tgz"
  integrity sha512-scope

lodash@^4.17.20:
  version "4.17.21"
  resolved "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"

private-tar@^1.0.0:
  version "1.0.0"
  resolved "https://example.invalid/custom.tgz"
`)
	resClassic, err := Parse("yarn.lock", classic)
	if err != nil || !resClassic.Supported {
		t.Fatalf("parse yarn classic: supported=%t err=%v", resClassic.Supported, err)
	}
	if lodash := findDependency(t, resClassic, "lodash"); lodash.Version != "4.17.21" || lodash.PURL != "pkg:npm/lodash@4.17.21" {
		t.Fatalf("yarn classic lodash mismatch: %+v", lodash)
	}
	if scoped := findDependency(t, resClassic, "pkg"); scoped.Namespace != "@scope" || scoped.Version != "2.1.4" {
		t.Fatalf("yarn classic scoped mismatch: %+v", scoped)
	}
	for _, dep := range resClassic.Dependencies {
		if dep.Name == "private-tar" {
			t.Fatalf("non-registry tarball should be skipped: %+v", dep)
		}
	}

	berry := []byte(`__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."

"zod@npm:^3.23.0":
  version: 3.24.1
  resolution: "zod@npm:3.24.1"
  checksum: 10/deadbeef

"@types/node@npm:^22.0.0":
  version: 22.10.2
  resolution: "@types/node@npm:22.10.2"
`)
	resBerry, err := Parse("web/yarn.lock", berry)
	if err != nil || !resBerry.Supported {
		t.Fatalf("parse yarn berry: supported=%t err=%v", resBerry.Supported, err)
	}
	if zod := findDependency(t, resBerry, "zod"); zod.Version != "3.24.1" || zod.PURL != "pkg:npm/zod@3.24.1" {
		t.Fatalf("yarn berry zod mismatch: %+v", zod)
	}
	if node := findDependency(t, resBerry, "node"); node.Namespace != "@types" || node.Version != "22.10.2" {
		t.Fatalf("yarn berry @types/node mismatch: %+v", node)
	}
	for _, dep := range resBerry.Dependencies {
		if dep.Name == "app" {
			t.Fatalf("workspace package must be skipped: %+v", dep)
		}
	}
}

func TestParseBunLockJSONC(t *testing.T) {
	bunLock := []byte(`{
  // Bun lockfile v1 comment (should preserve URL strings like https://registry.npmjs.org/)
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "dependencies": {
        "hono": "^4.6.0",
      },
      "devDependencies": {
        "@types/bun": "^1.2.0",
      },
    },
  },
  "packages": {
    "hono": ["hono@4.6.16", "", { "bin": {} }, "sha512-hono",],
    "@types/bun": ["@types/bun@1.2.2", "", {}, "sha512-types"],
    "local-mod": ["local-mod@workspace:packages/local", "", {}, ""],
  },
}`)
	res, err := Parse("bun.lock", bunLock)
	if err != nil || !res.Supported {
		t.Fatalf("parse bun.lock: supported=%t err=%v", res.Supported, err)
	}
	hono := findDependency(t, res, "hono")
	if hono.Relationship != RelationshipDirect || hono.Scope != ScopeRuntime || hono.Version != "4.6.16" || hono.PURL != "pkg:npm/hono@4.6.16" {
		t.Fatalf("bun hono mismatch: %+v", hono)
	}
	typesBun := findDependency(t, res, "bun")
	if typesBun.Namespace != "@types" || typesBun.Scope != ScopeDevelopment || typesBun.Relationship != RelationshipDirect {
		t.Fatalf("bun @types/bun mismatch: %+v", typesBun)
	}
	for _, dep := range res.Dependencies {
		if dep.Name == "local-mod" {
			t.Fatalf("workspace entry should be skipped: %+v", dep)
		}
	}
}

func TestParseGemfileComposerAndPomXML(t *testing.T) {
	gemfile := []byte(`GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.7-x86_64-linux)
      racc (~> 1.4)
    racc (1.8.1)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  nokogiri (~> 1.16)
`)
	gemRes, err := Parse("Gemfile.lock", gemfile)
	if err != nil || !gemRes.Supported {
		t.Fatalf("parse Gemfile.lock: supported=%t err=%v", gemRes.Supported, err)
	}
	nokogiri := findDependency(t, gemRes, "nokogiri")
	if nokogiri.Version != "1.16.7" || nokogiri.Relationship != RelationshipDirect || nokogiri.PURL != "pkg:gem/nokogiri@1.16.7" {
		t.Fatalf("gemfile nokogiri mismatch: %+v", nokogiri)
	}
	racc := findDependency(t, gemRes, "racc")
	if racc.Relationship != RelationshipTransitive || racc.Version != "1.8.1" {
		t.Fatalf("gemfile racc mismatch: %+v", racc)
	}

	composer := []byte(`{
  "packages": [
    {"name": "symfony/http-foundation", "version": "v7.1.5", "license": ["MIT"], "dist": {"shasum": "abc123"}},
    {"name": "acme/devbranch", "version": "dev-main"}
  ],
  "packages-dev": [
    {"name": "phpunit/phpunit", "version": "11.4.0", "license": ["BSD-3-Clause"]}
  ]
}`)
	compRes, err := Parse("composer.lock", composer)
	if err != nil || !compRes.Supported {
		t.Fatalf("parse composer.lock: supported=%t err=%v", compRes.Supported, err)
	}
	symfony := findDependency(t, compRes, "http-foundation")
	if symfony.Namespace != "symfony" || symfony.Scope != ScopeRuntime || symfony.Evidence["license"] != "MIT" || symfony.PURL != "pkg:composer/symfony/http-foundation@v7.1.5" {
		t.Fatalf("composer symfony mismatch: %+v", symfony)
	}
	phpunit := findDependency(t, compRes, "phpunit")
	if phpunit.Scope != ScopeDevelopment || phpunit.Namespace != "phpunit" {
		t.Fatalf("composer phpunit mismatch: %+v", phpunit)
	}
	for _, dep := range compRes.Dependencies {
		if dep.Name == "devbranch" {
			t.Fatalf("dev-main composer branch should be skipped: %+v", dep)
		}
	}

	pom := []byte(`<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <properties>
    <jackson.version>2.18.2</jackson.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.11.4</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>managed-only</artifactId>
    </dependency>
  </dependencies>
</project>`)
	pomRes, err := Parse("service/pom.xml", pom)
	if err != nil || !pomRes.Supported {
		t.Fatalf("parse pom.xml: supported=%t err=%v", pomRes.Supported, err)
	}
	jackson := findDependency(t, pomRes, "jackson-databind")
	if jackson.Namespace != "com.fasterxml.jackson.core" || jackson.Version != "2.18.2" || jackson.PURL != "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.18.2" {
		t.Fatalf("pom jackson mismatch: %+v", jackson)
	}
	junit := findDependency(t, pomRes, "junit-jupiter")
	if junit.Scope != ScopeDevelopment || junit.Version != "5.11.4" {
		t.Fatalf("pom junit mismatch: %+v", junit)
	}
	if len(pomRes.Warnings) == 0 {
		t.Fatal("expected warning for managed-only missing version in pom.xml")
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

func TestParsePyProjectTOML(t *testing.T) {
	raw := []byte(`[project]
name = "example-pkg"
version = "0.1.0"
dependencies = [
  "httpx==0.27.2",
  "pydantic>=2.6,<3.0",
]

[project.optional-dependencies]
dev = ["ruff>=0.6.0"]
tests = ["pytest==8.3.3"]
docs = ["mkdocs>=1.6"]

[dependency-groups]
test = [{include-group = "lint"}, "coverage==7.6.1"]
lint = ["mypy>=1.11"]

[tool.poetry.dependencies]
python = "^3.12"
fastapi = "^0.115.0"
uvicorn = { version = "0.32.0", extras = ["standard"] }
localpkg = { path = "../localpkg" }

[tool.poetry.group.test.dependencies]
pytest-asyncio = "0.24.0"
`)
	res, err := Parse("pyproject.toml", raw)
	if err != nil || !res.Supported {
		t.Fatalf("parse pyproject.toml failed: supported=%t err=%v", res.Supported, err)
	}
	for _, dep := range res.Dependencies {
		if dep.Name == "python" || dep.Name == "localpkg" {
			t.Fatalf("unexpected skipped pyproject entry %q", dep.Name)
		}
	}
	httpx := findDependency(t, res, "httpx")
	if httpx.Version != "0.27.2" || httpx.Scope != ScopeRuntime || httpx.PURL != "pkg:pypi/httpx@0.27.2" {
		t.Fatalf("httpx mismatch: %+v", httpx)
	}
	pydantic := findDependency(t, res, "pydantic")
	if pydantic.Version != "" || !strings.Contains(pydantic.Requirement, ">=2.6") {
		t.Fatalf("pydantic constraint should not fabricate pinned version: %+v", pydantic)
	}
	cov := findDependency(t, res, "coverage")
	if cov.Version != "7.6.1" || cov.Scope != ScopeTest {
		t.Fatalf("PEP 735 coverage mismatch: %+v", cov)
	}
	uvicorn := findDependency(t, res, "uvicorn")
	if uvicorn.Version != "0.32.0" || uvicorn.Scope != ScopeRuntime {
		t.Fatalf("poetry inline-table pin mismatch: %+v", uvicorn)
	}
	fastapi := findDependency(t, res, "fastapi")
	if fastapi.Version != "" || fastapi.Scope != ScopeRuntime {
		t.Fatalf("poetry caret constraint should keep version empty: %+v", fastapi)
	}
	pa := findDependency(t, res, "pytest-asyncio")
	if pa.Version != "0.24.0" || pa.Scope != ScopeTest {
		t.Fatalf("poetry test group mismatch: %+v", pa)
	}
}

func TestParseGradleCatalogBuildAndLockfile(t *testing.T) {
	catalog := []byte(`[versions]
agp = "8.7.2"
coroutines = { strictly = "1.9.0" }

[libraries]
androidx-core = { group = "androidx.core", name = "core-ktx", version.ref = "agp" }
retrofit = { module = "com.squareup.retrofit2:retrofit", version = "2.11.0" }
okhttp = "com.squareup.okhttp3:okhttp:4.12.0"
coro = { module = "org.jetbrains.kotlinx:kotlinx-coroutines-android", version = { ref = "coroutines" } }
junit = { module = "junit:junit", version = { require = "4.13.2" } }
broken-ref = { module = "com.example:broken", version.ref = "missing" }
`)
	catRes, err := Parse("gradle/libs.versions.toml", catalog)
	if err != nil || !catRes.Supported {
		t.Fatalf("parse libs.versions.toml failed: supported=%t err=%v", catRes.Supported, err)
	}
	core := findDependency(t, catRes, "core-ktx")
	if core.Namespace != "androidx.core" || core.Version != "8.7.2" || core.PURL != "pkg:maven/androidx.core/core-ktx@8.7.2" || core.Relationship != RelationshipDirect {
		t.Fatalf("core-ktx mismatch: %+v", core)
	}
	retrofit := findDependency(t, catRes, "retrofit")
	if retrofit.Namespace != "com.squareup.retrofit2" || retrofit.Version != "2.11.0" {
		t.Fatalf("retrofit mismatch: %+v", retrofit)
	}
	okhttp := findDependency(t, catRes, "okhttp")
	if okhttp.Namespace != "com.squareup.okhttp3" || okhttp.Version != "4.12.0" {
		t.Fatalf("okhttp mismatch: %+v", okhttp)
	}
	coro := findDependency(t, catRes, "kotlinx-coroutines-android")
	if coro.Version != "1.9.0" {
		t.Fatalf("coro mismatch: %+v", coro)
	}
	junit := findDependency(t, catRes, "junit")
	if junit.Version != "4.13.2" {
		t.Fatalf("junit mismatch: %+v", junit)
	}
	if len(catRes.Warnings) != 1 {
		t.Fatalf("expected 1 warning for broken ref, got %v", catRes.Warnings)
	}

	kts := []byte(`dependencies {
    implementation("androidx.activity:activity-compose:1.9.3")
    // implementation("com.ignored:commented:1.0.0")
    compileOnly("org.jetbrains:annotations:26.0.1")
    testImplementation('junit:junit:4.13.2')
    implementation("com.dynamic:ignored:${rootVer}")
}
`)
	ktsRes, err := Parse("app/build.gradle.kts", kts)
	if err != nil || !ktsRes.Supported {
		t.Fatalf("parse build.gradle.kts failed: supported=%t err=%v", ktsRes.Supported, err)
	}
	if len(ktsRes.Dependencies) != 3 {
		t.Fatalf("expected 3 dependencies from build.gradle.kts, got %d (%+v)", len(ktsRes.Dependencies), ktsRes.Dependencies)
	}
	act := findDependency(t, ktsRes, "activity-compose")
	if act.Version != "1.9.3" || act.Scope != ScopeRuntime {
		t.Fatalf("activity-compose mismatch: %+v", act)
	}
	ann := findDependency(t, ktsRes, "annotations")
	if ann.Scope != ScopeBuild {
		t.Fatalf("annotations scope mismatch: %+v", ann)
	}
	testJunit := findDependency(t, ktsRes, "junit")
	if testJunit.Scope != ScopeTest {
		t.Fatalf("test junit scope mismatch: %+v", testJunit)
	}

	lock := []byte(`# This is a Gradle generated file for dependency locking.
androidx.core:core-ktx:1.15.0=compileClasspath,runtimeClasspath
junit:junit:4.13.2=testCompileClasspath,testRuntimeClasspath
empty=androidJacocoAnt
`)
	lockRes, err := Parse("gradle.lockfile", lock)
	if err != nil || !lockRes.Supported {
		t.Fatalf("parse gradle.lockfile failed: supported=%t err=%v", lockRes.Supported, err)
	}
	if len(lockRes.Dependencies) != 2 {
		t.Fatalf("expected 2 gradle.lockfile deps, got %d", len(lockRes.Dependencies))
	}
	lockCore := findDependency(t, lockRes, "core-ktx")
	if lockCore.Scope != ScopeRuntime || lockCore.Relationship != RelationshipUnknown || lockCore.PURL != "pkg:maven/androidx.core/core-ktx@1.15.0" {
		t.Fatalf("gradle.lockfile core mismatch: %+v", lockCore)
	}
	lockJunit := findDependency(t, lockRes, "junit")
	if lockJunit.Scope != ScopeTest {
		t.Fatalf("gradle.lockfile junit scope mismatch: %+v", lockJunit)
	}
}

func TestParseNPMLockMonorepoWorkspacesNoWarnings(t *testing.T) {
	lock := []byte(`{
  "name": "monorepo",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "monorepo", "workspaces": ["apps/*", "packages/*"]},
    "apps/frontend": {"version": "0.1.0", "dependencies": {"react": "^19.0.0"}, "devDependencies": {"@acme/shared": "^1.0.0"}},
    "packages/shared": {"version": "1.0.0"},
    "node_modules/@acme/frontend": {"resolved": "apps/frontend", "link": true},
    "node_modules/@acme/shared": {"resolved": "packages/shared", "link": true},
    "node_modules/react": {"version": "19.0.0", "license": "MIT"},
    "apps/frontend/node_modules/scheduler": {"version": "0.25.0", "dependencies": {"react": "^19.0.0"}}
  }
}`)
	res, err := Parse("package-lock.json", lock)
	if err != nil || !res.Supported {
		t.Fatalf("parse monorepo package-lock.json failed: supported=%t err=%v", res.Supported, err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("expected 0 warnings for workspace links/dirs, got %v", res.Warnings)
	}
	react := findDependency(t, res, "react")
	if react.Relationship != RelationshipDirect || react.Requirement != "^19.0.0" {
		t.Fatalf("react workspace direct dependency mismatch: %+v", react)
	}
	if len(res.Dependencies) != 2 {
		t.Fatalf("expected 2 real registry deps (react, scheduler), got %d: %+v", len(res.Dependencies), res.Dependencies)
	}
}

func TestParseMultiDocPNPM12Lockfile(t *testing.T) {
	realLockPath := filepath.Join("..", "..", "apps", "web", "pnpm-lock.yaml")
	raw, err := os.ReadFile(realLockPath)
	if err != nil {
		t.Fatalf("read real pnpm-lock.yaml: %v", err)
	}
	res, err := Parse("apps/web/pnpm-lock.yaml", raw)
	if err != nil || !res.Supported {
		t.Fatalf("parse multi-doc pnpm-lock.yaml failed: supported=%t err=%v", res.Supported, err)
	}
	if len(res.Dependencies) <= 100 {
		t.Fatalf("expected >100 parsed packages from multi-doc pnpm@12 lockfile, got %d", len(res.Dependencies))
	}
	react := findDependency(t, res, "react")
	if react.Relationship != RelationshipDirect || react.Scope != ScopeRuntime {
		t.Fatalf("expected direct runtime react from doc 2, got %+v", react)
	}
	vite := findDependency(t, res, "vite")
	if vite.Relationship != RelationshipDirect || vite.Scope != ScopeDevelopment {
		t.Fatalf("expected direct dev vite from doc 2, got %+v", vite)
	}
}

func TestParseCargoWorkspaceAndGradlePlatform(t *testing.T) {
	cargoRaw := []byte(`[workspace]
members = ["crates/api"]

[workspace.dependencies]
tokio = { version = "=1.44.0", features = ["full"] }
serde = "1.0"
`)
	cargoRes, err := Parse("Cargo.toml", cargoRaw)
	if err != nil || !cargoRes.Supported {
		t.Fatalf("parse Cargo.toml workspace failed: supported=%t err=%v", cargoRes.Supported, err)
	}
	tokio := findDependency(t, cargoRes, "tokio")
	if tokio.Version != "1.44.0" || tokio.Scope != ScopeRuntime || tokio.Locator != "workspace.dependencies:tokio" {
		t.Fatalf("cargo workspace tokio mismatch: %+v", tokio)
	}
	serde := findDependency(t, cargoRes, "serde")
	if serde.Requirement != "1.0" || serde.Version != "" {
		t.Fatalf("cargo workspace serde mismatch: %+v", serde)
	}

	kts := []byte(`dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.12.01")
    implementation(composeBom)
    implementation(platform("com.squareup.okhttp3:okhttp-bom:4.12.0"))
    testImplementation(enforcedPlatform("org.junit:junit-bom:5.11.4"))
}
`)
	ktsRes, err := Parse("android/app/build.gradle.kts", kts)
	if err != nil || !ktsRes.Supported {
		t.Fatalf("parse gradle platform build.gradle.kts failed: supported=%t err=%v", ktsRes.Supported, err)
	}
	if len(ktsRes.Dependencies) != 3 {
		t.Fatalf("expected 3 gradle platform BOM deps, got %d (%+v)", len(ktsRes.Dependencies), ktsRes.Dependencies)
	}
	compose := findDependency(t, ktsRes, "compose-bom")
	if compose.Version != "2025.12.01" || compose.Scope != ScopeRuntime {
		t.Fatalf("compose-bom mismatch: %+v", compose)
	}
	okhttp := findDependency(t, ktsRes, "okhttp-bom")
	if okhttp.Version != "4.12.0" || okhttp.Scope != ScopeRuntime {
		t.Fatalf("okhttp-bom mismatch: %+v", okhttp)
	}
	junit := findDependency(t, ktsRes, "junit-bom")
	if junit.Version != "5.11.4" || junit.Scope != ScopeTest {
		t.Fatalf("junit-bom mismatch: %+v", junit)
	}
}

func TestFilterAuthoritativeMultipleLockfilesPerDirectory(t *testing.T) {
	type pkgRef struct {
		path string
		name string
	}
	pref := PreferredLockfileFromPackageJSON([]byte(`{"name":"cloudreve-frontend","packageManager":"yarn@1.22.22+sha512.deadbeef"}`))
	if pref != "yarn.lock" {
		t.Fatalf("PreferredLockfileFromPackageJSON = %q, want yarn.lock", pref)
	}
	if got := PreferredLockfileFromPackageJSON([]byte(`{"name":"no-pm"}`)); got != "" {
		t.Fatalf("expected empty pref without packageManager, got %q", got)
	}

	items := []pkgRef{
		{path: "frontend/package.json", name: "m1"},
		{path: "frontend/package-lock.json", name: "stale-npm"},
		{path: "frontend/yarn.lock", name: "real-yarn"},
		{path: "docs/package-lock.json", name: "docs-npm"},
		{path: "cli/yarn.lock", name: "cli-yarn"},
		{path: "cli/pnpm-lock.yaml", name: "cli-pnpm"},
		{path: "py/requirements.txt", name: "py-req"},
		{path: "py/poetry.lock", name: "py-poetry"},
		{path: "py/uv.lock", name: "py-uv"},
	}

	filtered := FilterAuthoritativeBySourcePathWithPreferences(items, func(it pkgRef) string { return it.path }, map[string]string{
		"frontend": pref,
	})
	var kept []string
	for _, it := range filtered {
		kept = append(kept, it.path)
	}
	want := []string{"frontend/yarn.lock", "docs/package-lock.json", "cli/pnpm-lock.yaml", "py/requirements.txt", "py/uv.lock"}
	if strings.Join(kept, ",") != strings.Join(want, ",") {
		t.Fatalf("filtered paths = %v, want %v", kept, want)
	}
}

func TestParseGoModAppliesReplaceDirectives(t *testing.T) {
	mod := []byte(`module example.com/app

go 1.24.0

toolchain go1.24.3

require (
	github.com/old/fork v1.0.0
	github.com/pinned/lib v1.2.0
	github.com/local/tool v0.3.0
	github.com/plain/dep v2.0.0+incompatible
)

replace github.com/old/fork => github.com/new/fork v1.4.2

replace (
	github.com/pinned/lib v1.1.0 => github.com/pinned/lib v1.1.9
	github.com/pinned/lib v1.2.0 => github.com/pinned/lib v1.2.7
	github.com/local/tool => ../tool
)
`)
	result, err := Parse("go.mod", mod)
	if err != nil {
		t.Fatal(err)
	}
	fork := findDependency(t, result, "fork")
	if fork.Namespace != "github.com/new" || fork.Version != "v1.4.2" || fork.Evidence["replaces"] != "github.com/old/fork@v1.0.0" ||
		fork.PURL != "pkg:golang/github.com/new/fork@v1.4.2" {
		t.Fatalf("path-wide replace not applied: %+v", fork)
	}
	if lib := findDependency(t, result, "lib"); lib.Version != "v1.2.7" {
		t.Fatalf("version-specific replace not applied: %+v", lib)
	}
	if dep := findDependency(t, result, "dep"); dep.Version != "v2.0.0+incompatible" || dep.Evidence["replaces"] != "" {
		t.Fatalf("unreplaced requirement changed: %+v", dep)
	}
	for _, dep := range result.Dependencies {
		if dep.Name == "tool" {
			t.Fatalf("local-directory replacement must not be matched as a module version: %+v", dep)
		}
	}
	if !slices.ContainsFunc(result.Warnings, func(w string) bool { return strings.Contains(w, "replaced by local directory ../tool") }) {
		t.Fatalf("missing local replacement warning: %#v", result.Warnings)
	}
	if got := GoModToolchainMinimum(mod); got != "1.24.3" {
		t.Fatalf("toolchain minimum = %q, want 1.24.3", got)
	}
}

func TestGoToolchainVersions(t *testing.T) {
	if got := GoModToolchainMinimum([]byte("module m\n\ngo 1.22\n")); got != "1.22.0" {
		t.Fatalf("go-line minimum = %q", got)
	}
	if got := GoModToolchainMinimum([]byte("module m\n")); got != "" {
		t.Fatalf("no go line = %q", got)
	}
	for in, want := range map[string]string{
		"go1.27.4": "1.27.4", "go1.22": "1.22.0", "go1.22.3 X:boringcrypto": "1.22.3",
		"go1.23rc1": "", "devel go1.24-abcdef": "", "1.22.3": "", "": "",
	} {
		if got := GoReleaseVersion(in); got != want {
			t.Errorf("GoReleaseVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// scopeOf returns the parsed scope and relationship of name@version.
func scopeOf(t *testing.T, res Result, name, version string) (string, string) {
	t.Helper()
	for _, d := range res.Dependencies {
		full := d.Name
		if d.Namespace != "" {
			full = d.Namespace + "/" + d.Name
		}
		if full == name && d.Version == version {
			return d.Scope, d.Relationship
		}
	}
	t.Fatalf("missing %s@%s in %d dependencies", name, version, len(res.Dependencies))
	return "", ""
}

func TestParsePNPMV9ScopesFromSnapshotGraph(t *testing.T) {
	lock := []byte(`---
lockfileVersion: '9.0'

importers:

  .:
    packageManagerDependencies:
      pnpm:
        specifier: 12.21.0
        version: 12.21.0

packages:

  pnpm@12.21.0:
    resolution: {integrity: sha512-pnpm}

snapshots:

  pnpm@12.21.0: {}

---
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      readable-stream:
        specifier: ^3.6.2
        version: 3.6.2
      boneyard:
        specifier: ^1.0.0
        version: 1.0.0(vite@7.0.0)
      app-lib:
        specifier: workspace:*
        version: link:packages/lib
    devDependencies:
      vite:
        specifier: ^7.0.0
        version: 7.0.0
      vitest:
        specifier: ^3.2.4
        version: 3.2.4(@types/node@22.15.0)

  packages/lib:
    dependencies:
      wrap-ansi-cjs:
        specifier: npm:wrap-ansi@^7.0.0
        version: wrap-ansi@7.0.0

packages:

  '@types/node@22.15.0':
    resolution: {integrity: sha512-node}
  boneyard@1.0.0:
    resolution: {integrity: sha512-boneyard}
    peerDependencies:
      vite: '>=5'
    peerDependenciesMeta:
      vite:
        optional: true
  fsevents@2.3.3:
    resolution: {integrity: sha512-fsevents}
  orphan@1.0.0:
    resolution: {integrity: sha512-orphan}
  readable-stream@3.6.2:
    resolution: {integrity: sha512-rs}
  safe-buffer@5.2.1:
    resolution: {integrity: sha512-sb}
  string_decoder@1.3.0:
    resolution: {integrity: sha512-sd}
  tinypool@1.1.1:
    resolution: {integrity: sha512-tinypool}
  vite@7.0.0:
    resolution: {integrity: sha512-vite}
  vitest@3.2.4:
    resolution: {integrity: sha512-vitest}
  wrap-ansi@7.0.0:
    resolution: {integrity: sha512-wa}

snapshots:

  '@types/node@22.15.0': {}
  boneyard@1.0.0(vite@7.0.0):
    optionalDependencies:
      fsevents: 2.3.3
      vite: 7.0.0
  fsevents@2.3.3:
    optional: true
  orphan@1.0.0: {}
  readable-stream@3.6.2:
    dependencies:
      string_decoder: 1.3.0
  safe-buffer@5.2.1: {}
  string_decoder@1.3.0:
    dependencies:
      safe-buffer: 5.2.1
  tinypool@1.1.1: {}
  vite@7.0.0: {}
  vitest@3.2.4(@types/node@22.15.0):
    dependencies:
      '@types/node': 22.15.0
      safe-buffer: 5.2.1
      tinypool: 1.1.1
  wrap-ansi@7.0.0: {}
`)
	res, err := Parse("pnpm-lock.yaml", lock)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, version, scope, relationship string }{
		{"readable-stream", "3.6.2", ScopeRuntime, RelationshipDirect},
		// Underscore names used to be cut at the underscore and dropped.
		{"string_decoder", "1.3.0", ScopeRuntime, RelationshipTransitive},
		// Reached from runtime and from development: runtime wins.
		{"safe-buffer", "5.2.1", ScopeRuntime, RelationshipTransitive},
		{"vitest", "3.2.4", ScopeDevelopment, RelationshipDirect},
		{"tinypool", "1.1.1", ScopeDevelopment, RelationshipTransitive},
		{"@types/node", "22.15.0", ScopeDevelopment, RelationshipTransitive},
		// An optional peer of a runtime package keeps its own scope.
		{"vite", "7.0.0", ScopeDevelopment, RelationshipDirect},
		{"fsevents", "2.3.3", ScopeOptional, RelationshipTransitive},
		// An npm alias in a workspace importer.
		{"wrap-ansi", "7.0.0", ScopeRuntime, RelationshipTransitive},
		{"pnpm", "12.21.0", ScopeBuild, RelationshipTransitive},
		{"orphan", "1.0.0", ScopeUnknown, RelationshipTransitive},
	} {
		scope, rel := scopeOf(t, res, tc.name, tc.version)
		if scope != tc.scope || rel != tc.relationship {
			t.Errorf("%s@%s = %s/%s, want %s/%s", tc.name, tc.version, rel, scope, tc.relationship, tc.scope)
		}
	}
}

func TestCleanPNPMPeerSuffix(t *testing.T) {
	for raw, want := range map[string]string{
		"string_decoder@1.3.0":                   "string_decoder@1.3.0",
		"lodash._reinterpolate@3.0.0":            "lodash._reinterpolate@3.0.0",
		"@scope/some_pkg@1.0.0(react@18.2.0)":    "@scope/some_pkg@1.0.0",
		"1.2.3_react@18.0.0":                     "1.2.3",
		"/foo/1.2.3_react@18.0.0":                "/foo/1.2.3",
		"/@babel/core/7.24.0_@types+node@20.0.0": "/@babel/core/7.24.0",
		"/string_decoder/1.3.0":                  "/string_decoder/1.3.0",
		"8.4.0(@types/node@24.12.2)(jiti@2.7.0)": "8.4.0",
		// Names that start with a digit are not versions.
		"2fa_name@1.0.0":         "2fa_name@1.0.0",
		"@scope/7zip_data@2.0.0": "@scope/7zip_data@2.0.0",
		"1_000@1.0.0":            "1_000@1.0.0",
		// An underscore in the name and a v5 suffix after the version.
		"/string_decoder/1.3.0_react@18.0.0": "/string_decoder/1.3.0",
		// v5 suffixes from real lockfiles: a scoped peer whose name has a
		// double underscore, and the hash pnpm writes for long suffixes.
		"/foo/1.4.0_@types+babel__core@7.1.14":                                      "/foo/1.4.0",
		"/@typescript-eslint/eslint-plugin/5.13.0_33fffc354ccfa91fbe7d1677b9395a0a": "/@typescript-eslint/eslint-plugin/5.13.0",
		"1.0.0-rc.1_react@18.0.0":                                                   "1.0.0-rc.1",
	} {
		if got := cleanPNMPeerSuffix(raw); got != want {
			t.Errorf("cleanPNMPeerSuffix(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestParseBunLockScopesFromGraph(t *testing.T) {
	lock := []byte(`{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": { "express": "^4.21.0" },
      "devDependencies": { "vitest": "^3.2.4" },
    },
  },
  "packages": {
    "debug": ["debug@2.6.9", "", { "dependencies": { "ms": "2.0.0" } }, "sha512-d"],
    "express": ["express@4.21.2", "", { "dependencies": { "debug": "2.6.9", "send": "0.19.0" } }, "sha512-e"],
    "fsevents": ["fsevents@2.3.3", "", {}, "sha512-f"],
    "jsdom": ["jsdom@26.1.0", "", {}, "sha512-j"],
    "ms": ["ms@2.0.0", "", {}, "sha512-m"],
    "send": ["send@0.19.0", "", { "dependencies": { "ms": "2.1.3" } }, "sha512-s"],
    "send/ms": ["ms@2.1.3", "", {}, "sha512-m2"],
    "tinypool": ["tinypool@1.1.1", "", {}, "sha512-t"],
    "vitest": ["vitest@3.2.4", "", { "dependencies": { "debug": "^4.4.0", "tinypool": "^1.1.1" }, "optionalDependencies": { "fsevents": "~2.3.3" }, "peerDependencies": { "jsdom": "*" }, "optionalPeers": ["jsdom"] }, "sha512-v"],
    "vitest/debug": ["debug@4.4.1", "", {}, "sha512-d4"],
  },
}`)
	res, err := Parse("bun.lock", lock)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, version, scope, relationship string }{
		{"express", "4.21.2", ScopeRuntime, RelationshipDirect},
		{"debug", "2.6.9", ScopeRuntime, RelationshipTransitive},
		{"ms", "2.0.0", ScopeRuntime, RelationshipTransitive},
		// Nested under send, so it resolves to send/ms, not the hoisted ms.
		{"ms", "2.1.3", ScopeRuntime, RelationshipTransitive},
		{"vitest", "3.2.4", ScopeDevelopment, RelationshipDirect},
		{"debug", "4.4.1", ScopeDevelopment, RelationshipTransitive},
		{"tinypool", "1.1.1", ScopeDevelopment, RelationshipTransitive},
		{"fsevents", "2.3.3", ScopeDevelopment, RelationshipTransitive},
		// Optional peers are not followed, so nothing reaches jsdom.
		{"jsdom", "26.1.0", ScopeUnknown, RelationshipTransitive},
	} {
		scope, rel := scopeOf(t, res, tc.name, tc.version)
		if scope != tc.scope || rel != tc.relationship {
			t.Errorf("%s@%s = %s/%s, want %s/%s", tc.name, tc.version, rel, scope, tc.relationship, tc.scope)
		}
	}
}
