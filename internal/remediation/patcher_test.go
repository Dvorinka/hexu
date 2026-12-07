package remediation

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSelectSafeFixedVersionNoDowngradeAndPreferSameMajor(t *testing.T) {
	if got := SelectSafeFixedVersion("7.0.6", []string{"6.0.7", "7.1.0"}); got != "7.1.0" {
		t.Fatalf("cross-spawn@7.0.6 selected %q, want 7.1.0 (must never downgrade to 6.0.7)", got)
	}
	if got := SelectSafeFixedVersion("15.5.26", []string{"15.5.28", "16.4.1"}); got != "15.5.28" {
		t.Fatalf("next@15.5.26 selected %q, want 15.5.28 (same major preferred)", got)
	}
	if got := SelectSafeFixedVersion("v5.7.6", []string{"5.9.0"}); got != "5.9.0" {
		t.Fatalf("pgx@v5.7.6 selected %q, want 5.9.0", got)
	}
	if got := SelectSafeFixedVersion("1.6.23", []string{"1.7.7", "1.6.11"}); got != "1.7.7" {
		t.Fatalf("better-auth@1.6.23 selected %q, want 1.7.7", got)
	}
}

func TestResolvePatchTargetAndCandidates(t *testing.T) {
	cases := map[string]string{
		"package-lock.json":                 "package.json",
		"apps/frontend/pnpm-lock.yaml":      "apps/frontend/package.json",
		"apps/desktop/src-tauri/Cargo.lock": "apps/desktop/src-tauri/Cargo.toml",
		"apps/backend/go.sum":               "apps/backend/go.mod",
		"apps/backend/go.mod":               "apps/backend/go.mod",
		"gradle.lockfile":                   "gradle/libs.versions.toml",
		"gradle/libs.versions.toml":         "gradle/libs.versions.toml",
	}
	for src, want := range cases {
		if got := ResolvePatchTarget("", src); got != want {
			t.Fatalf("ResolvePatchTarget(%q)=%q, want %q", src, got, want)
		}
	}
}

func TestPatchGoModPreservesIndirectComment(t *testing.T) {
	in := `module github.com/acme/app

go 1.25.0

require (
	github.com/jackc/pgx/v5 v5.7.6
	golang.org/x/crypto v0.48.0 // indirect
)
`
	out, changed, _, err := PatchManifest("apps/backend/go.mod", in, "github.com/jackc/pgx/v5", "v5.7.6", "5.9.0", "")
	if err != nil || !changed {
		t.Fatalf("PatchManifest go.mod: changed=%t err=%v", changed, err)
	}
	if !strings.Contains(out, "\tgithub.com/jackc/pgx/v5 v5.9.0\n") {
		t.Fatalf("pgx bump missing in:\n%s", out)
	}

	out2, changed2, _, err := PatchManifest("go.mod", out, "golang.org/x/crypto", "v0.48.0", "0.52.0", "")
	if err != nil || !changed2 {
		t.Fatalf("PatchManifest indirect go.mod: changed=%t err=%v", changed2, err)
	}
	if !strings.Contains(out2, "\tgolang.org/x/crypto v0.52.0 // indirect\n") {
		t.Fatalf("indirect comment lost in:\n%s", out2)
	}
}

func TestPatchPackageJSONDirectAndTransitiveOverrides(t *testing.T) {
	pkgJSON := `{
  "name": "web",
  "version": "1.0.0",
  "dependencies": {
    "better-auth": "^1.5.6",
    "next": "15.5.26"
  }
}
`
	out, changed, _, err := PatchManifest("package.json", pkgJSON, "better-auth", "1.5.6", "1.7.7", "package-lock.json")
	if err != nil || !changed || !json.Valid([]byte(out)) {
		t.Fatalf("direct package.json bump failed: changed=%t valid=%t err=%v\n%s", changed, json.Valid([]byte(out)), err, out)
	}
	if !strings.Contains(out, `"better-auth": "^1.7.7"`) {
		t.Fatalf("caret prefix lost in:\n%s", out)
	}

	// Transitive dependency -> injects valid "overrides" entry without scrambling keys.
	outTrans, changedTrans, _, err := PatchManifest("apps/web/package.json", out, "cross-spawn", "7.0.6", "7.1.0", "apps/web/package-lock.json")
	if err != nil || !changedTrans || !json.Valid([]byte(outTrans)) {
		t.Fatalf("transitive overrides bump failed: changed=%t valid=%t err=%v\n%s", changedTrans, json.Valid([]byte(outTrans)), err, outTrans)
	}
	if !strings.Contains(outTrans, `"overrides"`) || !strings.Contains(outTrans, `"cross-spawn": "7.1.0"`) {
		t.Fatalf("missing transitive override in:\n%s", outTrans)
	}
}

func TestPatchCargoTOMLRequirementsAndGradle(t *testing.T) {
	cargoIn := `[dependencies]
serde = "1.0.0"
cookie = { version = "0.18.2", features = ["percent-encode"] }
`
	cargoOut, changed, _, err := PatchManifest("Cargo.toml", cargoIn, "cookie", "0.18.2", "0.18.3", "Cargo.lock")
	if err != nil || !changed || !strings.Contains(cargoOut, `cookie = { version = "0.18.3"`) {
		t.Fatalf("Cargo.toml patch failed: changed=%t err=%v\n%s", changed, err, cargoOut)
	}

	reqIn := "httpx==0.27.2\nflask>=3.0.0\n"
	reqOut, changed, _, err := PatchManifest("requirements.txt", reqIn, "httpx", "0.27.2", "0.28.1", "")
	if err != nil || !changed || !strings.Contains(reqOut, "httpx==0.28.1\n") {
		t.Fatalf("requirements.txt patch failed: changed=%t err=%v\n%s", changed, err, reqOut)
	}

	catIn := `[versions]
okhttp = "4.11.0"

[libraries]
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
`
	catOut, changed, _, err := PatchManifest("gradle/libs.versions.toml", catIn, "com.squareup.okhttp3/okhttp", "4.11.0", "4.12.0", "")
	if err != nil || !changed || !strings.Contains(catOut, `okhttp = "4.12.0"`) {
		t.Fatalf("libs.versions.toml patch failed: changed=%t err=%v\n%s", changed, err, catOut)
	}
}

func TestSelectSafeFixedVersionPrereleaseAndGroup(t *testing.T) {
	if got := SelectSafeFixedVersion("1.6.10", []string{"1.7.0-beta.4", "1.6.13"}); got != "1.6.13" {
		t.Fatalf("prerelease avoidance failed: got %q, want 1.6.13", got)
	}
	if got := SelectSafeFixedVersion("1.6.10", []string{"1.6.11-rc.1", "1.6.12"}); got != "1.6.12" {
		t.Fatalf("same-major prerelease avoidance failed: got %q, want 1.6.12", got)
	}
	if got := SelectSafeFixedVersion("1.5.6", []string{"1.6.0-rc.1", "1.5.9-rc.2"}); got != "1.5.9-rc.2" {
		t.Fatalf("prerelease fallback failed: got %q, want 1.5.9-rc.2", got)
	}

	if got := SelectSafeFixedVersionForGroup("1.5.6", [][]string{
		{"1.6.0"},
		{"1.6.5"},
		{"1.7.7"},
	}); got != "1.7.7" {
		t.Fatalf("SelectSafeFixedVersionForGroup(better-auth@1.5.6) = %q, want 1.7.7", got)
	}
	if got := SelectSafeFixedVersionForGroup("7.0.6", [][]string{
		{"7.1.0"},
		{"7.1.1"},
	}); got != "7.1.1" {
		t.Fatalf("SelectSafeFixedVersionForGroup(cross-spawn@7.0.6) = %q, want 7.1.1", got)
	}
	if got := SelectSafeFixedVersionForGroup("8.20.0", [][]string{
		{"8.20.1"},
		{"8.23.0"},
	}); got != "8.23.0" {
		t.Fatalf("SelectSafeFixedVersionForGroup(ws@8.20.0) = %q, want 8.23.0", got)
	}
}

func TestPatchPackageJSONPnpmOverridesVariants(t *testing.T) {
	// Case 1: no "pnpm" block yet -> adds "pnpm": { "overrides": ... } (never top-level "overrides").
	noPNPM := `{
  "name": "app",
  "dependencies": {
    "react": "^19.0.0"
  }
}
`
	out1, changed, _, err := PatchManifest("apps/web/package.json", noPNPM, "cross-spawn", "7.0.6", "7.1.1", "apps/web/pnpm-lock.yaml")
	if err != nil || !changed || !json.Valid([]byte(out1)) {
		t.Fatalf("pnpm case 1 failed: changed=%t valid=%t err=%v\n%s", changed, json.Valid([]byte(out1)), err, out1)
	}
	var parsed1 map[string]any
	_ = json.Unmarshal([]byte(out1), &parsed1)
	if _, hasTopOv := parsed1["overrides"]; hasTopOv {
		t.Fatalf("pnpm case 1 must not add top-level overrides:\n%s", out1)
	}
	pnpm1, _ := parsed1["pnpm"].(map[string]any)
	ov1, _ := pnpm1["overrides"].(map[string]any)
	if ov1["cross-spawn"] != "7.1.1" {
		t.Fatalf("pnpm case 1 missing pnpm.overrides.cross-spawn=7.1.1:\n%s", out1)
	}

	// Case 2: existing "pnpm" without "overrides" -> inserts "overrides" inside "pnpm".
	hasPNPM := `{
  "name": "app",
  "pnpm": {
    "onlyBuiltDependencies": ["esbuild"]
  }
}
`
	out2, changed, _, err := PatchManifest("package.json", hasPNPM, "ws", "8.20.0", "8.23.0", "pnpm-lock.yaml")
	if err != nil || !changed || !json.Valid([]byte(out2)) {
		t.Fatalf("pnpm case 2 failed: changed=%t valid=%t err=%v\n%s", changed, json.Valid([]byte(out2)), err, out2)
	}
	var parsed2 map[string]any
	_ = json.Unmarshal([]byte(out2), &parsed2)
	pnpm2, _ := parsed2["pnpm"].(map[string]any)
	ov2, _ := pnpm2["overrides"].(map[string]any)
	if ov2["ws"] != "8.23.0" {
		t.Fatalf("pnpm case 2 missing pnpm.overrides.ws=8.23.0:\n%s", out2)
	}

	// Case 3: existing top-level "overrides" AND "pnpm.overrides" -> must update inside "pnpm.overrides" only.
	bothOv := `{
  "name": "app",
  "overrides": {
    "ws": "8.18.0"
  },
  "pnpm": {
    "overrides": {
      "ws": "8.20.1"
    }
  }
}
`
	out3, changed, _, err := PatchManifest("package.json", bothOv, "ws", "8.20.1", "8.23.0", "pnpm-lock.yaml")
	if err != nil || !changed || !json.Valid([]byte(out3)) {
		t.Fatalf("pnpm case 3 failed: changed=%t valid=%t err=%v\n%s", changed, json.Valid([]byte(out3)), err, out3)
	}
	var parsed3 map[string]any
	_ = json.Unmarshal([]byte(out3), &parsed3)
	topOv3, _ := parsed3["overrides"].(map[string]any)
	pnpm3, _ := parsed3["pnpm"].(map[string]any)
	ov3, _ := pnpm3["overrides"].(map[string]any)
	if ov3["ws"] != "8.23.0" || topOv3["ws"] != "8.18.0" {
		t.Fatalf("pnpm case 3 scoped incorrectly:\n%s", out3)
	}
}

func TestPatchCargoWorkspacePyProjectAndPomXML(t *testing.T) {
	cargoWS := `[workspace]
members = ["crates/*"]

[workspace.dependencies]
serde = "1.0.0"
tokio = { version = "1.40.0", features = ["full"] }
`
	cOut, changed, _, err := PatchManifest("Cargo.toml", cargoWS, "tokio", "1.40.0", "1.43.1", "Cargo.lock")
	if err != nil || !changed || !strings.Contains(cOut, `tokio = { version = "1.43.1"`) {
		t.Fatalf("Cargo workspace.dependencies patch failed: changed=%t err=%v\n%s", changed, err, cOut)
	}

	pyPEP := `[project]
name = "demo"
dependencies = [
  "httpx[http2]>=0.27.2",
  "urllib3==2.2.0",
]

[project.optional-dependencies]
dev = ["pytest_asyncio>=0.23.0"]
`
	pOut1, changed, _, err := PatchManifest("pyproject.toml", pyPEP, "httpx", "0.27.2", "0.28.1", "")
	if err != nil || !changed || !strings.Contains(pOut1, `"httpx[http2]>=0.28.1"`) {
		t.Fatalf("pyproject PEP621 patch failed: changed=%t err=%v\n%s", changed, err, pOut1)
	}
	pOut2, changed, _, err := PatchManifest("pyproject.toml", pOut1, "pytest-asyncio", "0.23.0", "0.25.0", "")
	if err != nil || !changed || !strings.Contains(pOut2, `"pytest_asyncio>=0.25.0"`) {
		t.Fatalf("pyproject optional-dependencies normalized name failed: changed=%t err=%v\n%s", changed, err, pOut2)
	}

	pyPoetry := `[tool.poetry.dependencies]
python = "^3.12"
fastapi = "^0.115.0"
uvicorn = { version = ">=0.30.0", extras = ["standard"] }
`
	poOut, changed, _, err := PatchManifest("pyproject.toml", pyPoetry, "uvicorn", "0.30.0", "0.34.0", "")
	if err != nil || !changed || !strings.Contains(poOut, `uvicorn = { version = ">=0.34.0"`) {
		t.Fatalf("pyproject poetry patch failed: changed=%t err=%v\n%s", changed, err, poOut)
	}

	pomXML := `<project>
  <properties>
    <jackson.version>2.17.1</jackson.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>32.0.0-jre</version>
      <exclusions>
        <exclusion>
          <groupId>com.google.errorprone</groupId>
          <artifactId>error_prone_annotations</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
  </dependencies>
</project>
`
	pomOut1, changed, _, err := PatchManifest("pom.xml", pomXML, "com.google.guava/guava", "32.0.0-jre", "33.3.1-jre", "")
	if err != nil || !changed || !strings.Contains(pomOut1, "<version>33.3.1-jre</version>") {
		t.Fatalf("pom.xml literal patch failed: changed=%t err=%v\n%s", changed, err, pomOut1)
	}
	pomOut2, changed, _, err := PatchManifest("pom.xml", pomOut1, "com.fasterxml.jackson.core:jackson-databind", "2.17.1", "2.18.2", "")
	if err != nil || !changed || !strings.Contains(pomOut2, "<jackson.version>2.18.2</jackson.version>") {
		t.Fatalf("pom.xml property patch failed: changed=%t err=%v\n%s", changed, err, pomOut2)
	}
}
