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
