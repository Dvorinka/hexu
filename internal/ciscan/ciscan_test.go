package ciscan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

func TestScanDirectoryEndToEndRedactionOSVVEXBaselineSARIFAndSBOM(t *testing.T) {
	dir := t.TempDir()

	// 1. pnpm-lock.yaml + go.mod fixtures
	pnpmLock := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash:
        specifier: 4.17.20
        version: 4.17.20
packages:
  lodash@4.17.20:
    resolution: {integrity: sha512-x}
  minimist@1.2.5:
    resolution: {integrity: sha512-y}
`
	if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte(pnpmLock), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Dockerfile + GHA + K8s misconfigs + synthetic GitHub PAT secret
	dockerfile := "FROM node:latest\nRUN curl -fsSL https://example.invalid/install.sh | sh\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".github/workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	gha := "on: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
	if err := os.WriteFile(filepath.Join(dir, ".github/workflows/test.yml"), []byte(gha), 0o600); err != nil {
		t.Fatal(err)
	}
	k8s := "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          securityContext:\n            privileged: true\n"
	if err := os.WriteFile(filepath.Join(dir, "deploy.yaml"), []byte(k8s), 0o600); err != nil {
		t.Fatal(err)
	}

	rawSecret := "ghp_" + strings.Repeat("Z9a1B2", 6) // construct literal secret never meant to appear in output
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("GITHUB_TOKEN="+rawSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var osvCalls atomic.Int32
	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvCalls.Add(1)
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if strings.Contains(q.Package.PURL, "lodash@4.17.20") {
					results[i].Vulns = []osvVulnRecord{{ID: "GHSA-35jh-r3h4-6jhm"}}
				}
				if strings.Contains(q.Package.PURL, "minimist@1.2.5") {
					results[i].Vulns = []osvVulnRecord{{ID: "GHSA-xvch-5gv4-984h"}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		case "/v1/vulns/GHSA-35jh-r3h4-6jhm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-35jh-r3h4-6jhm",
				"summary":           "Command Injection in lodash",
				"aliases":           []string{"CVE-2021-23337"},
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "lodash", "ecosystem": "npm"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "4.17.21"}}}},
				}},
			})
		case "/v1/vulns/GHSA-xvch-5gv4-984h":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-xvch-5gv4-984h",
				"summary":           "Prototype Pollution in minimist",
				"database_specific": map[string]string{"severity": "CRITICAL"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "minimist", "ecosystem": "npm"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "1.2.6"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOSV.Close()

	// Run offline scan first -> ZERO HTTP calls to OSV, still finds secrets + misconfigs + packages!
	offRep, err := ScanDirectory(context.Background(), Options{
		Root: dir, OSVURL: mockOSV.URL, Offline: true, FailOn: "high",
		ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
	})
	if err != nil {
		t.Fatalf("offline scan: %v", err)
	}
	if osvCalls.Load() != 0 {
		t.Fatalf("offline mode made %d HTTP calls", osvCalls.Load())
	}
	// Packages now include the pnpm pair plus the Dockerfile base image and
	// the GitHub Actions checkout reference discovered by the unified walk.
	if offRep.Summary.PackagesCount != 4 || offRep.Summary.SecretsCount != 1 || offRep.Summary.MisconfigsCount < 5 {
		t.Fatalf("unexpected offline summary: %+v", offRep.Summary)
	}
	if offRep.Gate.Passed || offRep.Gate.ExitCode != 2 {
		t.Fatalf("expected gate failure exit code 2 due to high/critical secret & misconfigs, got %+v", offRep.Gate)
	}

	// Run live mock-OSV scan -> discovers both CVEs.
	liveRep, err := ScanDirectory(context.Background(), Options{
		Root: dir, OSVURL: mockOSV.URL, Offline: false, FailOn: "critical",
		ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
	})
	if err != nil {
		t.Fatalf("live scan: %v", err)
	}
	if liveRep.Summary.VulnsActive != 2 {
		t.Fatalf("expected 2 active vulns, got %+v", liveRep.Summary)
	}

	// Verify secret redaction across JSON, SARIF, and Markdown!
	jsonBytes, err := RenderJSON(liveRep)
	if err != nil {
		t.Fatal(err)
	}
	sarifBytes, err := RenderSARIF(liveRep)
	if err != nil {
		t.Fatal(err)
	}
	md := RenderMarkdownSummary(liveRep)
	for label, payload := range map[string]string{
		"json":     string(jsonBytes),
		"sarif":    string(sarifBytes),
		"markdown": md,
	} {
		if strings.Contains(payload, rawSecret) {
			t.Fatalf("%s leaked raw secret bytes!", label)
		}
	}
	if !strings.Contains(string(sarifBytes), `"version": "2.1.0"`) {
		t.Fatalf("SARIF missing version 2.1.0")
	}

	// Verify CycloneDX and SPDX SBOM outputs.
	cdx, err := RenderSBOM(liveRep, "cyclonedx")
	if err != nil || !strings.Contains(string(cdx), `"bomFormat": "CycloneDX"`) || !strings.Contains(string(cdx), "pkg:npm/lodash@4.17.20") {
		t.Fatalf("CycloneDX render unexpected: err=%v body=%s", err, string(cdx))
	}
	spdx, err := RenderSBOM(liveRep, "spdx")
	if err != nil || !strings.Contains(string(spdx), `"spdxVersion": "SPDX-2.3"`) || !strings.Contains(string(spdx), "pkg:npm/minimist@1.2.5") {
		t.Fatalf("SPDX render unexpected: err=%v body=%s", err, string(spdx))
	}

	// Write OpenVEX suppressing minimist CRITICAL + baseline capturing everything else -> gate passes with --only-new!
	vexDoc := map[string]any{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"statements": []map[string]any{{
			"status":        "not_affected",
			"justification": "vulnerable_code_not_in_execute_path",
			"vulnerability": map[string]string{"name": "GHSA-xvch-5gv4-984h"},
			"products":      []map[string]any{{"identifiers": map[string]string{"purl": "pkg:npm/minimist@1.2.5"}}},
		}},
	}
	vexBytes, _ := json.Marshal(vexDoc)
	vexFile := filepath.Join(dir, "hexu.vex.json")
	if err := os.WriteFile(vexFile, vexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	baseFile := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(baseFile, jsonBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	vexRep, err := ScanDirectory(context.Background(), Options{
		Root: dir, OSVURL: mockOSV.URL, VEXPath: vexFile, BaselinePath: baseFile, OnlyNew: true,
		FailOn: "low", ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
	})
	if err != nil {
		t.Fatalf("VEX + baseline scan: %v", err)
	}
	if !vexRep.Gate.Passed || vexRep.Gate.ExitCode != 0 || vexRep.Summary.SuppressedByVEX != 1 {
		t.Fatalf("expected passing VEX + baseline gate, got summary=%+v gate=%+v", vexRep.Summary, vexRep.Gate)
	}
}

func TestScanDirectorySkipsSiblingGoSumAndParsesPyProject(t *testing.T) {
	dir := t.TempDir()
	goMod := `module example.com/app

go 1.24.0

require github.com/google/uuid v1.6.0
`
	goSum := `github.com/google/uuid v1.6.0 h1:deadbeef=
gopkg.in/yaml.v3 v3.0.0-20200313102051-9f266ea9e77c h1:unselected=
`
	pyproject := `[project]
name = "worker"
version = "1.0.0"
dependencies = ["httpx==0.27.2", "click>=8.1"]
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(goSum), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte(pyproject), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanDirectory(context.Background(), Options{
		Root: dir, Offline: true, ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
	})
	if err != nil {
		t.Fatalf("ScanDirectory: %v", err)
	}
	for _, m := range rep.Manifests {
		if m == "go.sum" {
			t.Fatalf("expected go.sum to be skipped when sibling go.mod exists; manifests=%v", rep.Manifests)
		}
	}
	var sawGoMod, sawPyProject, sawUUID, sawHTTPX, sawUnselectedYAML bool
	for _, m := range rep.Manifests {
		if m == "go.mod" {
			sawGoMod = true
		}
		if m == "pyproject.toml" {
			sawPyProject = true
		}
	}
	for _, p := range rep.Packages {
		if p.Name == "github.com/google/uuid" {
			sawUUID = true
		}
		if p.Name == "httpx" && p.Version == "0.27.2" {
			sawHTTPX = true
		}
		if p.Name == "gopkg.in/yaml.v3" {
			sawUnselectedYAML = true
		}
	}
	if !sawGoMod || !sawPyProject || !sawUUID || !sawHTTPX || sawUnselectedYAML {
		t.Fatalf("unexpected scan inventory: manifests=%v pkgs=%+v", rep.Manifests, rep.Packages)
	}

	// Standalone go.sum (without go.mod) must still be scanned.
	soloDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(soloDir, "go.sum"), []byte(goSum), 0o600); err != nil {
		t.Fatal(err)
	}
	soloRep, err := ScanDirectory(context.Background(), Options{Root: soloDir, Offline: true, ScanVulns: true})
	if err != nil {
		t.Fatalf("standalone go.sum ScanDirectory: %v", err)
	}
	if len(soloRep.Manifests) != 1 || soloRep.Manifests[0] != "go.sum" || len(soloRep.Packages) != 2 {
		t.Fatalf("expected standalone go.sum to scan 2 packages; got manifests=%v pkgs=%d", soloRep.Manifests, len(soloRep.Packages))
	}
}

func TestScanDirectoryDeduplicatesNestedLockfilePackages(t *testing.T) {
	dir := t.TempDir()
	lock := `{
  "name": "mobile-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "mobile-app", "version": "1.0.0"},
    "node_modules/debug": {"version": "2.6.9"},
    "node_modules/send/node_modules/debug": {"version": "2.6.9", "dev": true}
  }
}`
	lockDir := filepath.Join(dir, "apps", "mobile")
	if err := os.MkdirAll(lockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lockDir, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanDirectory(context.Background(), Options{Root: dir, Offline: true, ScanVulns: true})
	if err != nil {
		t.Fatalf("ScanDirectory: %v", err)
	}
	var debugCount int
	var groups []string
	for _, p := range rep.Packages {
		if p.PURL == "pkg:npm/debug@2.6.9" && p.SourcePath == "apps/mobile/package-lock.json" {
			debugCount++
			groups = p.DependencyGroups
		}
	}
	if debugCount != 1 {
		t.Fatalf("expected 1 deduplicated debug entry, got %d (%+v)", debugCount, rep.Packages)
	}
	if len(groups) < 2 {
		t.Fatalf("expected merged dependency groups across nested copies, got %v", groups)
	}
}

func TestOSVCargoFixedVersionsCVSSUnmaintainedAndAliasDedup(t *testing.T) {
	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				switch q.Package.PURL {
				case "pkg:cargo/cookie@0.18.2":
					results[i].Vulns = []osvVulnRecord{
						{ID: "RUSTSEC-2026-0594"},
						{ID: "GHSA-8wcq-xq25-7fhm"},
						{ID: "RUSTSEC-2024-0370"},
					}
				case "pkg:golang/github.com/jackc/pgx/v5@v5.7.6":
					results[i].Vulns = []osvVulnRecord{
						{ID: "GO-2026-4771"},
						{ID: "GHSA-xgrm-4fwx-7qm8"},
					}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		case "/v1/vulns/RUSTSEC-2026-0594":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "RUSTSEC-2026-0594",
				"aliases":  []string{"CVE-2026-140014"},
				"summary":  "cookie validation bypass (RUSTSEC)",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "cookie", "ecosystem": "crates.io"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "0.18.3"}}}},
				}},
			})
		case "/v1/vulns/GHSA-8wcq-xq25-7fhm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-8wcq-xq25-7fhm",
				"aliases":           []string{"CVE-2026-140014"},
				"summary":           "cookie validation bypass in GHSA",
				"database_specific": map[string]string{"severity": "MEDIUM"},
			})
		case "/v1/vulns/RUSTSEC-2024-0370":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "RUSTSEC-2024-0370",
				"summary":           "proc-macro-error is unmaintained",
				"database_specific": map[string]string{"informational": "unmaintained"},
			})
		case "/v1/vulns/GO-2026-4771":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "GO-2026-4771",
				"aliases": []string{"CVE-2026-33815"},
				"summary": "Go vuln notice",
				"affected": []map[string]any{{
					"package": map[string]string{"name": "github.com/jackc/pgx/v5", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "5.9.0"}}}},
				}},
			})
		case "/v1/vulns/GHSA-xgrm-4fwx-7qm8":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-xgrm-4fwx-7qm8",
				"aliases":           []string{"CVE-2026-33815"},
				"summary":           "pgx memory safety issue",
				"database_specific": map[string]string{"severity": "CRITICAL"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOSV.Close()

	pkgs := []Package{
		{Ecosystem: "cargo", Name: "cookie", Version: "0.18.2", PURL: "pkg:cargo/cookie@0.18.2", SourcePath: "Cargo.lock"},
		{Ecosystem: "golang", Name: "github.com/jackc/pgx/v5", Version: "v5.7.6", PURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6", SourcePath: "go.mod"},
	}
	var warnings []string
	findings, err := QueryOSVBatch(context.Background(), mockOSV.Client(), mockOSV.URL, pkgs, &warnings)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 deduplicated findings (cookie alias pair + unmaintained + pgx alias pair), got %d: %+v", len(findings), findings)
	}
	byID := map[string]Finding{}
	for _, f := range findings {
		byID[f.VulnerabilityID] = f
	}
	cookie, ok := byID["GHSA-8wcq-xq25-7fhm"]
	if !ok {
		t.Fatalf("expected canonical GHSA-8wcq-xq25-7fhm, got %+v", byID)
	}
	if cookie.Severity != "CRITICAL" {
		t.Fatalf("expected CVSS 3.1 CRITICAL severity winning over MEDIUM, got %q", cookie.Severity)
	}
	if len(cookie.FixedVersions) != 1 || cookie.FixedVersions[0] != "0.18.3" {
		t.Fatalf("expected crates.io fixed version 0.18.3, got %v", cookie.FixedVersions)
	}
	if strings.Join(cookie.Aliases, ",") != "CVE-2026-140014,RUSTSEC-2026-0594" {
		t.Fatalf("expected merged sorted aliases including RUSTSEC-2026-0594, got %v", cookie.Aliases)
	}
	pgx, ok := byID["GHSA-xgrm-4fwx-7qm8"]
	if !ok || pgx.Severity != "CRITICAL" || len(pgx.FixedVersions) != 1 || pgx.FixedVersions[0] != "5.9.0" {
		t.Fatalf("pgx alias dedup mismatch: %+v", pgx)
	}
	unmaint, ok := byID["RUSTSEC-2024-0370"]
	if !ok || unmaint.Severity != "LOW" {
		t.Fatalf("expected unmaintained advisory normalized to LOW, got %+v", unmaint)
	}

	// Score checks for CVSS v3.1 helper.
	if s, ok := intel.CVSSV3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"); !ok || s != 9.8 {
		t.Fatalf("expected 9.8 CVSS score, got %.1f ok=%t", s, ok)
	}
	if s, ok := intel.CVSSV3BaseScore("CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"); !ok || s != 2.5 {
		t.Fatalf("expected 2.5 CVSS score, got %.1f ok=%t", s, ok)
	}
}

func TestSecretFilteringAndMisconfigRefinements(t *testing.T) {
	dir := t.TempDir()
	// Benign DB URLs that must be suppressed:
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("DATABASE_URL=postgres://app:prodlike123@db.internal:5432/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config_test.go"), []byte("const dsn = \"postgres://tester:secretpass1@staging-db:5432/app\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "infra"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "infra", "docker-compose.yml"), []byte("DATABASE_URL: postgres://soika:soika@postgres:5432/soika\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Real non-example DB URL that must still be detected (and redacted):
	if err := os.WriteFile(filepath.Join(dir, "config.prod.yml"), []byte("dsn: postgres://prodsvc:RealStr0ngP4ss!@db.prod.internal:5432/prod\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Distroless nonroot + pinned tag should emit ZERO Dockerfile findings; third-party vs official GHA split:
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM gcr.io/distroless/static:nonroot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	wf := "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: thirdparty/action@v1\n"
	if err := os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte(wf), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanDirectory(context.Background(), Options{
		Root: dir, Offline: true, ScanVulns: false, ScanSecrets: true, ScanMisconfig: true,
	})
	if err != nil {
		t.Fatalf("ScanDirectory: %v", err)
	}
	if len(rep.Secrets) != 1 || rep.Secrets[0].SourcePath != "config.prod.yml" || rep.Secrets[0].RedactedMatch != "[redacted]" {
		t.Fatalf("expected only real config.prod.yml DB secret, got %+v", rep.Secrets)
	}
	if len(rep.Misconfigs) != 2 {
		t.Fatalf("expected 2 GHA misconfigs (and 0 distroless:nonroot Dockerfile misconfigs), got %+v", rep.Misconfigs)
	}
	var sawOfficial, sawThirdParty bool
	for _, m := range rep.Misconfigs {
		if m.ObservationID == "HEXU-GHA-005" && m.Severity == "LOW" && strings.Contains(m.Title, "actions/checkout@v4") {
			sawOfficial = true
		}
		if m.ObservationID == "HEXU-GHA-002" && m.Severity == "MEDIUM" && strings.Contains(m.Title, "thirdparty/action@v1") {
			sawThirdParty = true
		}
	}
	if !sawOfficial || !sawThirdParty {
		t.Fatalf("expected split HEXU-GHA-005/002 observations with action names, got %+v", rep.Misconfigs)
	}
}

func TestScanDirectoryAuthoritativeLockfilePrecedence(t *testing.T) {
	dir := t.TempDir()
	pkgJSON := `{"name":"web","dependencies":{"react":"19.0.0"}}`
	pkgLock := `{"name":"web","lockfileVersion":3,"packages":{"":{"name":"web","dependencies":{"react":"19.0.0"}},"node_modules/react":{"version":"19.0.0"}}}`
	cargoTOML := "[package]\nname=\"app\"\nversion=\"0.1.0\"\n[dependencies]\nserde = \"=1.0.210\"\n"
	cargoLock := "[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	subDir := filepath.Join(dir, "standalone")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(pkgLock), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(cargoTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte(cargoLock), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanDirectory(context.Background(), Options{Root: dir, Offline: true, ScanVulns: true})
	if err != nil {
		t.Fatalf("ScanDirectory: %v", err)
	}
	if len(rep.Packages) != 3 {
		t.Fatalf("expected 3 authoritative packages (root package-lock, root Cargo.lock, standalone package.json), got %d: %+v", len(rep.Packages), rep.Packages)
	}
	for _, p := range rep.Packages {
		if p.SourcePath == "package.json" || p.SourcePath == "Cargo.toml" {
			t.Fatalf("sibling manifest %q should be suppressed by authoritative lockfile", p.SourcePath)
		}
	}
}

func TestOSVCVSS4AndAliasSeverityEnrichment(t *testing.T) {
	if got := intel.ApproximateCVSSVectorSeverity("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"); got != "CRITICAL" {
		t.Fatalf("CVSS 4.0 critical vector = %q", got)
	}
	if got := intel.ApproximateCVSSVectorSeverity("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"); got != "HIGH" {
		t.Fatalf("CVSS 4.0 high vector = %q", got)
	}
	if got := intel.ApproximateCVSSVectorSeverity("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"); got != "MEDIUM" {
		t.Fatalf("CVSS 4.0 medium vector = %q", got)
	}

	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(osvBatchResponse{
				Results: []osvBatchResult{{
					Vulns: []osvVulnRecord{{ID: "RUSTSEC-2026-0382"}},
				}},
			})
		case "/v1/vulns/RUSTSEC-2026-0382":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "RUSTSEC-2026-0382",
				"aliases": []string{"CVE-2026-111943", "GHSA-alias-0382-high"},
				"summary": "Certificate verification may accept distrusted intermediates",
			})
		case "/v1/vulns/GHSA-alias-0382-high":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-alias-0382-high",
				"database_specific": map[string]string{"severity": "HIGH"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOSV.Close()

	var warnings []string
	findings, err := QueryOSVBatch(context.Background(), mockOSV.Client(), mockOSV.URL, []Package{{
		Ecosystem: "cargo", Name: "rustls-webpki", Version: "0.103.15",
		PURL: "pkg:cargo/rustls-webpki@0.103.15", SourcePath: "Cargo.lock",
	}}, &warnings)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	if len(findings) != 1 || findings[0].Severity != "HIGH" {
		t.Fatalf("expected alias severity enrichment to resolve HIGH, got %+v (warnings=%v)", findings, warnings)
	}
}

func TestOSVFindingsCarryIndependentRangeEvaluation(t *testing.T) {
	records := map[string]any{
		"GHSA-semver-hit": map[string]any{
			"id": "GHSA-semver-hit", "summary": "semver range hit",
			"affected": []any{map[string]any{
				"package": map[string]string{"name": "left-pad", "ecosystem": "npm"},
				"ranges":  []any{map[string]any{"type": "SEMVER", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "1.3.0"}}}},
			}},
		},
		"GHSA-semver-miss": map[string]any{
			"id": "GHSA-semver-miss", "summary": "service match HEXU cannot confirm",
			"affected": []any{map[string]any{
				"package": map[string]string{"name": "left-pad", "ecosystem": "npm"},
				"ranges":  []any{map[string]any{"type": "SEMVER", "events": []any{map[string]string{"introduced": "2.0.0"}, map[string]string{"fixed": "2.1.0"}}}},
			}},
		},
		"PYSEC-ecosystem": map[string]any{
			"id": "PYSEC-ecosystem", "summary": "PEP 440 range",
			"affected": []any{map[string]any{
				"package": map[string]string{"name": "Django", "ecosystem": "PyPI"},
				"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "4.2.1"}}}},
			}},
		},
		"PYSEC-ecosystem-miss": map[string]any{
			"id": "PYSEC-ecosystem-miss", "summary": "PEP 440 range fixed before the scanned version",
			"affected": []any{map[string]any{
				"package": map[string]string{"name": "Django", "ecosystem": "PyPI"},
				"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "4.2.0rc1"}}}},
			}},
		},
		"PYSEC-declared": map[string]any{
			"id": "PYSEC-declared", "summary": "enumerated version",
			"affected": []any{map[string]any{
				"package":  map[string]string{"name": "Django", "ecosystem": "PyPI"},
				"versions": []string{"4.2.0"},
				"ranges":   []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "4.2.1"}}}},
			}},
		},
		"GHSA-no-detail": map[string]any{"id": "GHSA-no-detail", "summary": "no affected data"},
	}
	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{
				{Vulns: []osvVulnRecord{{ID: "GHSA-semver-hit"}, {ID: "GHSA-semver-miss"}, {ID: "GHSA-no-detail"}}},
				{Vulns: []osvVulnRecord{{ID: "PYSEC-ecosystem"}, {ID: "PYSEC-ecosystem-miss"}, {ID: "PYSEC-declared"}}},
			}})
			return
		}
		rec, ok := records[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(rec)
	}))
	defer mockOSV.Close()

	findings, err := QueryOSVBatch(context.Background(), mockOSV.Client(), mockOSV.URL, []Package{
		{Ecosystem: "npm", Name: "left-pad", Version: "1.1.0", PURL: "pkg:npm/left-pad@1.1.0", SourcePath: "package-lock.json"},
		{Ecosystem: "pypi", Name: "django", Version: "4.2.0", PURL: "pkg:pypi/django@4.2.0", SourcePath: "requirements.txt"},
	}, nil)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	want := map[string]string{
		"GHSA-semver-hit":  "confirmed_semver_range",
		"GHSA-semver-miss": "not_affected_semver_range",
		"GHSA-no-detail":   "unaudited_no_range_evidence",
		// PEP 440 ordering: 4.2.0 < 4.2.1, and 4.2.0 > 4.2.0rc1.
		"PYSEC-ecosystem":      "confirmed_ecosystem_range",
		"PYSEC-ecosystem-miss": "not_affected_ecosystem_range",
		"PYSEC-declared":       "confirmed_declared_version",
	}
	if len(findings) != len(want) {
		t.Fatalf("expected %d findings, got %+v", len(want), findings)
	}
	for _, f := range findings {
		if f.RangeEvaluation != want[f.VulnerabilityID] {
			t.Errorf("%s range_evaluation = %q, want %q", f.VulnerabilityID, f.RangeEvaluation, want[f.VulnerabilityID])
		}
		if f.VulnerabilityID != "GHSA-no-detail" && len(f.AffectedRanges) == 0 {
			t.Errorf("%s lost its affected range evidence", f.VulnerabilityID)
		}
	}
}

func TestOSVMaliciousPackageReportsAreCritical(t *testing.T) {
	if got, src := osvSeverity(osvVulnRecord{ID: "MAL-2026-1234", Summary: "Malicious code in evil-pkg (npm)"}); got != "CRITICAL" || src != evidence.SeverityMaliciousPackage {
		t.Fatalf("MAL- record severity = %q/%q, want CRITICAL/%q", got, src, evidence.SeverityMaliciousPackage)
	}
	if got, src := osvSeverity(osvVulnRecord{ID: "GHSA-xxxx-yyyy-zzzz"}); got != "UNKNOWN" || src != "" {
		t.Fatalf("non-malware record without data = %q/%q, want UNKNOWN with no source", got, src)
	}
}

func TestQueryOSVBatchDeduplicatesQueriesAcrossSourcePaths(t *testing.T) {
	var batchRequests atomic.Int32
	var totalQueries atomic.Int32
	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			batchRequests.Add(1)
			var req osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode querybatch: %v", err)
			}
			totalQueries.Add(int32(len(req.Queries)))
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if strings.Contains(q.Package.PURL, "lodash") {
					results[i].Vulns = []osvVulnRecord{{ID: "GHSA-lodash-1", Summary: "lodash flaw", DatabaseSpecific: struct {
						Severity      string `json:"severity"`
						Informational string `json:"informational"`
					}{Severity: "HIGH"}}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOSV.Close()

	pkgs := make([]Package, 0, 21)
	for i := 0; i < 20; i++ {
		pkgs = append(pkgs, Package{
			Ecosystem: "npm", Name: "lodash", Version: "4.17.21",
			PURL: "pkg:npm/lodash@4.17.21", SourcePath: "apps/" + strings.Repeat("x", i+1) + "/package-lock.json",
		})
	}
	pkgs = append(pkgs, Package{Ecosystem: "npm", Name: "minimist", Version: "1.2.5", PURL: "pkg:npm/minimist@1.2.5", SourcePath: "package-lock.json"})

	var warnings []string
	findings, err := QueryOSVBatch(context.Background(), mockOSV.Client(), mockOSV.URL, pkgs, &warnings)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	if got := totalQueries.Load(); got != 2 {
		t.Fatalf("expected 2 upstream queries after dedup (lodash once + minimist), got %d", got)
	}
	if got := batchRequests.Load(); got != 1 {
		t.Fatalf("expected 1 querybatch request, got %d", got)
	}
	if len(findings) != 20 {
		t.Fatalf("expected the shared lodash finding fanned out to all 20 source paths, got %d findings", len(findings))
	}
	paths := map[string]bool{}
	for _, f := range findings {
		if f.VulnerabilityID != "GHSA-lodash-1" {
			t.Fatalf("unexpected finding %+v", f)
		}
		paths[f.SourcePath] = true
	}
	if len(paths) != 20 {
		t.Fatalf("expected 20 distinct source paths, got %d", len(paths))
	}
}

func TestQueryOSVBatchFollowsNextPageToken(t *testing.T) {
	var requests []osvBatchRequest
	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		requests = append(requests, req)
		results := make([]osvBatchResult, len(req.Queries))
		for i, q := range req.Queries {
			switch q.PageToken {
			case "":
				results[i] = osvBatchResult{
					Vulns: []osvVulnRecord{{ID: "GHSA-page-one", Summary: "first page", DatabaseSpecific: struct {
						Severity      string `json:"severity"`
						Informational string `json:"informational"`
					}{Severity: "HIGH"}}},
					NextPageToken: "tok-2",
				}
			case "tok-2":
				results[i] = osvBatchResult{Vulns: []osvVulnRecord{{ID: "GHSA-page-two", Summary: "second page", DatabaseSpecific: struct {
					Severity      string `json:"severity"`
					Informational string `json:"informational"`
				}{Severity: "LOW"}}}}
			default:
				t.Errorf("unexpected page token %q", q.PageToken)
			}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer mockOSV.Close()

	var warnings []string
	findings, err := QueryOSVBatch(context.Background(), mockOSV.Client(), mockOSV.URL, []Package{{
		Ecosystem: "npm", Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21", SourcePath: "package-lock.json",
	}}, &warnings)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	if len(requests) != 2 {
		t.Fatalf("expected 2 querybatch requests (initial + continuation), got %d", len(requests))
	}
	if len(requests[1].Queries) != 1 || requests[1].Queries[0].PageToken != "tok-2" {
		t.Fatalf("continuation request must re-query only the paged query with its token, got %+v", requests[1].Queries)
	}
	ids := map[string]bool{}
	for _, f := range findings {
		ids[f.VulnerabilityID] = true
	}
	if !ids["GHSA-page-one"] || !ids["GHSA-page-two"] {
		t.Fatalf("expected vulns from both pages, got %v (%+v)", ids, findings)
	}
}

func TestQueryOSVBatchShortResultArrayFailsClosed(t *testing.T) {
	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			// One result for two queries: a truncated page must not pass as clean.
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{}}})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOSV.Close()

	var warnings []string
	findings, err := QueryOSVBatch(context.Background(), mockOSV.Client(), mockOSV.URL, []Package{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21", SourcePath: "package-lock.json"},
		{Ecosystem: "npm", Name: "minimist", Version: "1.2.5", PURL: "pkg:npm/minimist@1.2.5", SourcePath: "package-lock.json"},
	}, &warnings)
	if err == nil {
		t.Fatalf("expected fail-closed error on short results array, got findings=%+v", findings)
	}
	if findings != nil {
		t.Fatalf("expected no findings on fail-closed error, got %+v", findings)
	}
}
