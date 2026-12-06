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
	if offRep.Summary.PackagesCount != 2 || offRep.Summary.SecretsCount != 1 || offRep.Summary.MisconfigsCount < 5 {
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
