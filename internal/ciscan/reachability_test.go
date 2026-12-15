package ciscan

import (
	"os"
	"path/filepath"
	"testing"
)

func writeReachFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAnnotateReachabilityGoAST(t *testing.T) {
	root := t.TempDir()
	writeReachFile(t, root, "main.go", "package main\nimport \"example.com/vulnpkg\"\nfunc main(){ vulnpkg.Do() }\n")
	writeReachFile(t, root, "other.go", "package main\nimport _ \"example.com/importedonly\"\n")
	findings := []Finding{
		{VulnerabilityID: "GO-1", PackageName: "example.com/vulnpkg", Ecosystem: "golang"},
		{VulnerabilityID: "GO-2", PackageName: "example.com/importedonly", Ecosystem: "golang"},
		{VulnerabilityID: "GO-3", PackageName: "example.com/absent", Ecosystem: "golang"},
	}
	out := AnnotateReachability(root, findings, nil)
	if out[0].Reachability != "reachable" || out[0].Called == nil || !*out[0].Called || out[0].ReachabilitySource != "ast-go" {
		t.Errorf("called go pkg: %+v", out[0])
	}
	if out[1].Reachability != "imported" {
		t.Errorf("imported go pkg: %+v", out[1])
	}
	if out[2].Reachability != "unreachable" || out[2].Called == nil || *out[2].Called {
		t.Errorf("absent go pkg: %+v", out[2])
	}
}

func TestAnnotateReachabilityJSandPyNeverReachable(t *testing.T) {
	root := t.TempDir()
	writeReachFile(t, root, "src/index.ts", "import leftPad from 'left-pad';\nleftPad('x', 2);\n")
	writeReachFile(t, root, "app.py", "import requests\nfrom flask import Flask\n")
	findings := []Finding{
		{VulnerabilityID: "GHSA-1", PackageName: "left-pad", Ecosystem: "npm"},
		{VulnerabilityID: "GHSA-2", PackageName: "lodash", Ecosystem: "npm"},
		{VulnerabilityID: "PYSEC-1", PackageName: "requests", Ecosystem: "pypi"},
		{VulnerabilityID: "PYSEC-2", PackageName: "django", Ecosystem: "pypi"},
	}
	out := AnnotateReachability(root, findings, nil)
	if out[0].Reachability != "imported" {
		t.Errorf("js imported must not claim reachable: %+v", out[0])
	}
	if out[1].Reachability != "unreachable" {
		t.Errorf("js absent: %+v", out[1])
	}
	if out[2].Reachability != "imported" || out[3].Reachability != "unreachable" {
		t.Errorf("py: %+v %+v", out[2], out[3])
	}
}

func TestAnnotateReachabilityUnknownWithoutFiles(t *testing.T) {
	out := AnnotateReachability(t.TempDir(), []Finding{{VulnerabilityID: "GO-9", PackageName: "example.com/x", Ecosystem: "golang"}}, nil)
	if out[0].Reachability != "unknown" {
		t.Errorf("want unknown, got %+v", out[0])
	}
}

func TestParseGovulncheckJSON(t *testing.T) {
	data := []byte(`{"osv":{"id":"GO-2024-1"}}
{"finding":{"osv":"GO-2024-1","trace":[{"module":"example.com/m","package":"example.com/m/pkg","function":"Do"}]}}
{"finding":{"osv":"GO-2024-2","trace":[{"module":"example.com/m","package":"example.com/m/pkg"}]}}
{"osv":{"id":"GO-2024-3"}}
`)
	got := ParseGovulncheckJSON(data)
	if got["GO-2024-1"] != "reachable" || got["GO-2024-2"] != "imported" || got["GO-2024-3"] != "unreachable" {
		t.Fatalf("govulncheck classification: %v", got)
	}
	findings := []Finding{{VulnerabilityID: "GO-2024-1", PackageName: "example.com/m", Ecosystem: "golang"}}
	out := AnnotateReachability(t.TempDir(), findings, data)
	if out[0].Reachability != "reachable" || out[0].ReachabilitySource != "govulncheck" || out[0].Called == nil || !*out[0].Called {
		t.Errorf("govulncheck annotation: %+v", out[0])
	}
}
