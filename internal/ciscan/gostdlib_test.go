package ciscan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

func TestScanDirectoryReportsGoStdlibFromBuildToolchain(t *testing.T) {
	dir := t.TempDir()
	for rel, content := range map[string]string{
		"go.mod":        "module example.com/app\n\ngo 1.21.0\n\nrequire github.com/google/uuid v1.6.0\n",
		"legacy/go.mod": "module example.com/legacy\n\ngo 1.21.0\n\ntoolchain go1.21.5\n",
		"tools/go.mod":  "module example.com/tools\n\ngo 1.21.0\n",
	} {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						PURL string `json:"purl"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.PURL == "pkg:golang/stdlib@1.21.3" {
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GO-2023-2185"}}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GO-2023-2185":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "GO-2023-2185", "summary": "Insecure parsing of Windows paths in path/filepath",
				"affected": []map[string]any{{
					"package": map[string]string{"name": "stdlib", "ecosystem": "Go"},
					"ranges": []map[string]any{{"type": "SEMVER", "events": []map[string]string{
						{"introduced": "0"}, {"fixed": "1.20.11"}, {"introduced": "1.21.0-0"}, {"fixed": "1.21.4"},
					}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOSV.Close()

	goVersion := func(_ context.Context, moduleDir string, offline bool) (string, error) {
		if offline {
			t.Error("live scan asked for an offline toolchain lookup")
		}
		rel, err := filepath.Rel(dir, moduleDir)
		if err != nil {
			return "", err
		}
		switch filepath.ToSlash(rel) {
		case ".", "legacy":
			return "go1.21.3", nil
		default:
			return "", exec.ErrNotFound
		}
	}
	rep, err := ScanDirectory(context.Background(), Options{Root: dir, ScanVulns: true, OSVURL: mockOSV.URL, GoVersion: goVersion})
	if err != nil {
		t.Fatalf("ScanDirectory: %v", err)
	}

	stdlib := map[string]string{}
	for _, p := range rep.Packages {
		if p.Name == "stdlib" {
			stdlib[p.SourcePath] = p.Version
			if p.PURL != "pkg:golang/stdlib@"+p.Version {
				t.Errorf("stdlib PURL = %q", p.PURL)
			}
		}
	}
	// legacy/go.mod requires toolchain go1.21.5, so the go command switches up
	// from the local go1.21.3; tools/go.mod has no toolchain to ask.
	if len(stdlib) != 2 || stdlib["go.mod"] != "1.21.3" || stdlib["legacy/go.mod"] != "1.21.5" {
		t.Fatalf("stdlib packages = %v", stdlib)
	}
	if !slices.ContainsFunc(rep.Warnings, func(w string) bool {
		return strings.Contains(w, "Go standard library not assessed for tools/go.mod: no Go toolchain on PATH")
	}) {
		t.Fatalf("missing toolchain warning: %#v", rep.Warnings)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	f := rep.Findings[0]
	if f.VulnerabilityID != "GO-2023-2185" || f.PackageName != "stdlib" || f.PackageVersion != "1.21.3" || f.SourcePath != "go.mod" ||
		f.RangeEvaluation != evidence.RangeConfirmedSemver || !slices.Contains(f.FixedVersions, "1.21.4") {
		t.Fatalf("stdlib finding = %+v", f)
	}

	offline, err := ScanDirectory(context.Background(), Options{
		Root: dir, ScanVulns: true, Offline: true,
		GoVersion: func(_ context.Context, _ string, offline bool) (string, error) {
			if !offline {
				t.Error("offline scan allowed a toolchain download")
			}
			return "go1.22.1", nil
		},
	})
	if err != nil {
		t.Fatalf("offline ScanDirectory: %v", err)
	}
	if n := slices.IndexFunc(offline.Packages, func(p Package) bool { return p.Name == "stdlib" && p.Version == "1.22.1" }); n < 0 {
		t.Fatalf("offline scan lost the stdlib inventory: %+v", offline.Packages)
	}
}
