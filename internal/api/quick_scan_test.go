package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/ciscan"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

func TestQuickScanConversionAndAliasDeduplication(t *testing.T) {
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
				if q.Package.PURL == "pkg:cargo/cookie@0.18.2" {
					results[i] = map[string]any{
						"vulns": []map[string]string{{"id": "RUSTSEC-2026-0594"}, {"id": "GHSA-8wcq-xq25-7fhm"}},
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/RUSTSEC-2026-0594":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "RUSTSEC-2026-0594",
				"aliases": []string{"CVE-2026-140014"},
				"summary": "cookie bypass",
				"affected": []map[string]any{{
					"package": map[string]string{"name": "cookie", "ecosystem": "crates.io"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"fixed": "0.18.3"}}}},
				}},
			})
		case "/v1/vulns/GHSA-8wcq-xq25-7fhm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-8wcq-xq25-7fhm",
				"aliases":           []string{"CVE-2026-140014"},
				"summary":           "cookie bypass GHSA",
				"database_specific": map[string]string{"severity": "HIGH"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOSV.Close()

	refs := []store.SnapshotPackageRef{
		{
			Ecosystem:        "cargo",
			Name:             "cookie",
			Version:          "0.18.2",
			PURL:             "pkg:cargo/cookie@0.18.2",
			SourcePath:       "Cargo.lock",
			SourceType:       "lockfile",
			DependencyGroups: []string{"runtime"},
		},
		{
			Ecosystem:        "cargo",
			Name:             "cookie",
			Version:          "0.18.2",
			PURL:             "pkg:cargo/cookie@0.18.2",
			SourcePath:       "Cargo.lock",
			SourceType:       "lockfile",
			DependencyGroups: []string{"development"},
		},
	}

	storePkgs, normPkgs := convertQuickScanPackages(refs)
	if len(storePkgs) != 1 || len(normPkgs) != 1 {
		t.Fatalf("expected 1 deduplicated quick-scan package, got store=%d norm=%d", len(storePkgs), len(normPkgs))
	}
	if len(storePkgs[0].DependencyGroups) != 2 {
		t.Fatalf("expected merged groups, got %v", storePkgs[0].DependencyGroups)
	}

	var warnings []string
	osvFindings, err := ciscan.QueryOSVBatch(context.Background(), mockOSV.Client(), mockOSV.URL, []ciscan.Package{{
		Ecosystem:        storePkgs[0].Ecosystem,
		Name:             storePkgs[0].Name,
		Version:          storePkgs[0].Version,
		PURL:             storePkgs[0].PURL,
		SourcePath:       storePkgs[0].SourcePath,
		SourceType:       storePkgs[0].SourceType,
		DependencyGroups: storePkgs[0].DependencyGroups,
	}}, &warnings)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	storeFindings, normFindings := convertQuickScanFindings(osvFindings)
	if len(storeFindings) != 1 || len(normFindings) != 1 {
		t.Fatalf("expected 1 deduplicated finding, got store=%d norm=%d", len(storeFindings), len(normFindings))
	}
	f := storeFindings[0]
	if f.VulnerabilityID != "GHSA-8wcq-xq25-7fhm" || f.Severity != "HIGH" || f.RangeEvaluation != evidence.RangeConfirmedSemver {
		t.Fatalf("unexpected converted finding: %+v", f)
	}
	if len(f.FixedVersions) != 1 || f.FixedVersions[0] != "0.18.3" {
		t.Fatalf("expected fixed version 0.18.3, got %v", f.FixedVersions)
	}
	if !strings.Contains(strings.Join(f.Aliases, ","), "RUSTSEC-2026-0594") {
		t.Fatalf("expected alias RUSTSEC-2026-0594 preserved, got %v", f.Aliases)
	}
	if !evidence.ValidRangeEvaluation(f.RangeEvaluation) {
		t.Fatalf("invalid range evaluation %q", f.RangeEvaluation)
	}
}
