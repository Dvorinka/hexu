package ciscan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

func decodeRecord(t *testing.T, raw string) osvVulnRecord {
	t.Helper()
	var v osvVulnRecord
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func TestOSVSeveritySource(t *testing.T) {
	cases := []struct {
		name, raw, sev, src string
	}{
		{"advisory rating", `{"database_specific":{"severity":"MODERATE"}}`, "MEDIUM", evidence.SeverityAdvisory},
		{"cvss vector", `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`, "CRITICAL", evidence.SeverityCVSS},
		{"per-package rating", `{"affected":[{"ecosystem_specific":{"severity":"HIGH"}}]}`, "HIGH", evidence.SeverityAffected},
		{"informational notice", `{"affected":[{"database_specific":{"informational":"unmaintained"}}]}`, "LOW", evidence.SeverityInformational},
		{"category is not a rating", `{"affected":[{"database_specific":{"categories":["denial-of-service"]}}]}`, "UNKNOWN", ""},
		{"nothing", `{"summary":"x"}`, "UNKNOWN", ""},
	}
	for _, tc := range cases {
		sev, src := osvSeverity(decodeRecord(t, tc.raw))
		if sev != tc.sev || src != tc.src {
			t.Errorf("%s: got %s/%q, want %s/%q", tc.name, sev, src, tc.sev, tc.src)
		}
	}
}

func TestOSVCategorySeverity(t *testing.T) {
	cases := map[string]string{
		`{"affected":[{"database_specific":{"categories":["privilege-escalation"]}}]}`:                    "HIGH",
		`{"affected":[{"database_specific":{"categories":["denial-of-service"]}}]}`:                       "MEDIUM",
		`{"affected":[{"database_specific":{"categories":["denial-of-service","Memory-Corruption"]}}]}`:   "HIGH",
		`{"affected":[{"database_specific":{"categories":["crypto-failure"]}}]}`:                          "MEDIUM",
		`{"affected":[{"database_specific":{"categories":["something-new"]}}]}`:                           "UNKNOWN",
		`{"affected":[{"database_specific":{"categories":[]}}]}`:                                          "UNKNOWN",
		`{"affected":[{"database_specific":{"categories":["code-execution"]}},{"database_specific":{}}]}`: "HIGH",
	}
	for raw, want := range cases {
		if got := osvCategorySeverity(decodeRecord(t, raw)); got != want {
			t.Errorf("%s: got %s, want %s", raw, got, want)
		}
	}
}

// RustSec advisories often carry no CVSS. A rated alias wins; otherwise the
// RustSec category gives an estimate marked as one; with neither the finding
// stays UNKNOWN.
func TestQueryOSVBatchSeveritySources(t *testing.T) {
	records := map[string]any{
		"RUSTSEC-2026-0001": map[string]any{
			"id": "RUSTSEC-2026-0001", "summary": "Stack overflow on nested input",
			"aliases":  []string{"GHSA-unpublished-0001"},
			"affected": []map[string]any{{"database_specific": map[string]any{"categories": []string{"denial-of-service"}}}},
		},
		"RUSTSEC-2026-0002": map[string]any{
			"id": "RUSTSEC-2026-0002", "summary": "Rated through its alias",
			"aliases":  []string{"GHSA-rated-0002"},
			"affected": []map[string]any{{"database_specific": map[string]any{"categories": []string{"privilege-escalation"}}}},
		},
		"GHSA-rated-0002": map[string]any{"id": "GHSA-rated-0002", "database_specific": map[string]string{"severity": "LOW"}},
		"RUSTSEC-2026-0003": map[string]any{
			"id": "RUSTSEC-2026-0003", "summary": "No category, no score",
			"affected": []map[string]any{{"database_specific": map[string]any{"categories": []string{}}}},
		},
	}
	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: []osvBatchResult{{
				Vulns: []osvVulnRecord{{ID: "RUSTSEC-2026-0001"}, {ID: "RUSTSEC-2026-0002"}, {ID: "RUSTSEC-2026-0003"}},
			}}})
			return
		}
		if rec, ok := records[r.URL.Path[len("/v1/vulns/"):]]; ok {
			_ = json.NewEncoder(w).Encode(rec)
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOSV.Close()

	var warnings []string
	findings, err := QueryOSVBatch(context.Background(), mockOSV.Client(), mockOSV.URL, []Package{{
		Ecosystem: "cargo", Name: "demo", Version: "1.0.0", PURL: "pkg:cargo/demo@1.0.0", SourcePath: "Cargo.lock",
	}}, &warnings)
	if err != nil {
		t.Fatalf("QueryOSVBatch: %v", err)
	}
	got := map[string][2]string{}
	for _, f := range findings {
		got[f.VulnerabilityID] = [2]string{f.Severity, f.SeveritySource}
	}
	want := map[string][2]string{
		"RUSTSEC-2026-0001": {"MEDIUM", evidence.SeverityEstimatedCategory},
		"RUSTSEC-2026-0002": {"LOW", evidence.SeverityAlias},
		"RUSTSEC-2026-0003": {"UNKNOWN", ""},
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: got %v, want %v (warnings=%v)", id, got[id], w, warnings)
		}
	}
}

func TestDeduplicateByAliasPrefersUpstreamRatingOverEstimate(t *testing.T) {
	base := Finding{PackagePURL: "pkg:cargo/demo@1.0.0", SourcePath: "Cargo.lock", PackageName: "demo"}
	estimated := base
	estimated.VulnerabilityID, estimated.Aliases = "RUSTSEC-2026-0009", []string{"GHSA-aaaa-bbbb-cccc"}
	estimated.Severity, estimated.SeveritySource = "HIGH", evidence.SeverityEstimatedCategory
	rated := base
	rated.VulnerabilityID, rated.Aliases = "GHSA-aaaa-bbbb-cccc", []string{"RUSTSEC-2026-0009"}
	rated.Severity, rated.SeveritySource = "MEDIUM", evidence.SeverityAdvisory

	for _, order := range [][]Finding{{estimated, rated}, {rated, estimated}} {
		out := DeduplicateFindingsByAlias(order)
		if len(out) != 1 || out[0].Severity != "MEDIUM" || out[0].SeveritySource != evidence.SeverityAdvisory {
			t.Fatalf("merged = %+v, want the upstream MEDIUM rating", out)
		}
	}

	twoRated := []Finding{rated, estimated}
	twoRated[1].Severity, twoRated[1].SeveritySource = "CRITICAL", evidence.SeverityCVSS
	out := DeduplicateFindingsByAlias(twoRated)
	if len(out) != 1 || out[0].Severity != "CRITICAL" || out[0].SeveritySource != evidence.SeverityCVSS {
		t.Fatalf("merged = %+v, want the higher upstream rating", out)
	}
}
