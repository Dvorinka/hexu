package api

import (
	"errors"
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/scancontract"
)

const evidencePkg = `{"ecosystem":"npm","name":"left-pad","version":"1.0.0","purl":"pkg:npm/left-pad@1.0.0","source_path":"package-lock.json","source_type":"lockfile"}`
const evidenceFinding = `{"id":"GHSA-1","summary":"s","package_purl":"pkg:npm/left-pad@1.0.0","package_name":"left-pad","package_version":"1.0.0","ecosystem":"npm","source_path":"package-lock.json"}`

func evidenceDoc(packages, findings string) string {
	return `{"schema":"hexu.scan.normalized.v1","scan_type":"dependency-vulnerabilities","packages":[` + packages + `],"findings":[` + findings + `],"truncated":false}`
}

func TestParseNormalizedEvidence(t *testing.T) {
	sum := func(p, f, w int) scancontract.ScanSummary {
		return scancontract.ScanSummary{PackageCount: p, FindingCount: f, WarningCount: w}
	}
	tests := []struct {
		name    string
		doc     string
		summary scancontract.ScanSummary
		wantErr string
	}{
		{"valid", evidenceDoc(evidencePkg, evidenceFinding), sum(1, 1, 0), ""},
		{"valid empty arrays", evidenceDoc("", ""), sum(0, 0, 0), ""},
		{"summary count mismatch", evidenceDoc(evidencePkg, evidenceFinding), sum(1, 0, 0), "do not match the result summary"},
		{"null arrays", `{"schema":"hexu.scan.normalized.v1","scan_type":"dependency-vulnerabilities","packages":null,"findings":null}`, sum(0, 0, 0), "must be arrays"},
		{"wrong schema", strings.Replace(evidenceDoc("", ""), "normalized.v1", "normalized.v9", 1), sum(0, 0, 0), "unsupported schema"},
		{"wrong scan type", strings.Replace(evidenceDoc("", ""), "dependency-vulnerabilities", "sbom-analysis", 1), sum(0, 0, 0), "does not match leased scan type"},
		{"unknown field", strings.Replace(evidenceDoc("", ""), `"truncated"`, `"surprise":1,"truncated"`, 1), sum(0, 0, 0), "decode"},
		{"trailing data", evidenceDoc("", "") + `{}`, sum(0, 0, 0), "trailing data"},
		{"truncated json", evidenceDoc(evidencePkg, evidenceFinding)[:60], sum(1, 1, 0), "decode"},
		{"duplicate package", evidenceDoc(evidencePkg+","+evidencePkg, ""), sum(2, 0, 0), "duplicate package"},
		{"duplicate finding", evidenceDoc(evidencePkg, evidenceFinding+","+evidenceFinding), sum(1, 2, 0), "duplicate finding"},
		{"orphan finding", evidenceDoc("", evidenceFinding), sum(0, 1, 0), "not in the package list"},
		{"missing identity", evidenceDoc(strings.Replace(evidencePkg, `"name":"left-pad"`, `"name":""`, 1), ""), sum(1, 0, 0), "package name is required"},
		{"NUL byte", evidenceDoc(strings.Replace(evidencePkg, "left-pad@1.0.0", `left\u0000pad@1.0.0`, 1), ""), sum(1, 0, 0), "NUL"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseNormalizedEvidence([]byte(tc.doc), strings.Repeat("a", 64), scancontract.ScanDependencyVulnerabilities, tc.summary)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got.NormalizedSHA256 == "" || len(got.Packages) != tc.summary.PackageCount || len(got.Findings) != tc.summary.FindingCount {
					t.Fatalf("evidence not preserved: %+v", got)
				}
				return
			}
			if err == nil || !errors.Is(err, errInvalidNormalizedOutput) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %q error, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestParseNormalizedEvidenceAcceptsPackageOnlySBOMScan(t *testing.T) {
	doc := `{"schema":"hexu.scan.normalized.v1","scan_type":"sbom-analysis","packages":[` + evidencePkg + `],"findings":[],"truncated":false}`
	got, err := parseNormalizedEvidence([]byte(doc), strings.Repeat("b", 64), scancontract.ScanSBOM, scancontract.ScanSummary{PackageCount: 1})
	if err != nil {
		t.Fatalf("package-only sbom evidence rejected: %v", err)
	}
	if got.ScanType != string(scancontract.ScanSBOM) || len(got.Packages) != 1 || len(got.Findings) != 0 {
		t.Fatalf("sbom evidence not preserved exactly: %+v", got)
	}
}
