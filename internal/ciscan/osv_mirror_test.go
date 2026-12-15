package ciscan

import (
	"testing"

	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

func TestFindingsFromOSVRecordsDeclaredVersionsOnly(t *testing.T) {
	raw := []byte(`{
		"id": "GHSA-test-1",
		"modified": "2026-01-01T00:00:00Z",
		"summary": "Test advisory",
		"aliases": ["CVE-2026-0001"],
		"database_specific": {"severity": "HIGH"},
		"affected": [{
			"package": {"name": "lodash", "ecosystem": "npm"},
			"versions": ["4.17.20"]
		}]
	}`)
	withdrawn := []byte(`{
		"id": "GHSA-test-2",
		"withdrawn": "2026-02-01T00:00:00Z",
		"database_specific": {"severity": "CRITICAL"},
		"affected": [{
			"package": {"name": "lodash", "ecosystem": "npm"},
			"versions": ["4.17.20"]
		}]
	}`)
	pkg := Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"}
	findings, err := FindingsFromOSVRecords([][]byte{raw, withdrawn}, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want exactly the non-withdrawn declared-version record", findings)
	}
	f := findings[0]
	if f.VulnerabilityID != "GHSA-test-1" || f.Severity != "HIGH" || f.RangeEvaluation != evidence.RangeConfirmedDeclaredVersion {
		t.Fatalf("finding = %+v", f)
	}
	// A version the record does not declare yields no finding.
	if got, err := FindingsFromOSVRecords([][]byte{raw}, Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21"}); err != nil || len(got) != 0 {
		t.Fatalf("undeclared version findings = %+v, %v", got, err)
	}
}
