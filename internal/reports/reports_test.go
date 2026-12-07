package reports

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

func TestOpenVEXDeterminismExpiryAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	project := store.Project{
		ID:        uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		UpdatedAt: now.Add(-time.Hour),
	}

	emptyBytes, err := OpenVEX(project, nil, false, now)
	if err != nil {
		t.Fatalf("OpenVEX empty: %v", err)
	}
	var emptyDoc OpenVEXDocument
	if err := json.Unmarshal(emptyBytes, &emptyDoc); err != nil {
		t.Fatalf("decode empty OpenVEX: %v", err)
	}
	if emptyDoc.Context != OpenVEXContext || emptyDoc.Version != 1 || emptyDoc.Statements == nil || len(emptyDoc.Statements) != 0 {
		t.Fatalf("unexpected empty OpenVEX document: %+v", emptyDoc)
	}

	future := now.Add(48 * time.Hour)
	past := now.Add(-time.Hour)
	a1 := store.FindingAssessment{
		ID:              uuid.New(),
		OrgID:           uuid.New(),
		ProjectID:       project.ID,
		Fingerprint:     store.FindingFingerprint("pkg:npm/%40types/node@20.0.0", "CVE-2026-2000", "package-lock.json"),
		VulnerabilityID: "CVE-2026-2000",
		PackagePURL:     "pkg:npm/%40types/node@20.0.0",
		SourcePath:      "package-lock.json",
		State:           "not_affected",
		Justification:   "vulnerable_code_not_in_execute_path",
		Detail:          "types only",
		ImpactStatement: "no runtime code",
		ExpiresAt:       &future,
		CreatedAt:       now.Add(-2 * time.Hour),
		UpdatedAt:       now.Add(-30 * time.Minute),
	}
	a2 := store.FindingAssessment{
		ID:              uuid.New(),
		OrgID:           uuid.New(),
		ProjectID:       project.ID,
		Fingerprint:     store.FindingFingerprint("pkg:golang/example.com/lib@v1.0.0", "CVE-2026-1000", "go.mod"),
		VulnerabilityID: "CVE-2026-1000",
		PackagePURL:     "pkg:golang/example.com/lib@v1.0.0",
		SourcePath:      "go.mod",
		State:           "fixed",
		ActionStatement: "upgraded dependency",
		ExpiresAt:       &past,
		CreatedAt:       now.Add(-3 * time.Hour),
		UpdatedAt:       now.Add(-15 * time.Minute),
	}

	activeFirst, err := OpenVEX(project, []store.FindingAssessment{a1, a2}, false, now)
	if err != nil {
		t.Fatalf("OpenVEX activeFirst: %v", err)
	}
	activeSecond, err := OpenVEX(project, []store.FindingAssessment{a2, a1}, false, now)
	if err != nil {
		t.Fatalf("OpenVEX activeSecond: %v", err)
	}
	if !bytes.Equal(activeFirst, activeSecond) {
		t.Fatalf("OpenVEX active output is not deterministic across input order")
	}
	var activeDoc OpenVEXDocument
	if err := json.Unmarshal(activeFirst, &activeDoc); err != nil {
		t.Fatalf("decode active OpenVEX: %v", err)
	}
	if len(activeDoc.Statements) != 1 || activeDoc.Statements[0].Vulnerability.Name != "CVE-2026-2000" {
		t.Fatalf("expected only non-expired CVE-2026-2000, got %+v", activeDoc.Statements)
	}
	if activeDoc.Statements[0].Justification != "vulnerable_code_not_in_execute_path" {
		t.Fatalf("missing justification in statement: %+v", activeDoc.Statements[0])
	}

	withExpired, err := OpenVEX(project, []store.FindingAssessment{a1, a2}, true, now)
	if err != nil {
		t.Fatalf("OpenVEX includeExpired: %v", err)
	}
	var allDoc OpenVEXDocument
	if err := json.Unmarshal(withExpired, &allDoc); err != nil {
		t.Fatalf("decode expired-included OpenVEX: %v", err)
	}
	if len(allDoc.Statements) != 2 {
		t.Fatalf("expected 2 statements when includeExpired=true, got %d", len(allDoc.Statements))
	}
	// Sorted by vulnerability_id ascending: CVE-2026-1000 then CVE-2026-2000.
	if allDoc.Statements[0].Vulnerability.Name != "CVE-2026-1000" || allDoc.Statements[0].ActionStatementTimestamp == "" {
		t.Fatalf("expected CVE-2026-1000 first with action_statement_timestamp, got %+v", allDoc.Statements[0])
	}

	// Fail closed on invalid states or missing justifications.
	invalid := a1
	invalid.Justification = ""
	if _, err := OpenVEX(project, []store.FindingAssessment{invalid}, false, now); err == nil {
		t.Fatal("expected OpenVEX to fail on not_affected missing justification")
	}
	invalid.Justification = ""
	invalid.State = "bogus"
	if _, err := OpenVEX(project, []store.FindingAssessment{invalid}, false, now); err == nil {
		t.Fatal("expected OpenVEX to fail on invalid state")
	}
	invalid.State = "fixed"
	invalid.PackagePURL = "not-a-purl"
	if _, err := OpenVEX(project, []store.FindingAssessment{invalid}, false, now); err == nil {
		t.Fatal("expected OpenVEX to fail on invalid package_purl")
	}
}

func TestProjectReportUnscannedAndScannedEnrichmentAndCSV(t *testing.T) {
	now := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	project := store.Project{
		ID:            uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		Slug:          "acme-api",
		Name:          "acme/api",
		Provider:      "github",
		RepoFullName:  "acme/api",
		DefaultBranch: "main",
		Status:        "active",
	}

	unscanned := BuildProjectReport(project, nil, nil, nil, nil, nil, nil, nil, nil, now)
	if unscanned.Schema != ProjectReportSchema || unscanned.Summary.Scanned || unscanned.DependencyScan != nil || len(unscanned.Findings) != 0 {
		t.Fatalf("unscanned project report incorrect: %+v", unscanned)
	}

	commit := strings.Repeat("a", 40)
	reqID := uuid.New()
	runID := uuid.New()
	depEv := &store.ScanEvidence{
		ScanRunID:        runID,
		ScanRequestID:    reqID,
		ProjectID:        project.ID,
		ScanType:         "dependency-vulnerabilities",
		NormalizedSHA256: strings.Repeat("b", 64),
		PackageCount:     4,
		FindingCount:     3,
		Warnings:         []string{},
		FinishedAt:       now,
		CommitSHA:        commit,
		OnDefaultBranch:  true,
	}
	depReq := &store.ScanRequest{
		ID:     reqID,
		Engine: json.RawMessage(`{"name":"osv-scanner","version":"2.3.1"}`),
		Target: json.RawMessage(`{"kind":"repository-snapshot","reference":"` + commit + `"}`),
	}
	epssHigh := 0.85
	epssLow := 0.12
	expires := now.Add(24 * time.Hour)

	fLow := store.ScanFinding{
		VulnerabilityID: "CVE-2026-0001",
		Severity:        "LOW",
		Summary:         "low issue, quoted \"note\"",
		PackagePURL:     "pkg:npm/%40types/node@20.0.0",
		PackageName:     "@types/node",
		PackageVersion:  "20.0.0",
		Ecosystem:       "npm",
		SourcePath:      "package-lock.json",
		FixedVersions:   []string{"20.1.0"},
		RangeEvaluation: "confirmed_semver_range",
	}
	fCritEPSS := store.ScanFinding{
		VulnerabilityID: "CVE-2026-0002",
		Severity:        "CRITICAL",
		Summary:         "=CMD('calc')",
		PackagePURL:     "pkg:golang/example.com/core@v1.0.0",
		PackageName:     "example.com/core",
		PackageVersion:  "v1.0.0",
		Ecosystem:       "golang",
		SourcePath:      "go.mod",
	}
	fMedKEV := store.ScanFinding{
		VulnerabilityID: "CVE-2026-0003",
		Severity:        "MEDIUM",
		Summary:         "active exploitation observed",
		PackagePURL:     "pkg:pypi/requests@2.31.0",
		PackageName:     "requests",
		PackageVersion:  "2.31.0",
		Ecosystem:       "pypi",
		SourcePath:      "requirements.txt",
	}

	assessments := map[string]store.FindingAssessment{
		store.FindingFingerprint(fLow.PackagePURL, fLow.VulnerabilityID, fLow.SourcePath): {
			State:         "not_affected",
			Justification: "component_not_present",
			ExpiresAt:     &expires,
		},
	}
	intel := map[string]store.FindingIntelligenceSummary{
		FindingKey(fMedKEV.PackagePURL, fMedKEV.VulnerabilityID, fMedKEV.SourcePath): {
			KEVExploited:   true,
			MaxEPSS:        &epssLow,
			MatchedSources: []string{"cisa-kev", "first-epss"},
		},
		FindingKey(fCritEPSS.PackagePURL, fCritEPSS.VulnerabilityID, fCritEPSS.SourcePath): {
			KEVExploited:   false,
			MaxEPSS:        &epssHigh,
			MatchedSources: []string{"first-epss", "osv"},
		},
	}

	report := BuildProjectReport(project, nil, depEv, depReq, nil, nil, []store.ScanFinding{fLow, fCritEPSS, fMedKEV}, assessments, intel, now)
	if !report.Summary.Scanned || report.Summary.TotalFindings != 3 || report.Summary.AssessedFindings != 1 || report.Summary.UnassessedFindings != 2 || report.Summary.KEVExploitedFindings != 1 {
		t.Fatalf("unexpected report summary: %+v", report.Summary)
	}
	if report.Summary.Severity != (SeverityCounts{Critical: 1, High: 0, Medium: 1, Low: 1, Unknown: 0}) {
		t.Fatalf("unexpected severity counts: %+v", report.Summary.Severity)
	}
	// Sort priority: KEV exploited first (CVE-2026-0003), then EPSS (CVE-2026-0002), then unenriched (CVE-2026-0001).
	if report.Findings[0].VulnerabilityID != "CVE-2026-0003" || report.Findings[1].VulnerabilityID != "CVE-2026-0002" || report.Findings[2].VulnerabilityID != "CVE-2026-0001" {
		t.Fatalf("findings not ordered deterministically by KEV/EPSS/severity: %+v", report.Findings)
	}
	if report.DependencyScan == nil || report.DependencyScan.EngineName != "osv-scanner" || report.DependencyScan.CommitSHA != commit {
		t.Fatalf("dependency scan metadata missing: %+v", report.DependencyScan)
	}

	csvBytes, err := ProjectReportCSV(report)
	if err != nil {
		t.Fatalf("ProjectReportCSV: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse exported CSV: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("CSV rows = %d, want 4 (header + 3 findings)", len(records))
	}
	// Summary column is last (index 18); formula prefix neutralized on CVE-2026-0002 while @types/node stays intact.
	if records[2][18] != "'=CMD('calc')" {
		t.Fatalf("formula neutralization missing on summary: %q", records[2][18])
	}
	if records[3][5] != "@types/node" {
		t.Fatalf("scoped npm package_name corrupted: %q", records[3][5])
	}
	if records[3][15] != "not_affected" || records[3][16] != "component_not_present" {
		t.Fatalf("VEX columns missing on assessed row: %#v", records[3])
	}
}
