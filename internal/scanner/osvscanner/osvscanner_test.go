package osvscanner

import (
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func testWork(t *testing.T) scancontract.WorkEnvelope {
	t.Helper()
	work := scancontract.WorkEnvelope{
		Contract:       scancontract.Version,
		ScanRequestID:  uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		ScanRunID:      uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID:          uuid.MustParse("33333333-3333-3333-3333-333333333333"),
		ProjectID:      uuid.MustParse("44444444-4444-4444-4444-444444444444"),
		IdempotencyKey: "osv-adapter-test",
		ScanType:       scancontract.ScanDependencyVulnerabilities,
		Engine:         scancontract.EngineSpec{Name: "osv-scanner", Version: "2.7.1", ConfigSHA256: strings.Repeat("0", 64)},
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: ptrUUID(uuid.MustParse("55555555-5555-5555-5555-555555555555")), Reference: "0123456789abcdef0123456789abcdef01234567"},
		Isolation:      scancontract.IsolationPolicy{DisposableWorkspace: true, NetworkPolicy: "controlled-egress", CredentialMode: "none", AllowedEgress: []string{"api.osv.dev"}, ReadOnlyRootFilesystem: true, NoNewPrivileges: true, MaxOutputBytes: 1024 * 1024, MaxArtifactBytes: 1024 * 1024, MaxMemoryMiB: 512, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256},
		TimeoutSeconds: 600,
		Lease:          scancontract.Lease{ID: uuid.MustParse("66666666-6666-6666-6666-666666666666"), ExpiresAt: time.Now().Add(10 * time.Minute), HeartbeatIntervalSeconds: 15},
		Priority:       100,
		Attempt:        1,
	}
	if err := work.SealInputDigest(); err != nil {
		t.Fatalf("seal work: %v", err)
	}
	return work
}

func ptrUUID(id uuid.UUID) *uuid.UUID { return &id }

func TestSourceCommandIsExplicitV2SourceScan(t *testing.T) {
	cmd, err := SourceCommand(testWork(t), "/scan/work", "/scan/out/raw.json")
	if err != nil {
		t.Fatalf("valid command rejected: %v", err)
	}
	want := []string{"osv-scanner", "scan", "source", "--format", "json", "--output", "/scan/out/raw.json", "--no-ignore", "--no-resolve", "--all-packages", "-r", "/scan/work"}
	if strings.Join(cmd, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("unexpected command:\n%v", cmd)
	}
	work := testWork(t)
	work.ScanType = scancontract.ScanLicenseRisks
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceCommand(work, "/scan/work", "/scan/out/raw.json"); err == nil || !strings.Contains(err.Error(), "license") {
		t.Fatalf("unsupported scan type was not rejected clearly: %v", err)
	}
	work = testWork(t)
	work.Isolation.NetworkPolicy = "none"
	work.Isolation.AllowedEgress = nil
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceCommand(work, "/scan/work", "/scan/out/raw.json"); err == nil || !strings.Contains(err.Error(), "api.osv.dev") {
		t.Fatalf("scan without required OSV egress was not rejected: %v", err)
	}
}

func TestNormalizeFixtureProducesDeterministicEvidence(t *testing.T) {
	raw, err := os.ReadFile("testdata/osv-results.json")
	if err != nil {
		t.Fatal(err)
	}
	first, summary, err := Normalize(raw)
	if err != nil {
		t.Fatalf("normalize fixture: %v", err)
	}
	second, secondSummary, err := Normalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(summary, secondSummary) || len(first.Packages) != len(second.Packages) || len(first.Findings) != len(second.Findings) {
		t.Fatal("normalization is not deterministic")
	}
	if summary.PackageCount != 2 || summary.FindingCount != 2 || summary.WarningCount != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	var npm *NormalizedPackage
	for i := range first.Packages {
		if first.Packages[i].Ecosystem == "npm" {
			npm = &first.Packages[i]
		}
	}
	if npm == nil || npm.PURL != "pkg:npm/%40scope/pkg@2.0.0" {
		t.Fatalf("npm package purl incorrect: %+v", npm)
	}
	byID := map[string]NormalizedFinding{}
	for _, finding := range first.Findings {
		byID[finding.ID] = finding
	}
	ghsa := byID["GHSA-c3h9-896r-86jm"]
	if ghsa.PackagePURL != "pkg:golang/github.com/gogo/protobuf@1.3.1" || ghsa.Severity != "HIGH" || len(ghsa.FixedVersions) != 1 || ghsa.FixedVersions[0] != "1.3.2" {
		t.Fatalf("ghsa normalization incorrect: %+v", ghsa)
	}
	goEntry := byID["GO-2021-0053"]
	if goEntry.Called == nil || *goEntry.Called {
		t.Fatalf("call analysis not preserved: %+v", goEntry)
	}
	if len(goEntry.GroupIDs) != 2 || goEntry.Aliases[0] != "CVE-2021-3121" {
		t.Fatalf("group/alias evidence incorrect: %+v", goEntry)
	}
}

func TestNormalizeRejectsMalformedAndDoesNotInventIdentity(t *testing.T) {
	if _, _, err := Normalize([]byte(`{"results":`)); err == nil {
		t.Fatal("malformed json accepted")
	}
	out, summary, err := Normalize([]byte(`{"results":[{"source":{"path":"x","type":"lockfile"},"packages":[{"package":{"name":"","version":"","ecosystem":""},"vulnerabilities":[{"id":""}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Packages) != 0 || len(out.Findings) != 0 || summary.WarningCount != 1 {
		t.Fatalf("missing identities should become warnings, got %+v summary %+v", out, summary)
	}
}

func TestNormalizeHandlesEmptyMalformedAndPartiallyParseableOutput(t *testing.T) {
	for _, input := range [][]byte{nil, {}, []byte("   \n"), []byte(`{"results":`)} {
		if _, _, err := Normalize(input); err == nil {
			t.Fatalf("empty or malformed input %q accepted", input)
		}
	}
	out, summary, err := Normalize([]byte(`{}`))
	if err != nil {
		t.Fatalf("valid empty scanner output rejected: %v", err)
	}
	if len(out.Packages) != 0 || len(out.Findings) != 0 || summary.PackageCount != 0 || summary.FindingCount != 0 {
		t.Fatalf("empty output produced evidence: %+v %+v", out, summary)
	}

	partial := []byte(`{"results":[{"source":{"path":"requirements.txt","type":"lockfile"},"packages":[
		{"package":{"name":"requests","version":"2.31.0","ecosystem":"PyPI"}},
		{"package":{"name":"","version":"","ecosystem":""}}
	]}]}`)
	out, summary, err = Normalize(partial)
	if err != nil {
		t.Fatalf("partially parseable output rejected: %v", err)
	}
	if len(out.Packages) != 1 || out.Packages[0].Name != "requests" || summary.PackageCount != 1 || summary.WarningCount != 1 {
		t.Fatalf("partial evidence not preserved exactly: %+v %+v", out, summary)
	}
}

func TestNormalizeKeepsStableGoModAndGoSumRows(t *testing.T) {
	root := t.TempDir()
	quoted := func(path string) string { return strconv.Quote(path) }
	raw := []byte(`{"results":[
		{"source":{"path":` + quoted(root+"/go.mod") + `,"type":"lockfile"},"packages":[{"package":{"name":"example.com/mod","version":"v1.0.0","ecosystem":"Go"}}]},
		{"source":{"path":` + quoted(root+"/go.sum") + `,"type":"lockfile"},"packages":[{"package":{"name":"example.com/mod","version":"v1.0.0","ecosystem":"Go"}}]},
		{"source":{"path":` + quoted(root+"/go.mod") + `,"type":"lockfile"},"packages":[{"package":{"name":"example.com/mod","version":"v1.0.0","ecosystem":"Go"}}]}
	]}`)
	out, summary, err := NormalizeWithSourceRoot(raw, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Packages) != 2 || summary.PackageCount != 2 {
		t.Fatalf("duplicate go.mod rows or split go.sum rows miscounted: %+v", out.Packages)
	}
	paths := map[string]bool{}
	for _, pkg := range out.Packages {
		paths[pkg.SourcePath] = true
		if pkg.PURL != "pkg:golang/example.com/mod@v1.0.0" {
			t.Fatalf("unexpected package purl: %+v", pkg)
		}
	}
	if !paths["go.mod"] || !paths["go.sum"] {
		t.Fatalf("workspace paths were not stable repository-relative paths: %+v", paths)
	}
}

func TestNormalizeKeepsOneFindingPerSourcePath(t *testing.T) {
	vuln := `"vulnerabilities":[{"id":"GHSA-xxxx-yyyy-zzzz","summary":"s"}]`
	pkg := `"package":{"name":"left-pad","version":"1.0.0","ecosystem":"npm"},` + vuln
	raw := []byte(`{"results":[
		{"source":{"path":"a/package-lock.json","type":"lockfile"},"packages":[{` + pkg + `}]},
		{"source":{"path":"b/package-lock.json","type":"lockfile"},"packages":[{` + pkg + `}]},
		{"source":{"path":"a/package-lock.json","type":"lockfile"},"packages":[{` + pkg + `}]}
	]}`)
	out, summary, err := Normalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 2 || summary.FindingCount != 2 {
		t.Fatalf("expected one finding per source path, got %+v", out.Findings)
	}
	if out.Findings[0].SourcePath != "a/package-lock.json" || out.Findings[1].SourcePath != "b/package-lock.json" {
		t.Fatalf("source evidence lost or unordered: %+v", out.Findings)
	}
}

func TestNormalizeIndependentlyEvaluatesAffectedRanges(t *testing.T) {
	raw, err := os.ReadFile("testdata/osv-results.json")
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := NormalizeWithSourceRoot(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	var ghsa, goEntry *NormalizedFinding
	for i := range out.Findings {
		switch out.Findings[i].ID {
		case "GHSA-c3h9-896r-86jm":
			ghsa = &out.Findings[i]
		case "GO-2021-0053":
			goEntry = &out.Findings[i]
		}
	}
	if ghsa == nil || ghsa.RangeEvaluation != "confirmed_declared_version" || len(ghsa.AffectedRanges) != 1 {
		t.Fatalf("GHSA range evidence/evaluation incorrect: %+v", ghsa)
	}
	if ghsa.AffectedRanges[0].Events[0].Introduced != "0" || ghsa.AffectedRanges[0].Events[1].Fixed != "1.3.2" {
		t.Fatalf("range events not preserved exactly: %+v", ghsa.AffectedRanges)
	}
	if goEntry == nil || goEntry.RangeEvaluation != "unaudited_no_range_evidence" || len(goEntry.AffectedRanges) != 0 {
		t.Fatalf("missing range evidence must remain unaudited: %+v", goEntry)
	}
}

func TestEvaluateSemverRangeFollowsOSVPseudocode(t *testing.T) {
	events := []rawRangeEvent{{Introduced: "1.0.0"}, {Fixed: "1.0.2"}, {Introduced: "3.0.0"}, {LastAffected: "3.2.5"}}
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"0.9.9", false}, {"1.0.0", true}, {"1.0.1", true}, {"1.0.2", false},
		{"2.0.0", false}, {"3.0.0", true}, {"3.2.5", true}, {"3.2.6", false},
	} {
		got, invalid := evaluateSemverRange(tc.version, events)
		if invalid || got != tc.want {
			t.Fatalf("evaluateSemverRange(%s) = %v invalid=%t, want %v", tc.version, got, invalid, tc.want)
		}
	}
	affected, invalid := evaluateSemverRange("1.3.1", []rawRangeEvent{{Introduced: "0"}, {Fixed: "1.3.2"}})
	if invalid || !affected {
		t.Fatalf("zero-introduced fixed range rejected: affected=%t invalid=%t", affected, invalid)
	}
	if _, invalid := evaluateSemverRange("1.0b1", []rawRangeEvent{{Introduced: "0"}}); !invalid {
		t.Fatal("non-semver package version was evaluated as semver")
	}
}

func TestEvaluateAffectedPrefersDeclaredVersionsAndMarksUnsupported(t *testing.T) {
	affected := []rawAffected{{
		Package:  rawAffectedPackage{Name: "pkg", Ecosystem: "npm"},
		Versions: []string{"1.0.0"},
		Ranges:   []rawAffectedRange{{Type: "ECOSYSTEM", Events: []rawRangeEvent{{Introduced: "0"}}}},
	}}
	ranges, verdict := evaluateAffected(affected, "pkg", "1.0.0", "npm")
	if verdict != "confirmed_declared_version" || len(ranges) != 1 || ranges[0].Type != "ECOSYSTEM" {
		t.Fatalf("declared version did not dominate unsupported range evidence: %s %+v", verdict, ranges)
	}
	affected[0].Versions = nil
	_, verdict = evaluateAffected(affected, "pkg", "1.0.0", "npm")
	if verdict != "unaudited_unsupported_range" {
		t.Fatalf("ECOSYSTEM range incorrectly evaluated: %s", verdict)
	}
}
