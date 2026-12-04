package osvscanner

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/torq/internal/scancontract"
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
		Isolation:      scancontract.IsolationPolicy{DisposableWorkspace: true, NetworkPolicy: "controlled-egress", CredentialMode: "none", AllowedEgress: []string{"api.osv.dev"}, ReadOnlyRootFilesystem: true, NoNewPrivileges: true, MaxOutputBytes: 1024 * 1024, MaxArtifactBytes: 1024 * 1024, MaxMemoryMiB: 512, MaxPIDs: 128},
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
	want := []string{"osv-scanner", "scan", "source", "--format", "json", "--output", "/scan/out/raw.json", "--no-ignore", "--no-resolve", "-r", "/scan/work"}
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
