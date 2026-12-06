package trivyscanner

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func testWork(t *testing.T) scancontract.WorkEnvelope {
	t.Helper()
	snapshotID := uuid.MustParse("55555555-5555-5555-5555-555555555555")
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: uuid.MustParse("11111111-1111-1111-1111-111111111111"), ScanRunID: uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID: uuid.MustParse("33333333-3333-3333-3333-333333333333"), ProjectID: uuid.MustParse("44444444-4444-4444-4444-444444444444"), IdempotencyKey: "trivy-test",
		ScanType: scancontract.ScanDependencyVulnerabilities, Engine: scancontract.EngineSpec{Name: "trivy", Version: PinnedVersion, ConfigSHA256: DefaultConfigSHA256},
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: "0123456789abcdef0123456789abcdef01234567"},
		Isolation:      DefaultIsolation(),
		TimeoutSeconds: 300, Lease: scancontract.Lease{ID: uuid.MustParse("66666666-6666-6666-6666-666666666666"), ExpiresAt: time.Now().Add(10 * time.Minute), HeartbeatIntervalSeconds: 15}, Priority: 100, Attempt: 1,
	}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	return work
}

func TestSourceCommandPlansOfflineFilesystemScan(t *testing.T) {
	argv, err := SourceCommand(testWork(t), "/work/input", "/work/trivy-raw.json")
	if err != nil {
		t.Fatalf("source command failed: %v", err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{"trivy", "fs", "--scanners", "vuln", "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--format", "json", "--output", "/work/trivy-raw.json", "/work/input"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %q lacks %q", joined, want)
		}
	}
}

func TestSourceCommandRejectsNetworkEgress(t *testing.T) {
	work := testWork(t)
	work.Isolation.NetworkPolicy = "controlled-egress"
	work.Isolation.AllowedEgress = []string{"ghcr.io"}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceCommand(work, "/work/input", "/work/trivy-raw.json"); err == nil {
		t.Fatal("controlled egress must be rejected: the database is provisioned engine data")
	}
	work = testWork(t)
	work.ScanType = scancontract.ScanSBOM
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceCommand(work, "/work/input", "/work/trivy-raw.json"); err == nil {
		t.Fatal("sbom scan type must be rejected")
	}
}

func TestScannerEnvironmentPinsOfflineDatabaseUse(t *testing.T) {
	env := ScannerEnvironment(DataMountPath)
	joined := strings.Join(env, "\n")
	for _, want := range []string{"TRIVY_CACHE_DIR=/engine-data", "TRIVY_OFFLINE_SCAN=true"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("environment lacks %q: %v", want, env)
		}
	}
}

func TestNormalizeRealTrivyOutput(t *testing.T) {
	raw, err := os.ReadFile("testdata/trivy-output.json")
	if err != nil {
		t.Fatal(err)
	}
	out, summary, err := Normalize(raw)
	if err != nil {
		t.Fatalf("normalize failed: %v", err)
	}
	// The real fixture scans a package-lock.json pinning lodash 4.17.20 and a
	// go.mod requiring github.com/gogo/protobuf v1.3.1. The versionless Go
	// root-module row is honestly omitted with a warning.
	if len(out.Packages) != 2 || len(out.Findings) != 5 {
		t.Fatalf("real fixture shape changed: %d packages %d findings warnings=%v", len(out.Packages), len(out.Findings), out.Warnings)
	}
	if summary.PackageCount != 2 || summary.FindingCount != 5 {
		t.Fatalf("summary mismatch: %+v", summary)
	}
	byID := map[string]int{}
	for _, finding := range out.Findings {
		byID[finding.ID]++
		if finding.SourcePath == "" || strings.HasPrefix(finding.SourcePath, "/") {
			t.Fatalf("finding source path is not stable repository-relative: %q", finding.SourcePath)
		}
		if finding.RangeEvaluation != "" || len(finding.AffectedRanges) != 0 {
			t.Fatal("trivy findings must not invent independent range evaluation")
		}
		if len(finding.Aliases) != 0 {
			t.Fatal("trivy findings must not invent aliases the engine did not report")
		}
	}
	if byID["CVE-2021-23337"] != 1 {
		t.Fatalf("lodash command-injection finding missing: %v", byID)
	}
	if byID["CVE-2021-3121"] != 1 {
		t.Fatalf("gogo protobuf finding missing: %v", byID)
	}
	var lodash, gogo bool
	for _, pkg := range out.Packages {
		if pkg.PURL == "pkg:npm/lodash@4.17.20" && pkg.Ecosystem == "npm" && pkg.SourcePath == "package-lock.json" {
			lodash = true
		}
		if pkg.PURL == "pkg:golang/github.com/gogo/protobuf@v1.3.1" && pkg.Ecosystem == "golang" && pkg.SourcePath == "services/api/go.mod" {
			gogo = true
		}
	}
	if !lodash || !gogo {
		t.Fatalf("expected vulnerable packages missing: %+v", out.Packages)
	}
	var fixed, dated bool
	for _, finding := range out.Findings {
		if finding.ID == "CVE-2021-23337" {
			if len(finding.FixedVersions) != 1 || finding.FixedVersions[0] != "4.17.21" {
				t.Fatalf("fixed versions wrong: %+v", finding.FixedVersions)
			}
			if !strings.HasPrefix(finding.Published, "2021-02-15T") {
				t.Fatalf("published date not honestly carried: %q", finding.Published)
			}
			dated = true
		}
		if finding.ID == "CVE-2021-3121" {
			if len(finding.FixedVersions) != 1 || finding.FixedVersions[0] != "1.3.2" {
				t.Fatalf("gogo fixed versions wrong: %+v", finding.FixedVersions)
			}
			fixed = true
		}
	}
	if !fixed || !dated {
		t.Fatal("expected fixed-version and date evidence missing")
	}
}

func TestNormalizeRejectsUnknownSchemaVersion(t *testing.T) {
	if _, _, err := Normalize([]byte(`{"SchemaVersion": 3, "Results": []}`)); err == nil {
		t.Fatal("unknown trivy schema version must be rejected, not silently misread")
	}
}

func TestStableTargetPathRejectsEscapes(t *testing.T) {
	for _, bad := range []string{"", ".", "/", "../etc/passwd", "a/../../b", "/abs/../escape"} {
		if got, ok := stableTargetPath(bad); ok {
			t.Fatalf("path %q must be rejected, got %q", bad, got)
		}
	}
	for _, good := range []string{"package-lock.json", "/package-lock.json", "services/api/go.mod"} {
		if got, ok := stableTargetPath(good); !ok || strings.HasPrefix(got, "/") {
			t.Fatalf("path %q must normalize to repository-relative, got %q ok=%t", good, got, ok)
		}
	}
}
