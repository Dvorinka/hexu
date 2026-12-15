package grypescanner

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
		OrgID: uuid.MustParse("33333333-3333-3333-3333-333333333333"), ProjectID: uuid.MustParse("44444444-4444-4444-4444-444444444444"), IdempotencyKey: "grype-test",
		ScanType: scancontract.ScanDependencyVulnerabilities, Engine: scancontract.EngineSpec{Name: "grype", Version: PinnedVersion, ConfigSHA256: DefaultConfigSHA256},
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: "0123456789abcdef0123456789abcdef01234567"},
		Isolation:      DefaultIsolation(),
		TimeoutSeconds: 300, Lease: scancontract.Lease{ID: uuid.MustParse("66666666-6666-6666-6666-666666666666"), ExpiresAt: time.Now().Add(10 * time.Minute), HeartbeatIntervalSeconds: 15}, Priority: 100, Attempt: 1,
	}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	return work
}

func TestSourceCommandPlansOfflineDirectoryScan(t *testing.T) {
	argv, err := SourceCommand(testWork(t), "/work/input", "/work/grype-raw.json")
	if err != nil {
		t.Fatalf("source command failed: %v", err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{"grype", "dir:/work/input", "--output", "json", "--file", "/work/grype-raw.json"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %q lacks %q", joined, want)
		}
	}
}

func TestSourceCommandRejectsNetworkEgress(t *testing.T) {
	work := testWork(t)
	work.Isolation.NetworkPolicy = "controlled-egress"
	work.Isolation.AllowedEgress = []string{"grype.anchore.io"}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceCommand(work, "/work/input", "/work/grype-raw.json"); err == nil {
		t.Fatal("controlled egress must be rejected: the database is provisioned engine data")
	}
	work = testWork(t)
	work.ScanType = scancontract.ScanSBOM
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceCommand(work, "/work/input", "/work/grype-raw.json"); err == nil {
		t.Fatal("sbom scan type must be rejected")
	}
}

func TestScannerEnvironmentPinsOfflineDatabaseUse(t *testing.T) {
	env := ScannerEnvironment(DataMountPath)
	joined := strings.Join(env, "\n")
	for _, want := range []string{"GRYPE_DB_CACHE_DIR=/engine-data", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("environment lacks %q: %v", want, env)
		}
	}
}

func TestNormalizeRealGrypeOutput(t *testing.T) {
	raw, err := os.ReadFile("testdata/grype-output.json")
	if err != nil {
		t.Fatal(err)
	}
	out, summary, err := Normalize(raw)
	if err != nil {
		t.Fatalf("normalize failed: %v", err)
	}
	if len(out.Packages) != 2 || len(out.Findings) != 5 {
		t.Fatalf("real fixture shape changed: %d packages %d findings", len(out.Packages), len(out.Findings))
	}
	if summary.PackageCount != 2 || summary.FindingCount != 5 || summary.WarningCount != 0 {
		t.Fatalf("summary mismatch: %+v", summary)
	}
	byID := map[string]int{}
	for _, finding := range out.Findings {
		byID[finding.ID]++
		if finding.SourcePath == "" || strings.HasPrefix(finding.SourcePath, "/") {
			t.Fatalf("finding source path is not stable repository-relative: %q", finding.SourcePath)
		}
		if finding.RangeEvaluation != "" || len(finding.AffectedRanges) != 0 {
			t.Fatal("grype findings must not invent independent range evaluation")
		}
	}
	if byID["GHSA-35jh-r3h4-6jhm"] != 1 {
		t.Fatalf("lodash command-injection finding missing: %v", byID)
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
	var fixed bool
	for _, finding := range out.Findings {
		if finding.ID == "GHSA-35jh-r3h4-6jhm" {
			if len(finding.FixedVersions) != 1 || finding.FixedVersions[0] != "4.17.21" {
				t.Fatalf("fixed versions wrong: %+v", finding.FixedVersions)
			}
			if finding.Severity != "High" {
				t.Fatalf("severity not preserved honestly: %q", finding.Severity)
			}
			if len(finding.Aliases) == 0 {
				t.Fatal("related CVE aliases were dropped")
			}
			fixed = true
		}
	}
	if !fixed {
		t.Fatal("fixture lodash finding missing")
	}
}

func TestStableLocationPathRejectsEscapes(t *testing.T) {
	artifact := rawArtifact{Locations: []struct {
		Path        string `json:"path"`
		Annotations struct {
			Evidence string `json:"evidence"`
		} `json:"annotations"`
	}{{Path: "/../escape"}}}
	if _, ok := stableLocationPath(artifact); ok {
		t.Fatal("path escape must be rejected")
	}
	artifact.Locations[0].Path = "/services/api/go.mod"
	if path, ok := stableLocationPath(artifact); !ok || path != "services/api/go.mod" {
		t.Fatalf("stable path wrong: %q %t", path, ok)
	}
	artifact.Locations[0].Path = ""
	if _, ok := stableLocationPath(artifact); ok {
		t.Fatal("empty path must be rejected")
	}
}

func imageTestWork(t *testing.T, remote bool) scancontract.WorkEnvelope {
	t.Helper()
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: uuid.MustParse("11111111-1111-1111-1111-111111111111"), ScanRunID: uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID: uuid.MustParse("33333333-3333-3333-3333-333333333333"), ProjectID: uuid.MustParse("44444444-4444-4444-4444-444444444444"), IdempotencyKey: "grype-image-test",
		ScanType: scancontract.ScanContainerVulnerabilities, Engine: scancontract.EngineSpec{Name: "grype", Version: PinnedVersion, ConfigSHA256: DefaultConfigSHA256},
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetContainerImage, Reference: "sha256:" + strings.Repeat("a", 64), ImageName: "ghcr.io/library/nginx"},
		TimeoutSeconds: 300, Lease: scancontract.Lease{ID: uuid.MustParse("66666666-6666-6666-6666-666666666666"), ExpiresAt: time.Now().Add(10 * time.Minute), HeartbeatIntervalSeconds: 15}, Priority: 100, Attempt: 1,
	}
	if remote {
		work.Isolation = ImageIsolation("ghcr.io")
	} else {
		work.Target.ImageName = ""
		work.Isolation = DefaultIsolation()
	}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	return work
}

func TestImageCommandOfflineTarAndRemote(t *testing.T) {
	argv, err := ImageCommand(imageTestWork(t, false), "/work/image.tar", "/work/grype-image-raw.json")
	if err != nil {
		t.Fatalf("offline: %v", err)
	}
	if argv[1] != "oci-archive:/work/image.tar" {
		t.Fatalf("offline argv = %v", argv)
	}
	remote := imageTestWork(t, true)
	want := "ghcr.io/library/nginx@sha256:" + strings.Repeat("a", 64)
	argv, err = ImageCommand(remote, want, "/work/grype-image-raw.json")
	if err != nil {
		t.Fatalf("remote: %v", err)
	}
	if argv[1] != want {
		t.Fatalf("remote argv = %v, want target %q", argv, want)
	}
	for _, bad := range []string{"ghcr.io/library/nginx:latest", "ghcr.io/library/nginx@sha256:" + strings.Repeat("b", 64)} {
		if _, err := ImageCommand(remote, bad, "/work/x.json"); err == nil {
			t.Fatalf("image %q accepted", bad)
		}
	}
}

func TestNormalizeImageOutputKeepsAbsoluteLayerPathsAndFallback(t *testing.T) {
	raw := []byte(`{"matches":[{"artifact":{"name":"openssl","version":"3.0.0","type":"apk","purl":"pkg:apk/alpine/openssl@3.0.0?arch=x86_64","locations":[{"path":"/lib/apk/db/installed","annotations":{"evidence":"primary"}}]},"vulnerability":{"id":"CVE-2024-0001","severity":"High","description":"bad"}},{"artifact":{"name":"zlib","version":"1.2","type":"apk","purl":"pkg:apk/alpine/zlib@1.2","locations":[]},"vulnerability":{"id":"CVE-2024-0002","severity":"Low","description":"bad2"}}]}`)
	out, summary, err := NormalizeImageWithSourceRoot(raw, "")
	if err != nil {
		t.Fatalf("normalize image: %v", err)
	}
	if out.ScanType != "container-vulnerabilities" {
		t.Fatalf("scan_type = %q", out.ScanType)
	}
	if summary.PackageCount != 2 || summary.FindingCount != 2 {
		t.Fatalf("summary = %+v, want 2/2 (fallback must keep location-less package)", summary)
	}
	for _, pkg := range out.Packages {
		if strings.HasPrefix(pkg.SourcePath, "/") {
			t.Fatalf("source path not sanitized: %q", pkg.SourcePath)
		}
	}
}
