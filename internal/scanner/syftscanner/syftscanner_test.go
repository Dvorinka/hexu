package syftscanner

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
	work := scancontract.WorkEnvelope{
		Contract:       scancontract.Version,
		ScanRequestID:  uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		ScanRunID:      uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID:          uuid.MustParse("33333333-3333-3333-3333-333333333333"),
		ProjectID:      uuid.MustParse("44444444-4444-4444-4444-444444444444"),
		IdempotencyKey: "syft-adapter-test",
		ScanType:       scancontract.ScanSBOM,
		Engine:         scancontract.EngineSpec{Name: "syft", Version: PinnedVersion, ConfigSHA256: DefaultConfigSHA256},
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: ptrUUID(uuid.MustParse("55555555-5555-5555-5555-555555555555")), Reference: "0123456789abcdef0123456789abcdef01234567"},
		Isolation:      DefaultIsolation(),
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

func TestSourceCommandIsOfflineManifestEvidenceScan(t *testing.T) {
	cmd, err := SourceCommand(testWork(t), "/scan/work", "/scan/out/syft-sbom.cdx.json")
	if err != nil {
		t.Fatalf("valid command rejected: %v", err)
	}
	want := []string{"syft", "scan", "dir:/scan/work", "--base-path", "/scan/work", "--output", "cyclonedx-json=/scan/out/syft-sbom.cdx.json", "--source-name", "repository-snapshot-55555555-5555-5555-5555-555555555555", "--source-version", "0123456789abcdef0123456789abcdef01234567"}
	if strings.Join(cmd, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("unexpected command:\n%v", cmd)
	}
	for _, networkPolicy := range []string{"none", "artifact-only"} {
		work := testWork(t)
		work.Isolation.NetworkPolicy = networkPolicy
		work.Isolation.AllowedEgress = nil
		if err := work.SealInputDigest(); err != nil {
			t.Fatal(err)
		}
		if _, err := SourceCommand(work, "/scan/work", "/scan/out/raw.json"); err != nil {
			t.Fatalf("%s offline generation rejected: %v", networkPolicy, err)
		}
	}
	work := testWork(t)
	work.ScanType = scancontract.ScanDependencyVulnerabilities
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceCommand(work, "/scan/work", "/scan/out/raw.json"); err == nil || !strings.Contains(err.Error(), "dependency-vulnerabilities") {
		t.Fatalf("wrong scan type was not rejected clearly: %v", err)
	}
	work = testWork(t)
	work.Isolation.NetworkPolicy = "controlled-egress"
	work.Isolation.AllowedEgress = []string{"example.com"}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceCommand(work, "/scan/work", "/scan/out/raw.json"); err == nil || !strings.Contains(err.Error(), "artifact-only") {
		t.Fatalf("controlled egress was not rejected for offline generation: %v", err)
	}
}

func TestNormalizePinnedBinaryOutputProducesPackageEvidenceOnly(t *testing.T) {
	raw, err := os.ReadFile("testdata/syft-cyclonedx.json")
	if err != nil {
		t.Fatal(err)
	}
	out, summary, err := NormalizeWithSourceRoot(raw, "/work/input")
	if err != nil {
		t.Fatalf("normalize real syft output: %v", err)
	}
	if summary.PackageCount != 2 || summary.FindingCount != 0 || summary.WarningCount != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(out.Findings) != 0 {
		t.Fatalf("sbom generation invented findings: %+v", out.Findings)
	}
	byPURL := map[string]string{}
	for _, pkg := range out.Packages {
		byPURL[pkg.PURL] = pkg.SourcePath
		if pkg.SourceType == "" || strings.HasPrefix(pkg.SourcePath, "/") {
			t.Fatalf("package evidence has missing source type or unstable path: %+v", pkg)
		}
	}
	if byPURL["pkg:golang/github.com/gogo/protobuf@v1.3.1"] != "go.mod" || byPURL["pkg:npm/left-pad@1.3.0"] != "package-lock.json" {
		t.Fatalf("real package evidence not normalized exactly: %+v", out.Packages)
	}
}

func TestNormalizeRejectsMalformedTruncatedAndWrongOutput(t *testing.T) {
	for _, input := range [][]byte{nil, {}, []byte("   \n"), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[`)} {
		if _, _, err := Normalize(input); err == nil {
			t.Fatalf("empty or truncated input %q accepted", input)
		}
	}
	if _, _, err := Normalize([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]} trailing`)); err == nil {
		t.Fatal("trailing data accepted")
	}
	if _, _, err := Normalize([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)); err == nil {
		t.Fatal("unverified cyclonedx spec version accepted")
	}
	if _, _, err := Normalize([]byte(`{"bomFormat":"not-cyclonedx","specVersion":"1.7","components":[]}`)); err == nil {
		t.Fatal("non-cyclonedx output accepted")
	}
}

func TestNormalizeDoesNotInventMissingIdentityOrLocation(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
		{"type":"library","name":"missing-version","version":"","purl":"pkg:npm/missing-version","properties":[{"name":"syft:location:0:path","value":"/package-lock.json"}]},
		{"type":"library","name":"no-location","version":"1.0.0","purl":"pkg:npm/no-location@1.0.0","properties":[]},
		{"type":"library","name":"bad-location","version":"1.0.0","purl":"pkg:npm/bad-location@1.0.0","properties":[{"name":"syft:location:0:path","value":"../escape"}]},
		{"type":"library","name":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0","properties":[{"name":"syft:location:0:path","value":"/package-lock.json"},{"name":"syft:package:type","value":"npm"}]}
	]}`
	out, summary, err := Normalize([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Packages) != 1 || out.Packages[0].Name != "left-pad" || out.Packages[0].SourcePath != "package-lock.json" {
		t.Fatalf("partial evidence not preserved exactly: %+v", out.Packages)
	}
	if summary.PackageCount != 1 || summary.WarningCount != 3 || len(out.Findings) != 0 {
		t.Fatalf("unexpected partial-output summary: %+v warnings=%v", summary, out.Warnings)
	}
}

func TestPinnedVersionMatchesInstaller(t *testing.T) {
	script, err := os.ReadFile("../../../scripts/ensure-syft")
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	for _, want := range []string{"version='" + PinnedVersion + "'", "syft_1.57.2_linux_amd64.tar.gz", "archive_sha='ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b'", "binary_sha='17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5'"} {
		if !strings.Contains(text, want) {
			t.Fatalf("installer does not contain pinned requirement %q", want)
		}
	}
	if strings.Contains(text, "/latest/") || strings.Contains(text, "latest/download") {
		t.Fatal("installer uses a floating latest release")
	}
}

func imageTestWork(t *testing.T, remote bool) scancontract.WorkEnvelope {
	t.Helper()
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: uuid.MustParse("11111111-1111-1111-1111-111111111111"), ScanRunID: uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID: uuid.MustParse("33333333-3333-3333-3333-333333333333"), ProjectID: uuid.MustParse("44444444-4444-4444-4444-444444444444"), IdempotencyKey: "syft-image-test",
		ScanType: scancontract.ScanSBOM, Engine: scancontract.EngineSpec{Name: "syft", Version: PinnedVersion, ConfigSHA256: DefaultConfigSHA256},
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
	argv, err := ImageCommand(imageTestWork(t, false), "/work/image.tar", "/work/syft-image.cdx.json")
	if err != nil {
		t.Fatalf("offline: %v", err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "oci-archive:/work/image.tar") || !strings.Contains(joined, "cyclonedx-json=/work/syft-image.cdx.json") {
		t.Fatalf("offline argv = %q", joined)
	}
	remote := imageTestWork(t, true)
	want := "ghcr.io/library/nginx@sha256:" + strings.Repeat("a", 64)
	argv, err = ImageCommand(remote, want, "/work/syft-image.cdx.json")
	if err != nil {
		t.Fatalf("remote: %v", err)
	}
	found := false
	for _, arg := range argv {
		if arg == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("remote argv %v lacks %q", argv, want)
	}
	for _, bad := range []string{"ghcr.io/library/nginx:latest", "ghcr.io/library/nginx@sha256:" + strings.Repeat("b", 64)} {
		if _, err := ImageCommand(remote, bad, "/work/x.json"); err == nil {
			t.Fatalf("image %q accepted", bad)
		}
	}
	// Syft image requires sbom-analysis scan type.
	wrong := imageTestWork(t, true)
	wrong.ScanType = scancontract.ScanContainerVulnerabilities
	if err := wrong.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := ImageCommand(wrong, want, "/work/x.json"); err == nil {
		t.Fatal("syft image accepted container-vulnerabilities")
	}
}
