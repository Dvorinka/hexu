package scanworker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/osvscanner"
	"github.com/dvorinka/hexu/internal/scanner/syftscanner"
)

func adapterTestWork(scanType scancontract.ScanType, engine string) scancontract.WorkEnvelope {
	snapshotID := uuid.MustParse("55555555-5555-5555-5555-555555555555")
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: uuid.MustParse("11111111-1111-1111-1111-111111111111"), ScanRunID: uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID: uuid.MustParse("33333333-3333-3333-3333-333333333333"), ProjectID: uuid.MustParse("44444444-4444-4444-4444-444444444444"), IdempotencyKey: "adapter-dispatch-test",
		ScanType: scanType, Engine: scancontract.EngineSpec{Name: engine, Version: "x", ConfigSHA256: strings.Repeat("0", 64)},
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: "0123456789abcdef0123456789abcdef01234567"},
		Isolation:      scancontract.IsolationPolicy{DisposableWorkspace: true, NetworkPolicy: "controlled-egress", CredentialMode: "none", AllowedEgress: []string{"api.osv.dev"}, ReadOnlyRootFilesystem: true, NoNewPrivileges: true, MaxOutputBytes: 1024 * 1024, MaxArtifactBytes: 1024 * 1024, MaxMemoryMiB: 512, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256},
		TimeoutSeconds: 300, Lease: scancontract.Lease{ID: uuid.MustParse("66666666-6666-6666-6666-666666666666"), ExpiresAt: time.Now().Add(10 * time.Minute), HeartbeatIntervalSeconds: 15}, Priority: 100, Attempt: 1,
	}
	if scanType == scancontract.ScanSBOM {
		work.Isolation.NetworkPolicy = "artifact-only"
		work.Isolation.AllowedEgress = nil
	}
	if err := work.SealInputDigest(); err != nil {
		panic(err)
	}
	return work
}

func TestAdapterDispatchIsExactAndPreservesArtifactIdentity(t *testing.T) {
	osv, err := adapterFor(adapterTestWork(scancontract.ScanDependencyVulnerabilities, "osv-scanner"))
	if err != nil {
		t.Fatalf("osv adapter dispatch failed: %v", err)
	}
	if _, ok := osv.(osvAdapter); !ok || osv.RawFilename() != "osv-raw.json" || osv.RawSchema() != "osv-scanner-json/v2" || osv.ConfigSHA256() != osvscanner.DefaultConfigSHA256 {
		t.Fatalf("osv adapter identity changed: %#v", osv)
	}
	if !osv.SuccessfulExit(1) || osv.SuccessfulExit(2) {
		t.Fatal("osv exit semantics changed")
	}
	syft, err := adapterFor(adapterTestWork(scancontract.ScanSBOM, "syft"))
	if err != nil {
		t.Fatalf("syft adapter dispatch failed: %v", err)
	}
	if _, ok := syft.(syftAdapter); !ok || syft.RawFilename() != "syft-sbom.cdx.json" || syft.RawSchema() != syftscanner.CycloneDXSchema || syft.ConfigSHA256() != syftscanner.DefaultConfigSHA256 {
		t.Fatalf("syft adapter identity wrong: %#v", syft)
	}
	if !syft.SuccessfulExit(0) || syft.SuccessfulExit(1) {
		t.Fatal("syft exit semantics wrong")
	}
	grype, err := adapterFor(adapterTestWork(scancontract.ScanDependencyVulnerabilities, "grype"))
	if err != nil {
		t.Fatalf("grype adapter dispatch failed: %v", err)
	}
	if _, ok := grype.(grypeAdapter); !ok || grype.RawFilename() != "grype-raw.json" || grype.RawSchema() != "grype-json/v0" || grype.ConfigSHA256() == "" {
		t.Fatalf("grype adapter identity wrong: %#v", grype)
	}
	if !grype.SuccessfulExit(0) || grype.SuccessfulExit(1) {
		t.Fatal("grype exit semantics wrong")
	}
	if grype.EngineDataDir(Config{GrypeDBDir: "/x"}) != "/x" {
		t.Fatal("grype engine data dir is not worker configuration")
	}
	if len(grype.ScannerEnv("/engine-data")) == 0 {
		t.Fatal("grype scanner environment missing")
	}
	for _, work := range []scancontract.WorkEnvelope{
		adapterTestWork(scancontract.ScanDependencyVulnerabilities, "syft"),
		adapterTestWork(scancontract.ScanSBOM, "osv-scanner"),
		adapterTestWork(scancontract.ScanSBOM, "grype"),
		adapterTestWork(scancontract.ScanLicenseRisks, "syft"),
	} {
		if _, err := adapterFor(work); err == nil {
			t.Fatalf("unsupported adapter combination accepted: %s/%s", work.ScanType, work.Engine.Name)
		}
	}
}

func TestScanRawPathUsesAdapterFilenameWithoutTraversal(t *testing.T) {
	root := string(filepath.Separator) + "workspace"
	if got := scanRawPath(root, true, "syft-sbom.cdx.json"); got != "/work/syft-sbom.cdx.json" {
		t.Fatalf("sandbox raw path = %q", got)
	}
	if got := scanRawPath(root, false, "syft-sbom.cdx.json"); got != filepath.Join(root, "syft-sbom.cdx.json") {
		t.Fatalf("host raw path = %q", got)
	}
	if got := scanRawPath(root, true, "osv-raw.json"); got != "/work/osv-raw.json" {
		t.Fatalf("osv raw path compatibility broken: %q", got)
	}
}

func TestVerifySyftVersionRequiresExactMatch(t *testing.T) {
	dir := t.TempDir()
	engine := filepath.Join(dir, "syft")
	script := "#!/bin/sh\nprintf 'syft 1.57.2\\n'\n"
	if err := os.WriteFile(engine, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifySyftVersion(context.Background(), engine, "1.57.2"); err != nil {
		t.Fatalf("exact version rejected: %v", err)
	}
	if err := verifySyftVersion(context.Background(), engine, "1.57.1"); err == nil {
		t.Fatal("mismatched syft version accepted")
	}
}

func TestVerifyGrypeVersionRequiresExactMatch(t *testing.T) {
	dir := t.TempDir()
	engine := filepath.Join(dir, "grype")
	script := "#!/bin/sh\nprintf 'Application: grype\nVersion: 0.122.1\n'\n"
	if err := os.WriteFile(engine, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifyGrypeVersion(context.Background(), engine, "0.122.1"); err != nil {
		t.Fatalf("exact version rejected: %v", err)
	}
	if err := verifyGrypeVersion(context.Background(), engine, "0.122.0"); err == nil {
		t.Fatal("mismatched grype version accepted")
	}
}

func containerAdapterWork(scanType scancontract.ScanType, engine string) scancontract.WorkEnvelope {
	work := adapterTestWork(scanType, engine)
	work.Target = scancontract.ScanTarget{Kind: scancontract.TargetContainerImage, Reference: "sha256:" + strings.Repeat("a", 64), ImageName: "ghcr.io/library/nginx"}
	work.Isolation.NetworkPolicy = "controlled-egress"
	work.Isolation.AllowedEgress = []string{"ghcr.io"}
	if err := work.SealInputDigest(); err != nil {
		panic(err)
	}
	return work
}

func TestAdapterDispatchContainerImages(t *testing.T) {
	trivyImg, err := adapterFor(containerAdapterWork(scancontract.ScanContainerVulnerabilities, "trivy"))
	if err != nil {
		t.Fatalf("trivy image dispatch: %v", err)
	}
	if _, ok := trivyImg.(trivyImageAdapter); !ok {
		t.Fatalf("trivy container dispatch = %T, want trivyImageAdapter", trivyImg)
	}
	grypeImg, err := adapterFor(containerAdapterWork(scancontract.ScanContainerVulnerabilities, "grype"))
	if err != nil {
		t.Fatalf("grype image dispatch: %v", err)
	}
	if _, ok := grypeImg.(grypeImageAdapter); !ok {
		t.Fatalf("grype container dispatch = %T, want grypeImageAdapter", grypeImg)
	}
	syftImg, err := adapterFor(containerAdapterWork(scancontract.ScanSBOM, "syft"))
	if err != nil {
		t.Fatalf("syft image dispatch: %v", err)
	}
	if _, ok := syftImg.(syftImageAdapter); !ok {
		t.Fatalf("syft container dispatch = %T, want syftImageAdapter", syftImg)
	}
	// Repository-snapshot syft still resolves to the plain syft adapter.
	if plain, err := adapterFor(adapterTestWork(scancontract.ScanSBOM, "syft")); err != nil {
		t.Fatal(err)
	} else if _, ok := plain.(syftAdapter); !ok {
		t.Fatalf("plain syft dispatch changed: %T", plain)
	}
	// Image argv planning through the dispatch layer.
	work := containerAdapterWork(scancontract.ScanContainerVulnerabilities, "grype")
	want := "ghcr.io/library/nginx@sha256:" + strings.Repeat("a", 64)
	argv, err := grypeImg.Command(work, want, "/work/grype-image-raw.json")
	if err != nil {
		t.Fatalf("grype image command via adapter: %v", err)
	}
	if argv[1] != want {
		t.Fatalf("argv = %v", argv)
	}
	if _, err := grypeImg.Command(work, "ghcr.io/library/nginx:latest", "/work/x.json"); err == nil {
		t.Fatal("floating tag accepted via adapter")
	}
}
