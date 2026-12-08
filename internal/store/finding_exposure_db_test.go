//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

// A finding's exposure comes from its scan package's dependency groups:
// optional and peer count as runtime, all-development/test/build is
// development, and no groups or an "unknown" group stays unknown.
func TestPortfolioFindingExposureDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	repoName := "dvorinka/exposure-" + uuid.NewString()[:6]
	proj, _, err := st.EnsureCIProject(ctx, orgID, "github", repoName, "https://github.com/"+repoName, "main")
	if err != nil {
		t.Fatalf("EnsureCIProject: %v", err)
	}

	type fixture struct {
		name, source string
		groups       []string
		want         string
	}
	fixtures := []fixture{
		{"runtime-dep", "package-lock.json", []string{"runtime"}, ExposureRuntime},
		{"optional-dep", "package-lock.json", []string{"optional"}, ExposureRuntime},
		{"peer-and-dev", "package-lock.json", []string{"development", "peer"}, ExposureRuntime},
		{"dev-dep", "package-lock.json", []string{"development"}, ExposureDevelopment},
		{"build-dep", "pnpm-lock.yaml", []string{"build", "test"}, ExposureDevelopment},
		{"osv-dev", "package-lock.json", []string{"dev"}, ExposureDevelopment},
		{"cargo-crate", "Cargo.lock", []string{"unknown"}, ExposureUnknown},
		{"dev-or-unknown", "package-lock.json", []string{"development", "unknown"}, ExposureUnknown},
		{"no-groups", "go.mod", nil, ExposureUnknown},
	}
	var pkgs []ScanPackage
	var findings []ScanFinding
	for i, fx := range fixtures {
		purl := "pkg:npm/" + fx.name + "@1.0.0"
		pkgs = append(pkgs, ScanPackage{
			Ecosystem: "npm", Name: fx.name, Version: "1.0.0", PURL: purl,
			SourcePath: fx.source, SourceType: "lockfile", DependencyGroups: fx.groups,
		})
		findings = append(findings, ScanFinding{
			VulnerabilityID: fmt.Sprintf("GHSA-expo-sure-%04d", i),
			Summary:         fx.name, Severity: "HIGH", FixedVersions: []string{"1.0.1"},
			RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: purl,
			PackageName: fx.name, PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: fx.source,
		})
	}
	// A finding whose package row is missing must not be dropped by the join.
	findings = append(findings, ScanFinding{
		VulnerabilityID: "GHSA-expx-orph-0000", Summary: "orphan", Severity: "LOW",
		RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: "pkg:npm/orphan@1.0.0",
		PackageName: "orphan", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
	})

	sum := sha256.Sum256([]byte("exposure-" + repoName))
	digest := hex.EncodeToString(sum[:])
	runID := uuid.New()
	if _, _, err := st.PersistCIIngestScan(ctx, CIIngestScanParams{
		OrgID: orgID, ProjectID: proj.ID, RequestedBy: userID,
		ScanRequestID: uuid.New(), ScanRunID: runID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target: scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: digest},
		Engine: scancontract.EngineSpec{Name: "hexu-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest:    digest,
		IdempotencyKey: "exposure-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: digest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: ScanEvidenceInput{
			ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: digest,
			Packages: pkgs, Findings: findings,
		},
	}); err != nil {
		t.Fatalf("PersistCIIngestScan: %v", err)
	}

	rows, summary, total, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{ProjectID: &proj.ID, Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioFindings: %v", err)
	}
	if total != len(fixtures)+1 {
		t.Fatalf("total = %d, want %d (the join must not drop or duplicate findings)", total, len(fixtures)+1)
	}
	got := map[string]PortfolioFinding{}
	for _, r := range rows {
		got[r.PackageName] = r
	}
	for _, fx := range fixtures {
		if got[fx.name].Exposure != fx.want {
			t.Errorf("%s groups %v: exposure %q, want %q", fx.name, fx.groups, got[fx.name].Exposure, fx.want)
		}
	}
	if o := got["orphan"]; o.Exposure != ExposureUnknown || o.DependencyGroups == nil || len(o.DependencyGroups) != 0 {
		t.Errorf("orphan finding: exposure %q groups %#v, want unknown and []", o.Exposure, o.DependencyGroups)
	}
	if g := got["build-dep"].DependencyGroups; len(g) != 2 || g[0] != "build" || g[1] != "test" {
		t.Errorf("build-dep groups = %v, want [build test]", g)
	}
	if summary.ExposureRuntime != 3 || summary.ExposureDevelopment != 3 || summary.ExposureUnknown != 4 {
		t.Errorf("summary exposure runtime/development/unknown = %d/%d/%d, want 3/3/4",
			summary.ExposureRuntime, summary.ExposureDevelopment, summary.ExposureUnknown)
	}

	dev, devSummary, devTotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{ProjectID: &proj.ID, Exposure: ExposureDevelopment, Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioFindings exposure=development: %v", err)
	}
	if devTotal != 3 || devSummary.ExposureDevelopment != 3 || devSummary.ExposureRuntime != 0 {
		t.Fatalf("development filter: total %d summary %+v", devTotal, devSummary)
	}
	for _, r := range dev {
		if r.Exposure != ExposureDevelopment {
			t.Errorf("development filter returned %s with exposure %q", r.PackageName, r.Exposure)
		}
	}

	groups, pkgSummary, _, err := st.PortfolioPackages(ctx, orgID, PortfolioFindingsFilter{ProjectID: &proj.ID, Exposure: ExposureRuntime, Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioPackages exposure=runtime: %v", err)
	}
	if len(groups) != 3 || pkgSummary.ExposureRuntime != 3 || pkgSummary.Total != 3 {
		t.Fatalf("runtime package groups: %d groups, summary %+v", len(groups), pkgSummary)
	}
	for _, g := range groups {
		if g.Exposure != ExposureRuntime {
			t.Errorf("package group %s exposure %q, want runtime", g.PackageName, g.Exposure)
		}
	}
	advisories, _, _, err := st.PortfolioAdvisories(ctx, orgID, PortfolioFindingsFilter{ProjectID: &proj.ID, Exposure: ExposureUnknown, Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioAdvisories exposure=unknown: %v", err)
	}
	if len(advisories) != 4 {
		t.Fatalf("unknown-exposure advisories = %d, want 4", len(advisories))
	}
}
