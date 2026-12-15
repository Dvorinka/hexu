//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/policy"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/supplychain"
)

func boolp(v bool) *bool { return &v }

func TestReachabilityAndSupplyChainDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	repoName := "dvorinka/w7a-" + uuid.NewString()[:6]
	proj, _, err := st.EnsureCIProject(ctx, orgID, "github", repoName, "https://github.com/"+repoName, "main")
	if err != nil {
		t.Fatalf("EnsureCIProject: %v", err)
	}

	type fx struct {
		name, reach, src string
		called           *bool
	}
	fixtures := []fx{
		{"called-pkg", "", "", boolp(true)},
		{"reachable-pkg", "reachable", "govulncheck", nil},
		{"imported-pkg", "imported", "ast-go", nil},
		{"unreachable-pkg", "unreachable", "ast-go", boolp(false)},
		{"unknown-pkg", "", "", nil},
		{"bogus-pkg", "nonsense", "whatever", boolp(true)},
	}
	var pkgs []ScanPackage
	var findings []ScanFinding
	for i, f := range fixtures {
		purl := "pkg:npm/" + f.name + "@1.0.0"
		pkgs = append(pkgs, ScanPackage{
			Ecosystem: "npm", Name: f.name, Version: "1.0.0", PURL: purl,
			SourcePath: "package-lock.json", SourceType: "lockfile", DependencyGroups: []string{"runtime"},
		})
		findings = append(findings, ScanFinding{
			VulnerabilityID: fmt.Sprintf("GHSA-w7aa-%04d", i),
			Summary:         f.name, Severity: "HIGH", FixedVersions: []string{"1.0.1"},
			RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: purl,
			PackageName: f.name, PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
			Called: f.called, Reachability: f.reach, ReachabilitySource: f.src,
		})
	}
	sum := sha256.Sum256([]byte("w7a-" + repoName))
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
		IdempotencyKey: "w7a-" + uuid.NewString(),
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
	if total != len(fixtures) {
		t.Fatalf("total=%d want %d", total, len(fixtures))
	}
	got := map[string]PortfolioFinding{}
	for _, r := range rows {
		got[r.PackageName] = r
	}
	wantReach := map[string]string{
		"called-pkg": "reachable", "reachable-pkg": "reachable", "imported-pkg": "imported",
		"unreachable-pkg": "unreachable", "unknown-pkg": "unknown", "bogus-pkg": "reachable",
	}
	for name, want := range wantReach {
		if got[name].Reachability != want {
			t.Errorf("%s reachability=%q want %q (row %+v)", name, got[name].Reachability, want, got[name])
		}
	}
	if got["called-pkg"].ReachabilitySource != "callgraph" {
		t.Errorf("called source=%q want callgraph", got["called-pkg"].ReachabilitySource)
	}
	if summary.ReachabilityReachable != 3 || summary.ReachabilityImported != 1 || summary.ReachabilityUnreachable != 1 || summary.ReachabilityUnknown != 1 {
		t.Errorf("summary reachability counts: %+v", summary)
	}

	filtered, fsummary, ftotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{ProjectID: &proj.ID, Reachability: "reachable", Limit: 100})
	if err != nil || ftotal != 3 || fsummary.ReachabilityReachable != 3 {
		t.Fatalf("reachable filter total=%d summary=%+v err=%v", ftotal, fsummary, err)
	}
	for _, r := range filtered {
		if r.Reachability != "reachable" {
			t.Errorf("filter leaked %s", r.PackageName)
		}
	}
	groups, _, _, err := st.PortfolioPackages(ctx, orgID, PortfolioFindingsFilter{ProjectID: &proj.ID, Reachability: "imported", Limit: 100})
	if err != nil || len(groups) != 1 || groups[0].Reachability != "imported" {
		t.Fatalf("packages imported filter: %+v err=%v", groups, err)
	}

	// Org policy EOL flags round-trip.
	rec, err := st.UpsertOrgPolicy(ctx, orgID, policy.OrgPolicy{WarnEOLRuntimes: true, BlockMalicious: true}, &userID)
	if err != nil || !rec.WarnEOLRuntimes || rec.BlockEOLRuntimes {
		t.Fatalf("policy upsert: %+v err=%v", rec, err)
	}

	// Supply-chain snapshot replace + list + policy conversion.
	signals := []supplychain.Signal{
		{Kind: supplychain.KindEOLRuntime, PackageName: "nodejs", Severity: "high", Title: "nodejs 18 runtime is end-of-life (EOL 2025-04-30)", Source: "endoflife.date", Detail: map[string]any{"product": "nodejs", "cycle": "18", "eol": true}},
		{Kind: supplychain.KindTyposquat, PackageName: "lodahs", Ecosystem: "npm", Severity: "high", Title: "Possible typosquat of 'lodash': 'lodahs'", Source: "curated-popular", Detail: map[string]any{"popular": "lodash"}},
	}
	persisted, summary2, err := st.ReplaceProjectSupplyChainSignals(ctx, orgID, proj.ID, signals)
	if err != nil || len(persisted) != 2 || summary2.EOLRuntime != 1 || summary2.Typosquat != 1 {
		t.Fatalf("replace signals: %d %+v err=%v", len(persisted), summary2, err)
	}
	// Replace again: stale rows must not accumulate.
	if _, _, err := st.ReplaceProjectSupplyChainSignals(ctx, orgID, proj.ID, signals[:1]); err != nil {
		t.Fatalf("replace again: %v", err)
	}
	refs, err := st.SupplyChainPolicySignals(ctx, orgID, proj.ID)
	if err != nil || len(refs) != 1 || refs[0].Kind != "eol_runtime" || !refs[0].IsEOL {
		t.Fatalf("policy refs: %+v err=%v", refs, err)
	}
	pol := policy.OrgPolicy{WarnEOLRuntimes: true, BlockMalicious: true}
	res := policy.EvaluateWithSignals(pol, nil, nil, refs, time.Now().UTC())
	if res.Verdict != "warn" {
		t.Fatalf("EOL warn verdict=%s %+v", res.Verdict, res.Violations)
	}
}
