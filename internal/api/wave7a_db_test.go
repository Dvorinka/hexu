//go:build dbtest

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

func TestWave7AReachabilityFilterAndSupplyChainEndpoints(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	user := seedAuthOrgUser(t, st, ctx, "hexu-w7a-pass-1234")
	orgID := user.OrgID
	repoName := "dvorinka/w7a-" + uuid.NewString()[:6]
	proj, _, err := st.EnsureCIProject(ctx, orgID, "github", repoName, "https://github.com/"+repoName, "main")
	if err != nil {
		t.Fatalf("EnsureCIProject: %v", err)
	}
	// Grant the Bootstrap owner project access via org membership (owner role
	// already covers project permissions in ensureProjectPermission paths).

	mkPkg := func(name string) store.ScanPackage {
		return store.ScanPackage{
			Ecosystem: "npm", Name: name, Version: "1.0.0", PURL: "pkg:npm/" + name + "@1.0.0",
			SourcePath: "package-lock.json", SourceType: "lockfile", DependencyGroups: []string{"runtime"},
		}
	}
	mkFinding := func(id, name, reach, src string) store.ScanFinding {
		return store.ScanFinding{
			VulnerabilityID: id, Summary: name, Severity: "HIGH", FixedVersions: []string{"1.0.1"},
			RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: "pkg:npm/" + name + "@1.0.0",
			PackageName: name, PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
			Reachability: reach, ReachabilitySource: src,
		}
	}
	sum := sha256.Sum256([]byte("w7a-api-" + repoName))
	digest := hex.EncodeToString(sum[:])
	runID := uuid.New()
	if _, _, err := st.PersistCIIngestScan(ctx, store.CIIngestScanParams{
		OrgID: orgID, ProjectID: proj.ID, RequestedBy: user.ID,
		ScanRequestID: uuid.New(), ScanRunID: runID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target: scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: digest},
		Engine: scancontract.EngineSpec{Name: "hexu-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest:    digest,
		IdempotencyKey: "w7a-api-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: digest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: store.ScanEvidenceInput{
			ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: digest,
			Packages: []store.ScanPackage{mkPkg("lodahs"), mkPkg("react")},
			Findings: []store.ScanFinding{
				mkFinding("GHSA-w7ab-0001", "lodahs", "reachable", "govulncheck"),
				mkFinding("GHSA-w7ab-0002", "react", "unreachable", "ast-js"),
			},
		},
	}); err != nil {
		t.Fatalf("PersistCIIngestScan: %v", err)
	}

	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, user.Email, "hexu-w7a-pass-1234")

	// Reachability filter: only the reachable finding returns.
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings?reachability=reachable&limit=100", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET findings reachability status=%d body=%s", rec.Code, rec.Body.String())
	}
	var page struct {
		Findings []store.PortfolioFinding       `json:"findings"`
		Summary  store.PortfolioFindingsSummary `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Findings) != 1 || page.Findings[0].PackageName != "lodahs" || page.Summary.ReachabilityReachable != 1 {
		t.Fatalf("reachable filter: %+v summary=%+v", page.Findings, page.Summary)
	}
	// Invalid reachability is a 400, never a silent ignore.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/findings?reachability=bogus", nil, nil, cookie)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid reachability status=%d body=%s", rec.Code, rec.Body.String())
	}
	// CSV export carries reachability columns.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/findings?format=csv&limit=100", nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "reachability") || !strings.Contains(rec.Body.String(), "govulncheck") {
		t.Fatalf("csv export status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Supply-chain signals: empty before refresh, typosquat after.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/supply-chain-signals", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET supply-chain status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sigPage struct {
		Signals []store.SupplyChainSignal `json:"signals"`
		Summary store.SupplyChainSummary  `json:"summary"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sigPage)
	// Seed-auth owner may or may not see the CI project depending on
	// permission rules; if visible it must start empty (no fake signals).
	if len(sigPage.Signals) != 0 {
		t.Fatalf("expected no signals before refresh, got %+v", sigPage.Signals)
	}

	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/supply-chain-signals/refresh",
		map[string]any{"include_scorecard": false}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST refresh status=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sigPage)
	foundTyposquat := false
	for _, sig := range sigPage.Signals {
		if sig.SignalKind == "typosquat_suspect" {
			foundTyposquat = true
		}
	}
	if !foundTyposquat {
		t.Fatalf("expected typosquat signal for lodahs, got %+v", sigPage.Signals)
	}
	// No scorecard signal without opt-in.
	for _, sig := range sigPage.Signals {
		if sig.SignalKind == "scorecard" {
			t.Fatalf("scorecard signal without opt-in: %+v", sig)
		}
	}
}
