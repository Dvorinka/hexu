//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

func TestCLIDeviceCodeLifecycleAndSingleUseConsumeDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)

	rawCode := "hexu_dev_" + uuid.NewString()
	hash := auth.HashToken(rawCode)
	userCode := "ABCD-" + strings.ToUpper(uuid.NewString()[:4])

	created, err := st.CreateCLIDeviceCode(ctx, hash, userCode, "hexu-cli", []string{"read", "write"}, time.Now().UTC().Add(10*time.Minute))
	if err != nil {
		t.Fatalf("CreateCLIDeviceCode: %v", err)
	}
	if created.Status != "pending" {
		t.Fatalf("expected pending status, got %s", created.Status)
	}

	// Token creation and approval with sealed ciphertext
	_, tokHash, err := auth.NewToken(auth.APIPrefix)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	rec, err := st.CreateAPIToken(ctx, userID, "cli-device", "hexu_tok_aa", tokHash, []string{"read", "write"}, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	cipherBytes := []byte("sealed-token-bytes")
	nonceBytes := []byte("123456789012")
	approved, err := st.ApproveCLIDeviceCode(ctx, userCode, orgID, userID, rec.ID, []string{"read", "write"}, cipherBytes, nonceBytes)
	if err != nil {
		t.Fatalf("ApproveCLIDeviceCode: %v", err)
	}
	if approved.Status != "approved" {
		t.Fatalf("expected approved status, got %s", approved.Status)
	}

	// Single-use consume returns sealed bytes and wipes stored ciphertext.
	consumed, err := st.ConsumeApprovedCLIDeviceCode(ctx, hash)
	if err != nil {
		t.Fatalf("ConsumeApprovedCLIDeviceCode: %v", err)
	}
	if string(consumed.TokenCiphertext) != string(cipherBytes) || string(consumed.TokenNonce) != string(nonceBytes) {
		t.Fatalf("sealed bytes mismatch after consume: %q / %q", consumed.TokenCiphertext, consumed.TokenNonce)
	}
	if _, err := st.ConsumeApprovedCLIDeviceCode(ctx, hash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second consume must fail ErrNotFound, got %v", err)
	}
	after, err := st.CLIDeviceCodeByHash(ctx, hash)
	if err != nil || after.Status != "consumed" || len(after.TokenCiphertext) != 0 || len(after.TokenNonce) != 0 {
		t.Fatalf("expected consumed row with wiped ciphertext, got %+v err=%v", after, err)
	}

	// Denial flow
	denyCode := "DENY-" + strings.ToUpper(uuid.NewString()[:4])
	denyHash := auth.HashToken("hexu_dev_" + uuid.NewString())
	if _, err := st.CreateCLIDeviceCode(ctx, denyHash, denyCode, "hexu-cli", []string{"read"}, time.Now().UTC().Add(5*time.Minute)); err != nil {
		t.Fatalf("CreateCLIDeviceCode deny: %v", err)
	}
	denied, err := st.DenyCLIDeviceCode(ctx, denyCode, orgID, userID)
	if err != nil || denied.Status != "denied" {
		t.Fatalf("DenyCLIDeviceCode: %+v err=%v", denied, err)
	}
	if _, err := st.ApproveCLIDeviceCode(ctx, denyCode, orgID, userID, rec.ID, []string{"read"}, cipherBytes, nonceBytes); !errors.Is(err, ErrConflict) {
		t.Fatalf("approving denied code must conflict, got %v", err)
	}

	// Expiry flow
	expCode := "EXPX-" + strings.ToUpper(uuid.NewString()[:4])
	expHash := auth.HashToken("hexu_dev_" + uuid.NewString())
	if _, err := st.CreateCLIDeviceCode(ctx, expHash, expCode, "hexu-cli", []string{"read"}, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("CreateCLIDeviceCode expired: %v", err)
	}
	loadedExp, err := st.CLIDeviceCodeByUserCode(ctx, expCode)
	if err != nil || loadedExp.Status != "expired" {
		t.Fatalf("expected expired status, got %+v err=%v", loadedExp, err)
	}
}

func TestEnsureCIProjectAndPersistCIIngestScanDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)

	repoName := "dvorinka/ci-ingest-" + uuid.NewString()[:6]
	proj, created, err := st.EnsureCIProject(ctx, orgID, "ci", repoName, "https://github.com/"+repoName, "main")
	if err != nil || !created {
		t.Fatalf("EnsureCIProject first call: created=%t err=%v", created, err)
	}
	projAgain, createdAgain, err := st.EnsureCIProject(ctx, orgID, "github", repoName, "", "")
	if err != nil || createdAgain || projAgain.ID != proj.ID {
		t.Fatalf("EnsureCIProject reuse failed: id1=%s id2=%s created=%t err=%v", proj.ID, projAgain.ID, createdAgain, err)
	}

	sum := sha256.Sum256([]byte("ci-ingest-payload"))
	hexDigest := hex.EncodeToString(sum[:])
	reqID := uuid.New()
	runID := uuid.New()

	// Unredacted observation must fail closed.
	_, _, err = st.PersistCIIngestScan(ctx, CIIngestScanParams{
		OrgID: orgID, ProjectID: proj.ID, RequestedBy: userID,
		ScanRequestID: reqID, ScanRunID: runID, ScanType: string(scancontract.ScanSecretDetection),
		Target: scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: hexDigest},
		Engine: scancontract.EngineSpec{Name: "hexu-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest:    hexDigest,
		IdempotencyKey: "ci-unredacted-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: hexDigest, SizeBytes: 128, MediaType: "application/json", Schema: evidence.ObservationsSchema,
		},
		Evidence: ScanEvidenceInput{
			ScanType: string(scancontract.ScanSecretDetection), Schema: evidence.ObservationsSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: hexDigest,
			Observations: []ScanObservation{{
				ObservationID: "github-pat", Kind: "secret", Category: "GitHub", Title: "PAT", Severity: "HIGH",
				SourcePath: ".env", StartLine: 1, EndLine: 1, RedactedMatch: "ghp_LEAKED_SECRET",
			}},
		},
	})
	if err == nil {
		t.Fatal("expected unredacted observation rejection")
	}

	// Valid vulnerability ingest persists packages and findings cleanly.
	req, ev, err := st.PersistCIIngestScan(ctx, CIIngestScanParams{
		OrgID: orgID, ProjectID: proj.ID, RequestedBy: userID,
		ScanRequestID: reqID, ScanRunID: runID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target: scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: hexDigest},
		Engine: scancontract.EngineSpec{Name: "hexu-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest:    hexDigest,
		IdempotencyKey: "ci-valid-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: hexDigest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: ScanEvidenceInput{
			ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: hexDigest,
			Packages: []ScanPackage{{
				Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
				SourcePath: "pnpm-lock.yaml", SourceType: "lockfile",
			}},
			Findings: []ScanFinding{{
				VulnerabilityID: "GHSA-35jh-r3h4-6jhm", Aliases: []string{"CVE-2021-23337"},
				Summary: "Command injection in lodash", Severity: "HIGH", SeveritySource: evidence.SeverityAdvisory,
				FixedVersions:   []string{"4.17.21"},
				RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: "pkg:npm/lodash@4.17.20",
				PackageName: "lodash", PackageVersion: "4.17.20", Ecosystem: "npm", SourcePath: "pnpm-lock.yaml",
			}},
		},
	})
	if err != nil {
		t.Fatalf("PersistCIIngestScan: %v", err)
	}
	if req.Status != "succeeded" || ev.PackageCount != 1 || ev.FindingCount != 1 {
		t.Fatalf("unexpected persisted CI scan: req=%+v ev=%+v", req, ev)
	}
	persisted, err := st.ScanFindings(ctx, orgID, runID, 10, 0)
	if err != nil {
		t.Fatalf("ScanFindings: %v", err)
	}
	if len(persisted) != 1 || persisted[0].SeveritySource != evidence.SeverityAdvisory {
		t.Fatalf("severity source did not round-trip: %+v", persisted)
	}
	portfolio, _, _, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{Limit: 10})
	if err != nil {
		t.Fatalf("PortfolioFindings: %v", err)
	}
	if len(portfolio) != 1 || portfolio[0].SeveritySource != evidence.SeverityAdvisory {
		t.Fatalf("portfolio severity source mismatch: %+v", portfolio)
	}
}
