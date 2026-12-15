//go:build dbtest

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/policy"
	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

func TestWave6AAlertSweepDigestAndGateDisclosure(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	orgID, userID := uuid.New(), uuid.New()
	suffix := uuid.NewString()[:8]
	if _, err := st.Pool().Exec(ctx, `INSERT INTO orgs (id, slug, name) VALUES ($1,$2,'wave6a')`, orgID, "wave6a-"+suffix); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO users (id, email, name, password_hash) VALUES ($1,$2,'w6a','unused')`,
		userID, "w6a-"+suffix+"@example.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,'owner')`, orgID, userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM risk_acceptance_requests WHERE org_id=$1`, orgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, orgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM orgs WHERE id=$1`, orgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM users WHERE id=$1`, userID)
	})

	repoName := "dvorinka/w6a-" + suffix
	proj, _, err := st.EnsureCIProject(ctx, orgID, "github", repoName, "https://github.com/"+repoName, "main")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertOrgPolicy(ctx, orgID, policy.OrgPolicy{
		BlockMalicious: true, SLADays: map[string]int{"critical": 7, "kev": 7},
	}, &userID); err != nil {
		t.Fatal(err)
	}

	runID := uuid.New()
	sum := sha256.Sum256([]byte("w6a-" + repoName))
	digest := hex.EncodeToString(sum[:])
	mkFinding := func(id, pkg, sev, published string) store.ScanFinding {
		purl := "pkg:npm/" + pkg + "@1.0.0"
		return store.ScanFinding{
			VulnerabilityID: id, Summary: pkg, Severity: sev, Published: published,
			RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: purl,
			PackageName: pkg, PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
		}
	}
	if _, _, err := st.PersistCIIngestScan(ctx, store.CIIngestScanParams{
		OrgID: orgID, ProjectID: proj.ID, RequestedBy: userID,
		ScanRequestID: uuid.New(), ScanRunID: runID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target: scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: digest},
		Engine: scancontract.EngineSpec{Name: "hexu-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest:    digest,
		IdempotencyKey: "w6a-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: digest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: store.ScanEvidenceInput{
			ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: digest,
			CommitSHA: strings.Repeat("ab", 20), Branch: "main",
			Findings: []store.ScanFinding{
				mkFinding("CVE-2026-1111", "kev-pkg", "CRITICAL", "2025-01-01T00:00:00Z"),
				mkFinding("MAL-2026-2222", "mal-pkg", "HIGH", "2026-01-01T00:00:00Z"),
				mkFinding("GHSA-normal-3333", "ok-pkg", "LOW", "2026-01-01T00:00:00Z"),
			},
		},
	}); err != nil {
		t.Fatalf("persist scan: %v", err)
	}
	var findingID, sourceID, itemID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `SELECT id FROM scan_findings WHERE scan_run_id=$1 AND vulnerability_id='CVE-2026-1111'`, runID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool().QueryRow(ctx, `INSERT INTO intelligence_sources (org_id, key, name, upstream_url, license, attribution, redistribution_class, transformer, normalization_version)
		VALUES ($1,'cisa-kev','CISA KEV','https://example.invalid/kev','public','CISA','green','kev',1) RETURNING id`, orgID).Scan(&sourceID); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool().QueryRow(ctx, `INSERT INTO intelligence_items (org_id, source_id, external_id, kev_exploited, raw, raw_sha256)
		VALUES ($1,$2,'CVE-2026-1111',true,'{}'::jsonb,$3) RETURNING id`, orgID, sourceID, strings.Repeat("b", 64)).Scan(&itemID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO intelligence_matches (org_id, project_id, scan_finding_id, intelligence_item_id, match_type, confidence)
		VALUES ($1,$2,$3,$4,'direct_id','exact_scan_vulnerability_id')`, orgID, proj.ID, findingID, itemID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO risk_acceptance_requests
		(id, org_id, project_id, title, kind, status, state, reason, expires_at, request_digest, item_count)
		VALUES ($1,$2,$3,'soon','risk_acceptance','approved','affected','ok',$4,$5,1)`,
		uuid.New(), orgID, proj.ID, time.Now().UTC().Add(3*24*time.Hour), strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}

	discord, err := st.CreateNotificationDestination(ctx, store.NotificationDestination{
		OrgID: orgID, Name: "discord", URL: "https://discord.com/...", PayloadMode: "discord", Enabled: true,
		SigningSecretCiphertext: []byte("c"), SigningSecretNonce: []byte("n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	teams, err := st.CreateNotificationDestination(ctx, store.NotificationDestination{
		OrgID: orgID, Name: "teams", URL: "https://outlook.office.com/...", PayloadMode: "teams", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateNotificationRule(ctx, store.NotificationRule{
		OrgID: orgID, DestinationID: discord.ID, Name: "alerts", Enabled: true,
		ScanTypes: []string{}, Events: []string{"intel.kev_matched", "intel.malicious_detected", "policy.sla_breached", "risk_acceptance.expiring"},
		MinSeverity: "info",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateNotificationRule(ctx, store.NotificationRule{
		OrgID: orgID, DestinationID: teams.ID, Name: "digest", Enabled: true,
		ScanTypes: []string{}, Events: []string{"digest.summary"}, MinSeverity: "info",
	}); err != nil {
		t.Fatal(err)
	}

	server := &Server{Store: st, Cfg: &config.Config{Env: "development", PublicBaseURL: "https://hexu.example"}}
	now := time.Now().UTC()
	first, err := server.runAlertSweep(ctx, orgID, now)
	if err != nil {
		t.Fatal(err)
	}
	if first.EvaluatedFindings != 3 || first.ExpiringRiskAcceptances != 1 ||
		first.DeliveriesCreated != 4 || first.DeliveriesDuplicate != 0 {
		t.Fatalf("first sweep = %+v, want 3 findings / 1 acceptance / 4 created", first)
	}
	for _, ev := range []string{"intel.kev_matched", "intel.malicious_detected", "policy.sla_breached", "risk_acceptance.expiring"} {
		if first.ByEvent[ev] != 1 {
			t.Fatalf("by_event[%s] = %d, want 1 (all: %+v)", ev, first.ByEvent[ev], first.ByEvent)
		}
	}
	second, err := server.runAlertSweep(ctx, orgID, now)
	if err != nil {
		t.Fatal(err)
	}
	if second.DeliveriesCreated != 0 || second.DeliveriesDuplicate != 4 {
		t.Fatalf("second sweep must fully deduplicate: %+v", second)
	}

	digest1, err := server.runDigest(ctx, orgID, now)
	if err != nil {
		t.Fatal(err)
	}
	if digest1.DeliveriesCreated != 1 || digest1.Summary.ActiveFindings != 3 ||
		digest1.Summary.KEVCount != 1 || digest1.Summary.MaliciousCount != 1 ||
		digest1.Summary.SLABreachedCount != 1 || digest1.Summary.BySeverity["critical"] != 1 {
		t.Fatalf("digest = %+v", digest1)
	}
	digest2, err := server.runDigest(ctx, orgID, now)
	if err != nil {
		t.Fatal(err)
	}
	if digest2.DeliveriesCreated != 0 || digest2.DeliveriesDuplicate != 1 {
		t.Fatalf("second digest must deduplicate: %+v", digest2)
	}

	// Gate disclosure: confidential text is verdict-only, detailed text
	// carries the violation (only suitable for non-confidential projects).
	violRaw, _ := json.Marshal([]policy.Violation{{
		Kind: "severity_threshold", Level: "violation", Detail: "finding CVE-2026-1111 in kev-pkg",
		Package: "kev-pkg", Severity: "CRITICAL", VulnID: "CVE-2026-1111",
	}})
	ev := store.PolicyEvaluation{Verdict: "fail", ViolationCount: 1, Violations: violRaw, PolicyRevision: 1}
	_, confSummary, confText := buildGateTexts(true, ev, proj, "https://hexu.example")
	if strings.Contains(confText, "CVE-2026-1111") || strings.Contains(confText, "kev-pkg") || strings.Contains(confSummary, "CVE-") {
		t.Fatalf("confidential gate text leaked detail: %q / %q", confSummary, confText)
	}
	_, _, detText := buildGateTexts(false, ev, proj, "https://hexu.example")
	if !strings.Contains(detText, "CVE-2026-1111") {
		t.Fatalf("detailed gate text should carry the violation:\n%s", detText)
	}
	if gateConclusion("pass") != "success" || gateConclusion("warn") != "action_required" || gateConclusion("fail") != "failure" {
		t.Fatal("gate conclusion mapping wrong")
	}

	// Publishing without a connected write-capable forge must fail typed,
	// never silently succeed.
	if _, err := st.RecordPolicyEvaluation(ctx, store.PolicyEvaluation{
		OrgID: orgID, ProjectID: proj.ID, CommitSHA: strings.Repeat("ab", 20),
		PolicyRevision: 1, Verdict: "fail", ViolationCount: 1, Violations: violRaw,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.publishGateForProject(ctx, orgID, proj, strings.Repeat("ab", 20), 0); err == nil {
		t.Fatal("expected typed failure publishing a gate without a forge connection")
	} else if !errors.Is(err, store.ErrNotFound) && !provider.IsWriteUnsupported(err) {
		t.Fatalf("gate publish error = %v, want ErrNotFound or provider_write_unsupported", err)
	}
	if _, err := server.publishGateForProject(ctx, orgID, proj, strings.Repeat("cd", 20), 0); !errors.Is(err, errGateEvaluationNotFound) {
		t.Fatalf("unknown commit error = %v, want errGateEvaluationNotFound", err)
	}
}
