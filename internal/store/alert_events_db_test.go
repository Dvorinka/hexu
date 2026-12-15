//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

func TestAlertDestinationModesAndDedupDeliveries(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "alerts", "active")

	// Wave 6A modes insert under the 0047 CHECK constraint; adapters may
	// carry no signing secret (PagerDuty) or an optional one (Discord).
	pd, err := st.CreateNotificationDestination(ctx, NotificationDestination{
		OrgID: orgID, Name: "pd", URL: "https://events.pagerduty.com/...", PayloadMode: "pagerduty", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create pagerduty destination: %v", err)
	}
	discord, err := st.CreateNotificationDestination(ctx, NotificationDestination{
		OrgID: orgID, Name: "discord", URL: "https://discord.com/...", PayloadMode: "discord", Enabled: true,
		SigningSecretCiphertext: []byte("c"), SigningSecretNonce: []byte("n"),
	})
	if err != nil {
		t.Fatalf("create discord destination: %v", err)
	}
	if !discord.HasSigningSecret {
		t.Fatal("discord destination should report its optional signing secret")
	}
	rule, err := st.CreateNotificationRule(ctx, NotificationRule{
		OrgID: orgID, DestinationID: pd.ID, ProjectID: &project.ID, Name: "kev-alert", Enabled: true,
		ScanTypes: []string{}, Events: []string{"intel.kev_matched"}, MinSeverity: "info",
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}

	d := NotificationDelivery{
		OrgID: orgID, DestinationID: pd.ID, RuleID: &rule.ID,
		EventType: "intel.kev_matched", Severity: "critical",
		Payload: []byte(`{"ok":true}`), MaxAttempts: 5, DedupKey: "intel.kev_matched:deadbeef",
	}
	first, created, err := st.EnsureNotificationDeliveryCreated(ctx, d)
	if err != nil || !created {
		t.Fatalf("first ensure: id=%v created=%v err=%v", first, created, err)
	}
	d.ID = uuid.Nil
	second, created, err := st.EnsureNotificationDeliveryCreated(ctx, d)
	if err != nil || created || second != first {
		t.Fatalf("repeat must deduplicate: id=%v created=%v err=%v", second, created, err)
	}
	var deliveries, jobs int
	if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE org_id=$1 AND rule_id=$2`, orgID, rule.ID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE org_id=$1 AND type='notification.deliver' AND dedupe_key=$2`, orgID, "notification-delivery:"+first.String()).Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 || jobs != 1 {
		t.Fatalf("deliveries=%d jobs=%d, want 1/1", deliveries, jobs)
	}
	// A different dedup identity is a different alert.
	d.DedupKey = "intel.kev_matched:cafef00d"
	third, created, err := st.EnsureNotificationDeliveryCreated(ctx, d)
	if err != nil || !created || third == first {
		t.Fatalf("distinct dedup must create: id=%v created=%v err=%v", third, created, err)
	}
	// Org-wide enabled rules (zero project id) include project rules.
	rules, _, err := st.EnabledNotificationRules(ctx, orgID, uuid.Nil)
	if err != nil || len(rules) != 1 {
		t.Fatalf("org-wide enabled rules: %v %+v", err, rules)
	}
}

func TestAlertFindingsExpiringAcceptancesAndPRGateFlag(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	repoName := "dvorinka/alerts-" + uuid.NewString()[:6]
	proj, _, err := st.EnsureCIProject(ctx, orgID, "github", repoName, "https://github.com/"+repoName, "main")
	if err != nil {
		t.Fatal(err)
	}
	runID := uuid.New()
	sum := sha256.Sum256([]byte("alerts-" + repoName))
	digest := hex.EncodeToString(sum[:])
	purl := "pkg:npm/kev-pkg@1.0.0"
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
		IdempotencyKey: "alerts-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: digest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: ScanEvidenceInput{
			ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: digest,
			CommitSHA: strings.Repeat("ab", 20), Branch: "main",
			Packages: []ScanPackage{{
				Ecosystem: "npm", Name: "kev-pkg", Version: "1.0.0", PURL: purl,
				SourcePath: "package-lock.json", SourceType: "lockfile",
			}},
			Findings: []ScanFinding{{
				VulnerabilityID: "CVE-2026-1111", Summary: "kev", Severity: "CRITICAL",
				Published: "2025-01-01T00:00:00Z", RangeEvaluation: evidence.RangeConfirmedSemver,
				PackagePURL: purl, PackageName: "kev-pkg", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
			}},
		},
	}); err != nil {
		t.Fatalf("persist scan: %v", err)
	}
	// Link a KEV intel match to the finding.
	var findingID uuid.UUID
	if err := st.pool.QueryRow(ctx, `SELECT id FROM scan_findings WHERE scan_run_id=$1 AND vulnerability_id='CVE-2026-1111'`, runID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	var sourceID, itemID uuid.UUID
	if err := st.pool.QueryRow(ctx, `INSERT INTO intelligence_sources (org_id, key, name, upstream_url, license, attribution, redistribution_class, transformer, normalization_version)
		VALUES ($1,'cisa-kev','CISA KEV','https://example.invalid/kev','public','CISA','green','kev',1) RETURNING id`, orgID).Scan(&sourceID); err != nil {
		t.Fatal(err)
	}
	if err := st.pool.QueryRow(ctx, `INSERT INTO intelligence_items (org_id, source_id, external_id, kev_exploited, raw, raw_sha256)
		VALUES ($1,$2,'CVE-2026-1111',true,'{}'::jsonb,$3) RETURNING id`, orgID, sourceID, strings.Repeat("b", 64)).Scan(&itemID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO intelligence_matches (org_id, project_id, scan_finding_id, intelligence_item_id, match_type, confidence)
		VALUES ($1,$2,$3,$4,'direct_id','exact_scan_vulnerability_id')`, orgID, proj.ID, findingID, itemID); err != nil {
		t.Fatal(err)
	}

	findings, err := st.AlertFindings(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || !findings[0].KEV || findings[0].VulnerabilityID != "CVE-2026-1111" || findings[0].ProjectID != proj.ID {
		t.Fatalf("alert findings = %+v", findings)
	}

	expires := time.Now().UTC().Add(3 * 24 * time.Hour)
	if _, err := st.pool.Exec(ctx, `INSERT INTO risk_acceptance_requests
		(id, org_id, project_id, title, kind, status, state, reason, expires_at, request_digest, item_count)
		VALUES ($1,$2,$3,'soon expiring','risk_acceptance','approved','affected','accepted risk',$4,$5,1)`,
		uuid.New(), orgID, proj.ID, expires, strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expiring, err := st.ExpiringRiskAcceptances(ctx, orgID, now, now.Add(7*24*time.Hour))
	if err != nil || len(expiring) != 1 || expiring[0].Title != "soon expiring" {
		t.Fatalf("expiring = %+v err=%v", expiring, err)
	}

	enabled, err := st.ProjectPRGateEnabled(ctx, orgID, proj.ID)
	if err != nil || enabled {
		t.Fatalf("pr gate default: %v %v", enabled, err)
	}
	if err := st.SetProjectPRGateEnabled(ctx, orgID, proj.ID, true); err != nil {
		t.Fatal(err)
	}
	enabled, err = st.ProjectPRGateEnabled(ctx, orgID, proj.ID)
	if err != nil || !enabled {
		t.Fatalf("pr gate after set: %v %v", enabled, err)
	}
}
