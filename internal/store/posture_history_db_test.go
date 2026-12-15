//go:build dbtest

package store

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/dvorinka/hexu/internal/policy"
)

func TestCaptureOrgPostureSnapshotLatestScanOnly(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "posture", "active")
	unscanned := newDBTestProject(t, st, ctx, orgID, "posture-clean", "active")
	_ = unscanned

	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2026-9000", Severity: "HIGH",
			PackagePURL: "pkg:golang/example.com/old@v0.1.0", PackageName: "example.com/old",
			PackageVersion: "v0.1.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
	})
	time.Sleep(5 * time.Millisecond)
	calledTrue := true
	calledFalse := false
	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2026-1001", Severity: "CRITICAL", FixedVersions: []string{"v1.0.1"},
			Reachability: "reachable", Called: &calledTrue,
			PackagePURL: "pkg:golang/example.com/mod@v1.0.0", PackageName: "example.com/mod",
			PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
		{
			VulnerabilityID: "CVE-2026-2002", Severity: "MODERATE",
			Reachability: "imported", Called: &calledFalse,
			PackagePURL: "pkg:golang/example.com/other@v2.0.0", PackageName: "example.com/other",
			PackageVersion: "v2.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
	})
	// Policy: latest evaluation passes.
	p := policy.Default()
	rec, err := st.UpsertOrgPolicy(ctx, orgID, p, &userID)
	if err != nil {
		t.Fatal(err)
	}
	viol, _ := json.Marshal([]policy.Violation{})
	if _, err := st.RecordPolicyEvaluation(ctx, PolicyEvaluation{
		OrgID: orgID, ProjectID: project.ID, PolicyRevision: rec.Revision,
		Verdict: "pass", ViolationCount: 0, WarningCount: 0, Violations: viol,
	}); err != nil {
		t.Fatal(err)
	}

	// Closed automation item ~2h ago -> remediated_7d=1, avg ~2h.
	now := time.Now().UTC()
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO github_automation_items (org_id, project_id, kind, dedup_key, status, title, created_at, closed_at)
		VALUES ($1,$2,'pull_request','posture-dedup','closed','fix', $3, $4)`,
		orgID, project.ID, now.Add(-2*time.Hour), now); err != nil {
		t.Fatal(err)
	}

	snap, err := st.CaptureOrgPostureSnapshot(ctx, orgID, now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.TotalProjects != 2 || snap.ScannedProjects != 1 {
		t.Fatalf("projects total=%d scanned=%d want 2/1 (%+v)", snap.TotalProjects, snap.ScannedProjects, snap)
	}
	if snap.TotalFindings != 2 || snap.Critical != 1 || snap.Medium != 1 || snap.High != 0 {
		t.Fatalf("findings=%+v want total=2 critical=1 medium=1 high=0 (latest scan only)", snap)
	}
	if snap.FixableCount != 1 || snap.ReachableCount != 1 || snap.ImportedCount != 1 {
		t.Fatalf("fixable=%d reachable=%d imported=%d want 1/1/1", snap.FixableCount, snap.ReachableCount, snap.ImportedCount)
	}
	if snap.PolicyPassProjects != 1 || snap.PolicyTotalProjects != 1 {
		t.Fatalf("policy pass=%d/%d want 1/1", snap.PolicyPassProjects, snap.PolicyTotalProjects)
	}
	if snap.Remediated7D != 1 || snap.AvgRemediationHours == nil || *snap.AvgRemediationHours < 1.9 || *snap.AvgRemediationHours > 2.1 {
		t.Fatalf("remediated=%d avg=%v want 1/~2h", snap.Remediated7D, snap.AvgRemediationHours)
	}

	// Upsert: capturing again same date updates in place.
	snap2, err := st.CaptureOrgPostureSnapshot(ctx, orgID, now)
	if err != nil {
		t.Fatal(err)
	}
	if snap2.ID != snap.ID {
		t.Fatalf("upsert created new row %s vs %s", snap2.ID, snap.ID)
	}
	list, err := st.ListOrgPostureSnapshots(ctx, orgID, now.AddDate(0, 0, -30), now)
	if err != nil || len(list) != 1 {
		t.Fatalf("list len=%d err=%v want 1", len(list), err)
	}
}
