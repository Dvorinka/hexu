//go:build dbtest

package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func seedDBTestMember(t *testing.T, st *Store, ctx context.Context, orgID uuid.UUID, role string) uuid.UUID {
	t.Helper()
	memberID := uuid.New()
	suffix := uuid.NewString()[:8]
	if _, err := st.pool.Exec(ctx, `INSERT INTO users (id, email, name, password_hash) VALUES ($1,$2,$3,$4)`,
		memberID, "dbtest-member-"+suffix+"@example.invalid", "dbtest "+role, "unused"); err != nil {
		t.Fatalf("insert %s user: %v", role, err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,$3)`,
		orgID, memberID, role); err != nil {
		t.Fatalf("insert %s org member: %v", role, err)
	}
	t.Cleanup(func() {
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, memberID)
	})
	return memberID
}

func TestRiskAcceptanceWorkflowLifecycleAndRevocation(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, ownerID := newDBTestOrgAndUser(t, st, ctx)
	memberID := seedDBTestMember(t, st, ctx, orgID, "member")
	otherMemberID := seedDBTestMember(t, st, ctx, orgID, "member")
	project := newDBTestProject(t, st, ctx, orgID, "risk-accept-proj", "active")

	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, ownerID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2026-1001", Severity: "HIGH",
			PackagePURL: "pkg:golang/example.com/mod@v1.0.0", PackageName: "example.com/mod",
			PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
		{
			VulnerabilityID: "CVE-2026-1002", Severity: "CRITICAL",
			PackagePURL: "pkg:golang/example.com/mod@v1.0.0", PackageName: "example.com/mod",
			PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
	})

	futureExpiry := time.Now().UTC().Add(14 * 24 * time.Hour).Truncate(time.Second)

	// Missing scan evidence must fail closed with ErrNotFound.
	if _, _, err := st.CreateRiskAcceptance(ctx, CreateRiskAcceptanceInput{
		OrgID: orgID, ProjectID: project.ID, RequestedBy: &memberID,
		Title: "Missing evidence", Kind: "risk_acceptance", State: "affected",
		Reason: "temporary exception", ExpiresAt: &futureExpiry,
		Items: []RiskAcceptanceItemInput{{
			VulnerabilityID: "CVE-2026-9999", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod",
		}},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreateRiskAcceptance missing evidence err = %v, want ErrNotFound", err)
	}

	// Create pending 2-item risk acceptance request as member.
	req, items, err := st.CreateRiskAcceptance(ctx, CreateRiskAcceptanceInput{
		OrgID: orgID, ProjectID: project.ID, RequestedBy: &memberID,
		Title: "Accept indirect mod advisories for 14d", Kind: "risk_acceptance",
		State: "affected", Reason: "upgrade queued for next release train",
		ActionStatement: "Upgrade example.com/mod in release train",
		ExpiresAt:       &futureExpiry,
		Items: []RiskAcceptanceItemInput{
			{VulnerabilityID: "CVE-2026-1002", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod"},
			{VulnerabilityID: "CVE-2026-1001", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod"},
		},
	})
	if err != nil {
		t.Fatalf("CreateRiskAcceptance: %v", err)
	}
	if req.Status != "pending" || req.ItemCount != 2 || len(items) != 2 || len(req.RequestDigest) != 64 {
		t.Fatalf("unexpected created request=%+v items=%d", req, len(items))
	}

	// Pending request must NOT mutate finding_assessments yet.
	if activeBefore, err := st.FindingAssessmentsByFingerprint(ctx, orgID, project.ID); err != nil || len(activeBefore) != 0 {
		t.Fatalf("FindingAssessmentsByFingerprint before approval = (%d, %v), want (0, nil)", len(activeBefore), err)
	}

	// Mismatched digest must fail with ErrConflict.
	if _, _, _, err := st.ApproveRiskAcceptance(ctx, orgID, req.ID, ownerID, "0000000000000000000000000000000000000000000000000000000000000000", "bad digest"); !errors.Is(err, ErrConflict) {
		t.Fatalf("ApproveRiskAcceptance wrong digest err = %v, want ErrConflict", err)
	}

	// Atomic approval materializes 2 linked assessments and sets applied_assessment_id.
	approved, approvedItems, applied, err := st.ApproveRiskAcceptance(ctx, orgID, req.ID, ownerID, req.RequestDigest, "approved for 14d")
	if err != nil {
		t.Fatalf("ApproveRiskAcceptance: %v", err)
	}
	if approved.Status != "approved" || applied != 2 || len(approvedItems) != 2 {
		t.Fatalf("unexpected approved=%+v applied=%d items=%d", approved, applied, len(approvedItems))
	}
	for i, item := range approvedItems {
		if item.AppliedAssessmentID == nil {
			t.Fatalf("approved item %d missing applied_assessment_id: %+v", i, item)
		}
	}

	// Double-approve must fail with ErrConflict.
	if _, _, _, err := st.ApproveRiskAcceptance(ctx, orgID, req.ID, ownerID, req.RequestDigest, "retry"); !errors.Is(err, ErrConflict) {
		t.Fatalf("double ApproveRiskAcceptance err = %v, want ErrConflict", err)
	}

	// Manual override via direct UpsertFindingAssessment must clear risk_acceptance_id.
	overrideFP := FindingFingerprint("pkg:golang/example.com/mod@v1.0.0", "CVE-2026-1001", "go.mod")
	overrideExpiry := time.Now().UTC().Add(30 * 24 * time.Hour)
	overridden, err := st.UpsertFindingAssessment(ctx, FindingAssessment{
		OrgID: orgID, ProjectID: project.ID, Fingerprint: overrideFP,
		VulnerabilityID: "CVE-2026-1001", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod",
		State: "fixed", Detail: "patched manually", ExpiresAt: &overrideExpiry,
		UpdatedBy: &ownerID, RiskAcceptanceID: nil,
	})
	if err != nil {
		t.Fatalf("UpsertFindingAssessment manual override: %v", err)
	}
	if overridden.RiskAcceptanceID != nil {
		t.Fatalf("manual override retained RiskAcceptanceID=%v, want nil", overridden.RiskAcceptanceID)
	}

	// Revocation expires ONLY the still-linked assessment (CVE-2026-1002) and spares the manual override (CVE-2026-1001).
	revoked, revokedCount, err := st.RevokeRiskAcceptance(ctx, orgID, req.ID, ownerID, "upstream patch released early")
	if err != nil {
		t.Fatalf("RevokeRiskAcceptance: %v", err)
	}
	if revoked.Status != "revoked" || revokedCount != 1 {
		t.Fatalf("RevokeRiskAcceptance = (status=%q, count=%d), want (revoked, 1)", revoked.Status, revokedCount)
	}
	activeAfterRevoke, err := st.FindingAssessmentsByFingerprint(ctx, orgID, project.ID)
	if err != nil {
		t.Fatalf("FindingAssessmentsByFingerprint after revoke: %v", err)
	}
	if len(activeAfterRevoke) != 1 || activeAfterRevoke[overrideFP].State != "fixed" {
		t.Fatalf("unexpected active assessments after revoke: %+v", activeAfterRevoke)
	}

	// Past expiry check on ApproveRiskAcceptance.
	pastReq, _, err := st.CreateRiskAcceptance(ctx, CreateRiskAcceptanceInput{
		OrgID: orgID, ProjectID: project.ID, RequestedBy: &memberID,
		Title: "Stale expiry test", Kind: "risk_acceptance", State: "affected",
		Reason: "test", ExpiresAt: &futureExpiry,
		Items: []RiskAcceptanceItemInput{{
			VulnerabilityID: "CVE-2026-1001", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod",
		}},
	})
	if err != nil {
		t.Fatalf("CreateRiskAcceptance pastReq: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE risk_acceptance_requests SET expires_at = now() - interval '1 minute' WHERE id=$1`, pastReq.ID); err != nil {
		t.Fatalf("backdate expires_at: %v", err)
	}
	if _, _, _, err := st.ApproveRiskAcceptance(ctx, orgID, pastReq.ID, ownerID, "", "too late"); !errors.Is(err, ErrConflict) {
		t.Fatalf("ApproveRiskAcceptance expired err = %v, want ErrConflict", err)
	}

	// Cancel permissions: another non-admin member gets ErrForbidden; requester succeeds; re-cancel gets ErrConflict.
	if _, err := st.CancelRiskAcceptance(ctx, orgID, pastReq.ID, otherMemberID, false, "not mine"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("CancelRiskAcceptance non-owner non-admin err = %v, want ErrForbidden", err)
	}
	cancelled, err := st.CancelRiskAcceptance(ctx, orgID, pastReq.ID, memberID, false, "withdrawn")
	if err != nil || cancelled.Status != "cancelled" {
		t.Fatalf("CancelRiskAcceptance owner cancel = (%+v, %v)", cancelled, err)
	}
	if _, err := st.CancelRiskAcceptance(ctx, orgID, pastReq.ID, ownerID, true, "twice"); !errors.Is(err, ErrConflict) {
		t.Fatalf("CancelRiskAcceptance already cancelled err = %v, want ErrConflict", err)
	}

	// Reject flow.
	rejectReq, _, err := st.CreateRiskAcceptance(ctx, CreateRiskAcceptanceInput{
		OrgID: orgID, ProjectID: project.ID, RequestedBy: &memberID,
		Title: "False positive candidate", Kind: "false_positive", State: "not_affected",
		Justification: "vulnerable_code_not_in_execute_path", Reason: "unverified",
		Items: []RiskAcceptanceItemInput{{
			VulnerabilityID: "CVE-2026-1002", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod",
		}},
	})
	if err != nil {
		t.Fatalf("CreateRiskAcceptance rejectReq: %v", err)
	}
	rejected, err := st.RejectRiskAcceptance(ctx, orgID, rejectReq.ID, ownerID, "reachability unproven")
	if err != nil || rejected.Status != "rejected" {
		t.Fatalf("RejectRiskAcceptance = (%+v, %v)", rejected, err)
	}

	// List filters + detail lookup.
	listedRejected, err := st.RiskAcceptances(ctx, orgID, &project.ID, "rejected", 10)
	if err != nil || len(listedRejected) != 1 || listedRejected[0].ID != rejected.ID {
		t.Fatalf("RiskAcceptances(status=rejected) = (%+v, %v)", listedRejected, err)
	}
	loaded, loadedItems, err := st.RiskAcceptanceByID(ctx, orgID, req.ID)
	if err != nil || loaded.ID != req.ID || len(loadedItems) != 2 {
		t.Fatalf("RiskAcceptanceByID = (%+v, len=%d, %v)", loaded, len(loadedItems), err)
	}
}
