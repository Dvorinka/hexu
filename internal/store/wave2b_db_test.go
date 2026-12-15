//go:build dbtest

package store

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestWave2BProjectInstanceIdentityAndRenamePreservation(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	suffix := uuid.NewString()[:8]

	p1, err := st.UpsertProject(ctx, Project{
		OrgID: orgID, Slug: "a-" + suffix, Name: "repo", Provider: "gitea",
		InstanceKey: "git-a.example.com", ExternalRepoID: "101",
		RepoFullName: "acme/repo", RepoURL: "https://git-a.example.com/acme/repo", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject instance A: %v", err)
	}
	p2, err := st.UpsertProject(ctx, Project{
		OrgID: orgID, Slug: "b-" + suffix, Name: "repo", Provider: "gitea",
		InstanceKey: "git-b.example.com", ExternalRepoID: "202",
		RepoFullName: "acme/repo", RepoURL: "https://git-b.example.com/acme/repo", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject instance B: %v", err)
	}
	if p1.ID == p2.ID || p1.ID == uuid.Nil {
		t.Fatalf("same-path projects on distinct instances must differ: %s vs %s", p1.ID, p2.ID)
	}

	// Name-only CI lookup over two instances with the same path is ambiguous.
	if _, err := st.LookupCIProject(ctx, orgID, "gitea", "acme/repo"); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("name-only lookup err = %v, want ErrAmbiguous", err)
	}
	// Rename preserves UUID/history via the stable external id.
	renamed, err := st.UpsertProject(ctx, Project{
		OrgID: orgID, Slug: "a-renamed-" + suffix, Name: "repo-renamed", Provider: "gitea",
		InstanceKey: "git-a.example.com", ExternalRepoID: "101",
		RepoFullName: "acme/repo-renamed", RepoURL: "https://git-a.example.com/acme/repo-renamed", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject rename: %v", err)
	}
	if renamed.ID != p1.ID || renamed.RepoFullName != "acme/repo-renamed" {
		t.Fatalf("rename must preserve project UUID: got %s %q want %s", renamed.ID, renamed.RepoFullName, p1.ID)
	}

	// Instance-scoped lookup resolves exactly instance B (A was renamed).
	found, err := st.LookupCIProjectInInstance(ctx, orgID, "gitea", "git-b.example.com", "acme/repo")
	if err != nil || found.ID != p2.ID {
		t.Fatalf("instance lookup = (%v, %v), want project B", found.ID, err)
	}
}

func TestWave2BConcurrentWebhookDeliveryEnqueuesOneJob(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	scope := uuid.NewString()
	deliveryID := "delivery-" + uuid.NewString()[:12]

	var wg sync.WaitGroup
	errs := make(chan error, 12)
	enqueued := make(chan bool, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, enq, err := st.RecordWebhookDeliveryAndEnqueue(ctx, WebhookDelivery{
				OrgID: &orgID, Provider: "gitea", ScopeKey: scope, DeliveryID: deliveryID,
				Event: "push", Payload: json.RawMessage(`{"ref":"refs/heads/main"}`),
				SignatureOK: true, Status: "received",
			}, "provider.webhook.process", json.RawMessage(`{"event":"push"}`), 25)
			if err != nil {
				errs <- err
				return
			}
			enqueued <- enq
		}()
	}
	wg.Wait()
	close(errs)
	close(enqueued)
	for err := range errs {
		t.Fatalf("concurrent delivery: %v", err)
	}
	enqCount := 0
	for e := range enqueued {
		if e {
			enqCount++
		}
	}
	if enqCount != 1 {
		t.Fatalf("enqueued jobs reported = %d, want exactly 1", enqCount)
	}
	var jobCount int
	if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE org_id=$1 AND type='provider.webhook.process'`, orgID).Scan(&jobCount); err != nil {
		t.Fatalf("count jobs: %v", err)
	}
	if jobCount != 1 {
		t.Fatalf("persisted webhook jobs = %d, want 1", jobCount)
	}

	// Same delivery id under a different scope is a distinct delivery.
	_, _, enq2, err := st.RecordWebhookDeliveryAndEnqueue(ctx, WebhookDelivery{
		OrgID: &orgID, Provider: "gitea", ScopeKey: scope + "-other", DeliveryID: deliveryID,
		Event: "push", Payload: json.RawMessage(`{"ref":"refs/heads/main"}`),
		SignatureOK: true, Status: "received",
	}, "provider.webhook.process", json.RawMessage(`{"event":"push"}`), 25)
	if err != nil || !enq2 {
		t.Fatalf("scoped delivery err=%v enqueued=%v, want enqueued", err, enq2)
	}
}

func TestWave2BCredentialRevocationPendingPreservesCiphertext(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "cred-w2b", "active")
	ct := []byte("sealed-token-ciphertext")
	grant, err := st.CreateCredentialGrant(ctx, CredentialGrant{
		OrgID: orgID, ProjectID: project.ID, WorkerKind: "scan",
		WorkerID: uuid.New(), RunID: uuid.New(), CredentialMode: "brokered-read-only",
		Provider: "github", Repository: "octo/repo", Permissions: json.RawMessage(`{}`),
		TokenSHA256: strings.Repeat("a", 64), TokenCiphertext: ct, TokenNonce: []byte("nonce-123456"),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateCredentialGrant: %v", err)
	}
	if err := st.MarkCredentialGrantRevocationPending(ctx, grant.ID, "worker_revoked", "upstream 502 =bad\ntoken"); err != nil {
		t.Fatalf("MarkPending: %v", err)
	}
	loaded, err := st.ActiveCredentialGrantForRun(ctx, "scan", grant.RunID)
	if err != nil {
		t.Fatalf("load grant: %v", err)
	}
	if loaded.RevocationStatus != "pending" || loaded.RevocationAttempts != 1 {
		t.Fatalf("pending state = (%q, %d), want (pending, 1)", loaded.RevocationStatus, loaded.RevocationAttempts)
	}
	if string(loaded.TokenCiphertext) != string(ct) {
		t.Fatalf("ciphertext must be preserved while revocation is pending")
	}
	if strings.Contains(loaded.LastRevocationError, "\n") || loaded.LastRevocationError == "" {
		t.Fatalf("stored revocation error must be sanitized single-line: %q", loaded.LastRevocationError)
	}
	// Confirmation wipes ciphertext.
	if err := st.MarkCredentialGrantRevoked(ctx, grant.ID, "worker_revoked"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}
	confirmed, err := st.PendingRevocationCredentialGrants(ctx, 10)
	if err != nil {
		t.Fatalf("pending list: %v", err)
	}
	for _, g := range confirmed {
		if g.ID == grant.ID {
			t.Fatalf("confirmed grant still listed pending")
		}
	}
}

func TestWave2BRiskAcceptanceDualControl(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, ownerID := newDBTestOrgAndUser(t, st, ctx)
	admin2 := seedDBTestMember(t, st, ctx, orgID, "admin")
	project := newDBTestProject(t, st, ctx, orgID, "dual-w2b", "active")
	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, ownerID, []ScanFinding{{
		VulnerabilityID: "CVE-2026-2001", Severity: "HIGH",
		PackagePURL: "pkg:golang/example.com/mod@v1.0.0", PackageName: "example.com/mod",
		PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
	}})
	expiry := time.Now().UTC().Add(7 * 24 * time.Hour)
	req, _, err := st.CreateRiskAcceptance(ctx, CreateRiskAcceptanceInput{
		OrgID: orgID, ProjectID: project.ID, RequestedBy: &admin2,
		Title: "dual control", Kind: "risk_acceptance", State: "affected",
		Reason:          "test dual control",
		ImpactStatement: "accepted", ActionStatement: "upgrade soon", ExpiresAt: &expiry,
		Items: []RiskAcceptanceItemInput{{VulnerabilityID: "CVE-2026-2001", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod"}},
	})
	if err != nil {
		t.Fatalf("CreateRiskAcceptance: %v", err)
	}
	// Self-approval must be rejected now that the org has two admins.
	if _, _, _, err := st.ApproveRiskAcceptance(ctx, orgID, req.ID, admin2, req.RequestDigest, "self"); !errors.Is(err, ErrIndependentApproval) {
		t.Fatalf("self-approve err = %v, want ErrIndependentApproval", err)
	}
	// The other admin can approve.
	if _, _, _, err := st.ApproveRiskAcceptance(ctx, orgID, req.ID, ownerID, req.RequestDigest, "independent"); err != nil {
		t.Fatalf("independent approve: %v", err)
	}
}

func TestWave2BAuditEventsAndComplianceHonesty(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	st.AuditWithMeta(ctx, orgID, &userID, "test.action", "subject-1", map[string]any{"k": "v"})
	events, total, err := st.AuditEvents(ctx, orgID, AuditFilter{Action: "test.action", Limit: 10})
	if err != nil || total != 1 || len(events) != 1 || events[0].ActorEmail == "" {
		t.Fatalf("AuditEvents = (%d events, total %d, err %v)", len(events), total, err)
	}
	report, err := st.ComplianceReport(ctx, orgID, "cra")
	if err != nil {
		t.Fatalf("ComplianceReport: %v", err)
	}
	byID := map[string]string{}
	for _, c := range report.Checks {
		byID[c.ID] = c.Status
	}
	if byID["scan_coverage"] != "missing_evidence" {
		t.Fatalf("empty org scan_coverage = %q, want missing_evidence (no fabricated pass)", byID["scan_coverage"])
	}
	if byID["audit_trail"] != "pass" {
		t.Fatalf("audit_trail = %q, want pass after writing an event", byID["audit_trail"])
	}
	if _, err := st.ComplianceReport(ctx, orgID, "bogus"); err == nil {
		t.Fatalf("unknown profile must error")
	}
}
