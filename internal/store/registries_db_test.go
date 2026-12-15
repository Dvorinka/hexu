//go:build dbtest

package store

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestRegistryImageDigestUpsertListAndScanLink(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "w7b-regimg", "active")

	conn, err := st.CreateRegistryConnection(ctx, RegistryConnection{
		OrgID: orgID, Name: "w7b-reg", RegistryURL: "https://ghcr.io",
		Status: "connected",
	})
	if err != nil {
		t.Fatalf("create registry connection: %v", err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	row, err := st.UpsertRegistryImageDigest(ctx, RegistryImageDigest{
		OrgID: orgID, RegistryConnectionID: conn.ID, ProjectID: &project.ID,
		Repository: "library/nginx", Tag: "latest", Digest: digest,
	})
	if err != nil {
		t.Fatalf("upsert digest: %v", err)
	}
	if row.ID == uuid.Nil || row.Digest != digest {
		t.Fatalf("upserted row wrong: %+v", row)
	}
	// Re-upsert without project keeps identity and project.
	again, err := st.UpsertRegistryImageDigest(ctx, RegistryImageDigest{
		OrgID: orgID, RegistryConnectionID: conn.ID,
		Repository: "library/nginx", Tag: "latest", Digest: digest,
	})
	if err != nil {
		t.Fatalf("re-upsert digest: %v", err)
	}
	if again.ID != row.ID {
		t.Fatalf("upsert created a second row: %s != %s", again.ID, row.ID)
	}

	// Queue a real scan request so the FK + joined status can be proven.
	scanID := uuid.New()
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO scan_requests (id, org_id, project_id, scan_type, target, engine, isolation,
			worker_pool, input_digest, idempotency_key, priority, timeout_seconds, max_attempts, requested_by)
		VALUES ($1,$2,$3,'container-vulnerabilities','{}','{}','{}','default',$4,$5,100,600,3,NULL)`,
		scanID, orgID, project.ID, strings.Repeat("b", 64), "w7b-"+uuid.NewString()); err != nil {
		t.Fatalf("insert scan request: %v", err)
	}
	if err := st.SetRegistryImageDigestScan(ctx, orgID, row.ID, &project.ID, scanID); err != nil {
		t.Fatalf("link scan: %v", err)
	}
	items, total, err := st.ListRegistryImageDigests(ctx, orgID, conn.ID, 50, 0)
	if err != nil {
		t.Fatalf("list digests: %v", err)
	}
	if total != 1 || len(items) != 1 {
		t.Fatalf("list total=%d len=%d, want 1/1", total, len(items))
	}
	got := items[0]
	if got.LastScanRequestID == nil || *got.LastScanRequestID != scanID {
		t.Fatalf("last_scan_request_id = %v, want %s", got.LastScanRequestID, scanID)
	}
	if got.ScanStatus != "queued" {
		t.Fatalf("joined scan_status = %q, want queued", got.ScanStatus)
	}
	if got.ProjectID == nil || *got.ProjectID != project.ID {
		t.Fatalf("project_id = %v, want %s", got.ProjectID, project.ID)
	}
	// Org isolation: another org sees nothing.
	if _, total, err := st.ListRegistryImageDigests(context.Background(), uuid.New(), conn.ID, 50, 0); err != nil || total != 0 {
		t.Fatalf("foreign org list total=%d err=%v, want 0/nil", total, err)
	}
	// Digest format is enforced by the CHECK constraint.
	if _, err := st.UpsertRegistryImageDigest(ctx, RegistryImageDigest{
		OrgID: orgID, RegistryConnectionID: conn.ID,
		Repository: "library/nginx", Tag: "bad", Digest: "sha256:nothex",
	}); err == nil {
		t.Fatal("invalid digest accepted by CHECK constraint")
	}
}
