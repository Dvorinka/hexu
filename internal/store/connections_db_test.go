//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestUpsertInstallationConnectionAdoptsPendingRow(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID := uuid.New()
	userID := uuid.New()
	suffix := uuid.NewString()[:8]
	if _, err := st.pool.Exec(ctx, `INSERT INTO orgs (id, slug, name) VALUES ($1,$2,$3)`, orgID, "dbtest-"+suffix, "dbtest"); err != nil {
		t.Fatalf("insert org: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO users (id, email, name, password_hash) VALUES ($1,$2,$3,$4)`, userID, "dbtest-"+suffix+"@example.invalid", "dbtest", "unused"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM orgs WHERE id=$1`, orgID)
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, userID)
	})

	app, err := st.PutGitHubApp(ctx, GitHubApp{
		OrgID: orgID, AppID: time.Now().UnixNano(), Slug: "dbtest-app", Name: "dbtest app",
		PEMCiphertext: []byte("pem"), PEMNonce: []byte("pem-nonce"),
		SecretCiphertext: []byte("secret"), SecretNonce: []byte("secret-nonce"),
		HTMLURL: "https://example.invalid/app", CreatedBy: userID,
	})
	if err != nil {
		t.Fatalf("put github app: %v", err)
	}
	pending, err := st.PutPendingGitHubConnection(ctx, orgID, app.ID)
	if err != nil {
		t.Fatalf("put pending connection: %v", err)
	}
	capabilities := json.RawMessage(`{"permissions":{"contents":"read"}}`)
	installationID := time.Now().UnixNano()
	installed, err := st.UpsertInstallationConnection(ctx, orgID, app.ID, installationID, "octo", "User", "selected", capabilities)
	if err != nil {
		t.Fatalf("upsert installation: %v", err)
	}
	if installed.ID != pending.ID {
		t.Fatalf("installation inserted a duplicate row: pending %s installed %s", pending.ID, installed.ID)
	}
	if installed.InstallationID == nil || *installed.InstallationID != installationID || installed.Status != "installed" {
		t.Fatalf("installation row was not adopted correctly: %+v", installed)
	}
	again, err := st.UpsertInstallationConnection(ctx, orgID, app.ID, installationID, "octo", "User", "selected", capabilities)
	if err != nil {
		t.Fatalf("idempotent installation upsert: %v", err)
	}
	if again.ID != pending.ID {
		t.Fatalf("idempotent installation upsert changed rows: got %s want %s", again.ID, pending.ID)
	}
	connections, err := st.Connections(ctx, orgID)
	if err != nil {
		t.Fatalf("list connections: %v", err)
	}
	if len(connections) != 1 {
		t.Fatalf("installation left %d connections, want exactly one", len(connections))
	}
}

func TestCountsSuppressesSupersededFailedJobs(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)

	base := time.Now().UTC().Add(-2 * time.Hour)
	// Superseded failure: same intelligence source succeeded later.
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO jobs (org_id, type, status, payload, created_at, completed_at)
		VALUES ($1, 'intelligence.sync', 'failed', '{"source_key":"rustsec"}'::jsonb, $2, $3)`,
		orgID, base, base.Add(time.Minute)); err != nil {
		t.Fatalf("insert failed job: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO jobs (org_id, type, status, payload, created_at, completed_at)
		VALUES ($1, 'intelligence.sync', 'succeeded', '{"source_key":"rustsec"}'::jsonb, $2, $3)`,
		orgID, base.Add(10*time.Minute), base.Add(11*time.Minute)); err != nil {
		t.Fatalf("insert succeeded job: %v", err)
	}
	// Stale failure (> 24h old) for another source: excluded from active 24h count.
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO jobs (org_id, type, status, payload, created_at, completed_at)
		VALUES ($1, 'intelligence.sync', 'failed', '{"source_key":"nvd"}'::jsonb, $2, $3)`,
		orgID, base.Add(-48*time.Hour), base.Add(-48*time.Hour)); err != nil {
		t.Fatalf("insert stale failed job: %v", err)
	}
	// Active unresolved recent failure for govulndb: must count once.
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO jobs (org_id, type, status, payload, created_at, completed_at)
		VALUES ($1, 'intelligence.sync', 'failed', '{"source_key":"govulndb"}'::jsonb, $2, $3)`,
		orgID, base.Add(20*time.Minute), base.Add(21*time.Minute)); err != nil {
		t.Fatalf("insert active failed job: %v", err)
	}

	counts, err := st.Counts(ctx, orgID)
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts["jobs_failed"] != 1 {
		t.Fatalf("jobs_failed = %d, want 1 (unresolved within 24h)", counts["jobs_failed"])
	}
	if counts["jobs_failed_total"] != 3 {
		t.Fatalf("jobs_failed_total = %d, want 3", counts["jobs_failed_total"])
	}
}
