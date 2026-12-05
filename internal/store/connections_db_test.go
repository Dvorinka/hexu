//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

func openDBTestStore(t *testing.T) (*Store, context.Context) {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL_TEST")
	if dsn == "" {
		t.Skip("DATABASE_URL_TEST is not set")
	}
	ctx := context.Background()
	st, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	if err := st.Migrate(ctx, dsn); err != nil {
		st.Close()
		t.Fatalf("migrate test database: %v", err)
	}
	t.Cleanup(st.Close)
	return st, ctx
}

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
