//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

func openAPIDBTestStore(t *testing.T) (*store.Store, context.Context) {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL_TEST")
	if dsn == "" {
		t.Skip("DATABASE_URL_TEST is not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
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

func TestUnknownProjectPushQueuesTargetedSync(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	orgID := uuid.New()
	userID := uuid.New()
	suffix := uuid.NewString()[:8]
	if _, err := st.Pool().Exec(ctx, `INSERT INTO orgs (id, slug, name) VALUES ($1,$2,$3)`, orgID, "dbtest-"+suffix, "dbtest"); err != nil {
		t.Fatalf("insert org: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM orgs WHERE id=$1`, orgID)
	})
	if _, err := st.Pool().Exec(ctx, `INSERT INTO users (id, email, name, password_hash) VALUES ($1,$2,$3,$4)`, userID, "dbtest-"+suffix+"@example.invalid", "dbtest", "unused"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	app, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: orgID, AppID: time.Now().UnixNano(), Slug: "dbtest-app", Name: "dbtest app",
		PEMCiphertext: []byte("pem"), PEMNonce: []byte("pem-nonce"),
		SecretCiphertext: []byte("secret"), SecretNonce: []byte("secret-nonce"),
		HTMLURL: "https://example.invalid/app", CreatedBy: userID,
	})
	if err != nil {
		t.Fatalf("put github app: %v", err)
	}
	installationID := time.Now().UnixNano()
	if _, err := st.UpsertInstallationConnection(ctx, orgID, app.ID, installationID, "octo", "User", "selected", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("upsert installation: %v", err)
	}

	sha := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	body := []byte(fmt.Sprintf(`{
		"ref":"refs/heads/main",
		"after":%q,
		"repository":{"full_name":"octo/unknown","default_branch":"main"},
		"installation":{"id":%d}
	}`, sha, installationID))
	server := &Server{Store: st}
	status, detail := server.processPushEvent(ctx, orgID, body)
	if status != "processed" {
		t.Fatalf("unknown project push was not processed: %s %s", status, detail)
	}
	var payload connectionSyncPayload
	row := st.Pool().QueryRow(ctx, `SELECT payload FROM jobs WHERE org_id=$1 AND type='connection.sync' ORDER BY created_at DESC LIMIT 1`, orgID)
	var raw []byte
	if err := row.Scan(&raw); err != nil {
		t.Fatalf("targeted connection sync was not queued: %v", err)
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("connection sync payload is invalid: %v", err)
	}
	if payload.InventoryTarget == nil {
		t.Fatalf("connection sync payload did not preserve pushed commit: %s", raw)
	}
	if payload.InventoryTarget.RepoFullName != "octo/unknown" || payload.InventoryTarget.Branch != "main" || payload.InventoryTarget.TargetCommitSHA != sha {
		t.Fatalf("inventory target mismatch: %+v", payload.InventoryTarget)
	}

	body = []byte(fmt.Sprintf(`{
		"ref":"refs/heads/feature",
		"after":%q,
		"repository":{"full_name":"octo/other-unknown","default_branch":"main"},
		"installation":{"id":%d}
	}`, sha, installationID))
	status, detail = server.processPushEvent(ctx, orgID, body)
	if status != "ignored" {
		t.Fatalf("non-default branch push was not ignored: %s %s", status, detail)
	}
}
