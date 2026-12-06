//go:build dbtest

package store

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/google/uuid"
)

var (
	dbtestOnce  sync.Once
	dbtestStore *Store
	dbtestErr   error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if dbtestStore != nil {
		dbtestStore.Close()
	}
	os.Exit(code)
}

func openDBTestStore(t *testing.T) (*Store, context.Context) {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL_TEST")
	if dsn == "" {
		t.Skip("DATABASE_URL_TEST is not set")
	}
	ctx := context.Background()
	dbtestOnce.Do(func() {
		st, err := Open(ctx, dsn)
		if err != nil {
			dbtestErr = err
			return
		}
		if err := st.Migrate(ctx, dsn); err != nil {
			st.Close()
			dbtestErr = err
			return
		}
		dbtestStore = st
	})
	if dbtestErr != nil {
		t.Fatalf("open/migrate test database: %v", dbtestErr)
	}
	return dbtestStore, ctx
}

func newDBTestOrgAndUser(t *testing.T, st *Store, ctx context.Context) (uuid.UUID, uuid.UUID) {
	t.Helper()
	orgID := uuid.New()
	userID := uuid.New()
	suffix := uuid.NewString()[:8]
	if _, err := st.pool.Exec(ctx, `INSERT INTO orgs (id, slug, name) VALUES ($1,$2,$3)`,
		orgID, "dbtest-"+suffix, "dbtest-"+suffix); err != nil {
		t.Fatalf("insert test org: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO users (id, email, name, password_hash) VALUES ($1,$2,$3,$4)`,
		userID, "dbtest-"+suffix+"@example.invalid", "dbtest user", "unused"); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,'owner')`,
		orgID, userID); err != nil {
		t.Fatalf("insert test org member: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.pool.Exec(bg, `DELETE FROM update_runs WHERE org_id=$1`, orgID)
		_, _ = st.pool.Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, orgID)
		_, _ = st.pool.Exec(bg, `DELETE FROM orgs WHERE id=$1`, orgID)
		_, _ = st.pool.Exec(bg, `DELETE FROM users WHERE id=$1`, userID)
	})
	return orgID, userID
}

func newDBTestProject(t *testing.T, st *Store, ctx context.Context, orgID uuid.UUID, slugPrefix, status string) Project {
	t.Helper()
	suffix := uuid.NewString()[:8]
	slug := slugPrefix + "-" + suffix
	project, err := st.UpsertProject(ctx, Project{
		OrgID:         orgID,
		Slug:          slug,
		Name:          slug,
		Provider:      "github",
		RepoFullName:  "octo/" + slug,
		DefaultBranch: "main",
		Status:        status,
	})
	if err != nil {
		t.Fatalf("upsert test project: %v", err)
	}
	return project
}
