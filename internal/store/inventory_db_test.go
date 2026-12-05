//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

func inventoryPayload(projectID uuid.UUID, target string) []byte {
	payload := map[string]string{"project_id": projectID.String()}
	if target != "" {
		payload["target_commit_sha"] = target
	}
	encoded, _ := json.Marshal(payload)
	return encoded
}

func TestInventoryJobsDeduplicateByImmutableTarget(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID := uuid.New()
	suffix := uuid.NewString()[:8]
	if _, err := st.pool.Exec(ctx, `INSERT INTO orgs (id, slug, name) VALUES ($1,$2,$3)`, orgID, "dbtest-"+suffix, "dbtest"); err != nil {
		t.Fatalf("insert org: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM orgs WHERE id=$1`, orgID)
	})
	project, err := st.UpsertProject(ctx, Project{
		OrgID: orgID, Slug: "inventory-target-" + suffix, Name: "inventory target",
		Provider: "github", RepoFullName: "octo/inventory-target-" + suffix,
		DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("upsert project: %v", err)
	}
	targetA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	targetB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	first, enqueued, err := st.EnqueueInventoryJob(ctx, orgID, project.ID, inventoryPayload(project.ID, targetA), 60)
	if err != nil || !enqueued {
		t.Fatalf("first target enqueue=%v err=%v", enqueued, err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE jobs SET status='running', started_at=now() WHERE id=$1`, first.ID); err != nil {
		t.Fatalf("mark first inventory running: %v", err)
	}

	second, enqueued, err := st.EnqueueInventoryJob(ctx, orgID, project.ID, inventoryPayload(project.ID, targetB), 60)
	if err != nil || !enqueued {
		t.Fatalf("distinct target was deduped behind active inventory: enqueue=%v err=%v", enqueued, err)
	}
	if second.ID == first.ID {
		t.Fatal("distinct target reused the running inventory job")
	}
	repeated, enqueued, err := st.EnqueueInventoryJob(ctx, orgID, project.ID, inventoryPayload(project.ID, targetA), 60)
	if err != nil {
		t.Fatalf("repeat target lookup: %v", err)
	}
	if enqueued || repeated.ID != first.ID {
		t.Fatalf("same target did not dedupe to the active job: enqueue=%v job=%+v want %s", enqueued, repeated, first.ID)
	}
	if err := st.FailJob(ctx, first.ID, "transient inventory failure", true, 0); err != nil {
		t.Fatalf("targeted inventory retry must not conflict with a distinct queued target: %v", err)
	}
	var counts struct {
		a int
		b int
	}
	if err := st.pool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (WHERE payload->>'target_commit_sha'=$2),
			count(*) FILTER (WHERE payload->>'target_commit_sha'=$3)
		FROM jobs
		WHERE org_id=$1 AND project_id=$4 AND type='project.inventory' AND status IN ('queued','running')`,
		orgID, targetA, targetB, project.ID).Scan(&counts.a, &counts.b); err != nil {
		t.Fatalf("count active targeted inventory jobs: %v", err)
	}
	if counts.a != 1 || counts.b != 1 {
		t.Fatalf("active targeted inventory counts=(%d,%d), want exactly (1,1)", counts.a, counts.b)
	}
}
