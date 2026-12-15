//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"errors"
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
	if _, err := st.pool.Exec(ctx, `UPDATE jobs SET status='running', lease_owner='test-executor', attempts=1 WHERE id=$1`, first.ID); err != nil {
		t.Fatalf("mark first inventory job claimed: %v", err)
	}
	if err := st.FailJob(ctx, first.ID, "test-executor", 1, "transient inventory failure", true, 0); err != nil {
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

func TestIaCConfigCandidateResolutionSurvivesSnapshotRefresh(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "iac-inventory", "active")
	snapshot := RepositorySnapshot{
		OrgID: orgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: "cccccccccccccccccccccccccccccccccccccccc", TreeSHA: "dddddddddddddddddddddddddddddddddddddddd",
	}
	entries := []RepositoryFileEntry{
		{SnapshotID: uuid.Nil, Path: "deploy/app.yaml", EntryType: "blob", Mode: "100644", SizeBytes: int64Ptr(32), BlobSHA: "a", FileKind: "config-candidate"},
		{SnapshotID: uuid.Nil, Path: "src/config.yaml", EntryType: "blob", Mode: "100644", SizeBytes: int64Ptr(32), BlobSHA: "b", FileKind: "other"},
		{SnapshotID: uuid.Nil, Path: "terraform/main.tf", EntryType: "blob", Mode: "100644", SizeBytes: int64Ptr(32), BlobSHA: "c", FileKind: "config", ConfigType: "terraform"},
	}
	stored, err := st.PutRepositorySnapshot(ctx, snapshot, entries)
	if err != nil {
		t.Fatalf("put inventory snapshot: %v", err)
	}
	candidates, err := st.RepositoryDependencyEntries(ctx, orgID, stored.ID)
	if err != nil {
		t.Fatalf("list inventory entries: %v", err)
	}
	var candidateID uuid.UUID
	for _, entry := range candidates {
		if entry.Path == "deploy/app.yaml" {
			candidateID = entry.ID
		}
	}
	if candidateID == uuid.Nil {
		t.Fatal("candidate entry was not returned")
	}
	if err := st.ResolveConfigCandidate(ctx, candidateID, "config", "kubernetes"); err != nil {
		t.Fatalf("resolve config candidate: %v", err)
	}
	for i := range entries {
		entries[i].SnapshotID = stored.ID
	}
	if _, err := st.PutRepositorySnapshot(ctx, snapshot, entries); err != nil {
		t.Fatalf("refresh immutable inventory snapshot: %v", err)
	}
	refreshed, err := st.RepositoryDependencyEntries(ctx, orgID, stored.ID)
	if err != nil {
		t.Fatalf("list refreshed inventory entries: %v", err)
	}
	byPath := map[string]RepositoryFileEntry{}
	for _, entry := range refreshed {
		byPath[entry.Path] = entry
	}
	if got := byPath["deploy/app.yaml"]; got.FileKind != "config" || got.ConfigType != "kubernetes" {
		t.Fatalf("confirmed candidate was not preserved across refresh: %+v", got)
	}
	if got := byPath["terraform/main.tf"]; got.FileKind != "config" || got.ConfigType != "terraform" {
		t.Fatalf("terraform input was not preserved: %+v", got)
	}
	if err := st.ResolveConfigCandidate(ctx, candidateID, "other", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("re-resolving a confirmed candidate error=%v, want conflict", err)
	}
}

func int64Ptr(v int64) *int64 { return &v }
