//go:build dbtest

package store

import (
	"testing"

	"github.com/google/uuid"
)

func TestCancelJobDoesNotCountAsFailure(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID := uuid.New()
	if _, err := st.pool.Exec(ctx, `INSERT INTO orgs (id, slug, name) VALUES ($1,$2,$3)`, orgID, "job-cancel-"+uuid.NewString()[:8], "job cancel"); err != nil {
		t.Fatalf("insert org: %v", err)
	}
	t.Cleanup(func() { _, _ = st.pool.Exec(ctx, `DELETE FROM orgs WHERE id=$1`, orgID) })

	job, err := st.EnqueueJob(ctx, orgID, nil, "notification.scan_event", []byte(`{}`), 100)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	// Fencing requires a held lease: put the job in the claimed state.
	if _, err := st.pool.Exec(ctx, `UPDATE jobs SET status='running', lease_owner='test-executor', attempts=1 WHERE id=$1`, job.ID); err != nil {
		t.Fatalf("mark claimed: %v", err)
	}
	if err := st.CancelJob(ctx, job.ID, "test-executor", 1, "target no longer exists"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	var status, jobErr string
	var completed bool
	if err := st.pool.QueryRow(ctx, `SELECT status, error, completed_at IS NOT NULL FROM jobs WHERE id=$1`, job.ID).Scan(&status, &jobErr, &completed); err != nil {
		t.Fatalf("read cancelled job: %v", err)
	}
	if status != "cancelled" || jobErr != "target no longer exists" || !completed {
		t.Fatalf("cancelled job projection = %q %q completed=%v", status, jobErr, completed)
	}
}
