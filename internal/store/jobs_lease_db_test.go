//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestJobLeaseFencingRejectsStaleExecutor(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgA, _ := newDBTestOrgAndUser(t, st, ctx)
	// Negative priority so this test claims its own job first.
	job, err := st.EnqueueJob(ctx, orgA, nil, "dbtest.fence", json.RawMessage(`{}`), -900)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	claimed, err := st.ClaimJobWithLease(ctx, "owner-a", time.Minute)
	if err != nil || claimed.ID != job.ID {
		t.Fatalf("claim: %v job=%v want %s", err, claimed.ID, job.ID)
	}
	// A different owner cannot finish it.
	if err := st.FinishJob(ctx, job.ID, "owner-b", claimed.Attempts); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale owner FinishJob err = %v, want ErrConflict", err)
	}
	// The right owner with the wrong attempt count cannot either.
	if err := st.FailJob(ctx, job.ID, "owner-a", claimed.Attempts+1, "boom", false, 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale attempt FailJob err = %v, want ErrConflict", err)
	}
	got, err := st.JobByID(ctx, orgA, job.ID)
	if err != nil || got.Status != "running" {
		t.Fatalf("job after stale writes: %+v err=%v, want still running", got, err)
	}
	// The lease holder finishes cleanly.
	if err := st.FinishJob(ctx, job.ID, claimed.LeaseOwner, claimed.Attempts); err != nil {
		t.Fatalf("holder FinishJob: %v", err)
	}
}

func TestEnqueueJobNotifiesListeners(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgA, _ := newDBTestOrgAndUser(t, st, ctx)
	conn, err := st.pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()
	if _, err := conn.Conn().PgConn().Exec(ctx, "LISTEN "+JobNotifyChannel).ReadAll(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	if _, err := st.EnqueueJob(ctx, orgA, nil, "dbtest.notify", json.RawMessage(`{}`), 100); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := conn.Conn().PgConn().WaitForNotification(waitCtx); err != nil {
		t.Fatalf("wait for notification: %v", err)
	}
}

// Raw INSERTs bypass EnqueueJob's application-side notify; the
// jobs_wake_on_insert trigger (migration 0053) must still wake listeners.
func TestRawJobInsertNotifiesListeners(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgA, _ := newDBTestOrgAndUser(t, st, ctx)
	conn, err := st.pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()
	if _, err := conn.Conn().PgConn().Exec(ctx, "LISTEN "+JobNotifyChannel).ReadAll(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO jobs (org_id, type, payload, priority)
		VALUES ($1, 'dbtest.raw-notify', '{}'::jsonb, 100)`, orgA); err != nil {
		t.Fatalf("raw insert: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := conn.Conn().PgConn().WaitForNotification(waitCtx); err != nil {
		t.Fatalf("wait for notification: %v", err)
	}
}
