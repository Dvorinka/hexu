//go:build dbtest

package jobs

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/store"
)

// TestRunnerWakesOnNotify proves an idle worker (fallback poll far in the
// future) executes a newly enqueued job promptly after LISTEN/NOTIFY.
func TestRunnerWakesOnNotify(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL_TEST")
	if dsn == "" {
		t.Skip("DATABASE_URL_TEST is not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	orgID := uuid.New()
	if _, err := st.Pool().Exec(ctx, `INSERT INTO orgs (id, slug, name) VALUES ($1,$2,$3)`,
		orgID, "runner-notify-"+uuid.NewString()[:8], "runner notify"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.Pool().Exec(context.Background(), `DELETE FROM orgs WHERE id=$1`, orgID) })

	executed := make(chan uuid.UUID, 1)
	runner := NewWithOptions(st, zap.NewNop(), func(_ context.Context, job store.Job) error {
		select {
		case executed <- job.ID:
		default:
		}
		return nil
	}, time.Hour, HAOptions{InstanceID: "runner-notify-test", Concurrency: 1})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.Run(runCtx)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Log("runner did not stop within 5s")
		}
	}()

	// Wait until the listener is healthy so the wake path, not the poll, wins.
	deadline := time.Now().Add(5 * time.Second)
	for !runner.listenHealthy.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !runner.listenHealthy.Load() {
		t.Fatal("listen loop never became healthy")
	}

	start := time.Now()
	job, err := st.EnqueueJob(ctx, orgID, nil, "dbtest.runner-wake", json.RawMessage(`{}`), -950)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-executed:
		if got != job.ID {
			t.Fatalf("executed job %s, want %s", got, job.ID)
		}
		if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
			t.Fatalf("worker woke after %v, want <250ms via NOTIFY", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not execute enqueued job within 3s")
	}
}
