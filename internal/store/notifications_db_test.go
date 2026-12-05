//go:build dbtest

package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestScanNotificationLaneEndToEnd(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, projectID, scanID := uuid.New(), uuid.New(), uuid.New()
	suffix := uuid.NewString()[:8]
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO orgs (id, slug, name) VALUES ($1,$2,'notify')`, orgID, "notify-"+suffix)
	t.Cleanup(func() { _, _ = st.pool.Exec(context.Background(), `DELETE FROM orgs WHERE id=$1`, orgID) })
	exec(`INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name) VALUES ($1,$2,'p','p','github',$3)`, projectID, orgID, "o/"+suffix)
	exec(`INSERT INTO scan_requests (id, org_id, project_id, scan_type, target, engine, isolation, input_digest, idempotency_key, priority, timeout_seconds)
		VALUES ($1,$2,$3,'dependency-vulnerabilities','{}','{}','{}',$4,'k',100,60)`, scanID, orgID, projectID, strings.Repeat("a", 64))

	jobCount := func(jobType string) int {
		var n int
		if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE org_id=$1 AND type=$2`, orgID, jobType).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec(`UPDATE scan_requests SET status='running' WHERE id=$1`, scanID)
	if jobCount("notification.scan_event") != 0 {
		t.Fatal("non-terminal transition must not enqueue a notification")
	}
	exec(`UPDATE scan_requests SET status='succeeded' WHERE id=$1`, scanID)
	exec(`UPDATE scan_requests SET status='succeeded', updated_at=now() WHERE id=$1`, scanID)
	if got := jobCount("notification.scan_event"); got != 1 {
		t.Fatalf("terminal transition enqueued %d jobs, want exactly 1", got)
	}

	dest, err := st.CreateNotificationDestination(ctx, NotificationDestination{
		OrgID: orgID, Name: "hook", URL: "https://example.invalid/hook", PayloadMode: "generic", Enabled: true,
		SigningSecretCiphertext: []byte("c"), SigningSecretNonce: []byte("n"),
	})
	if err != nil {
		t.Fatalf("create destination: %v", err)
	}
	legacy, err := st.LegacyPlaintextNotificationURLs(ctx)
	if err != nil || len(legacy) != 1 || legacy[0].ID != dest.ID {
		t.Fatalf("legacy plaintext urls: %v %+v", err, legacy)
	}
	if err := st.SetNotificationDestinationURL(ctx, dest.ID, "https://example.invalid/...", []byte("ct"), []byte("nn")); err != nil {
		t.Fatalf("seal legacy url: %v", err)
	}
	if legacy, err = st.LegacyPlaintextNotificationURLs(ctx); err != nil || len(legacy) != 0 {
		t.Fatalf("sealed url must leave the legacy set: %v %+v", err, legacy)
	}
	if got, err := st.NotificationDestinationByID(ctx, orgID, dest.ID); err != nil || got.URL != "https://example.invalid/..." || string(got.URLCiphertext) != "ct" {
		t.Fatalf("sealed destination: %v %+v", err, got)
	}
	if _, err := st.CreateNotificationDestination(ctx, NotificationDestination{OrgID: orgID, Name: "hook", URL: "https://example.invalid/x", PayloadMode: "slack", Enabled: true}); err != ErrExists {
		t.Fatalf("duplicate destination name: got %v want ErrExists", err)
	}
	delivery := NotificationDelivery{OrgID: orgID, DestinationID: dest.ID, ScanRequestID: &scanID, EventType: "scan.succeeded", Severity: "info", Payload: []byte(`{"ok":true}`), MaxAttempts: 5}
	first, err := st.EnsureNotificationDelivery(ctx, delivery)
	if err != nil {
		t.Fatalf("ensure delivery: %v", err)
	}
	delivery.ID = uuid.Nil
	second, err := st.EnsureNotificationDelivery(ctx, delivery)
	if err != nil || second != first {
		t.Fatalf("repeat must be idempotent: %v %v %v", first, second, err)
	}
	if got := jobCount("notification.deliver"); got != 1 {
		t.Fatalf("deliver jobs = %d, want 1", got)
	}

	started := time.Now().UTC()
	code := 503
	next := started.Add(5 * time.Second)
	if err := st.RecordNotificationAttempt(ctx, first, 1, "retryable_failure", &code, "http status 503", "retrying", &next, started); err != nil {
		t.Fatalf("record retry: %v", err)
	}
	ok := 204
	if err := st.RecordNotificationAttempt(ctx, first, 2, "succeeded", &ok, "", "succeeded", nil, started); err != nil {
		t.Fatalf("record success: %v", err)
	}
	if err := st.RecordNotificationAttempt(ctx, first, 2, "succeeded", &ok, "", "succeeded", nil, started); err == nil {
		t.Fatal("duplicate attempt number must be rejected (append-only evidence)")
	}
	got, _, err := st.NotificationDeliveryByID(ctx, first)
	if err != nil || got.Status != "succeeded" || got.Attempts != 2 || got.ResponseStatus == nil || *got.ResponseStatus != 204 {
		t.Fatalf("delivery projection wrong: %+v %v", got, err)
	}
}
