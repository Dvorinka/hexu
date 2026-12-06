//go:build dbtest

package api

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

func TestNotificationJobsCancelForMissingOrMalformedTargets(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	orgID := uuid.New()
	if _, err := st.Pool().Exec(ctx, `INSERT INTO orgs (id, slug, name) VALUES ($1,$2,$3)`, orgID, "notify-cancel-"+uuid.NewString()[:8], "notify cancel"); err != nil {
		t.Fatalf("insert org: %v", err)
	}
	t.Cleanup(func() { _, _ = st.Pool().Exec(ctx, `DELETE FROM orgs WHERE id=$1`, orgID) })
	server := &Server{Store: st}

	assertCancellation := func(name string, err error, want string) {
		t.Helper()
		var cancelled interface{ JobCancellation() bool }
		if !errors.As(err, &cancelled) || !cancelled.JobCancellation() {
			t.Fatalf("%s: got %T %v, want job cancellation", name, err, err)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: cancellation %q does not contain %q", name, err.Error(), want)
		}
	}

	missingScan := store.Job{OrgID: orgID, Payload: []byte(`{"scan_request_id":"` + uuid.NewString() + `","event_type":"scan.failed"}`)}
	assertCancellation("missing scan", server.performScanNotificationEvent(ctx, missingScan), "target no longer exists")
	malformedScan := store.Job{OrgID: orgID, Payload: []byte(`{"scan_request_id":`)}
	assertCancellation("malformed scan payload", server.performScanNotificationEvent(ctx, malformedScan), "permanently malformed")

	missingDelivery := store.Job{OrgID: orgID, Payload: []byte(`{"delivery_id":"` + uuid.NewString() + `"}`)}
	assertCancellation("missing delivery", server.performNotificationDelivery(ctx, missingDelivery), "target no longer exists")
	malformedDelivery := store.Job{OrgID: orgID, Payload: []byte(`{"delivery_id":`)}
	assertCancellation("malformed delivery payload", server.performNotificationDelivery(ctx, malformedDelivery), "permanently malformed")
}
