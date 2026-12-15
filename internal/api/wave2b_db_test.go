//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/store"
)

func TestWave2BWebhookAdminReplayAuditAndJobGatingDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	_, memberEmail := seedMemberUserInOrg(t, st, ctx, owner.OrgID, password)
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), nil)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	memberCookie := sessionCookieFromLogin(t, srv, memberEmail, password)

	proj := seedUpdateProjectWithSnapshot(t, st, owner, "w2b-api-proj", false)

	// Seed a verified webhook delivery with a distinctive payload secret marker.
	delivery, _, enqueued, err := st.RecordWebhookDeliveryAndEnqueue(ctx, store.WebhookDelivery{
		OrgID: &owner.OrgID, Provider: "github", ScopeKey: uuid.NewString(),
		DeliveryID: "w2b-delivery-1", Event: "push",
		Payload:     json.RawMessage(`{"ref":"refs/heads/main","secret_marker":"DO_NOT_LEAK"}`),
		SignatureOK: true, Status: "received",
	}, "github.webhook.process", json.RawMessage(`{"event":"push"}`), 25)
	if err != nil || !enqueued {
		t.Fatalf("seed delivery err=%v enqueued=%v", err, enqueued)
	}
	// A project-scoped job whose payload must not leak to non-admins.
	job, err := st.EnqueueJob(ctx, owner.OrgID, &proj.ID, "project.inventory", json.RawMessage(`{"secret_marker":"JOB_SECRET"}`), 50)
	if err != nil {
		t.Fatalf("seed job: %v", err)
	}

	// Member list: summaries must not contain raw payloads.
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/webhook-deliveries?limit=5", nil, nil, memberCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("member list deliveries = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "DO_NOT_LEAK") {
		t.Fatalf("member webhook list leaked raw payload")
	}
	if strings.Contains(rec.Body.String(), `"payload"`) {
		t.Fatalf("member webhook list must use payload-free summaries: %s", rec.Body.String())
	}

	// Member cannot fetch the full delivery (admin-only route).
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/webhook-deliveries/"+delivery.ID.String(), nil, nil, memberCookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member get delivery = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	// Owner (admin) can.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/webhook-deliveries/"+delivery.ID.String(), nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "DO_NOT_LEAK") {
		t.Fatalf("owner get delivery = %d: %s", rec.Code, rec.Body.String())
	}

	// Member cannot replay.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/webhook-deliveries/"+delivery.ID.String()+"/replay", map[string]any{}, nil, memberCookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member replay = %d, want 403", rec.Code)
	}
	// Owner replay returns 202 with a job and writes an audit event.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/webhook-deliveries/"+delivery.ID.String()+"/replay",
		map[string]any{"idempotency_key": "replay-1", "note": "retry after outage"}, nil, ownerCookie)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("owner replay = %d: %s", rec.Code, rec.Body.String())
	}
	// Idempotent replay returns the same job.
	first := rec.Body.String()
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/webhook-deliveries/"+delivery.ID.String()+"/replay",
		map[string]any{"idempotency_key": "replay-1"}, nil, ownerCookie)
	if rec.Code != http.StatusAccepted || rec.Body.String() == first {
		// Same job id expected; body equality is a strong signal but job timestamps may differ in shape only by id.
		var a, b struct {
			Job struct {
				ID string `json:"id"`
			} `json:"job"`
		}
		_ = json.Unmarshal([]byte(first), &a)
		_ = json.Unmarshal(rec.Body.Bytes(), &b)
		if a.Job.ID == "" || a.Job.ID != b.Job.ID {
			t.Fatalf("idempotent replay must return same job: %s vs %s", first, rec.Body.String())
		}
	}
	var auditCount int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id=$1 AND action='webhook_delivery.replayed'`, owner.OrgID).Scan(&auditCount); err != nil {
		t.Fatalf("count replay audit: %v", err)
	}
	if auditCount < 1 {
		t.Fatalf("replay must write an audit event, count=%d", auditCount)
	}

	// Member job detail: payload redacted.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/jobs/"+job.ID.String(), nil, nil, memberCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("member get own job = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "JOB_SECRET") {
		t.Fatalf("member job detail leaked payload")
	}
	// Owner sees the payload.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/jobs/"+job.ID.String(), nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "JOB_SECRET") {
		t.Fatalf("owner get job = %d: %s", rec.Code, rec.Body.String())
	}

	// Cross-project gating: a second org's job is invisible to the owner.
	other := seedAuthOrgUser(t, st, ctx, password)
	otherProj := seedUpdateProjectWithSnapshot(t, st, other, "w2b-other-proj", false)
	otherJob, err := st.EnqueueJob(ctx, other.OrgID, &otherProj.ID, "project.inventory", json.RawMessage(`{"x":1}`), 50)
	if err != nil {
		t.Fatalf("seed other job: %v", err)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/jobs/"+otherJob.ID.String(), nil, nil, ownerCookie)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-org job = %d, want 404", rec.Code)
	}

	// Audit events: member forbidden, owner JSON + CSV with neutralization.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/audit-events", nil, nil, memberCookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member audit-events = %d, want 403", rec.Code)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/audit-events?action=webhook_delivery.replayed", nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "webhook_delivery.replayed") {
		t.Fatalf("owner audit-events = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/audit-events?format=csv", nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "action,subject") {
		t.Fatalf("owner audit csv = %d: %s", rec.Code, rec.Body.String())
	}

	// Compliance profile: honest missing_evidence for unscanned inventory is
	// acceptable output, and an unknown profile is rejected.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/reports/compliance?profile=cra", nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"profile":"cra"`) {
		t.Fatalf("compliance cra = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/reports/compliance?profile=bogus", nil, nil, ownerCookie)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("compliance bogus = %d, want 400", rec.Code)
	}
	_ = context.Background()
}
