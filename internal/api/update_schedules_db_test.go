//go:build dbtest

package api

import (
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

func seedUpdateProjectWithSnapshot(t *testing.T, st *store.Store, user store.User, slugPrefix string, archived bool) store.Project {
	t.Helper()
	ctx := t.Context()
	slug := slugPrefix + "-" + uuid.NewString()[:8]
	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID:         user.OrgID,
		Slug:          slug,
		Name:          slug,
		Provider:      "github",
		RepoFullName:  "octo/" + slug,
		DefaultBranch: "main",
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	if archived {
		if _, err := st.Pool().Exec(ctx, `UPDATE projects SET archived=true WHERE id=$1`, proj.ID); err != nil {
			t.Fatalf("archive project: %v", err)
		}
	}
	size := int64(64)
	_, err = st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID:         user.OrgID,
		ProjectID:     proj.ID,
		Provider:      "github",
		DefaultBranch: "main",
		CommitSHA:     strings.Repeat("a", 40),
		TreeSHA:       "tree-" + uuid.NewString()[:8],
	}, []store.RepositoryFileEntry{
		{
			Path:      "package.json",
			EntryType: "blob",
			Mode:      "100644",
			SizeBytes: &size,
			BlobSHA:   strings.Repeat("b", 40),
			Ecosystem: "npm",
			FileKind:  "manifest",
		},
	})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	return proj
}

func TestUpdateScheduleAPIAndDueSchedulerDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	activeProj := seedUpdateProjectWithSnapshot(t, st, user, "sched-active", false)
	archivedProj := seedUpdateProjectWithSnapshot(t, st, user, "sched-archived", true)

	// 1. Initial GET returns update_schedule: null.
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+activeProj.ID.String()+"/update-schedule", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET initial update-schedule = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var initialBody struct {
		UpdateSchedule *store.UpdateSchedule `json:"update_schedule"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &initialBody); err != nil || initialBody.UpdateSchedule != nil {
		t.Fatalf("expected nil update_schedule, got %s (err=%v)", rec.Body.String(), err)
	}

	// 2. Validation rejections: interval, grouping, case-insensitive HostRules secrets, and plan engine_version.
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+activeProj.ID.String()+"/update-schedule", map[string]any{
		"interval_seconds": 60,
	}, nil, cookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_interval" {
		t.Fatalf("bad interval = %d (%s), want 400 invalid_interval", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+activeProj.ID.String()+"/update-schedule", map[string]any{
		"interval_seconds": 300,
		"grouping":         "package",
	}, nil, cookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_grouping" {
		t.Fatalf("bad grouping = %d (%s), want 400 invalid_grouping", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+activeProj.ID.String()+"/update-schedule", map[string]any{
		"interval_seconds": 300,
		"grouping":         "all",
		"policy":           map[string]any{"HostRules": []any{map[string]any{"hostType": "npm", "token": "secret"}}},
	}, nil, cookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_policy" {
		t.Fatalf("embedded HostRules secret = %d (%s), want 400 invalid_policy", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+activeProj.ID.String()+"/updates/plan", map[string]any{
		"engine_version": "39.0.0\nbad",
	}, nil, cookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_engine" {
		t.Fatalf("bad engine_version = %d (%s), want 400 invalid_engine", rec.Code, rec.Body.String())
	}

	// 3. Valid upsert sanitizes automerge/hooks and persists grouping/policy.
	putRec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+activeProj.ID.String()+"/update-schedule", map[string]any{
		"enabled":          true,
		"interval_seconds": 300,
		"grouping":         "all",
		"policy": map[string]any{
			"automerge":         true,
			"postUpgradeTasks":  map[string]any{"commands": []string{"id"}},
			"minimumReleaseAge": "7 days",
		},
	}, nil, cookie)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT update-schedule = %d, want 200: %s", putRec.Code, putRec.Body.String())
	}
	var putBody struct {
		UpdateSchedule       store.UpdateSchedule `json:"update_schedule"`
		SanitizationWarnings []string             `json:"sanitization_warnings"`
	}
	if err := json.Unmarshal(putRec.Body.Bytes(), &putBody); err != nil {
		t.Fatalf("decode PUT response: %v", err)
	}
	if len(putBody.SanitizationWarnings) < 2 || putBody.UpdateSchedule.Grouping != "all" {
		t.Fatalf("unexpected PUT schedule body: %+v", putBody)
	}
	var policyMap map[string]any
	if err := json.Unmarshal(putBody.UpdateSchedule.Policy, &policyMap); err != nil {
		t.Fatalf("decode stored policy: %v", err)
	}
	if policyMap["automerge"] != false || policyMap["minimumReleaseAge"] != "7 days" {
		t.Fatalf("unexpected sanitized schedule policy: %+v", policyMap)
	}

	// Also create a due schedule on the archived project; scheduler must skip it.
	archPut := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+archivedProj.ID.String()+"/update-schedule", map[string]any{
		"enabled":          true,
		"interval_seconds": 300,
		"grouping":         "ecosystem",
	}, nil, cookie)
	if archPut.Code != http.StatusOK {
		t.Fatalf("PUT archived update-schedule = %d: %s", archPut.Code, archPut.Body.String())
	}

	if _, err := st.Pool().Exec(ctx, `UPDATE update_schedules SET next_run_at = now() - interval '10 seconds' WHERE org_id=$1`, user.OrgID); err != nil {
		t.Fatalf("force schedules due: %v", err)
	}
	if err := srv.ProcessDueUpdateSchedules(ctx); err != nil {
		t.Fatalf("ProcessDueUpdateSchedules first pass: %v", err)
	}

	reqs, err := st.UpdateRequests(ctx, user.OrgID, &activeProj.ID, "", 10)
	if err != nil || len(reqs) != 1 {
		t.Fatalf("expected 1 enqueued update request for active project, got len=%d err=%v", len(reqs), err)
	}
	if reqs[0].Grouping != "all" || reqs[0].UpdateScheduleID == nil || *reqs[0].UpdateScheduleID != putBody.UpdateSchedule.ID || !strings.HasPrefix(reqs[0].IdempotencyKey, "update-schedule-") {
		t.Fatalf("unexpected scheduled update request: %+v", reqs[0])
	}
	archReqs, err := st.UpdateRequests(ctx, user.OrgID, &archivedProj.ID, "", 10)
	if err != nil || len(archReqs) != 0 {
		t.Fatalf("expected 0 update requests for archived project, got len=%d err=%v", len(archReqs), err)
	}

	// 4. Second due tick must dedupe while active request exists.
	if _, err := st.Pool().Exec(ctx, `UPDATE update_schedules SET next_run_at = now() - interval '10 seconds' WHERE id=$1`, putBody.UpdateSchedule.ID); err != nil {
		t.Fatalf("force active schedule due again: %v", err)
	}
	if err := srv.ProcessDueUpdateSchedules(ctx); err != nil {
		t.Fatalf("ProcessDueUpdateSchedules second pass: %v", err)
	}
	reqsAfter, err := st.UpdateRequests(ctx, user.OrgID, &activeProj.ID, "", 10)
	if err != nil || len(reqsAfter) != 1 {
		t.Fatalf("expected active request dedupe to keep count=1, got %d (err=%v)", len(reqsAfter), err)
	}

	// 5. GET schedule reflects recorded last_update_request_id and clean last_error.
	getRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+activeProj.ID.String()+"/update-schedule", nil, nil, cookie)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET updated schedule = %d: %s", getRec.Code, getRec.Body.String())
	}
	var afterBody struct {
		UpdateSchedule *store.UpdateSchedule `json:"update_schedule"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &afterBody); err != nil || afterBody.UpdateSchedule == nil {
		t.Fatalf("decode updated schedule: %v", err)
	}
	if afterBody.UpdateSchedule.LastUpdateRequestID == nil || *afterBody.UpdateSchedule.LastUpdateRequestID != reqs[0].ID || afterBody.UpdateSchedule.LastError != "" || afterBody.UpdateSchedule.LastEnqueuedAt == nil {
		t.Fatalf("schedule outcome metadata missing: %+v", afterBody.UpdateSchedule)
	}
}
