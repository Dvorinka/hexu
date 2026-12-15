//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/store"
)

func TestSecurityFixLockfileRegenQueueDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)
	proj := seedUpdateProjectWithSnapshot(t, st, user, "w6b-lockfile", false)

	// Invalid patch (missing target_version) is rejected before queueing.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/updates/security-fix", map[string]any{
		"package_name": "express", "ecosystem": "npm", "source_path": "package-lock.json",
	}, nil, cookie)
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_target_patches" {
		t.Fatalf("missing target_version = %d (%s), want 400 invalid_target_patches", rec.Code, rec.Body.String())
	}

	// Single-patch form queues a lockfile-regen plan request.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/updates/security-fix", map[string]any{
		"package_name": "express", "ecosystem": "npm", "target_version": "4.21.2", "source_path": "package-lock.json",
	}, nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("security-fix queue = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		UpdateRequest store.UpdateRequest `json:"update_request"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode security-fix response: %v", err)
	}
	req := body.UpdateRequest
	if req.EngineName != "lockfile-regen" || req.Phase != "plan" || req.Status != "queued" {
		t.Fatalf("unexpected queued request: engine_name=%q phase=%q status=%q", req.EngineName, req.Phase, req.Status)
	}
	if len(req.TargetPatches) != 1 || req.TargetPatches[0].PackageName != "express" || req.TargetPatches[0].TargetVersion != "4.21.2" {
		t.Fatalf("target patches not persisted: %+v", req.TargetPatches)
	}
	var engine struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(req.Engine, &engine); err != nil || engine.Name != "lockfile-regen" {
		t.Fatalf("engine evidence = %+v err=%v, want lockfile-regen", engine, err)
	}

	// Store round-trip preserves engine_name/target_patches/plan_diff.
	stored, err := st.UpdateRequestByID(ctx, user.OrgID, req.ID)
	if err != nil {
		t.Fatalf("UpdateRequestByID: %v", err)
	}
	if stored.EngineName != "lockfile-regen" || len(stored.TargetPatches) != 1 || stored.PlanDiff != "" {
		t.Fatalf("store round-trip mismatch: %+v", stored)
	}

	// patches[] form on a second project.
	proj2 := seedUpdateProjectWithSnapshot(t, st, user, "w6b-lockfile2", false)
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj2.ID.String()+"/updates/security-fix", map[string]any{
		"patches": []map[string]any{
			{"package_name": "serde", "ecosystem": "cargo", "target_version": "1.0.219", "source_path": "Cargo.lock"},
			{"package_name": "golang.org/x/net", "ecosystem": "golang", "target_version": "0.38.0", "source_path": "go.sum"},
		},
	}, nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("patches[] queue = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var body2 struct {
		UpdateRequest store.UpdateRequest `json:"update_request"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body2); err != nil {
		t.Fatalf("decode patches[] response: %v", err)
	}
	if len(body2.UpdateRequest.TargetPatches) != 2 {
		t.Fatalf("expected 2 target patches, got %+v", body2.UpdateRequest.TargetPatches)
	}
}
