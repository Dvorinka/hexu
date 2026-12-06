//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

func TestUpdateOrchestrationLifecycleAndApprovalGates(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	proj := newDBTestProject(t, st, ctx, orgID, "update-proj", "active")

	hashRaw := sha256.Sum256([]byte("update-worker-" + uuid.NewString()))
	worker, err := st.CreateUpdateWorker(ctx, UpdateWorker{
		OrgID:        orgID,
		Name:         "renovate-worker-" + uuid.NewString()[:8],
		TokenHash:    hex.EncodeToString(hashRaw[:]),
		TokenPrefix:  "hexu_upd",
		Capabilities: json.RawMessage(`{"phases":["plan","apply"]}`),
		RegisteredBy: &userID,
	})
	if err != nil {
		t.Fatalf("CreateUpdateWorker: %v", err)
	}

	commitSHA := strings.Repeat("a", 40)
	engine := updatecontract.EngineSpec{Name: "renovate", Version: "39.0.0", PolicySHA256: strings.Repeat("b", 64)}
	planIso := updatecontract.DefaultIsolation(updatecontract.PhasePlan)
	digest, err := updatecontract.WorkEnvelope{
		Contract:  updatecontract.Version,
		OrgID:     orgID,
		ProjectID: proj.ID,
		CommitSHA: commitSHA,
		Engine:    engine,
		Isolation: planIso,
	}.ComputeInputDigest()
	if err != nil {
		t.Fatalf("ComputeInputDigest: %v", err)
	}
	engJSON, _ := json.Marshal(engine)
	isoJSON, _ := json.Marshal(planIso)
	req, err := st.CreateUpdatePlanRequest(ctx, UpdateRequest{
		ID:             uuid.New(),
		OrgID:          orgID,
		ProjectID:      proj.ID,
		CommitSHA:      commitSHA,
		Engine:         engJSON,
		Policy:         json.RawMessage(`{"automerge":false}`),
		Isolation:      isoJSON,
		InputDigest:    digest,
		IdempotencyKey: "upd-test-" + uuid.NewString(),
		RequestedBy:    &userID,
	})
	if err != nil {
		t.Fatalf("CreateUpdatePlanRequest: %v", err)
	}

	planRun, planWork, err := st.ClaimUpdateRun(ctx, worker)
	if err != nil {
		t.Fatalf("ClaimUpdateRun plan: %v", err)
	}
	if planWork.Phase != updatecontract.PhasePlan || planWork.Isolation.CredentialMode != "none" || !planWork.Isolation.AutomergeForbidden {
		t.Fatalf("unexpected plan work envelope: %+v", planWork)
	}

	planArtifact := updatecontract.PlanArtifact{
		Schema: updatecontract.PlanArtifactSchema,
		Candidates: []updatecontract.PlanCandidate{
			{PackageName: "express", Ecosystem: "npm", FromVersion: "4.18.0", ToVersion: "4.21.0", UpdateType: "minor", Branch: "renovate/express-4.x", SourcePath: "package.json"},
		},
		Warnings: []string{},
	}
	planDigest, err := planArtifact.ComputePlanDigest()
	if err != nil {
		t.Fatalf("ComputePlanDigest: %v", err)
	}
	now := time.Now().UTC()
	if err := st.CompleteUpdateRun(ctx, worker, updatecontract.ResultEnvelope{
		Contract:        updatecontract.Version,
		UpdateRequestID: req.ID,
		UpdateRunID:     planRun.ID,
		OrgID:           orgID,
		Phase:           updatecontract.PhasePlan,
		InputDigest:     planWork.InputDigest,
		Status:          updatecontract.ResultSucceeded,
		Engine:          engine,
		StartedAt:       now.Add(-time.Second),
		FinishedAt:      now,
		PlanDigest:      planDigest,
		Plan:            &planArtifact,
	}); err != nil {
		t.Fatalf("CompleteUpdateRun plan: %v", err)
	}

	// Gate 2 check A: proposed plan CANNOT be claimed as apply before explicit approval.
	if _, _, err := st.ClaimUpdateRun(ctx, worker); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unapproved proposal must not be claimable, got err=%v", err)
	}

	// Gate 2 check B: approving with mismatched plan_digest fails ErrConflict.
	if _, err := st.ApproveUpdateRequest(ctx, orgID, req.ID, userID, strings.Repeat("f", 64), "wrong digest"); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched plan_digest approval err=%v, want ErrConflict", err)
	}

	// Approve with exact plan_digest -> transitions to phase=apply, status=approved.
	approvedReq, err := st.ApproveUpdateRequest(ctx, orgID, req.ID, userID, planDigest, "looks safe")
	if err != nil {
		t.Fatalf("ApproveUpdateRequest exact: %v", err)
	}
	if approvedReq.Phase != "apply" || approvedReq.Status != "approved" || approvedReq.ApprovedPlanDigest != planDigest {
		t.Fatalf("unexpected approved request: %+v", approvedReq)
	}

	applyRun, applyWork, err := st.ClaimUpdateRun(ctx, worker)
	if err != nil {
		t.Fatalf("ClaimUpdateRun apply: %v", err)
	}
	if applyWork.Phase != updatecontract.PhaseApply || applyWork.ApprovedPlanDigest != planDigest || applyWork.Isolation.CredentialMode != "brokered-pr-write" {
		t.Fatalf("unexpected apply work envelope: %+v", applyWork)
	}

	// Tampered plan_digest on apply completion must be rejected.
	if err := st.CompleteUpdateRun(ctx, worker, updatecontract.ResultEnvelope{
		Contract:        updatecontract.Version,
		UpdateRequestID: req.ID,
		UpdateRunID:     applyRun.ID,
		OrgID:           orgID,
		Phase:           updatecontract.PhaseApply,
		InputDigest:     applyWork.InputDigest,
		Status:          updatecontract.ResultSucceeded,
		Engine:          engine,
		StartedAt:       now,
		FinishedAt:      now.Add(time.Second),
		PlanDigest:      strings.Repeat("0", 64),
		PullRequest:     &updatecontract.PullRequestEvidence{Number: 1, URL: "https://github.com/octo/repo/pull/1", HeadSHA: commitSHA, Branch: "renovate/express-4.x"},
	}); err == nil {
		t.Fatal("tampered apply plan_digest must fail")
	}

	if err := st.CompleteUpdateRun(ctx, worker, updatecontract.ResultEnvelope{
		Contract:        updatecontract.Version,
		UpdateRequestID: req.ID,
		UpdateRunID:     applyRun.ID,
		OrgID:           orgID,
		Phase:           updatecontract.PhaseApply,
		InputDigest:     applyWork.InputDigest,
		Status:          updatecontract.ResultSucceeded,
		Engine:          engine,
		StartedAt:       now,
		FinishedAt:      now.Add(time.Second),
		PlanDigest:      planDigest,
		PullRequest:     &updatecontract.PullRequestEvidence{Number: 12, URL: "https://github.com/octo/repo/pull/12", HeadSHA: commitSHA, Branch: "renovate/express-4.x"},
	}); err != nil {
		t.Fatalf("CompleteUpdateRun apply: %v", err)
	}
	finalReq, err := st.UpdateRequestByID(ctx, orgID, req.ID)
	if err != nil || finalReq.Status != "pr_opened" || finalReq.PRNumber == nil || *finalReq.PRNumber != 12 {
		t.Fatalf("unexpected final update request: %+v err=%v", finalReq, err)
	}
	runs, err := st.UpdateRunsForRequest(ctx, orgID, req.ID)
	if err != nil || len(runs) != 2 || runs[0].Phase != "plan" || runs[1].Phase != "apply" {
		t.Fatalf("unexpected UpdateRunsForRequest: %+v err=%v", runs, err)
	}
}

func TestUpdateGroupingAndScheduleLifecycle(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	activeProj := newDBTestProject(t, st, ctx, orgID, "update-group-active", "active")
	archivedProj := newDBTestProject(t, st, ctx, orgID, "update-group-archived", "active")
	if _, err := st.pool.Exec(ctx, `UPDATE projects SET archived=true WHERE id=$1`, archivedProj.ID); err != nil {
		t.Fatalf("archive project: %v", err)
	}

	hashRaw := sha256.Sum256([]byte("update-worker-group-" + uuid.NewString()))
	worker, err := st.CreateUpdateWorker(ctx, UpdateWorker{
		OrgID:        orgID,
		Name:         "renovate-group-" + uuid.NewString()[:8],
		TokenHash:    hex.EncodeToString(hashRaw[:]),
		TokenPrefix:  "hexu_upd",
		Capabilities: json.RawMessage(`{"phases":["plan","apply"]}`),
		RegisteredBy: &userID,
	})
	if err != nil {
		t.Fatalf("CreateUpdateWorker: %v", err)
	}

	policyJSON := json.RawMessage(`{"automerge":false,"minimumReleaseAge":"7 days"}`)
	past := time.Now().UTC().Add(-time.Minute)
	activeSched, err := st.UpsertUpdateSchedule(ctx, UpdateSchedule{
		OrgID:           orgID,
		ProjectID:       activeProj.ID,
		Enabled:         true,
		IntervalSeconds: 300,
		EngineVersion:   "39.0.0",
		Policy:          policyJSON,
		Grouping:        string(updatecontract.GroupingEcosystem),
		NextRunAt:       past,
		CreatedBy:       &userID,
	})
	if err != nil {
		t.Fatalf("UpsertUpdateSchedule active: %v", err)
	}
	archivedSched, err := st.UpsertUpdateSchedule(ctx, UpdateSchedule{
		OrgID:           orgID,
		ProjectID:       archivedProj.ID,
		Enabled:         true,
		IntervalSeconds: 300,
		EngineVersion:   "39.0.0",
		Policy:          policyJSON,
		Grouping:        string(updatecontract.GroupingAll),
		NextRunAt:       past,
		CreatedBy:       &userID,
	})
	if err != nil {
		t.Fatalf("UpsertUpdateSchedule archived: %v", err)
	}

	due, err := st.DueUpdateSchedules(ctx, time.Now().UTC(), 100)
	if err != nil {
		t.Fatalf("DueUpdateSchedules: %v", err)
	}
	var sawActive, sawArchived bool
	for _, s := range due {
		if s.ID == activeSched.ID {
			sawActive = true
		}
		if s.ID == archivedSched.ID {
			sawArchived = true
		}
	}
	if !sawActive || sawArchived {
		t.Fatalf("DueUpdateSchedules active=%v archived=%v (want active=true archived=false)", sawActive, sawArchived)
	}

	commitSHA := strings.Repeat("c", 40)
	policySum := sha256.Sum256(policyJSON)
	engine := updatecontract.EngineSpec{Name: "renovate", Version: "39.0.0", PolicySHA256: hex.EncodeToString(policySum[:])}
	planIso := updatecontract.DefaultIsolation(updatecontract.PhasePlan)
	digest, err := updatecontract.WorkEnvelope{
		Contract:  updatecontract.Version,
		OrgID:     orgID,
		ProjectID: activeProj.ID,
		CommitSHA: commitSHA,
		Engine:    engine,
		Isolation: planIso,
		Grouping:  updatecontract.GroupingEcosystem,
	}.ComputeInputDigest()
	if err != nil {
		t.Fatalf("ComputeInputDigest: %v", err)
	}
	engJSON, _ := json.Marshal(engine)
	isoJSON, _ := json.Marshal(planIso)
	req, err := st.CreateUpdatePlanRequest(ctx, UpdateRequest{
		ID:               uuid.New(),
		OrgID:            orgID,
		ProjectID:        activeProj.ID,
		CommitSHA:        commitSHA,
		Engine:           engJSON,
		Policy:           policyJSON,
		Isolation:        isoJSON,
		InputDigest:      digest,
		IdempotencyKey:   "upd-sched-" + uuid.NewString(),
		Grouping:         string(updatecontract.GroupingEcosystem),
		UpdateScheduleID: &activeSched.ID,
		RequestedBy:      &userID,
	})
	if err != nil {
		t.Fatalf("CreateUpdatePlanRequest: %v", err)
	}
	if err := st.AdvanceUpdateSchedule(ctx, activeSched.ID, time.Now().UTC().Add(5*time.Minute), &req.ID, ""); err != nil {
		t.Fatalf("AdvanceUpdateSchedule: %v", err)
	}
	loadedSched, err := st.UpdateScheduleForProject(ctx, orgID, activeProj.ID)
	if err != nil || loadedSched.LastUpdateRequestID == nil || *loadedSched.LastUpdateRequestID != req.ID || loadedSched.LastEnqueuedAt == nil {
		t.Fatalf("unexpected UpdateScheduleForProject after advance: %+v err=%v", loadedSched, err)
	}
	if activeReq, err := st.ActiveUpdateRequestForProject(ctx, orgID, activeProj.ID); err != nil || activeReq.ID != req.ID {
		t.Fatalf("ActiveUpdateRequestForProject = %+v, err=%v", activeReq, err)
	}

	planRun, planWork, err := st.ClaimUpdateRun(ctx, worker)
	if err != nil {
		t.Fatalf("ClaimUpdateRun plan: %v", err)
	}
	if planWork.Grouping != updatecontract.GroupingEcosystem || !strings.Contains(string(planWork.Policy), "minimumReleaseAge") {
		t.Fatalf("claimed envelope missing grouping or policy: %+v", planWork)
	}

	now := time.Now().UTC()
	ungroupedPlan := updatecontract.PlanArtifact{
		Schema: updatecontract.PlanArtifactSchema,
		Candidates: []updatecontract.PlanCandidate{
			{PackageName: "express", Ecosystem: "npm", FromVersion: "4.18.0", ToVersion: "4.21.0", UpdateType: "minor", Branch: "renovate/express", SourcePath: "package.json"},
		},
	}
	ungroupedDigest, _ := ungroupedPlan.ComputePlanDigest()
	if err := st.CompleteUpdateRun(ctx, worker, updatecontract.ResultEnvelope{
		Contract:        updatecontract.Version,
		UpdateRequestID: req.ID,
		UpdateRunID:     planRun.ID,
		OrgID:           orgID,
		Phase:           updatecontract.PhasePlan,
		InputDigest:     planWork.InputDigest,
		Status:          updatecontract.ResultSucceeded,
		Engine:          engine,
		StartedAt:       now.Add(-time.Second),
		FinishedAt:      now,
		PlanDigest:      ungroupedDigest,
		Plan:            &ungroupedPlan,
	}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected ungrouped plan under ecosystem policy to fail with mismatch, got err=%v", err)
	}

	mixedPlan := updatecontract.PlanArtifact{
		Schema: updatecontract.PlanArtifactSchema,
		Candidates: []updatecontract.PlanCandidate{
			{PackageName: "express", Ecosystem: "npm", FromVersion: "4.18.0", ToVersion: "4.21.0", UpdateType: "minor", Branch: "renovate/shared", SourcePath: "package.json", GroupName: "shared"},
			{PackageName: "golang.org/x/net", Ecosystem: "golang", FromVersion: "0.20.0", ToVersion: "0.33.0", UpdateType: "minor", Branch: "renovate/shared", SourcePath: "go.mod", GroupName: "shared"},
		},
	}
	mixedDigest, _ := mixedPlan.ComputePlanDigest()
	if err := st.CompleteUpdateRun(ctx, worker, updatecontract.ResultEnvelope{
		Contract:        updatecontract.Version,
		UpdateRequestID: req.ID,
		UpdateRunID:     planRun.ID,
		OrgID:           orgID,
		Phase:           updatecontract.PhasePlan,
		InputDigest:     planWork.InputDigest,
		Status:          updatecontract.ResultSucceeded,
		Engine:          engine,
		StartedAt:       now.Add(-time.Second),
		FinishedAt:      now,
		PlanDigest:      mixedDigest,
		Plan:            &mixedPlan,
	}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected cross-ecosystem group under ecosystem policy to fail, got err=%v", err)
	}

	validPlan := updatecontract.PlanArtifact{
		Schema: updatecontract.PlanArtifactSchema,
		Candidates: []updatecontract.PlanCandidate{
			{PackageName: "express", Ecosystem: "npm", FromVersion: "4.18.0", ToVersion: "4.21.0", UpdateType: "minor", Branch: "renovate/npm-deps", SourcePath: "package.json", GroupName: "npm-dependencies"},
			{PackageName: "golang.org/x/net", Ecosystem: "golang", FromVersion: "0.20.0", ToVersion: "0.33.0", UpdateType: "minor", Branch: "renovate/go-deps", SourcePath: "go.mod", GroupName: "go-dependencies"},
		},
	}
	validDigest, err := validPlan.ComputePlanDigest()
	if err != nil {
		t.Fatalf("ComputePlanDigest valid: %v", err)
	}
	if err := st.CompleteUpdateRun(ctx, worker, updatecontract.ResultEnvelope{
		Contract:        updatecontract.Version,
		UpdateRequestID: req.ID,
		UpdateRunID:     planRun.ID,
		OrgID:           orgID,
		Phase:           updatecontract.PhasePlan,
		InputDigest:     planWork.InputDigest,
		Status:          updatecontract.ResultSucceeded,
		Engine:          engine,
		StartedAt:       now.Add(-time.Second),
		FinishedAt:      now,
		PlanDigest:      validDigest,
		Plan:            &validPlan,
	}); err != nil {
		t.Fatalf("CompleteUpdateRun valid grouped plan: %v", err)
	}

	approvedReq, err := st.ApproveUpdateRequest(ctx, orgID, req.ID, userID, validDigest, "grouped ok")
	if err != nil {
		t.Fatalf("ApproveUpdateRequest: %v", err)
	}
	applyRun, applyWork, err := st.ClaimUpdateRun(ctx, worker)
	if err != nil {
		t.Fatalf("ClaimUpdateRun apply with grouping: %v", err)
	}
	if applyWork.Grouping != updatecontract.GroupingEcosystem || applyWork.InputDigest != approvedReq.InputDigest {
		t.Fatalf("apply work grouping/digest mismatch: %+v vs req=%+v", applyWork, approvedReq)
	}
	if err := st.CompleteUpdateRun(ctx, worker, updatecontract.ResultEnvelope{
		Contract:        updatecontract.Version,
		UpdateRequestID: req.ID,
		UpdateRunID:     applyRun.ID,
		OrgID:           orgID,
		Phase:           updatecontract.PhaseApply,
		InputDigest:     applyWork.InputDigest,
		Status:          updatecontract.ResultSucceeded,
		Engine:          engine,
		StartedAt:       now,
		FinishedAt:      now.Add(time.Second),
		PlanDigest:      validDigest,
		PullRequest:     &updatecontract.PullRequestEvidence{Number: 99, URL: "https://github.com/octo/repo/pull/99", HeadSHA: commitSHA, Branch: "renovate/npm-deps"},
	}); err != nil {
		t.Fatalf("CompleteUpdateRun apply: %v", err)
	}
	if _, err := st.ActiveUpdateRequestForProject(ctx, orgID, activeProj.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected no active request after pr_opened, got err=%v", err)
	}
}
