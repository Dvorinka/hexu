//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/agentcontract"
)

func TestAgentTaskLifecycleCapabilitiesLeaseAndACLDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, ownerID := newDBTestOrgAndUser(t, st, ctx)
	alice, err := st.CreateOrgMember(ctx, orgID, "agent-alice-"+orgID.String()[:8]+"@example.invalid", "Alice", "hash", "member")
	if err != nil {
		t.Fatalf("CreateOrgMember alice: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, alice.UserID)
	})

	projOpen := newDBTestProject(t, st, ctx, orgID, "agent-open", "active")
	projRestricted := newDBTestProject(t, st, ctx, orgID, "agent-secret", "active")
	team, err := st.CreateTeam(ctx, orgID, "sec-only", "Security Only", "", &ownerID)
	if err != nil {
		t.Fatalf("CreateTeam: %v", err)
	}
	if _, err := st.UpsertTeamProjectGrant(ctx, orgID, team.ID, projRestricted.ID, "read", &ownerID); err != nil {
		t.Fatalf("UpsertTeamProjectGrant: %v", err)
	}

	codexOnlyWorker, err := st.CreateAgentWorker(ctx, AgentWorker{
		OrgID: orgID, Name: "codex-only", TokenHash: "hash-codex-" + orgID.String(), TokenPrefix: "hexu_agentworker_codex",
		Capabilities: json.RawMessage(`{"phases":["propose"],"providers":["codex"]}`),
		RegisteredBy: &ownerID,
	})
	if err != nil {
		t.Fatalf("CreateAgentWorker codexOnly: %v", err)
	}
	cmdWorker, err := st.CreateAgentWorker(ctx, AgentWorker{
		OrgID: orgID, Name: "cmd-both", TokenHash: "hash-cmd-" + orgID.String(), TokenPrefix: "hexu_agentworker_cmd",
		Capabilities: json.RawMessage(`{"phases":["propose","apply"],"providers":["command"]}`),
		RegisteredBy: &ownerID,
	})
	if err != nil {
		t.Fatalf("CreateAgentWorker cmdWorker: %v", err)
	}
	if _, err := st.CreateAgentWorker(ctx, AgentWorker{
		OrgID: orgID, Name: "cmd-both", TokenHash: "dup", TokenPrefix: "hexu_agentworker_dup",
		Capabilities: json.RawMessage(`{"phases":["propose"],"providers":["command"]}`),
	}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate worker err = %v, want ErrExists", err)
	}

	policy, _, _ := agentcontract.NormalizePolicy(nil)
	policyJSON, _ := json.Marshal(policy)
	isoProposeJSON, _ := json.Marshal(agentcontract.DefaultIsolation(agentcontract.PhasePropose))
	targetsJSON, _ := json.Marshal([]string{"package.json"})

	seedTask := func(projID uuid.UUID, title, key string) AgentTask {
		env := agentcontract.WorkEnvelope{
			OrgID:       orgID,
			ProjectID:   projID,
			CommitSHA:   strings.Repeat("a", 40),
			Provider:    agentcontract.ProviderCommand,
			Title:       title,
			Objective:   "Upgrade vulnerable package in package.json safely.",
			TargetPaths: []string{"package.json"},
			Policy:      policy,
		}
		if err := env.SealInputDigest(); err != nil {
			t.Fatalf("SealInputDigest: %v", err)
		}
		task, err := st.CreateAgentTask(ctx, AgentTask{
			OrgID:          orgID,
			ProjectID:      projID,
			CommitSHA:      env.CommitSHA,
			Provider:       string(agentcontract.ProviderCommand),
			Title:          env.Title,
			Objective:      env.Objective,
			TargetPaths:    targetsJSON,
			Policy:         policyJSON,
			Isolation:      isoProposeJSON,
			InputDigest:    env.InputDigest,
			IdempotencyKey: key,
			RequestedBy:    &ownerID,
		})
		if err != nil {
			t.Fatalf("CreateAgentTask %s: %v", title, err)
		}
		return task
	}

	taskOpen := seedTask(projOpen.ID, "Open repo upgrade", "key-open-"+orgID.String())
	taskRestricted := seedTask(projRestricted.ID, "Secret repo upgrade", "key-secret-"+orgID.String())

	// WithProjectViewer filters out projRestricted while returning projOpen without shadowing errors.
	aliceCtx := WithProjectViewer(ctx, alice.UserID)
	visible, err := st.AgentTasks(aliceCtx, orgID, nil, "", 50)
	if err != nil {
		t.Fatalf("AgentTasks(alice): %v", err)
	}
	if len(visible) != 1 || visible[0].ID != taskOpen.ID {
		t.Fatalf("alice visible tasks = %+v, want [%s]", visible, taskOpen.ID)
	}

	// Cancel secret task before claiming so cmdWorker claims taskOpen cleanly.
	if _, err := st.CancelAgentTask(ctx, orgID, taskRestricted.ID, "skip secret"); err != nil {
		t.Fatalf("CancelAgentTask secret: %v", err)
	}

	// Worker without matching provider must not claim command task.
	if _, _, err := st.ClaimAgentRun(ctx, codexOnlyWorker); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mismatched provider claim err = %v, want ErrNotFound", err)
	}

	runPropose, workPropose, err := st.ClaimAgentRun(ctx, cmdWorker)
	if err != nil {
		t.Fatalf("ClaimAgentRun propose: %v", err)
	}
	if workPropose.AgentTaskID != taskOpen.ID || workPropose.Phase != agentcontract.PhasePropose {
		t.Fatalf("unexpected claimed propose work: %+v", workPropose)
	}

	proposal := agentcontract.ProposalArtifact{
		Schema:    agentcontract.ProposalSchema,
		Summary:   "Upgrade express to 4.21.0",
		Rationale: "Removes known vulnerability in express.",
		Provider:  agentcontract.ProviderCommand,
		Changes: []agentcontract.ProposedChange{{
			Path:       "package.json",
			ChangeType: "modify",
			Summary:    "Bump express version",
			Diff:       "--- a/package.json\n+++ b/package.json\n",
		}},
		ValidationCommands: []string{"npm test"},
	}
	propDigest, err := proposal.CanonicalDigest()
	if err != nil {
		t.Fatalf("CanonicalDigest: %v", err)
	}
	now := time.Now().UTC()
	if err := st.CompleteAgentRun(ctx, cmdWorker, agentcontract.ResultEnvelope{
		Contract:           agentcontract.Version,
		AgentTaskID:        taskOpen.ID,
		AgentRunID:         runPropose.ID,
		OrgID:              orgID,
		Phase:              agentcontract.PhasePropose,
		InputDigest:        workPropose.InputDigest,
		Status:             agentcontract.ResultSucceeded,
		Provider:           agentcontract.ProviderCommand,
		ProviderProvenance: "mock-command-v1",
		StartedAt:          now.Add(-time.Second),
		FinishedAt:         now,
		ProposalDigest:     propDigest,
		Proposal:           &proposal,
	}); err != nil {
		t.Fatalf("CompleteAgentRun propose: %v", err)
	}

	// Wrong digest approval must fail with ErrConflict.
	if _, err := st.ApproveAgentTask(ctx, orgID, taskOpen.ID, ownerID, strings.Repeat("f", 64), "nope"); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong digest approve err = %v, want ErrConflict", err)
	}
	approved, err := st.ApproveAgentTask(ctx, orgID, taskOpen.ID, ownerID, propDigest, "ship it")
	if err != nil {
		t.Fatalf("ApproveAgentTask: %v", err)
	}
	if approved.Phase != "apply" || approved.Status != "approved" || approved.ApprovedProposalDigest != propDigest {
		t.Fatalf("unexpected approved state: %+v", approved)
	}

	runApply, workApply, err := st.ClaimAgentRun(ctx, cmdWorker)
	if err != nil {
		t.Fatalf("ClaimAgentRun apply: %v", err)
	}
	if workApply.Phase != agentcontract.PhaseApply || workApply.ApprovedProposal == nil || workApply.Isolation.CredentialMode != "brokered-pr-write" {
		t.Fatalf("unexpected claimed apply work: %+v", workApply)
	}

	if err := st.CompleteAgentRun(ctx, cmdWorker, agentcontract.ResultEnvelope{
		Contract:       agentcontract.Version,
		AgentTaskID:    taskOpen.ID,
		AgentRunID:     runApply.ID,
		OrgID:          orgID,
		Phase:          agentcontract.PhaseApply,
		InputDigest:    workApply.InputDigest,
		Status:         agentcontract.ResultSucceeded,
		Provider:       agentcontract.ProviderCommand,
		StartedAt:      now.Add(-time.Second),
		FinishedAt:     now,
		ProposalDigest: propDigest,
		PullRequest: &agentcontract.PullRequestEvidence{
			Number:  7,
			URL:     "https://github.com/hexu/agent-open/pull/7",
			Branch:  "hexu/agent-upgrade-express",
			HeadSHA: strings.Repeat("b", 40),
		},
	}); err != nil {
		t.Fatalf("CompleteAgentRun apply: %v", err)
	}

	finalTask, err := st.AgentTaskByID(ctx, orgID, taskOpen.ID)
	if err != nil {
		t.Fatalf("AgentTaskByID: %v", err)
	}
	if finalTask.Status != "pr_opened" || finalTask.PRNumber == nil || *finalTask.PRNumber != 7 {
		t.Fatalf("unexpected final task: %+v", finalTask)
	}
	runs, err := st.AgentRunsForTask(ctx, orgID, taskOpen.ID)
	if err != nil || len(runs) != 2 {
		t.Fatalf("AgentRunsForTask len=%d err=%v", len(runs), err)
	}
}
