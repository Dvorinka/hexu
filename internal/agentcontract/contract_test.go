package agentcontract

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func sampleWork(phase Phase) WorkEnvelope {
	policy, _, _ := NormalizePolicy(nil)
	work := WorkEnvelope{
		Contract:       Version,
		AgentTaskID:    uuid.New(),
		AgentRunID:     uuid.New(),
		OrgID:          uuid.New(),
		ProjectID:      uuid.New(),
		CommitSHA:      strings.Repeat("a", 40),
		Provider:       ProviderCommand,
		Phase:          phase,
		IdempotencyKey: "agent-task-test-key",
		Title:          "Upgrade express dependency",
		Objective:      "Update express in package.json to resolve critical vulnerability.",
		TargetPaths:    []string{"package.json"},
		Policy:         policy,
		Isolation:      DefaultIsolation(phase),
		TimeoutSeconds: 300,
		Lease: Lease{
			ID:                       uuid.New(),
			ExpiresAt:                time.Now().UTC().Add(5 * time.Minute),
			HeartbeatIntervalSeconds: 15,
		},
		Attempt: 1,
	}
	if phase == PhaseApply {
		work.ApprovedProposalDigest = strings.Repeat("b", 64)
	}
	_ = work.SealInputDigest()
	return work
}

func TestNormalizePolicyForcesGuardrails(t *testing.T) {
	p, warnings, err := NormalizePolicy(json.RawMessage(`{
		"max_changed_files": 5,
		"forbid_workflow_edits": false,
		"automerge_forbidden": false,
		"hooks_disabled": false,
		"allowed_egress_hosts": ["Api.GitHub.com", "api.github.com"]
	}`))
	if err != nil {
		t.Fatalf("NormalizePolicy: %v", err)
	}
	if len(warnings) != 3 {
		t.Fatalf("warnings = %d (%v), want 3", len(warnings), warnings)
	}
	if !p.ForbidWorkflowEdits || !p.AutomergeForbidden || !p.HooksDisabled {
		t.Fatalf("guardrails not forced true: %+v", p)
	}
	if p.MaxChangedFiles != 5 || len(p.AllowedEgressHosts) != 1 || p.AllowedEgressHosts[0] != "api.github.com" {
		t.Fatalf("unexpected policy fields: %+v", p)
	}
}

func TestWorkEnvelopeInputDigestInvariantAndIsolation(t *testing.T) {
	propose := sampleWork(PhasePropose)
	if err := propose.Validate(); err != nil {
		t.Fatalf("propose Validate: %v", err)
	}
	apply := sampleWork(PhaseApply)
	apply.OrgID = propose.OrgID
	apply.ProjectID = propose.ProjectID
	apply.TargetPaths = []string{"package.json"}
	_ = apply.SealInputDigest()
	if err := apply.Validate(); err != nil {
		t.Fatalf("apply Validate: %v", err)
	}
	if apply.InputDigest != propose.InputDigest {
		t.Fatalf("input digest drifted across phases: %s != %s", apply.InputDigest, propose.InputDigest)
	}

	proposeWithCred := propose
	proposeWithCred.Isolation.CredentialMode = "brokered-pr-write"
	if err := proposeWithCred.Validate(); err == nil {
		t.Fatal("expected propose phase with brokered-pr-write to fail")
	}
}

func TestProposalValidationAndCanonicalDigest(t *testing.T) {
	work := sampleWork(PhasePropose)
	p1 := ProposalArtifact{
		Schema:    ProposalSchema,
		Summary:   "Bump express version",
		Rationale: "Fixes CVE in express.",
		Provider:  ProviderCommand,
		Changes: []ProposedChange{{
			Path:       "package.json",
			ChangeType: "modify",
			Summary:    "Upgrade express to 4.21.0",
			Diff:       "--- a/package.json\n+++ b/package.json\n",
		}},
		ValidationCommands: []string{"npm test"},
	}
	if err := p1.Validate(work.Policy, work.TargetPaths); err != nil {
		t.Fatalf("ProposalArtifact.Validate: %v", err)
	}
	d1, err := p1.CanonicalDigest()
	if err != nil {
		t.Fatalf("CanonicalDigest: %v", err)
	}

	// Reject workflow path edits, out-of-scope paths, and leaked secrets.
	workflowEdit := p1
	workflowEdit.Changes = []ProposedChange{{
		Path: ".github/workflows/ci.yml", ChangeType: "modify", Summary: "edit workflow", Diff: "diff",
	}}
	if err := workflowEdit.Validate(work.Policy, nil); err == nil {
		t.Fatal("expected workflow path to fail validation")
	}

	outOfScope := p1
	outOfScope.Changes = []ProposedChange{{
		Path: "README.md", ChangeType: "modify", Summary: "edit readme", Diff: "diff",
	}}
	if err := outOfScope.Validate(work.Policy, work.TargetPaths); err == nil {
		t.Fatal("expected out-of-target path to fail validation")
	}

	secretLeak := p1
	secretLeak.Changes = []ProposedChange{{
		Path: "package.json", ChangeType: "modify", Summary: "oops", Diff: "token=ghp_1234567890",
	}}
	if err := secretLeak.Validate(work.Policy, work.TargetPaths); err == nil {
		t.Fatal("expected diff containing secret prefix to fail validation")
	}

	res := ResultEnvelope{
		Contract:       Version,
		AgentTaskID:    work.AgentTaskID,
		AgentRunID:     work.AgentRunID,
		OrgID:          work.OrgID,
		Phase:          PhasePropose,
		InputDigest:    work.InputDigest,
		Status:         ResultSucceeded,
		Provider:       ProviderCommand,
		StartedAt:      time.Now().UTC().Add(-2 * time.Second),
		FinishedAt:     time.Now().UTC(),
		ProposalDigest: d1,
		Proposal:       &p1,
	}
	if err := res.ValidateAgainst(work); err != nil {
		t.Fatalf("ResultEnvelope.ValidateAgainst: %v", err)
	}
}
