//go:build dbtest

package store

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/policy"
)

func TestOrgPolicyRevisionAndEvaluationPersist(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "pol", "active")

	p := policy.Default()
	p.DeniedLicenses = []string{"GPL-3.0"}
	p.SLADays = map[string]int{"critical": 7}
	rec, err := st.UpsertOrgPolicy(ctx, orgID, p, &userID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Revision != 1 {
		t.Fatalf("revision=%d", rec.Revision)
	}
	rec2, err := st.UpsertOrgPolicy(ctx, orgID, p, &userID)
	if err != nil {
		t.Fatal(err)
	}
	if rec2.Revision != 2 {
		t.Fatalf("revision2=%d", rec2.Revision)
	}
	viol, _ := json.Marshal([]policy.Violation{{Kind: "denied_license", Level: "violation", Subject: "GPL-3.0"}})
	ev, err := st.RecordPolicyEvaluation(ctx, PolicyEvaluation{
		OrgID: orgID, ProjectID: project.ID, CommitSHA: "", PolicyRevision: rec2.Revision,
		Verdict: "fail", ViolationCount: 1, WarningCount: 0, Violations: viol,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ev.ID == uuid.Nil {
		t.Fatal("evaluation id empty")
	}
	list, err := st.ListPolicyEvaluations(ctx, orgID, project.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Verdict != "fail" {
		t.Fatalf("list=%+v", list)
	}
}
