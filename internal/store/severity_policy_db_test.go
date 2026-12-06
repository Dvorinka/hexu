//go:build dbtest

package store

import (
	"testing"

	"github.com/dvorinka/hexu/internal/intel"
)

func TestSeverityPolicyStoreCRUDDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)

	initial, err := st.SeverityPolicy(ctx, orgID)
	if err != nil {
		t.Fatalf("SeverityPolicy default: %v", err)
	}
	if initial.Customized || initial.EPSSHighThreshold != 0.5 || initial.AdvisoryCorroborationBonus != 5 {
		t.Fatalf("unexpected default policy record: %+v", initial)
	}

	bad := intel.DefaultSeverityPolicy()
	bad.EPSSElevatedThreshold = 0.75
	if _, err := st.UpsertSeverityPolicy(ctx, orgID, bad, &userID); err == nil {
		t.Fatalf("expected invalid EPSS threshold order to fail validation")
	}

	custom := intel.DefaultSeverityPolicy()
	custom.EPSSHighThreshold = 0.85
	custom.EPSSElevatedThreshold = 0.25
	custom.KEVMinSeverity = "high" // Verify case canonicalization on persistence.
	custom.KEVBonus = 40
	custom.AdvisoryCorroborationBonus = 15
	stored, err := st.UpsertSeverityPolicy(ctx, orgID, custom, &userID)
	if err != nil {
		t.Fatalf("UpsertSeverityPolicy: %v", err)
	}
	if !stored.Customized || stored.KEVMinSeverity != "HIGH" || stored.AdvisoryCorroborationBonus != 15 || stored.UpdatedAt == nil || stored.UpdatedBy == nil || *stored.UpdatedBy != userID {
		t.Fatalf("unexpected stored policy record: %+v", stored)
	}

	reloaded, err := st.SeverityPolicy(ctx, orgID)
	if err != nil {
		t.Fatalf("SeverityPolicy reload: %v", err)
	}
	if !reloaded.Customized || reloaded.EPSSHighThreshold != 0.85 || reloaded.KEVBonus != 40 {
		t.Fatalf("unexpected reloaded policy record: %+v", reloaded)
	}

	reset, err := st.ResetSeverityPolicy(ctx, orgID)
	if err != nil {
		t.Fatalf("ResetSeverityPolicy: %v", err)
	}
	if reset.Customized || reset.AdvisoryCorroborationBonus != 5 {
		t.Fatalf("expected default after reset, got %+v", reset)
	}
}
