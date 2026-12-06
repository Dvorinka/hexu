//go:build dbtest

package store

import (
	"encoding/json"
	"testing"
)

func TestOperationalMetricsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, ownerID := newDBTestOrgAndUser(t, st, ctx)

	before, err := st.OperationalMetrics(ctx)
	if err != nil {
		t.Fatalf("OperationalMetrics before: %v", err)
	}

	if _, err := st.EnqueueJob(ctx, orgID, nil, "dbtest.obs", json.RawMessage(`{}`), 100); err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	if _, err := st.CreateScanWorker(ctx, ScanWorker{
		OrgID: orgID, Name: "obs-scan-" + orgID.String()[:8],
		TokenHash: "hash-" + orgID.String(), TokenPrefix: "hexu_scanworker_obs",
		Capabilities: json.RawMessage(`{"scan_types":["dependency-vulnerabilities"]}`),
		RegisteredBy: &ownerID,
	}); err != nil {
		t.Fatalf("CreateScanWorker: %v", err)
	}

	if _, err := st.CreateAgentWorker(ctx, AgentWorker{
		OrgID: orgID, Name: "obs-agent-" + orgID.String()[:8],
		TokenHash: "hash-agent-" + orgID.String(), TokenPrefix: "hexu_agentworker_obs",
		Capabilities: json.RawMessage(`{"phases":["propose"],"providers":["command"]}`),
		RegisteredBy: &ownerID,
	}); err != nil {
		t.Fatalf("CreateAgentWorker: %v", err)
	}

	after, err := st.OperationalMetrics(ctx)
	if err != nil {
		t.Fatalf("OperationalMetrics after: %v", err)
	}
	if after.Jobs["queued"] < before.Jobs["queued"]+1 {
		t.Fatalf("jobs queued delta too small: before=%d after=%d", before.Jobs["queued"], after.Jobs["queued"])
	}
	if after.ScanWorkers["offline"] < before.ScanWorkers["offline"]+1 {
		t.Fatalf("scan workers offline delta too small: before=%d after=%d", before.ScanWorkers["offline"], after.ScanWorkers["offline"])
	}
	if after.AgentWorkers["offline"] < before.AgentWorkers["offline"]+1 {
		t.Fatalf("agent workers offline delta too small: before=%d after=%d", before.AgentWorkers["offline"], after.AgentWorkers["offline"])
	}
}
