//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/scancontract"
)

func TestOperationalMetricsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, ownerID := newDBTestOrgAndUser(t, st, ctx)
	proj := newDBTestProject(t, st, ctx, orgID, "obs-proj", "active")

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

	target, engine, isolation, digest, _ := seedScanContractFixture(orgID, proj.ID, scancontract.ScanDependencyVulnerabilities)
	targetJSON, _ := json.Marshal(target)
	engineJSON, _ := json.Marshal(engine)
	isoJSON, _ := json.Marshal(isolation)
	inSum := sha256.Sum256([]byte(`{"input":true}`))
	if _, err := st.CreateScanRequest(ctx, ScanRequest{
		OrgID: orgID, ProjectID: proj.ID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target: targetJSON, Engine: engineJSON, Isolation: isoJSON,
		InputDigest: digest, IdempotencyKey: "obs-s3-" + orgID.String(), Priority: 100, TimeoutSeconds: 60, MaxAttempts: 1, RequestedBy: &ownerID,
	}, []ScanArtifact{{
		Kind: string(scancontract.ArtifactInput), Storage: "object-store",
		Key: artifacts.OrgKeyPrefix(orgID) + "obs/in.json", SHA256: hex.EncodeToString(inSum[:]),
		SizeBytes: int64(len(`{"input":true}`)), MediaType: "application/json",
	}}); err != nil {
		t.Fatalf("CreateScanRequest: %v", err)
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
	if after.ScanArtifacts["object-store"] < before.ScanArtifacts["object-store"]+1 {
		t.Fatalf("scan_artifacts object-store delta too small: before=%d after=%d", before.ScanArtifacts["object-store"], after.ScanArtifacts["object-store"])
	}
}
