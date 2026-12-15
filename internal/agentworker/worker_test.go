package agentworker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/agentcontract"
)

func buildTestTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), ModTime: time.Unix(0, 0).UTC(), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader: %v", err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("tar Write: %v", err)
		}
	}
	_ = tw.Close()
	return buf.Bytes()
}

func TestAgentWorkerProposeApplyIsolationAndRedaction(t *testing.T) {
	manifestData := `{"name":"agent-worker-test","dependencies":{"express":"4.18.0"}}`
	tarBytes := buildTestTar(t, map[string]string{"package.json": manifestData})

	taskID := uuid.New()
	proposeRunID := uuid.New()
	applyRunID := uuid.New()
	orgID := uuid.New()
	projectID := uuid.New()
	workerTok := "hexu_agentworker_testsecret123"
	applyGH := "ghs_broker_apply_secret_456"

	scriptPath := filepath.Join(t.TempDir(), "mock-agent.sh")
	scriptBody := `#!/bin/sh
set -eu
if [ "${HEXU_AGENT_WORKER_TOKEN:-}" != "" ]; then
  echo "HEXU_AGENT_WORKER_TOKEN leaked into child" >&2
  exit 1
fi
if [ "$HEXU_AGENT_PHASE" = "propose" ]; then
  if [ "${GITHUB_TOKEN:-}" != "" ]; then
    echo "GITHUB_TOKEN leaked into propose" >&2
    exit 1
  fi
  test -f package.json
  cat <<'EOF'
{"schema":"hexu.agent.proposal.v1","summary":"Upgrade express","rationale":"Fixes express CVE","provider":"command","changes":[{"path":"package.json","change_type":"modify","summary":"Bump express","diff":"--- a/package.json\n+++ b/package.json\n"}],"validation_commands":["npm test"]}
EOF
else
  test "$GITHUB_TOKEN" = "ghs_broker_apply_secret_456"
  printf '%s\n' "debug with token ghs_broker_apply_secret_456 and worker hexu_agentworker_testsecret123" >&2
  cat <<'EOF'
{"number":99,"url":"https://github.com/octo/repo/pull/99","branch":"hexu/agent-express","head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
EOF
fi
`
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("write mock script: %v", err)
	}

	policy, _, _ := agentcontract.NormalizePolicy(nil)
	makeWork := func(phase agentcontract.Phase, runID uuid.UUID, approvedDigest string) agentcontract.WorkEnvelope {
		w := agentcontract.WorkEnvelope{
			Contract:               agentcontract.Version,
			AgentTaskID:            taskID,
			AgentRunID:             runID,
			OrgID:                  orgID,
			ProjectID:              projectID,
			CommitSHA:              strings.Repeat("c", 40),
			Provider:               agentcontract.ProviderCommand,
			Phase:                  phase,
			IdempotencyKey:         "key-" + taskID.String(),
			Title:                  "Upgrade express",
			Objective:              "Update express dependency safely in package.json.",
			TargetPaths:            []string{"package.json"},
			Policy:                 policy,
			Isolation:              agentcontract.DefaultIsolation(phase),
			ApprovedProposalDigest: approvedDigest,
			TimeoutSeconds:         120,
			Lease: agentcontract.Lease{
				ID: uuid.New(), ExpiresAt: time.Now().UTC().Add(3 * time.Minute), HeartbeatIntervalSeconds: 10,
			},
			Attempt: 1,
		}
		_ = w.SealInputDigest()
		return w
	}

	var mu sync.Mutex
	var currentWork *agentcontract.WorkEnvelope
	var results []agentcontract.ResultEnvelope
	var issuedCreds, revokedCreds int

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent-worker/claim":
			_ = json.NewEncoder(w).Encode(map[string]any{"work": currentWork})
			currentWork = nil
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/materialize"):
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(tarBytes)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/credentials"):
			issuedCreds++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(BrokeredCredential{
				Token: applyGH, Provider: "github", Repository: "octo/repo",
				Permissions: map[string]string{"contents": "write", "pull_requests": "write"},
				ExpiresAt:   time.Now().UTC().Add(10 * time.Minute),
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/credentials/revoke"):
			revokedCreds++
			_ = json.NewEncoder(w).Encode(map[string]any{"revoked": true})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/result"):
			var res agentcontract.ResultEnvelope
			if err := json.NewDecoder(r.Body).Decode(&res); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results = append(results, res)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	workDir := filepath.Join(t.TempDir(), "work")
	t.Setenv("HEXU_AGENT_WORKER_TOKEN", workerTok)

	// 1. Propose succeeds cleanly with zero credential calls and cleans up workDir.
	cfg := Config{
		Server: apiSrv.URL, Token: workerTok, Provider: agentcontract.ProviderCommand,
		ProviderCommand: scriptPath, WorkDir: workDir, PollInterval: time.Second, Once: true,
	}
	runner, err := NewRunner(cfg, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	wPropose := makeWork(agentcontract.PhasePropose, proposeRunID, "")
	mu.Lock()
	currentWork = &wPropose
	mu.Unlock()
	if claimed, err := runner.RunOnce(context.Background()); err != nil || !claimed {
		t.Fatalf("propose RunOnce = (%v, %v)", claimed, err)
	}
	if entries, err := os.ReadDir(workDir); err != nil || len(entries) != 0 {
		t.Fatalf("workDir not cleaned: %+v err=%v", entries, err)
	}

	mu.Lock()
	propRes := results[0]
	mu.Unlock()
	if propRes.Status != agentcontract.ResultSucceeded || propRes.Proposal == nil || propRes.ProposalDigest == "" {
		t.Fatalf("unexpected propose result: %+v", propRes)
	}

	// 2. Apply blocked fail-closed when AllowApply=false.
	wApplyDenied := makeWork(agentcontract.PhaseApply, uuid.New(), propRes.ProposalDigest)
	mu.Lock()
	currentWork = &wApplyDenied
	mu.Unlock()
	if claimed, err := runner.RunOnce(context.Background()); err != nil || !claimed {
		t.Fatalf("apply denied RunOnce = (%v, %v)", claimed, err)
	}
	mu.Lock()
	deniedRes := results[1]
	mu.Unlock()
	if deniedRes.Status != agentcontract.ResultFailed || !strings.Contains(deniedRes.Error, "ALLOW_APPLY=false") {
		t.Fatalf("expected apply denied failure, got %+v", deniedRes)
	}

	// 3. Apply enabled succeeds, revokes brokered token, and redacts secret logs.
	cfg.AllowApply = true
	runnerApply, _ := NewRunner(cfg, nil)
	wApply := makeWork(agentcontract.PhaseApply, applyRunID, propRes.ProposalDigest)
	mu.Lock()
	currentWork = &wApply
	mu.Unlock()
	if claimed, err := runnerApply.RunOnce(context.Background()); err != nil || !claimed {
		t.Fatalf("apply RunOnce = (%v, %v)", claimed, err)
	}
	mu.Lock()
	applyRes := results[2]
	gotIssued, gotRevoked := issuedCreds, revokedCreds
	mu.Unlock()
	if applyRes.Status != agentcontract.ResultSucceeded || applyRes.PullRequest == nil || applyRes.PullRequest.Number != 99 {
		t.Fatalf("unexpected apply result: %+v", applyRes)
	}
	if gotIssued != 1 || gotRevoked != 1 {
		t.Fatalf("credentials issued=%d revoked=%d, want 1/1", gotIssued, gotRevoked)
	}
	if strings.Contains(applyRes.LogExcerpt, applyGH) || strings.Contains(applyRes.LogExcerpt, workerTok) {
		t.Fatalf("secret leaked in LogExcerpt: %q", applyRes.LogExcerpt)
	}
}

func TestLimitedBufferKeepsTailAndTruncates(t *testing.T) {
	buf := &limitedBuffer{max: 4}
	_, _ = buf.Write([]byte("0123456789"))
	if got := buf.String(); got != "6789" {
		t.Fatalf("tail buffer = %q, want 6789", got)
	}
	if !buf.truncated {
		t.Fatal("truncated flag must trip when bytes are dropped")
	}
	small := &limitedBuffer{max: 64}
	_, _ = small.Write([]byte("ok"))
	if small.String() != "ok" || small.truncated {
		t.Fatalf("small write = %q truncated=%v, want ok/false", small.String(), small.truncated)
	}
}
