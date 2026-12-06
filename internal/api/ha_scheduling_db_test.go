//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
)

func TestHAAPIWorkerPoolsDrainEnableFleetStatusAndMetricsDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM scan_runs WHERE org_id=$1`, user.OrgID)
	})

	cfg := &config.Config{
		Env:            "development",
		SessionTTL:     time.Hour,
		InstanceID:     "api-ha-test-1",
		Region:         "eu-west-1",
		JobConcurrency: 3,
	}
	srv := New(cfg, st, nil, zap.NewNop(), nil)
	srv.Metrics.SetSchedulerLeader(true, cfg.InstanceID)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	slug := "ha-api-" + uuid.NewString()[:6]
	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID: user.OrgID, Slug: slug, Name: slug, Provider: "github",
		RepoFullName: "octo/" + slug, DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	pkgSize := int64(20)
	if _, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: user.OrgID, ProjectID: proj.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("a", 40), TreeSHA: strings.Repeat("b", 40),
	}, []store.RepositoryFileEntry{
		{Path: "package.json", EntryType: "blob", Mode: "100644", SizeBytes: &pkgSize, BlobSHA: strings.Repeat("1", 40), Ecosystem: "npm", FileKind: "manifest"},
	}); err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}

	// Reject invalid worker pool / max_concurrency.
	badPool := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "bad-pool",
		"capabilities": map[string]any{"scan_types": []string{"dependency-vulnerabilities"}},
		"pool":         "BAD POOL!",
	}, nil, cookie)
	if badPool.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid pool, got %d: %s", badPool.Code, badPool.Body.String())
	}
	badConc := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":            "bad-conc",
		"capabilities":    map[string]any{"scan_types": []string{"dependency-vulnerabilities"}},
		"max_concurrency": 64,
	}, nil, cookie)
	if badConc.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid max_concurrency, got %d: %s", badConc.Code, badConc.Body.String())
	}

	// Register pool-scoped multi-concurrency worker.
	wRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":            "eu-worker-" + uuid.NewString()[:6],
		"capabilities":    map[string]any{"scan_types": []string{"dependency-vulnerabilities"}},
		"pool":            "eu-west",
		"region":          "eu-west-1",
		"max_concurrency": 2,
	}, nil, cookie)
	if wRec.Code != http.StatusCreated {
		t.Fatalf("create scan worker = %d: %s", wRec.Code, wRec.Body.String())
	}
	var wResp struct {
		Worker store.ScanWorker `json:"worker"`
		Token  string           `json:"token"`
	}
	_ = json.Unmarshal(wRec.Body.Bytes(), &wResp)
	if wResp.Worker.Pool != "eu-west" || wResp.Worker.Region != "eu-west-1" || wResp.Worker.MaxConcurrency != 2 {
		t.Fatalf("unexpected worker metadata: %+v", wResp.Worker)
	}

	// Invalid worker_pool query fails 400; valid queues into eu-west pool.
	badStart := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans?scan_type=dependency-vulnerabilities&worker_pool=../bad", nil, nil, cookie)
	if badStart.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid worker_pool, got %d", badStart.Code)
	}
	startRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans?scan_type=dependency-vulnerabilities&worker_pool=eu-west", nil, nil, cookie)
	if startRec.Code != http.StatusCreated {
		t.Fatalf("start scan = %d: %s", startRec.Code, startRec.Body.String())
	}
	var startResp struct {
		ScanRequest store.ScanRequest `json:"scan_request"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startResp)
	if startResp.ScanRequest.WorkerPool != "eu-west" {
		t.Fatalf("WorkerPool = %q, want eu-west", startResp.ScanRequest.WorkerPool)
	}

	// Drain prevents claim.
	drainRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers/"+wResp.Worker.ID.String()+"/drain", nil, nil, cookie)
	if drainRec.Code != http.StatusOK {
		t.Fatalf("drain worker = %d: %s", drainRec.Code, drainRec.Body.String())
	}
	emptyClaim := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wResp.Token})
	if emptyClaim.Code != http.StatusOK || !strings.Contains(emptyClaim.Body.String(), `"work":null`) {
		t.Fatalf("expected empty claim while draining, got %d: %s", emptyClaim.Code, emptyClaim.Body.String())
	}

	// Disable then verify draining disabled worker returns 409, then Enable restores claiming.
	disRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers/"+wResp.Worker.ID.String()+"/disable", nil, nil, cookie)
	if disRec.Code != http.StatusOK {
		t.Fatalf("disable worker = %d", disRec.Code)
	}
	drainDis := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers/"+wResp.Worker.ID.String()+"/drain", nil, nil, cookie)
	if drainDis.Code != http.StatusConflict {
		t.Fatalf("expected 409 draining disabled worker, got %d: %s", drainDis.Code, drainDis.Body.String())
	}
	enRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers/"+wResp.Worker.ID.String()+"/enable", nil, nil, cookie)
	if enRec.Code != http.StatusOK {
		t.Fatalf("enable worker = %d: %s", enRec.Code, enRec.Body.String())
	}

	claimRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{"Authorization": "Bearer " + wResp.Token})
	var claimResp struct {
		Work *scancontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(claimRec.Body.Bytes(), &claimResp)
	if claimResp.Work == nil || claimResp.Work.ScanRequestID != startResp.ScanRequest.ID {
		t.Fatalf("expected eu-west scan claimed after enable, got %s", claimRec.Body.String())
	}

	// /api/v1/fleet/status and /api/v1/observability/status and /metrics expose HA & pool state.
	fleetRec := doJSONRequest(srv, http.MethodGet, "/api/v1/fleet/status", nil, nil, cookie)
	if fleetRec.Code != http.StatusOK {
		t.Fatalf("fleet status = %d: %s", fleetRec.Code, fleetRec.Body.String())
	}
	var fleetResp struct {
		Fleet struct {
			Instance struct {
				InstanceID        string `json:"instance_id"`
				Region            string `json:"region"`
				JobConcurrency    int    `json:"job_concurrency"`
				IsSchedulerLeader bool   `json:"is_scheduler_leader"`
			} `json:"instance"`
			Pools []store.WorkerPoolSummary `json:"pools"`
		} `json:"fleet"`
	}
	_ = json.Unmarshal(fleetRec.Body.Bytes(), &fleetResp)
	if fleetResp.Fleet.Instance.InstanceID != "api-ha-test-1" || fleetResp.Fleet.Instance.Region != "eu-west-1" || !fleetResp.Fleet.Instance.IsSchedulerLeader {
		t.Fatalf("unexpected fleet instance: %+v", fleetResp.Fleet.Instance)
	}
	foundEU := false
	for _, p := range fleetResp.Fleet.Pools {
		if p.Pool == "eu-west" && p.TotalCapacity == 2 && p.ActiveRuns == 1 {
			foundEU = true
		}
	}
	if !foundEU {
		t.Fatalf("expected eu-west pool with capacity=2 active=1, got %+v", fleetResp.Fleet.Pools)
	}

	obsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/observability/status", nil, nil, cookie)
	if obsRec.Code != http.StatusOK || !strings.Contains(obsRec.Body.String(), `"instance_id":"api-ha-test-1"`) || !strings.Contains(obsRec.Body.String(), `"is_scheduler_leader":true`) {
		t.Fatalf("observability status missing HA fields: %d %s", obsRec.Code, obsRec.Body.String())
	}

	metricsRec := doJSONRequest(srv, http.MethodGet, "/metrics", nil, nil)
	body := metricsRec.Body.String()
	for _, want := range []string{
		"hexu_scheduler_is_leader 1",
		`hexu_worker_pool_capacity{pool="eu-west"} 2`,
		`hexu_worker_pool_active_runs{pool="eu-west"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics missing %q:\n%s", want, body)
		}
	}
}
