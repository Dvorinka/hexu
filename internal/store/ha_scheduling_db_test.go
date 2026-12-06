//go:build dbtest

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func TestHASchedulerLeaderElectionAndFailoverDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	leaseName := "test-scheduler-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM control_plane_leases WHERE lease_name=$1`, leaseName)
	})

	leaseA, acquiredA, err := st.AcquireControlPlaneLease(ctx, leaseName, "api-a", "us-east-1", 5*time.Second)
	if err != nil || !acquiredA || leaseA.HolderID != "api-a" || leaseA.Region != "us-east-1" {
		t.Fatalf("replica A acquire: lease=%+v acquired=%v err=%v", leaseA, acquiredA, err)
	}

	leaseB, acquiredB, err := st.AcquireControlPlaneLease(ctx, leaseName, "api-b", "eu-west-1", 5*time.Second)
	if err != nil || acquiredB || leaseB.HolderID != "api-a" {
		t.Fatalf("replica B unexpectedly took active lease: lease=%+v acquired=%v err=%v", leaseB, acquiredB, err)
	}

	// Renew by current holder succeeds and preserves AcquiredAt.
	renewedA, okA, err := st.AcquireControlPlaneLease(ctx, leaseName, "api-a", "us-east-1", 5*time.Second)
	if err != nil || !okA || !renewedA.AcquiredAt.Equal(leaseA.AcquiredAt) {
		t.Fatalf("replica A renew failed: renewed=%+v orig=%+v ok=%v err=%v", renewedA, leaseA, okA, err)
	}

	// Voluntary release lets replica B claim immediately.
	if err := st.ReleaseControlPlaneLease(ctx, leaseName, "api-a"); err != nil {
		t.Fatalf("release lease A: %v", err)
	}
	leaseB, acquiredB, err = st.AcquireControlPlaneLease(ctx, leaseName, "api-b", "eu-west-1", 5*time.Second)
	if err != nil || !acquiredB || leaseB.HolderID != "api-b" {
		t.Fatalf("replica B post-release acquire failed: lease=%+v acquired=%v err=%v", leaseB, acquiredB, err)
	}

	// Expiry lets replica A fail over without waiting for release.
	if _, err := st.Pool().Exec(ctx, `UPDATE control_plane_leases SET lease_expires_at = now() - interval '2 seconds' WHERE lease_name=$1`, leaseName); err != nil {
		t.Fatalf("expire lease: %v", err)
	}
	takeoverA, okTakeover, err := st.AcquireControlPlaneLease(ctx, leaseName, "api-a", "us-east-1", 5*time.Second)
	if err != nil || !okTakeover || takeoverA.HolderID != "api-a" {
		t.Fatalf("replica A expiry takeover failed: lease=%+v ok=%v err=%v", takeoverA, okTakeover, err)
	}
}

func TestHAJobLeaseRecoveryAndHeartbeatDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)

	job, err := st.EnqueueJob(ctx, orgID, nil, "ha.recovery.test", json.RawMessage(`{"k":"v"}`), 50)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	claimed, err := st.ClaimJobWithLease(ctx, "replica-a", 5*time.Second)
	if err != nil {
		t.Fatalf("ClaimJobWithLease: %v", err)
	}
	if claimed.ID != job.ID || claimed.LeaseOwner != "replica-a" || claimed.LeaseExpiresAt == nil || claimed.Attempts != 1 {
		t.Fatalf("unexpected claimed leased job: %+v", claimed)
	}

	if ok, err := st.HeartbeatJob(ctx, job.ID, "replica-b", 10*time.Second); err != nil || ok {
		t.Fatalf("wrong owner heartbeat ok=%v err=%v, want false", ok, err)
	}
	if ok, err := st.HeartbeatJob(ctx, job.ID, "replica-a", 10*time.Second); err != nil || !ok {
		t.Fatalf("owner heartbeat ok=%v err=%v, want true", ok, err)
	}

	// Expire running lease -> requeued (attempts < max_attempts).
	if _, err := st.Pool().Exec(ctx, `UPDATE jobs SET lease_expires_at = now() - interval '2 seconds' WHERE id=$1`, job.ID); err != nil {
		t.Fatalf("backdate job lease: %v", err)
	}
	recovered, err := st.ExpireJobLeases(ctx)
	if err != nil || recovered < 1 {
		t.Fatalf("ExpireJobLeases requeue count=%d err=%v", recovered, err)
	}
	reloaded, err := st.JobByID(ctx, orgID, job.ID)
	if err != nil || reloaded.Status != "queued" || reloaded.LeaseOwner != "" || reloaded.LeaseExpiresAt != nil {
		t.Fatalf("expected requeued unlocked job, got %+v err=%v", reloaded, err)
	}

	// Exhaust max_attempts -> ExpireJobLeases marks terminal failed.
	reclaimed, err := st.ClaimJobWithLease(ctx, "replica-b", 5*time.Second)
	if err != nil || reclaimed.ID != job.ID || reclaimed.LeaseOwner != "replica-b" {
		t.Fatalf("reclaim job failed: %+v err=%v", reclaimed, err)
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE jobs SET attempts = max_attempts, lease_expires_at = now() - interval '2 seconds' WHERE id=$1`, job.ID); err != nil {
		t.Fatalf("exhaust job lease: %v", err)
	}
	if _, err := st.ExpireJobLeases(ctx); err != nil {
		t.Fatalf("ExpireJobLeases terminal: %v", err)
	}
	failedJob, err := st.JobByID(ctx, orgID, job.ID)
	if err != nil || failedJob.Status != "failed" || failedJob.Error != "job lease expired" {
		t.Fatalf("expected failed expired job, got %+v err=%v", failedJob, err)
	}
}

func TestMultiWorkerPoolsConcurrencyDrainFairnessAndStaleReconcileDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "fair-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "fair-b", "active")
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM scan_runs WHERE org_id=$1`, orgID)
	})

	createPoolWorker := func(name, pool, region string, maxConc int) (ScanWorker, string) {
		tok := "hexu_scanworker_" + uuid.NewString()
		sum := sha256.Sum256([]byte(tok))
		h := hex.EncodeToString(sum[:])
		w, err := st.CreateScanWorker(ctx, ScanWorker{
			OrgID: orgID, Name: name, TokenHash: h, TokenPrefix: tok[:12],
			Capabilities: json.RawMessage(`{"scan_types":["dependency-vulnerabilities"]}`),
			Pool:         pool, Region: region, MaxConcurrency: maxConc, RegisteredBy: &userID,
		})
		if err != nil {
			t.Fatalf("CreateScanWorker(%s): %v", name, err)
		}
		return w, h
	}

	workerDefault, _ := createPoolWorker("def-w1-"+uuid.NewString()[:6], "default", "us-east-1", 1)
	workerEU, hashEU := createPoolWorker("eu-w1-"+uuid.NewString()[:6], "eu-west", "eu-west-1", 2)

	queueScan := func(projID uuid.UUID, pool string, prio int) ScanRequest {
		target, engine, isolation, digest, arts := seedScanContractFixture(orgID, projID, scancontract.ScanDependencyVulnerabilities)
		tJSON, _ := json.Marshal(target)
		eJSON, _ := json.Marshal(engine)
		iJSON, _ := json.Marshal(isolation)
		req, err := st.CreateScanRequest(ctx, ScanRequest{
			ID: uuid.New(), OrgID: orgID, ProjectID: projID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
			Target: tJSON, Engine: eJSON, Isolation: iJSON, WorkerPool: pool, InputDigest: digest,
			IdempotencyKey: "pool-" + uuid.NewString(), Priority: prio, TimeoutSeconds: 120, MaxAttempts: 3, RequestedBy: &userID,
		}, arts)
		if err != nil {
			t.Fatalf("CreateScanRequest: %v", err)
		}
		return req
	}

	reqDefault := queueScan(projA.ID, "default", 50)
	_ = queueScan(projA.ID, "eu-west", 50)
	_ = queueScan(projA.ID, "eu-west", 50)
	_ = queueScan(projA.ID, "eu-west", 50)

	// 1. Default worker must only see default pool even when higher/equal eu-west work exists.
	defRun, _, err := st.ClaimScanRun(ctx, workerDefault)
	if err != nil || defRun.ScanRequestID != reqDefault.ID {
		t.Fatalf("default worker claimed wrong scan: run=%+v err=%v", defRun, err)
	}
	if _, _, err := st.ClaimScanRun(ctx, workerDefault); !errors.Is(err, ErrNotFound) {
		t.Fatalf("default worker crossed pool or exceeded max_concurrency=1: err=%v", err)
	}

	// 2. Parallel claim calls for max_concurrency=2 must grant exactly 2 active runs.
	var wg sync.WaitGroup
	var mu sync.Mutex
	claimedEU := []ScanRun{}
	notFoundEU := 0
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run, _, cErr := st.ClaimScanRun(ctx, workerEU)
			mu.Lock()
			defer mu.Unlock()
			if cErr == nil {
				claimedEU = append(claimedEU, run)
			} else if errors.Is(cErr, ErrNotFound) {
				notFoundEU++
			} else {
				t.Errorf("unexpected ClaimScanRun error: %v", cErr)
			}
		}()
	}
	wg.Wait()
	if len(claimedEU) != 2 || notFoundEU != 3 {
		t.Fatalf("parallel eu-west claim counts ok=%d nf=%d, want 2/3", len(claimedEU), notFoundEU)
	}

	// 3. Draining blocks new claims while preserving heartbeat + completion for active runs.
	if err := st.SetScanWorkerStatus(ctx, orgID, workerEU.ID, "draining"); err != nil {
		t.Fatalf("SetScanWorkerStatus draining: %v", err)
	}
	looked, err := st.ScanWorkerByToken(ctx, hashEU)
	if err != nil || looked.Status != "draining" {
		t.Fatalf("ScanWorkerByToken overwrote draining: %+v err=%v", looked, err)
	}
	hbState, err := st.HeartbeatScanRun(ctx, workerEU, claimedEU[0].ID)
	if err != nil || hbState.Run.ID != claimedEU[0].ID {
		t.Fatalf("HeartbeatScanRun while draining failed: %v", err)
	}
	checked, err := st.ScanWorkerByID(ctx, orgID, workerEU.ID)
	if err != nil || checked.Status != "draining" {
		t.Fatalf("HeartbeatScanRun clobbered draining status: %+v err=%v", checked, err)
	}

	// Fail one active run so a slot opens, then verify draining worker still cannot claim.
	var work0 scancontract.WorkEnvelope
	_ = json.Unmarshal(claimedEU[0].WorkEnvelope, &work0)
	now := time.Now().UTC()
	if err := st.CompleteScanRun(ctx, workerEU, scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: work0.ScanRequestID, ScanRunID: work0.ScanRunID,
		OrgID: orgID, InputDigest: work0.InputDigest, Status: scancontract.ResultFailed,
		Engine: scancontract.EngineEvidence{Name: work0.Engine.Name, Version: work0.Engine.Version, ConfigSHA256: work0.Engine.ConfigSHA256}, StartedAt: now, FinishedAt: now,
		Errors: []scancontract.ScanError{{Code: "test_fail", Message: "fail slot", Retryable: false}},
	}, nil); err != nil {
		t.Fatalf("CompleteScanRun while draining: %v", err)
	}
	checked, _ = st.ScanWorkerByID(ctx, orgID, workerEU.ID)
	if checked.Status != "draining" {
		t.Fatalf("CompleteScanRun clobbered draining status: %s", checked.Status)
	}
	if _, _, err := st.ClaimScanRun(ctx, workerEU); !errors.Is(err, ErrNotFound) {
		t.Fatalf("draining worker unexpectedly claimed with open slot: err=%v", err)
	}

	// Re-enable worker -> eligible again, and verify fair multi-project ordering (projB before projA!).
	if err := st.SetScanWorkerStatus(ctx, orgID, workerEU.ID, "offline"); err != nil {
		t.Fatalf("re-enable eu worker: %v", err)
	}
	// Cancel remaining queued projA eu-west request cleanly, queue projA (older) then projB (0 active runs).
	_, _ = st.Pool().Exec(ctx, `UPDATE scan_requests SET status='cancelled' WHERE org_id=$1 AND worker_pool='eu-west' AND status='queued'`, orgID)
	_ = queueScan(projA.ID, "eu-west", 100)
	reqFairB := queueScan(projB.ID, "eu-west", 100)
	// Fail claimedEU[1] so eu-west worker is completely free; projA still has 1 active run on default worker!
	var work1 scancontract.WorkEnvelope
	_ = json.Unmarshal(claimedEU[1].WorkEnvelope, &work1)
	_ = st.CompleteScanRun(ctx, workerEU, scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: work1.ScanRequestID, ScanRunID: work1.ScanRunID,
		OrgID: orgID, InputDigest: work1.InputDigest, Status: scancontract.ResultFailed,
		Engine: scancontract.EngineEvidence{Name: work1.Engine.Name, Version: work1.Engine.Version, ConfigSHA256: work1.Engine.ConfigSHA256}, StartedAt: now, FinishedAt: now,
		Errors: []scancontract.ScanError{{Code: "test_fail", Message: "free slot", Retryable: false}},
	}, nil)

	fairRun, _, err := st.ClaimScanRun(ctx, workerEU)
	if err != nil || fairRun.ScanRequestID != reqFairB.ID {
		t.Fatalf("expected fair scheduler to prefer projB (0 active) over projA (1 active), claimed=%+v want=%s err=%v", fairRun, reqFairB.ID, err)
	}

	// 4. FleetStatus and OperationalMetrics aggregation.
	pools, workers, err := st.FleetStatus(ctx, orgID)
	if err != nil || len(workers) != 2 || len(pools) != 2 {
		t.Fatalf("FleetStatus pools=%+v workers=%d err=%v", pools, len(workers), err)
	}
	metrics, err := st.OperationalMetrics(ctx)
	if err != nil || metrics.WorkerPoolCapacity["eu-west"] < 2 || metrics.WorkerPoolActiveRuns["default"] < 1 {
		t.Fatalf("OperationalMetrics unexpected: %+v err=%v", metrics, err)
	}

	// 5. Stale worker liveness reconciliation converts stale online worker to offline while leaving draining/disabled alone.
	if _, err := st.Pool().Exec(ctx, `UPDATE scan_workers SET last_seen_at = now() - interval '5 minutes', status='online' WHERE id=$1`, workerDefault.ID); err != nil {
		t.Fatalf("backdate workerDefault: %v", err)
	}
	if _, err := st.ReconcileStaleWorkers(ctx, 90*time.Second); err != nil {
		t.Fatalf("ReconcileStaleWorkers: %v", err)
	}
	afterDef, _ := st.ScanWorkerByID(ctx, orgID, workerDefault.ID)
	if afterDef.Status != "offline" {
		t.Fatalf("expected stale workerDefault offline, got %s", afterDef.Status)
	}
}
