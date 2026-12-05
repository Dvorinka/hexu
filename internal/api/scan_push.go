package api

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/osvscanner"
	"github.com/dvorinka/hexu/internal/store"
)

const pushScanJobType = "project.scan.push"

// dependencySnapshotScanStoreRequest builds the server-owned OSV scan intent
// used by recurring and push-triggered automation. The snapshot is immutable;
// automation never accepts caller-controlled engine, configuration, or isolation.
func dependencySnapshotScanStoreRequest(orgID, projectID uuid.UUID, snapshot store.RepositorySnapshot, idempotencyKey string, priority int) (store.ScanRequest, error) {
	snapshotID := snapshot.ID
	req := createScanRequestBody{
		ProjectID: projectID, ScanType: scancontract.ScanDependencyVulnerabilities,
		Target:    scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: snapshot.CommitSHA},
		Engine:    scancontract.EngineSpec{Name: "osv-scanner", Version: osvscanner.PinnedVersion, ConfigSHA256: osvscanner.DefaultConfigSHA256},
		Isolation: osvscanner.DefaultIsolation(), TimeoutSeconds: 300, MaxAttempts: 3, Priority: priority, IdempotencyKey: idempotencyKey,
	}
	work, err := validateScanIntent(store.User{OrgID: orgID}, req)
	if err != nil {
		return store.ScanRequest{}, err
	}
	target, _ := json.Marshal(work.Target)
	engine, _ := json.Marshal(work.Engine)
	isolation, _ := json.Marshal(work.Isolation)
	return store.ScanRequest{
		ID: work.ScanRequestID, OrgID: orgID, ProjectID: projectID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target: target, Engine: engine, Isolation: isolation, InputDigest: work.InputDigest,
		IdempotencyKey: work.IdempotencyKey, Priority: work.Priority, TimeoutSeconds: work.TimeoutSeconds, MaxAttempts: req.MaxAttempts,
	}, nil
}

// enqueueDependencySnapshotScan persists scan intent. A duplicate idempotency
// key is an idempotent automation no-op rather than an error.
func (s *Server) enqueueDependencySnapshotScan(ctx context.Context, orgID, projectID uuid.UUID, snapshot store.RepositorySnapshot, idempotencyKey string, priority int) (*uuid.UUID, error) {
	request, err := dependencySnapshotScanStoreRequest(orgID, projectID, snapshot, idempotencyKey, priority)
	if err != nil {
		return nil, err
	}
	stored, err := s.Store.CreateScanRequest(ctx, request, nil)
	if errors.Is(err, store.ErrExists) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	id := stored.ID
	return &id, nil
}

func (s *Server) pushScanPolicyEnabled(ctx context.Context, orgID, projectID uuid.UUID) (bool, error) {
	schedules, err := s.Store.ScanSchedulesForProject(ctx, orgID, projectID)
	if err != nil {
		return false, err
	}
	for _, schedule := range schedules {
		if schedule.ScanType == scheduledDependencyScanType && schedule.ScanOnPush {
			return true, nil
		}
	}
	return false, nil
}

// enqueuePushScanJobIfEnabled is called after manifest ingestion. The job, not
// the inventory worker, performs policy evaluation so bursts can coalesce and
// database failures retry independently in the trusted control-plane queue.
func (s *Server) enqueuePushScanJobIfEnabled(ctx context.Context, orgID, projectID, snapshotID uuid.UUID) error {
	enabled, err := s.pushScanPolicyEnabled(ctx, orgID, projectID)
	if err != nil || !enabled {
		return err
	}
	payload, _ := json.Marshal(map[string]string{"project_id": projectID.String(), "snapshot_id": snapshotID.String()})
	_, _, err = s.Store.EnqueuePushScanJob(ctx, orgID, projectID, payload, 80)
	return err
}

// performPushScan scans the immutable snapshot whose inventory completed. The
// scan target is exact rather than latest-at-execution so a push cannot be lost
// behind an already-running evaluation job; identical snapshots dedupe by both
// active job payload and scan idempotency key.
func (s *Server) performPushScan(ctx context.Context, job store.Job) error {
	var payload struct {
		ProjectID  string `json:"project_id"`
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return err
	}
	projectID, err := uuid.Parse(payload.ProjectID)
	if err != nil && job.ProjectID != nil {
		projectID = *job.ProjectID
	}
	snapshotID, snapshotErr := uuid.Parse(payload.SnapshotID)
	if projectID == uuid.Nil || snapshotErr != nil {
		return errors.New("project.scan.push payload requires project_id and snapshot_id")
	}
	project, err := s.Store.ProjectByID(ctx, job.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if project.Status != "active" {
		return nil
	}
	enabled, err := s.pushScanPolicyEnabled(ctx, job.OrgID, projectID)
	if err != nil || !enabled {
		return err
	}
	snapshot, err := s.Store.RepositorySnapshotByID(ctx, job.OrgID, projectID, snapshotID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if snapshot.Truncated || snapshot.Error != "" || snapshot.ManifestCount+snapshot.LockfileCount == 0 {
		return nil
	}
	incomplete, err := s.Store.SnapshotMaterializationIncompleteCount(ctx, job.OrgID, snapshot.ID)
	if err != nil {
		return err
	}
	if incomplete != 0 {
		return nil
	}
	exists, err := s.Store.ScanRequestForSnapshotExists(ctx, job.OrgID, projectID, snapshot.ID, scheduledDependencyScanType)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	key := "push-" + projectID.String() + "-" + snapshot.ID.String()
	scanRequestID, err := s.enqueueDependencySnapshotScan(ctx, job.OrgID, projectID, snapshot, key, 120)
	if err != nil {
		return err
	}
	if scanRequestID != nil {
		s.Store.Audit(ctx, job.OrgID, nil, "scan_push.enqueue", scanRequestID.String())
	}
	return nil
}
