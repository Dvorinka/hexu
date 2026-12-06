package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
)

// ImportSBOMParams describes an externally uploaded CycloneDX or SPDX SBOM
// normalized and stored without launching a worker.
type ImportSBOMParams struct {
	OrgID              uuid.UUID
	ProjectID          uuid.UUID
	RequestedBy        uuid.UUID
	ScanRequestID      uuid.UUID
	ScanRunID          uuid.UUID
	Target             scancontract.ScanTarget
	Engine             scancontract.EngineSpec
	Isolation          scancontract.IsolationPolicy
	InputDigest        string
	IdempotencyKey     string
	RawArtifact        scancontract.ArtifactRef
	NormalizedArtifact scancontract.ArtifactRef
	Evidence           ScanEvidenceInput
	FinishedAt         time.Time
}

// PersistImportedSBOM atomically records an imported SBOM request, synthetic
// workerless run row (worker_id = NULL), immutable artifact references, and
// normalized scan_evidence / scan_packages rows.
func (s *Store) PersistImportedSBOM(ctx context.Context, p ImportSBOMParams) (ScanRequest, ScanEvidence, error) {
	finishedAt := p.FinishedAt.UTC()
	if finishedAt.IsZero() {
		finishedAt = time.Now().UTC()
	}
	targetJSON, err := json.Marshal(p.Target)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, fmt.Errorf("encode target: %w", err)
	}
	engineJSON, err := json.Marshal(p.Engine)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, fmt.Errorf("encode engine: %w", err)
	}
	isolationJSON, err := json.Marshal(p.Isolation)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, fmt.Errorf("encode isolation: %w", err)
	}
	rawCopy := p.RawArtifact
	normCopy := p.NormalizedArtifact
	resultEnvelope := scancontract.ResultEnvelope{
		Contract:      scancontract.Version,
		ScanRequestID: p.ScanRequestID,
		ScanRunID:     p.ScanRunID,
		OrgID:         p.OrgID,
		InputDigest:   p.InputDigest,
		Status:        scancontract.ResultSucceeded,
		Engine: scancontract.EngineEvidence{
			Name:         p.Engine.Name,
			Version:      p.Engine.Version,
			ConfigSHA256: p.Engine.ConfigSHA256,
		},
		StartedAt:        finishedAt,
		FinishedAt:       finishedAt,
		RawOutput:        &rawCopy,
		NormalizedOutput: &normCopy,
		Summary: scancontract.ScanSummary{
			PackageCount: len(p.Evidence.Packages),
			FindingCount: len(p.Evidence.Findings),
			WarningCount: len(p.Evidence.Warnings),
			Truncated:    p.Evidence.Truncated,
			Warnings:     p.Evidence.Warnings,
		},
	}
	if err := resultEnvelope.Validate(); err != nil {
		return ScanRequest{}, ScanEvidence{}, fmt.Errorf("validate import result envelope: %w", err)
	}
	resultJSON, err := json.Marshal(resultEnvelope)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, fmt.Errorf("encode import result envelope: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := scanRequest(tx.QueryRow(ctx, `
		INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation,
			input_digest, idempotency_key, priority, timeout_seconds, max_attempts, requested_by)
		VALUES ($1,$2,$3,'sbom-analysis','succeeded',$4,$5,$6,$7,$8,100,300,1,$9)
		RETURNING `+scanRequestCols,
		p.ScanRequestID, p.OrgID, p.ProjectID, string(targetJSON), string(engineJSON), string(isolationJSON),
		p.InputDigest, p.IdempotencyKey, p.RequestedBy))
	if err != nil {
		if isUniqueViolation(err) {
			return ScanRequest{}, ScanEvidence{}, ErrExists
		}
		return ScanRequest{}, ScanEvidence{}, err
	}

	run, err := scanRun(tx.QueryRow(ctx, `
		INSERT INTO scan_runs (id, org_id, scan_request_id, project_id, worker_id, attempt, status,
			input_digest, lease_id, lease_expires_at, work_envelope, result_envelope, started_at, finished_at)
		VALUES ($1,$2,$3,$4,NULL,1,'succeeded',$5,$6,$7,'{}'::jsonb,$8,$9,$9)
		RETURNING `+scanRunCols,
		p.ScanRunID, p.OrgID, req.ID, p.ProjectID, p.InputDigest, uuid.New(), finishedAt, string(resultJSON), finishedAt))
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, err
	}

	for _, ref := range []scancontract.ArtifactRef{p.RawArtifact, p.NormalizedArtifact} {
		runID := run.ID
		if err := insertScanArtifact(ctx, tx, ScanArtifact{
			OrgID:         p.OrgID,
			ScanRequestID: req.ID,
			ScanRunID:     &runID,
			Kind:          string(ref.Kind),
			Storage:       ref.Storage,
			Key:           ref.Key,
			SHA256:        ref.SHA256,
			SizeBytes:     ref.SizeBytes,
			MediaType:     ref.MediaType,
			Schema:        ref.Schema,
		}); err != nil {
			return ScanRequest{}, ScanEvidence{}, err
		}
	}

	if err := insertScanEvidence(ctx, tx, run, finishedAt, p.Evidence); err != nil {
		return ScanRequest{}, ScanEvidence{}, err
	}
	ev, err := scanEvidence(tx.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence WHERE scan_run_id=$1`, run.ID))
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ScanRequest{}, ScanEvidence{}, err
	}
	return req, ev, nil
}
