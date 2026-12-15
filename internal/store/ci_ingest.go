package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
)

var ciSlugInvalidPattern = regexp.MustCompile(`[^a-z0-9-]+`)

func slugifyCIProject(repoFullName string) string {
	base := strings.ToLower(strings.TrimSpace(repoFullName))
	base = strings.ReplaceAll(base, "/", "-")
	base = strings.ReplaceAll(base, "_", "-")
	base = strings.ReplaceAll(base, ".", "-")
	base = ciSlugInvalidPattern.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "ci-project"
	}
	if len(base) > 48 {
		base = strings.TrimRight(base[:48], "-")
	}
	sum := sha256.Sum256([]byte(repoFullName))
	return base + "-" + hex.EncodeToString(sum[:])[:6]
}

// LookupCIProject resolves an existing active project matching repo_full_name
// (preferring matching provider, then any active provider in the org). Returns
// ErrNotFound when none exists and ErrAmbiguous when several distinct projects
// match a name-only lookup.
func (s *Store) LookupCIProject(ctx context.Context, orgID uuid.UUID, provider, repoFullName string) (Project, error) {
	return s.LookupCIProjectInInstance(ctx, orgID, provider, "", repoFullName)
}

// LookupCIProjectInInstance resolves by provider + optional instance key. When
// instanceKey is empty the legacy preference order applies, but ambiguity
// across distinct projects is reported instead of picking arbitrarily.
func (s *Store) LookupCIProjectInInstance(ctx context.Context, orgID uuid.UUID, provider, instanceKey, repoFullName string) (Project, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "ci"
	}
	repoFullName = strings.TrimSpace(repoFullName)
	instanceKey = strings.ToLower(strings.TrimSpace(instanceKey))
	if repoFullName == "" {
		return Project{}, fmt.Errorf("repo_full_name is required")
	}

	collect := func(query string, args ...any) ([]Project, error) {
		rows, err := s.pool.Query(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []Project{}
		for rows.Next() {
			p, err := scanProject(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
		return out, rows.Err()
	}

	if instanceKey != "" {
		matches, err := collect(`
			SELECT `+projectCols+` FROM projects
			WHERE org_id=$1 AND provider=$2 AND instance_key=$3 AND lower(repo_full_name)=lower($4) AND status='active'
			ORDER BY created_at ASC`, orgID, provider, instanceKey, repoFullName)
		if err != nil {
			return Project{}, err
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
		if len(matches) > 1 {
			return Project{}, fmt.Errorf("%w: multiple projects named %s", ErrAmbiguous, repoFullName)
		}
		return Project{}, ErrNotFound
	}

	matches, err := collect(`
		SELECT `+projectCols+` FROM projects
		WHERE org_id=$1 AND provider=$2 AND lower(repo_full_name)=lower($3) AND status='active'
		ORDER BY created_at ASC`, orgID, provider, repoFullName)
	if err != nil {
		return Project{}, err
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return Project{}, fmt.Errorf("%w: multiple projects named %s", ErrAmbiguous, repoFullName)
	}

	matches, err = collect(`
		SELECT `+projectCols+` FROM projects
		WHERE org_id=$1 AND lower(repo_full_name)=lower($2) AND status='active'
		ORDER BY created_at ASC`, orgID, repoFullName)
	if err != nil {
		return Project{}, err
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return Project{}, fmt.Errorf("%w: multiple projects named %s", ErrAmbiguous, repoFullName)
	}
	return Project{}, ErrNotFound
}

// EnsureCIProject resolves an existing active project matching repo_full_name
// (preferring matching provider, then any active provider in the org) or creates
// a standalone CI-connected project without requiring a GitHub App connection.
func (s *Store) EnsureCIProject(ctx context.Context, orgID uuid.UUID, provider, repoFullName, repoURL, defaultBranch string) (Project, bool, error) {
	return s.EnsureCIProjectInInstance(ctx, orgID, provider, "", repoFullName, repoURL, defaultBranch)
}

// EnsureCIProjectInInstance is EnsureCIProject scoped to an optional forge instance.
func (s *Store) EnsureCIProjectInInstance(ctx context.Context, orgID uuid.UUID, provider, instanceKey, repoFullName, repoURL, defaultBranch string) (Project, bool, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "ci"
	}
	repoFullName = strings.TrimSpace(repoFullName)
	if repoFullName == "" {
		return Project{}, false, fmt.Errorf("repo_full_name is required")
	}
	if strings.TrimSpace(defaultBranch) == "" {
		defaultBranch = "main"
	}

	if p, err := s.LookupCIProjectInInstance(ctx, orgID, provider, instanceKey, repoFullName); err == nil {
		return p, false, nil
	} else if !errors.Is(err, ErrNotFound) {
		return Project{}, false, err
	}

	name := repoFullName
	if idx := strings.LastIndex(repoFullName, "/"); idx >= 0 && idx+1 < len(repoFullName) {
		name = repoFullName[idx+1:]
	}
	slug := slugifyCIProject(provider + "/" + instanceKey + "/" + repoFullName)
	inserted, err := scanProject(s.pool.QueryRow(ctx, `
		INSERT INTO projects (org_id, connection_id, slug, name, provider, instance_key, repo_full_name, repo_url, default_branch, status)
		VALUES ($1,NULL,$2,$3,$4,$5,$6,$7,$8,'active')
		ON CONFLICT (org_id, provider, instance_key, repo_full_name) DO UPDATE SET
			last_seen_at = now(),
			updated_at = now(),
			status = 'active'
		RETURNING `+projectCols,
		orgID, slug, name, provider, strings.ToLower(strings.TrimSpace(instanceKey)), repoFullName, strings.TrimSpace(repoURL), strings.TrimSpace(defaultBranch)))
	if err != nil {
		return Project{}, false, err
	}
	return inserted, true, nil
}

// CIIngestScanParams holds one normalized CI-produced scan ready for atomic persistence.
type CIIngestScanParams struct {
	OrgID              uuid.UUID
	ProjectID          uuid.UUID
	RequestedBy        uuid.UUID
	ScanRequestID      uuid.UUID
	ScanRunID          uuid.UUID
	ScanType           string
	Target             scancontract.ScanTarget
	Engine             scancontract.EngineSpec
	Isolation          scancontract.IsolationPolicy
	InputDigest        string
	IdempotencyKey     string
	NormalizedArtifact scancontract.ArtifactRef
	Evidence           ScanEvidenceInput
	FinishedAt         time.Time
}

// PersistCIIngestScan atomically records a CI-ingested scan (worker_id = NULL)
// along with its immutable normalized artifact, evidence summary, packages,
// findings, and redacted observations.
func (s *Store) PersistCIIngestScan(ctx context.Context, p CIIngestScanParams) (ScanRequest, ScanEvidence, error) {
	for _, obs := range p.Evidence.Observations {
		if obs.RedactedMatch != "[redacted]" {
			return ScanRequest{}, ScanEvidence{}, fmt.Errorf("observation %q must use [redacted] marker", obs.ObservationID)
		}
	}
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
		NormalizedOutput: &normCopy,
		Summary: scancontract.ScanSummary{
			PackageCount: len(p.Evidence.Packages),
			FindingCount: len(p.Evidence.Findings) + len(p.Evidence.Observations),
			WarningCount: len(p.Evidence.Warnings),
			Truncated:    p.Evidence.Truncated,
			Warnings:     p.Evidence.Warnings,
		},
	}
	resultJSON, err := json.Marshal(resultEnvelope)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, fmt.Errorf("encode result envelope: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var requestedBy *uuid.UUID
	if p.RequestedBy != uuid.Nil {
		id := p.RequestedBy
		requestedBy = &id
	}
	req, err := scanRequest(tx.QueryRow(ctx, `
		INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation,
			worker_pool, input_digest, idempotency_key, priority, timeout_seconds, max_attempts, requested_by)
		VALUES ($1,$2,$3,$4,'succeeded',$5,$6,$7,'default',$8,$9,100,300,1,$10)
		RETURNING `+scanRequestCols,
		p.ScanRequestID, p.OrgID, p.ProjectID, p.ScanType, string(targetJSON), string(engineJSON), string(isolationJSON),
		p.InputDigest, p.IdempotencyKey, requestedBy))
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

	runID := run.ID
	if err := insertScanArtifact(ctx, tx, ScanArtifact{
		OrgID:         p.OrgID,
		ScanRequestID: req.ID,
		ScanRunID:     &runID,
		Kind:          string(normCopy.Kind),
		Storage:       normCopy.Storage,
		Key:           normCopy.Key,
		SHA256:        normCopy.SHA256,
		SizeBytes:     normCopy.SizeBytes,
		MediaType:     normCopy.MediaType,
		Schema:        normCopy.Schema,
	}); err != nil {
		return ScanRequest{}, ScanEvidence{}, err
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
