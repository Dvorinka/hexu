package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// FindingAssessment is the current organization-owned VEX/triage decision for
// one immutable finding identity in one project. It is intentionally separate
// from scan evidence: scans are facts, assessments are governed judgments.
type FindingAssessment struct {
	ID               uuid.UUID  `json:"id"`
	OrgID            uuid.UUID  `json:"org_id"`
	ProjectID        uuid.UUID  `json:"project_id"`
	Fingerprint      string     `json:"fingerprint"`
	VulnerabilityID  string     `json:"vulnerability_id"`
	PackagePURL      string     `json:"package_purl"`
	SourcePath       string     `json:"source_path"`
	State            string     `json:"state"`
	Justification    string     `json:"justification"`
	Detail           string     `json:"detail"`
	ImpactStatement  string     `json:"impact_statement"`
	ActionStatement  string     `json:"action_statement"`
	ExpiresAt        *time.Time `json:"expires_at"`
	RiskAcceptanceID *uuid.UUID `json:"risk_acceptance_id"`
	CreatedBy        *uuid.UUID `json:"created_by"`
	UpdatedBy        *uuid.UUID `json:"updated_by"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

const findingAssessmentCols = `id, org_id, project_id, fingerprint, vulnerability_id, package_purl, source_path,
	state, justification, detail, impact_statement, action_statement, expires_at, risk_acceptance_id, created_by, updated_by, created_at, updated_at`

func scanFindingAssessment(row interface{ Scan(...any) error }) (FindingAssessment, error) {
	var a FindingAssessment
	err := row.Scan(&a.ID, &a.OrgID, &a.ProjectID, &a.Fingerprint, &a.VulnerabilityID, &a.PackagePURL, &a.SourcePath,
		&a.State, &a.Justification, &a.Detail, &a.ImpactStatement, &a.ActionStatement, &a.ExpiresAt, &a.RiskAcceptanceID, &a.CreatedBy, &a.UpdatedBy, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

// UpsertFindingAssessment atomically creates or replaces the current assessment
// for one finding fingerprint. History remains in audit_events; OpenVEX export
// can be added without weakening immutable scan evidence.
func (s *Store) UpsertFindingAssessment(ctx context.Context, a FindingAssessment) (FindingAssessment, error) {
	return scanFindingAssessment(s.pool.QueryRow(ctx, `
		INSERT INTO finding_assessments (org_id, project_id, fingerprint, vulnerability_id, package_purl, source_path,
			state, justification, detail, impact_statement, action_statement, expires_at, created_by, updated_by, risk_acceptance_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13,$14)
		ON CONFLICT (org_id, project_id, fingerprint) DO UPDATE SET
			vulnerability_id=EXCLUDED.vulnerability_id,
			package_purl=EXCLUDED.package_purl,
			source_path=EXCLUDED.source_path,
			state=EXCLUDED.state,
			justification=EXCLUDED.justification,
			detail=EXCLUDED.detail,
			impact_statement=EXCLUDED.impact_statement,
			action_statement=EXCLUDED.action_statement,
			expires_at=EXCLUDED.expires_at,
			updated_by=EXCLUDED.updated_by,
			risk_acceptance_id=EXCLUDED.risk_acceptance_id,
			updated_at=now()
		RETURNING `+findingAssessmentCols,
		a.OrgID, a.ProjectID, a.Fingerprint, a.VulnerabilityID, a.PackagePURL, a.SourcePath,
		a.State, a.Justification, a.Detail, a.ImpactStatement, a.ActionStatement, a.ExpiresAt, a.UpdatedBy, a.RiskAcceptanceID))
}

func (s *Store) FindingAssessments(ctx context.Context, orgID, projectID uuid.UUID) ([]FindingAssessment, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+findingAssessmentCols+` FROM finding_assessments WHERE org_id=$1 AND project_id=$2 ORDER BY updated_at DESC`, orgID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingAssessment{}
	for rows.Next() {
		a, err := scanFindingAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// FindingAssessmentsByFingerprint indexes current non-expired assessments by fingerprint.
func (s *Store) FindingAssessmentsByFingerprint(ctx context.Context, orgID, projectID uuid.UUID) (map[string]FindingAssessment, error) {
	rows, err := s.FindingAssessments(ctx, orgID, projectID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]FindingAssessment, len(rows))
	now := time.Now().UTC()
	for _, row := range rows {
		if row.ExpiresAt != nil && !row.ExpiresAt.After(now) {
			continue
		}
		out[row.Fingerprint] = row
	}
	return out, nil
}

// FindingEvidenceExists reports whether matching vulnerability evidence exists
// now or existed in any persisted scan of the project. This prevents arbitrary
// assessments while still allowing triage of findings fixed by a later scan.
func (s *Store) FindingEvidenceExists(ctx context.Context, orgID, projectID uuid.UUID, purl, vulnerabilityID, sourcePath string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM scan_findings f
			JOIN scan_evidence e ON e.scan_run_id=f.scan_run_id
			WHERE f.org_id=$1 AND e.project_id=$2 AND f.package_purl=$3 AND f.vulnerability_id=$4 AND f.source_path=$5
		)`, orgID, projectID, purl, vulnerabilityID, sourcePath).Scan(&exists)
	return exists, err
}

func (s *Store) FindingAssessmentByFingerprint(ctx context.Context, orgID, projectID uuid.UUID, fingerprint string) (FindingAssessment, error) {
	a, err := scanFindingAssessment(s.pool.QueryRow(ctx, `SELECT `+findingAssessmentCols+` FROM finding_assessments WHERE org_id=$1 AND project_id=$2 AND fingerprint=$3`, orgID, projectID, fingerprint))
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingAssessment{}, ErrNotFound
	}
	return a, err
}
