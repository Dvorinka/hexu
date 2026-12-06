package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/scancontract"
)

// RemediationPlan tracks targeted findings selected from a baseline dependency scan,
// optional update orchestration linkage, and automated post-remediation verification.
type RemediationPlan struct {
	ID                        uuid.UUID  `json:"id"`
	OrgID                     uuid.UUID  `json:"org_id"`
	ProjectID                 uuid.UUID  `json:"project_id"`
	ProjectName               string     `json:"project_name"`
	Title                     string     `json:"title"`
	Summary                   string     `json:"summary"`
	Status                    string     `json:"status"`
	BaselineScanRequestID     uuid.UUID  `json:"baseline_scan_request_id"`
	BaselineScanRunID         uuid.UUID  `json:"baseline_scan_run_id"`
	UpdateRequestID           *uuid.UUID `json:"update_request_id,omitempty"`
	VerificationScanRequestID *uuid.UUID `json:"verification_scan_request_id,omitempty"`
	VerificationScanRunID     *uuid.UUID `json:"verification_scan_run_id,omitempty"`
	VerificationStatus        string     `json:"verification_status"`
	VerificationSummary       string     `json:"verification_summary"`
	VerifiedAt                *time.Time `json:"verified_at,omitempty"`
	ItemCount                 int        `json:"item_count"`
	ResolvedCount             int        `json:"resolved_count"`
	PersistedCount            int        `json:"persisted_count"`
	InconclusiveCount         int        `json:"inconclusive_count"`
	CreatedBy                 *uuid.UUID `json:"created_by,omitempty"`
	UpdatedBy                 *uuid.UUID `json:"updated_by,omitempty"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 time.Time  `json:"updated_at"`
}

// RemediationPlanItem captures one baseline finding targeted by a remediation plan.
type RemediationPlanItem struct {
	ID                  uuid.UUID `json:"id"`
	PlanID              uuid.UUID `json:"plan_id"`
	OrgID               uuid.UUID `json:"org_id"`
	Fingerprint         string    `json:"fingerprint"`
	VulnerabilityID     string    `json:"vulnerability_id"`
	PackagePURL         string    `json:"package_purl"`
	PackageName         string    `json:"package_name"`
	PackageVersion      string    `json:"package_version"`
	Ecosystem           string    `json:"ecosystem"`
	SourcePath          string    `json:"source_path"`
	TargetVersion       string    `json:"target_version"`
	BaselineSeverity    string    `json:"baseline_severity"`
	VerificationOutcome string    `json:"verification_outcome"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// RemediationPlanItemInput identifies one finding in the baseline dependency scan.
type RemediationPlanItemInput struct {
	VulnerabilityID string `json:"vulnerability_id"`
	PackagePURL     string `json:"package_purl"`
	SourcePath      string `json:"source_path"`
	TargetVersion   string `json:"target_version"`
}

var validRemediationStatuses = map[string]bool{
	"draft": true, "in_progress": true, "verifying": true,
	"verified": true, "failed": true, "cancelled": true,
}

type queryRunner interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

const remediationPlanSelect = `
	SELECT rp.id, rp.org_id, rp.project_id, p.repo_full_name, rp.title, rp.summary, rp.status,
		rp.baseline_scan_request_id, rp.baseline_scan_run_id, rp.update_request_id,
		rp.verification_scan_request_id, rp.verification_scan_run_id, rp.verification_status,
		rp.verification_summary, rp.verified_at,
		COALESCE((SELECT count(*) FROM remediation_plan_items i WHERE i.plan_id = rp.id), 0),
		COALESCE((SELECT count(*) FROM remediation_plan_items i WHERE i.plan_id = rp.id AND i.verification_outcome = 'resolved'), 0),
		COALESCE((SELECT count(*) FROM remediation_plan_items i WHERE i.plan_id = rp.id AND i.verification_outcome = 'persisted'), 0),
		COALESCE((SELECT count(*) FROM remediation_plan_items i WHERE i.plan_id = rp.id AND i.verification_outcome = 'inconclusive'), 0),
		rp.created_by, rp.updated_by, rp.created_at, rp.updated_at
	FROM remediation_plans rp
	JOIN projects p ON p.id = rp.project_id`

const remediationPlanItemCols = `id, plan_id, org_id, fingerprint, vulnerability_id, package_purl,
	package_name, package_version, ecosystem, source_path, target_version, baseline_severity,
	verification_outcome, created_at, updated_at`

func scanRemediationPlan(row interface{ Scan(...any) error }) (RemediationPlan, error) {
	var p RemediationPlan
	err := row.Scan(
		&p.ID, &p.OrgID, &p.ProjectID, &p.ProjectName, &p.Title, &p.Summary, &p.Status,
		&p.BaselineScanRequestID, &p.BaselineScanRunID, &p.UpdateRequestID,
		&p.VerificationScanRequestID, &p.VerificationScanRunID, &p.VerificationStatus,
		&p.VerificationSummary, &p.VerifiedAt,
		&p.ItemCount, &p.ResolvedCount, &p.PersistedCount, &p.InconclusiveCount,
		&p.CreatedBy, &p.UpdatedBy, &p.CreatedAt, &p.UpdatedAt,
	)
	return p, err
}

func scanRemediationPlanItem(row interface{ Scan(...any) error }) (RemediationPlanItem, error) {
	var i RemediationPlanItem
	err := row.Scan(
		&i.ID, &i.PlanID, &i.OrgID, &i.Fingerprint, &i.VulnerabilityID, &i.PackagePURL,
		&i.PackageName, &i.PackageVersion, &i.Ecosystem, &i.SourcePath, &i.TargetVersion, &i.BaselineSeverity,
		&i.VerificationOutcome, &i.CreatedAt, &i.UpdatedAt,
	)
	return i, err
}

func remediationPlanByIDWithRunner(ctx context.Context, q queryRunner, orgID, planID uuid.UUID) (RemediationPlan, error) {
	plan, err := scanRemediationPlan(q.QueryRow(ctx, remediationPlanSelect+` WHERE rp.org_id=$1 AND rp.id=$2`, orgID, planID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationPlan{}, ErrNotFound
	}
	return plan, err
}

func remediationPlanItemsWithRunner(ctx context.Context, q queryRunner, orgID, planID uuid.UUID) ([]RemediationPlanItem, error) {
	rows, err := q.Query(ctx, `
		SELECT `+remediationPlanItemCols+`
		FROM remediation_plan_items
		WHERE org_id=$1 AND plan_id=$2
		ORDER BY source_path, package_name, vulnerability_id`, orgID, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []RemediationPlanItem{}
	for rows.Next() {
		item, err := scanRemediationPlanItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// CreateRemediationPlan validates baseline dependency-vulnerability evidence and persists
// a plan plus all targeted findings atomically.
func (s *Store) CreateRemediationPlan(ctx context.Context, p RemediationPlan, inputs []RemediationPlanItemInput) (RemediationPlan, []RemediationPlanItem, error) {
	if len(inputs) == 0 {
		return RemediationPlan{}, nil, fmt.Errorf("at least one baseline finding is required")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var baselineRunID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT scan_run_id FROM scan_evidence
		WHERE org_id=$1 AND project_id=$2 AND scan_request_id=$3 AND scan_type='dependency-vulnerabilities'
		ORDER BY finished_at DESC LIMIT 1`,
		p.OrgID, p.ProjectID, p.BaselineScanRequestID).Scan(&baselineRunID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationPlan{}, nil, fmt.Errorf("%w: baseline dependency-vulnerabilities scan evidence not found", ErrNotFound)
	}
	if err != nil {
		return RemediationPlan{}, nil, err
	}

	status := "draft"
	if p.UpdateRequestID != nil {
		var exists bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM update_requests WHERE org_id=$1 AND project_id=$2 AND id=$3)`,
			p.OrgID, p.ProjectID, *p.UpdateRequestID).Scan(&exists); err != nil {
			return RemediationPlan{}, nil, err
		}
		if !exists {
			return RemediationPlan{}, nil, fmt.Errorf("%w: update request not found for project", ErrNotFound)
		}
		status = "in_progress"
	}

	seen := map[string]bool{}
	resolvedItems := make([]RemediationPlanItem, 0, len(inputs))
	for _, in := range inputs {
		fp := FindingFingerprint(in.PackagePURL, in.VulnerabilityID, in.SourcePath)
		if seen[fp] {
			return RemediationPlan{}, nil, fmt.Errorf("%w: duplicate finding %s/%s in remediation plan", ErrConflict, in.PackagePURL, in.VulnerabilityID)
		}
		seen[fp] = true

		var pkgName, pkgVersion, eco, sev string
		var fixedVersions []string
		err := tx.QueryRow(ctx, `
			SELECT package_name, package_version, ecosystem, severity, fixed_versions
			FROM scan_findings
			WHERE org_id=$1 AND scan_run_id=$2 AND package_purl=$3 AND vulnerability_id=$4 AND source_path=$5`,
			p.OrgID, baselineRunID, in.PackagePURL, in.VulnerabilityID, in.SourcePath).
			Scan(&pkgName, &pkgVersion, &eco, &sev, &fixedVersions)
		if errors.Is(err, pgx.ErrNoRows) {
			return RemediationPlan{}, nil, fmt.Errorf("%w: baseline finding %s (%s) not found in baseline scan", ErrNotFound, in.VulnerabilityID, in.PackagePURL)
		}
		if err != nil {
			return RemediationPlan{}, nil, err
		}

		target := strings.TrimSpace(in.TargetVersion)
		if target == "" && len(fixedVersions) > 0 {
			target = strings.TrimSpace(fixedVersions[0])
		}
		resolvedItems = append(resolvedItems, RemediationPlanItem{
			OrgID:               p.OrgID,
			Fingerprint:         fp,
			VulnerabilityID:     in.VulnerabilityID,
			PackagePURL:         in.PackagePURL,
			PackageName:         pkgName,
			PackageVersion:      pkgVersion,
			Ecosystem:           eco,
			SourcePath:          in.SourcePath,
			TargetVersion:       target,
			BaselineSeverity:    sev,
			VerificationOutcome: "pending",
		})
	}

	var planID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO remediation_plans (
			org_id, project_id, title, summary, status,
			baseline_scan_request_id, baseline_scan_run_id, update_request_id,
			verification_status, created_by, updated_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10)
		RETURNING id`,
		p.OrgID, p.ProjectID, p.Title, p.Summary, status,
		p.BaselineScanRequestID, baselineRunID, p.UpdateRequestID,
		p.CreatedBy, p.UpdatedBy).Scan(&planID); err != nil {
		return RemediationPlan{}, nil, err
	}

	for _, item := range resolvedItems {
		if _, err := tx.Exec(ctx, `
			INSERT INTO remediation_plan_items (
				plan_id, org_id, fingerprint, vulnerability_id, package_purl,
				package_name, package_version, ecosystem, source_path,
				target_version, baseline_severity, verification_outcome
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			planID, item.OrgID, item.Fingerprint, item.VulnerabilityID, item.PackagePURL,
			item.PackageName, item.PackageVersion, item.Ecosystem, item.SourcePath,
			item.TargetVersion, item.BaselineSeverity, item.VerificationOutcome); err != nil {
			return RemediationPlan{}, nil, err
		}
	}

	stored, err := remediationPlanByIDWithRunner(ctx, tx, p.OrgID, planID)
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	items, err := remediationPlanItemsWithRunner(ctx, tx, p.OrgID, planID)
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RemediationPlan{}, nil, err
	}
	return stored, items, nil
}

// RemediationPlans returns org-scoped remediation plans optionally filtered by project or status.
func (s *Store) RemediationPlans(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, limit int) ([]RemediationPlan, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := "rp.org_id=$1"
	args := []any{orgID}
	if projectID != nil {
		args = append(args, *projectID)
		where += fmt.Sprintf(" AND rp.project_id=$%d", len(args))
	}
	trimmedStatus := strings.TrimSpace(status)
	if trimmedStatus != "" {
		if !validRemediationStatuses[trimmedStatus] {
			return nil, fmt.Errorf("unsupported remediation status %q", trimmedStatus)
		}
		args = append(args, trimmedStatus)
		where += fmt.Sprintf(" AND rp.status=$%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "rp.project_id", where, args)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, remediationPlanSelect+` WHERE `+where+fmt.Sprintf(` ORDER BY rp.created_at DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RemediationPlan{}
	for rows.Next() {
		plan, err := scanRemediationPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, plan)
	}
	return out, rows.Err()
}

// RemediationPlanByID loads one org-scoped remediation plan and all its items.
func (s *Store) RemediationPlanByID(ctx context.Context, orgID, planID uuid.UUID) (RemediationPlan, []RemediationPlanItem, error) {
	plan, err := remediationPlanByIDWithRunner(ctx, s.pool, orgID, planID)
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	items, err := remediationPlanItemsWithRunner(ctx, s.pool, orgID, planID)
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	return plan, items, nil
}

// AttachRemediationUpdateRequest binds an update_request to an editable plan and moves draft/failed plans to in_progress.
func (s *Store) AttachRemediationUpdateRequest(ctx context.Context, orgID, planID, updateRequestID uuid.UUID, updatedBy *uuid.UUID) (RemediationPlan, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RemediationPlan{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var projectID uuid.UUID
	var status string
	err = tx.QueryRow(ctx, `SELECT project_id, status FROM remediation_plans WHERE org_id=$1 AND id=$2 FOR UPDATE`, orgID, planID).Scan(&projectID, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationPlan{}, ErrNotFound
	}
	if err != nil {
		return RemediationPlan{}, err
	}
	if status == "verified" || status == "cancelled" {
		return RemediationPlan{}, fmt.Errorf("%w: cannot link update request to a %s plan", ErrConflict, status)
	}

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM update_requests WHERE org_id=$1 AND project_id=$2 AND id=$3)`, orgID, projectID, updateRequestID).Scan(&exists); err != nil {
		return RemediationPlan{}, err
	}
	if !exists {
		return RemediationPlan{}, fmt.Errorf("%w: update request not found for project", ErrNotFound)
	}

	nextStatus := status
	if status == "draft" || status == "failed" {
		nextStatus = "in_progress"
	}
	if _, err := tx.Exec(ctx, `
		UPDATE remediation_plans SET update_request_id=$3, status=$4, updated_by=$5, updated_at=now()
		WHERE org_id=$1 AND id=$2`, orgID, planID, updateRequestID, nextStatus, updatedBy); err != nil {
		return RemediationPlan{}, err
	}
	updated, err := remediationPlanByIDWithRunner(ctx, tx, orgID, planID)
	if err != nil {
		return RemediationPlan{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RemediationPlan{}, err
	}
	return updated, nil
}

// AttachRemediationVerificationScan associates a dependency-vulnerabilities scan
// with a plan, resetting outcomes to pending and immediately reconciling if the scan already succeeded.
func (s *Store) AttachRemediationVerificationScan(ctx context.Context, orgID, planID, scanRequestID uuid.UUID, updatedBy *uuid.UUID) (RemediationPlan, []RemediationPlanItem, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var planProjectID, baselineReqID uuid.UUID
	var planStatus string
	err = tx.QueryRow(ctx, `
		SELECT project_id, status, baseline_scan_request_id
		FROM remediation_plans WHERE org_id=$1 AND id=$2 FOR UPDATE`, orgID, planID).
		Scan(&planProjectID, &planStatus, &baselineReqID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationPlan{}, nil, ErrNotFound
	}
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	if planStatus == "verified" || planStatus == "cancelled" {
		return RemediationPlan{}, nil, fmt.Errorf("%w: cannot verify a %s plan", ErrConflict, planStatus)
	}
	if scanRequestID == baselineReqID {
		return RemediationPlan{}, nil, fmt.Errorf("%w: verification scan must differ from baseline scan", ErrConflict)
	}

	var scanProjectID uuid.UUID
	var scanType, scanStatus string
	err = tx.QueryRow(ctx, `
		SELECT project_id, scan_type, status FROM scan_requests WHERE org_id=$1 AND id=$2`, orgID, scanRequestID).
		Scan(&scanProjectID, &scanType, &scanStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationPlan{}, nil, ErrNotFound
	}
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	if scanProjectID != planProjectID {
		return RemediationPlan{}, nil, ErrNotFound
	}
	if scanType != string(scancontract.ScanDependencyVulnerabilities) {
		return RemediationPlan{}, nil, fmt.Errorf("%w: verification scan must have scan_type dependency-vulnerabilities", ErrConflict)
	}
	if scanStatus == "failed" || scanStatus == "cancelled" {
		return RemediationPlan{}, nil, fmt.Errorf("%w: cannot verify with a %s scan request", ErrConflict, scanStatus)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE remediation_plans SET
			verification_scan_request_id=$3, verification_scan_run_id=NULL,
			status='verifying', verification_status='running', verification_summary='',
			verified_at=NULL, updated_by=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2`, orgID, planID, scanRequestID, updatedBy); err != nil {
		return RemediationPlan{}, nil, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE remediation_plan_items SET verification_outcome='pending', updated_at=now()
		WHERE org_id=$1 AND plan_id=$2`, orgID, planID); err != nil {
		return RemediationPlan{}, nil, err
	}

	if scanStatus == "succeeded" {
		var runID uuid.UUID
		var truncated bool
		var finishedAt time.Time
		err := tx.QueryRow(ctx, `
			SELECT scan_run_id, truncated, finished_at
			FROM scan_evidence
			WHERE org_id=$1 AND scan_request_id=$2
			ORDER BY finished_at DESC LIMIT 1`, orgID, scanRequestID).
			Scan(&runID, &truncated, &finishedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return RemediationPlan{}, nil, fmt.Errorf("%w: succeeded verification scan has no evidence", ErrConflict)
		}
		if err != nil {
			return RemediationPlan{}, nil, err
		}
		if err := reconcileSingleRemediationPlanTx(ctx, tx, orgID, planID, ScanRun{
			ID: runID, OrgID: orgID, ScanRequestID: scanRequestID, ProjectID: planProjectID,
		}, scancontract.ResultSucceeded, finishedAt, &ScanEvidenceInput{Truncated: truncated}); err != nil {
			return RemediationPlan{}, nil, err
		}
	}

	updated, err := remediationPlanByIDWithRunner(ctx, tx, orgID, planID)
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	items, err := remediationPlanItemsWithRunner(ctx, tx, orgID, planID)
	if err != nil {
		return RemediationPlan{}, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RemediationPlan{}, nil, err
	}
	return updated, items, nil
}

// CancelRemediationPlan marks a non-terminal remediation plan cancelled.
func (s *Store) CancelRemediationPlan(ctx context.Context, orgID, planID uuid.UUID, updatedBy *uuid.UUID) (RemediationPlan, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RemediationPlan{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM remediation_plans WHERE org_id=$1 AND id=$2 FOR UPDATE`, orgID, planID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationPlan{}, ErrNotFound
	}
	if err != nil {
		return RemediationPlan{}, err
	}
	if status == "verified" || status == "cancelled" {
		return RemediationPlan{}, fmt.Errorf("%w: plan is already %s", ErrConflict, status)
	}
	if _, err := tx.Exec(ctx, `UPDATE remediation_plans SET status='cancelled', updated_by=$3, updated_at=now() WHERE org_id=$1 AND id=$2`, orgID, planID, updatedBy); err != nil {
		return RemediationPlan{}, err
	}
	plan, err := remediationPlanByIDWithRunner(ctx, tx, orgID, planID)
	if err != nil {
		return RemediationPlan{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RemediationPlan{}, err
	}
	return plan, nil
}

func reconcileRemediationVerificationTx(ctx context.Context, tx pgx.Tx, run ScanRun, resultStatus scancontract.ResultStatus, finishedAt time.Time, evidence *ScanEvidenceInput) error {
	rows, err := tx.Query(ctx, `
		SELECT id FROM remediation_plans
		WHERE org_id=$1 AND verification_scan_request_id=$2 AND status='verifying'
		ORDER BY created_at FOR UPDATE`, run.OrgID, run.ScanRequestID)
	if err != nil {
		return err
	}
	var planIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		planIDs = append(planIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, planID := range planIDs {
		if err := reconcileSingleRemediationPlanTx(ctx, tx, run.OrgID, planID, run, resultStatus, finishedAt, evidence); err != nil {
			return err
		}
	}
	return nil
}

func reconcileSingleRemediationPlanTx(ctx context.Context, tx pgx.Tx, orgID, planID uuid.UUID, run ScanRun, resultStatus scancontract.ResultStatus, finishedAt time.Time, evidence *ScanEvidenceInput) error {
	if resultStatus != scancontract.ResultSucceeded || evidence == nil {
		if _, err := tx.Exec(ctx, `
			UPDATE remediation_plan_items SET verification_outcome='inconclusive', updated_at=now()
			WHERE org_id=$1 AND plan_id=$2`, orgID, planID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			UPDATE remediation_plans SET
				status='failed', verification_status='failed', verification_scan_run_id=$3,
				verified_at=NULL, verification_summary=$4, updated_at=now()
			WHERE org_id=$1 AND id=$2`,
			orgID, planID, run.ID, "verification scan ended with status "+string(resultStatus))
		return err
	}
	if evidence.Truncated {
		if _, err := tx.Exec(ctx, `
			UPDATE remediation_plan_items SET verification_outcome='inconclusive', updated_at=now()
			WHERE org_id=$1 AND plan_id=$2`, orgID, planID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			UPDATE remediation_plans SET
				status='failed', verification_status='inconclusive', verification_scan_run_id=$3,
				verified_at=NULL, verification_summary='verification scan output was truncated; remediation cannot be proven',
				updated_at=now()
			WHERE org_id=$1 AND id=$2`, orgID, planID, run.ID)
		return err
	}

	items, err := remediationPlanItemsWithRunner(ctx, tx, orgID, planID)
	if err != nil {
		return err
	}
	resolved, persisted := 0, 0
	for _, item := range items {
		var stillPresent bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM scan_findings
				WHERE org_id=$1 AND scan_run_id=$2
				  AND source_path=$3 AND ecosystem=$4 AND package_name=$5
				  AND (vulnerability_id=$6 OR $6 = ANY(aliases))
			)`, orgID, run.ID, item.SourcePath, item.Ecosystem, item.PackageName, item.VulnerabilityID).Scan(&stillPresent); err != nil {
			return err
		}
		outcome := "resolved"
		if stillPresent {
			outcome = "persisted"
			persisted++
		} else {
			resolved++
		}
		if _, err := tx.Exec(ctx, `
			UPDATE remediation_plan_items SET verification_outcome=$3, updated_at=now()
			WHERE org_id=$1 AND id=$2`, orgID, item.ID, outcome); err != nil {
			return err
		}
	}

	if len(items) > 0 && persisted == 0 && resolved == len(items) {
		_, err := tx.Exec(ctx, `
			UPDATE remediation_plans SET
				status='verified', verification_status='passed', verification_scan_run_id=$3,
				verified_at=$4, verification_summary=$5, updated_at=now()
			WHERE org_id=$1 AND id=$2`,
			orgID, planID, run.ID, finishedAt,
			fmt.Sprintf("verified: %d of %d targeted findings absent in scan run %s", resolved, len(items), run.ID))
		return err
	}

	_, err = tx.Exec(ctx, `
		UPDATE remediation_plans SET
			status='failed', verification_status='failed', verification_scan_run_id=$3,
			verified_at=NULL, verification_summary=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2`,
		orgID, planID, run.ID,
		fmt.Sprintf("unverified: %d of %d targeted findings persisted in scan run %s", persisted, len(items), run.ID))
	return err
}

func failTerminalVerificationPlans(ctx context.Context, q interface {
	Exec(context.Context, string, ...any) (pgxCommandTag, error)
}) error {
	_, err := q.Exec(ctx, `
		WITH failed_plans AS (
			UPDATE remediation_plans rp SET
				status = 'failed',
				verification_status = 'failed',
				verification_summary = CASE
					WHEN q.status = 'cancelled' THEN 'verification scan was cancelled before execution'
					ELSE 'verification scan failed before completion'
				END,
				verified_at = NULL,
				updated_at = now()
			FROM scan_requests q
			WHERE rp.verification_scan_request_id = q.id
			  AND rp.org_id = q.org_id
			  AND rp.status = 'verifying'
			  AND q.status IN ('failed', 'cancelled')
			RETURNING rp.id
		)
		UPDATE remediation_plan_items i SET verification_outcome = 'inconclusive', updated_at = now()
		FROM failed_plans fp WHERE i.plan_id = fp.id`)
	return err
}
