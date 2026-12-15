package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RiskAcceptanceRequest represents a governed multi-finding risk acceptance,
// false-positive suppression, or bulk VEX triage workflow request.
type RiskAcceptanceRequest struct {
	ID              uuid.UUID  `json:"id"`
	OrgID           uuid.UUID  `json:"org_id"`
	ProjectID       uuid.UUID  `json:"project_id"`
	Title           string     `json:"title"`
	Kind            string     `json:"kind"`
	Status          string     `json:"status"`
	State           string     `json:"state"`
	Justification   string     `json:"justification"`
	Reason          string     `json:"reason"`
	ImpactStatement string     `json:"impact_statement"`
	ActionStatement string     `json:"action_statement"`
	ExpiresAt       *time.Time `json:"expires_at"`
	RequestDigest   string     `json:"request_digest"`
	ItemCount       int        `json:"item_count"`
	RequestedBy     *uuid.UUID `json:"requested_by"`
	DecidedBy       *uuid.UUID `json:"decided_by"`
	DecidedAt       *time.Time `json:"decided_at"`
	DecisionNote    string     `json:"decision_note"`
	RevokedBy       *uuid.UUID `json:"revoked_by"`
	RevokedAt       *time.Time `json:"revoked_at"`
	RevocationNote  string     `json:"revocation_note"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// RiskAcceptanceItem binds one persisted finding identity to a bulk request.
type RiskAcceptanceItem struct {
	ID                  uuid.UUID  `json:"id"`
	RequestID           uuid.UUID  `json:"request_id"`
	OrgID               uuid.UUID  `json:"org_id"`
	ProjectID           uuid.UUID  `json:"project_id"`
	Fingerprint         string     `json:"fingerprint"`
	VulnerabilityID     string     `json:"vulnerability_id"`
	PackagePURL         string     `json:"package_purl"`
	SourcePath          string     `json:"source_path"`
	AppliedAssessmentID *uuid.UUID `json:"applied_assessment_id"`
	CreatedAt           time.Time  `json:"created_at"`
}

// RiskAcceptanceItemInput identifies one baseline finding included in a request.
type RiskAcceptanceItemInput struct {
	VulnerabilityID string `json:"vulnerability_id"`
	PackagePURL     string `json:"package_purl"`
	SourcePath      string `json:"source_path"`
}

// CreateRiskAcceptanceInput captures the validated input to propose a bulk request.
type CreateRiskAcceptanceInput struct {
	OrgID           uuid.UUID
	ProjectID       uuid.UUID
	RequestedBy     *uuid.UUID
	Title           string
	Kind            string
	State           string
	Justification   string
	Reason          string
	ImpactStatement string
	ActionStatement string
	ExpiresAt       *time.Time
	Items           []RiskAcceptanceItemInput
}

var validRiskAcceptanceStatuses = map[string]bool{
	"pending":   true,
	"approved":  true,
	"rejected":  true,
	"cancelled": true,
	"revoked":   true,
}

const riskAcceptanceCols = `id, org_id, project_id, title, kind, status, state, justification, reason,
	impact_statement, action_statement, expires_at, request_digest, item_count,
	requested_by, decided_by, decided_at, decision_note, revoked_by, revoked_at, revocation_note,
	created_at, updated_at`

const riskAcceptanceItemCols = `id, request_id, org_id, project_id, fingerprint, vulnerability_id,
	package_purl, source_path, applied_assessment_id, created_at`

func scanRiskAcceptanceRequest(row interface{ Scan(...any) error }) (RiskAcceptanceRequest, error) {
	var r RiskAcceptanceRequest
	err := row.Scan(
		&r.ID, &r.OrgID, &r.ProjectID, &r.Title, &r.Kind, &r.Status, &r.State, &r.Justification, &r.Reason,
		&r.ImpactStatement, &r.ActionStatement, &r.ExpiresAt, &r.RequestDigest, &r.ItemCount,
		&r.RequestedBy, &r.DecidedBy, &r.DecidedAt, &r.DecisionNote, &r.RevokedBy, &r.RevokedAt, &r.RevocationNote,
		&r.CreatedAt, &r.UpdatedAt,
	)
	return r, err
}

func scanRiskAcceptanceItem(row interface{ Scan(...any) error }) (RiskAcceptanceItem, error) {
	var item RiskAcceptanceItem
	err := row.Scan(
		&item.ID, &item.RequestID, &item.OrgID, &item.ProjectID, &item.Fingerprint,
		&item.VulnerabilityID, &item.PackagePURL, &item.SourcePath, &item.AppliedAssessmentID, &item.CreatedAt,
	)
	return item, err
}

// RiskAcceptanceDigest computes a canonical SHA-256 digest over a request's
// governed judgment parameters and sorted finding fingerprints.
func RiskAcceptanceDigest(kind, state, justification, reason, impactStatement, actionStatement string, expiresAt *time.Time, fingerprints []string) string {
	sortedFPs := slices.Clone(fingerprints)
	slices.Sort(sortedFPs)

	exp := ""
	if expiresAt != nil {
		exp = expiresAt.UTC().Format(time.RFC3339Nano)
	}

	h := sha256.New()
	writePart := func(v string) {
		_, _ = fmt.Fprintf(h, "%d:%s\n", len(v), v)
	}
	writePart(kind)
	writePart(state)
	writePart(justification)
	writePart(reason)
	writePart(impactStatement)
	writePart(actionStatement)
	writePart(exp)
	_, _ = fmt.Fprintf(h, "items:%d\n", len(sortedFPs))
	for _, fp := range sortedFPs {
		writePart(fp)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func queryRiskAcceptanceItems(ctx context.Context, runner queryRunner, orgID, requestID uuid.UUID) ([]RiskAcceptanceItem, error) {
	rows, err := runner.Query(ctx, `
		SELECT `+riskAcceptanceItemCols+`
		FROM risk_acceptance_items
		WHERE org_id=$1 AND request_id=$2
		ORDER BY vulnerability_id ASC, package_purl ASC, source_path ASC`,
		orgID, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RiskAcceptanceItem{}
	for rows.Next() {
		item, scanErr := scanRiskAcceptanceItem(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// CreateRiskAcceptance creates a pending multi-finding workflow request after
// confirming project ownership and persisted scan evidence for every target item.
func (s *Store) CreateRiskAcceptance(ctx context.Context, in CreateRiskAcceptanceInput) (RiskAcceptanceRequest, []RiskAcceptanceItem, error) {
	if len(in.Items) == 0 {
		return RiskAcceptanceRequest{}, nil, fmt.Errorf("at least one finding item is required")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RiskAcceptanceRequest{}, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existsProject bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE org_id=$1 AND id=$2)`, in.OrgID, in.ProjectID).Scan(&existsProject); err != nil {
		return RiskAcceptanceRequest{}, nil, err
	}
	if !existsProject {
		return RiskAcceptanceRequest{}, nil, fmt.Errorf("%w: project not found", ErrNotFound)
	}

	type preparedItem struct {
		fingerprint string
		input       RiskAcceptanceItemInput
	}
	prepared := make([]preparedItem, 0, len(in.Items))
	fingerprints := make([]string, 0, len(in.Items))
	seen := make(map[string]bool, len(in.Items))

	for _, item := range in.Items {
		fp := FindingFingerprint(item.PackagePURL, item.VulnerabilityID, item.SourcePath)
		if seen[fp] {
			return RiskAcceptanceRequest{}, nil, fmt.Errorf("%w: duplicate finding %s (%s @ %s)", ErrConflict, item.VulnerabilityID, item.PackagePURL, item.SourcePath)
		}
		seen[fp] = true

		var evidenceExists bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM scan_findings f
				JOIN scan_evidence e ON e.scan_run_id=f.scan_run_id
				WHERE f.org_id=$1 AND e.project_id=$2 AND f.package_purl=$3 AND f.vulnerability_id=$4 AND f.source_path=$5
			)`, in.OrgID, in.ProjectID, item.PackagePURL, item.VulnerabilityID, item.SourcePath).Scan(&evidenceExists); err != nil {
			return RiskAcceptanceRequest{}, nil, err
		}
		if !evidenceExists {
			return RiskAcceptanceRequest{}, nil, fmt.Errorf("%w: finding %s (%s @ %s) has no persisted scan evidence", ErrNotFound, item.VulnerabilityID, item.PackagePURL, item.SourcePath)
		}

		prepared = append(prepared, preparedItem{fingerprint: fp, input: item})
		fingerprints = append(fingerprints, fp)
	}

	digest := RiskAcceptanceDigest(in.Kind, in.State, in.Justification, in.Reason, in.ImpactStatement, in.ActionStatement, in.ExpiresAt, fingerprints)

	req, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		INSERT INTO risk_acceptance_requests (
			org_id, project_id, title, kind, status, state, justification, reason,
			impact_statement, action_statement, expires_at, request_digest, item_count, requested_by
		) VALUES ($1,$2,$3,$4,'pending',$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING `+riskAcceptanceCols,
		in.OrgID, in.ProjectID, in.Title, in.Kind, in.State, in.Justification, in.Reason,
		in.ImpactStatement, in.ActionStatement, in.ExpiresAt, digest, len(prepared), in.RequestedBy))
	if err != nil {
		return RiskAcceptanceRequest{}, nil, err
	}

	for _, p := range prepared {
		if _, err := tx.Exec(ctx, `
			INSERT INTO risk_acceptance_items (
				request_id, org_id, project_id, fingerprint, vulnerability_id, package_purl, source_path
			) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			req.ID, in.OrgID, in.ProjectID, p.fingerprint, p.input.VulnerabilityID, p.input.PackagePURL, p.input.SourcePath); err != nil {
			return RiskAcceptanceRequest{}, nil, err
		}
	}

	items, err := queryRiskAcceptanceItems(ctx, tx, in.OrgID, req.ID)
	if err != nil {
		return RiskAcceptanceRequest{}, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RiskAcceptanceRequest{}, nil, err
	}
	return req, items, nil
}

// RiskAcceptances returns bounded risk-acceptance requests for an organization,
// optionally filtered by project and workflow status.
func (s *Store) RiskAcceptances(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, limit int) ([]RiskAcceptanceRequest, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	query := `SELECT ` + riskAcceptanceCols + ` FROM risk_acceptance_requests WHERE org_id=$1`
	args := []any{orgID}
	if projectID != nil && *projectID != uuid.Nil {
		args = append(args, *projectID)
		query += fmt.Sprintf(" AND project_id=$%d", len(args))
	}
	if status != "" {
		if !validRiskAcceptanceStatuses[status] {
			return nil, fmt.Errorf("unsupported risk acceptance status %q", status)
		}
		args = append(args, status)
		query += fmt.Sprintf(" AND status=$%d", len(args))
	}
	query, args = appendProjectVisibilityFilter(ctx, "$1", "risk_acceptance_requests.project_id", query, args)
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", len(args))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []RiskAcceptanceRequest{}
	for rows.Next() {
		req, scanErr := scanRiskAcceptanceRequest(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, req)
	}
	return out, rows.Err()
}

// RiskAcceptanceByID fetches one workflow request together with its bound items.
func (s *Store) RiskAcceptanceByID(ctx context.Context, orgID, id uuid.UUID) (RiskAcceptanceRequest, []RiskAcceptanceItem, error) {
	req, err := scanRiskAcceptanceRequest(s.pool.QueryRow(ctx, `
		SELECT `+riskAcceptanceCols+` FROM risk_acceptance_requests WHERE org_id=$1 AND id=$2`,
		orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RiskAcceptanceRequest{}, nil, ErrNotFound
	}
	if err != nil {
		return RiskAcceptanceRequest{}, nil, err
	}
	items, err := queryRiskAcceptanceItems(ctx, s.pool, orgID, req.ID)
	if err != nil {
		return RiskAcceptanceRequest{}, nil, err
	}
	return req, items, nil
}

// RequireIndependentApproval reports whether HEXU_REQUIRE_INDEPENDENT_APPROVAL forces dual control.
func RequireIndependentApproval() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("HEXU_REQUIRE_INDEPENDENT_APPROVAL")))
	return v == "true" || v == "1" || v == "yes"
}

// ApproveRiskAcceptance atomically transitions a pending request to approved and
// materializes linked finding_assessments rows for every included finding.
func (s *Store) ApproveRiskAcceptance(ctx context.Context, orgID, id, approverID uuid.UUID, expectedDigest, note string) (RiskAcceptanceRequest, []RiskAcceptanceItem, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RiskAcceptanceRequest{}, nil, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		SELECT `+riskAcceptanceCols+` FROM risk_acceptance_requests WHERE org_id=$1 AND id=$2 FOR UPDATE`,
		orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RiskAcceptanceRequest{}, nil, 0, ErrNotFound
	}
	if err != nil {
		return RiskAcceptanceRequest{}, nil, 0, err
	}
	if req.Status != "pending" {
		return RiskAcceptanceRequest{}, nil, 0, fmt.Errorf("%w: only pending risk acceptance requests can be approved", ErrConflict)
	}
	if expectedDigest != "" && !strings.EqualFold(expectedDigest, req.RequestDigest) {
		return RiskAcceptanceRequest{}, nil, 0, fmt.Errorf("%w: request_digest does not match pending risk acceptance request", ErrConflict)
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now().UTC()) {
		return RiskAcceptanceRequest{}, nil, 0, fmt.Errorf("%w: risk acceptance expires_at is already in the past", ErrConflict)
	}
	// Dual control: with more than one admin/owner (or when forced by env), the
	// requester cannot approve their own request. Single-admin orgs keep working.
	if req.RequestedBy != nil && *req.RequestedBy == approverID {
		force := RequireIndependentApproval()
		var adminCount int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM org_members WHERE org_id=$1 AND role IN ('admin','owner')`, orgID).Scan(&adminCount); err != nil {
			return RiskAcceptanceRequest{}, nil, 0, err
		}
		if force || adminCount > 1 {
			return RiskAcceptanceRequest{}, nil, 0, fmt.Errorf("%w: %w: requester cannot approve their own risk acceptance", ErrForbidden, ErrIndependentApproval)
		}
	}

	items, err := queryRiskAcceptanceItems(ctx, tx, orgID, req.ID)
	if err != nil {
		return RiskAcceptanceRequest{}, nil, 0, err
	}

	for i := range items {
		var assessmentID uuid.UUID
		err := tx.QueryRow(ctx, `
			INSERT INTO finding_assessments (
				org_id, project_id, fingerprint, vulnerability_id, package_purl, source_path,
				state, justification, detail, impact_statement, action_statement, expires_at,
				risk_acceptance_id, created_by, updated_by
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$14)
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
				risk_acceptance_id=EXCLUDED.risk_acceptance_id,
				updated_by=EXCLUDED.updated_by,
				updated_at=now()
			RETURNING id`,
			orgID, req.ProjectID, items[i].Fingerprint, items[i].VulnerabilityID, items[i].PackagePURL, items[i].SourcePath,
			req.State, req.Justification, req.Reason, req.ImpactStatement, req.ActionStatement, req.ExpiresAt,
			req.ID, approverID).Scan(&assessmentID)
		if err != nil {
			return RiskAcceptanceRequest{}, nil, 0, err
		}
		if _, err := tx.Exec(ctx, `UPDATE risk_acceptance_items SET applied_assessment_id=$2 WHERE id=$1`, items[i].ID, assessmentID); err != nil {
			return RiskAcceptanceRequest{}, nil, 0, err
		}
		items[i].AppliedAssessmentID = &assessmentID
	}

	updated, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		UPDATE risk_acceptance_requests
		SET status='approved', decided_by=$3, decided_at=now(), decision_note=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2
		RETURNING `+riskAcceptanceCols,
		orgID, id, approverID, note))
	if err != nil {
		return RiskAcceptanceRequest{}, nil, 0, err
	}

	if err := tx.Commit(ctx); err != nil {
		return RiskAcceptanceRequest{}, nil, 0, err
	}
	return updated, items, len(items), nil
}

// RejectRiskAcceptance marks a pending workflow request as rejected without
// touching finding_assessments.
func (s *Store) RejectRiskAcceptance(ctx context.Context, orgID, id, actorID uuid.UUID, note string) (RiskAcceptanceRequest, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RiskAcceptanceRequest{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		SELECT `+riskAcceptanceCols+` FROM risk_acceptance_requests WHERE org_id=$1 AND id=$2 FOR UPDATE`,
		orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RiskAcceptanceRequest{}, ErrNotFound
	}
	if err != nil {
		return RiskAcceptanceRequest{}, err
	}
	if req.Status != "pending" {
		return RiskAcceptanceRequest{}, fmt.Errorf("%w: only pending risk acceptance requests can be rejected", ErrConflict)
	}

	updated, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		UPDATE risk_acceptance_requests
		SET status='rejected', decided_by=$3, decided_at=now(), decision_note=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2
		RETURNING `+riskAcceptanceCols,
		orgID, id, actorID, note))
	if err != nil {
		return RiskAcceptanceRequest{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RiskAcceptanceRequest{}, err
	}
	return updated, nil
}

// CancelRiskAcceptance allows the requester or an admin to cancel a pending request.
func (s *Store) CancelRiskAcceptance(ctx context.Context, orgID, id, actorID uuid.UUID, isAdmin bool, note string) (RiskAcceptanceRequest, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RiskAcceptanceRequest{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		SELECT `+riskAcceptanceCols+` FROM risk_acceptance_requests WHERE org_id=$1 AND id=$2 FOR UPDATE`,
		orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RiskAcceptanceRequest{}, ErrNotFound
	}
	if err != nil {
		return RiskAcceptanceRequest{}, err
	}
	if !isAdmin && (req.RequestedBy == nil || *req.RequestedBy != actorID) {
		return RiskAcceptanceRequest{}, fmt.Errorf("%w: only the requester or an admin can cancel a pending risk acceptance request", ErrForbidden)
	}
	if req.Status != "pending" {
		return RiskAcceptanceRequest{}, fmt.Errorf("%w: only pending risk acceptance requests can be cancelled", ErrConflict)
	}

	updated, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		UPDATE risk_acceptance_requests
		SET status='cancelled', decided_by=$3, decided_at=now(), decision_note=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2
		RETURNING `+riskAcceptanceCols,
		orgID, id, actorID, note))
	if err != nil {
		return RiskAcceptanceRequest{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RiskAcceptanceRequest{}, err
	}
	return updated, nil
}

// RevokeRiskAcceptance revokes an approved request and expires any active
// assessments still bound to that request without altering later manual overrides.
func (s *Store) RevokeRiskAcceptance(ctx context.Context, orgID, id, actorID uuid.UUID, note string) (RiskAcceptanceRequest, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RiskAcceptanceRequest{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		SELECT `+riskAcceptanceCols+` FROM risk_acceptance_requests WHERE org_id=$1 AND id=$2 FOR UPDATE`,
		orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RiskAcceptanceRequest{}, 0, ErrNotFound
	}
	if err != nil {
		return RiskAcceptanceRequest{}, 0, err
	}
	if req.Status != "approved" {
		return RiskAcceptanceRequest{}, 0, fmt.Errorf("%w: only approved risk acceptance requests can be revoked", ErrConflict)
	}

	tag, err := tx.Exec(ctx, `
		UPDATE finding_assessments
		SET expires_at = LEAST(COALESCE(expires_at, now() - interval '1 second'), now() - interval '1 second'),
			updated_by = $3,
			updated_at = now()
		WHERE org_id = $1 AND project_id = $2 AND risk_acceptance_id = $4
			AND (expires_at IS NULL OR expires_at > now() - interval '1 second')`,
		orgID, req.ProjectID, actorID, req.ID)
	if err != nil {
		return RiskAcceptanceRequest{}, 0, err
	}

	updated, err := scanRiskAcceptanceRequest(tx.QueryRow(ctx, `
		UPDATE risk_acceptance_requests
		SET status='revoked', revoked_by=$3, revoked_at=now(), revocation_note=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2
		RETURNING `+riskAcceptanceCols,
		orgID, id, actorID, note))
	if err != nil {
		return RiskAcceptanceRequest{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RiskAcceptanceRequest{}, 0, err
	}
	return updated, int(tag.RowsAffected()), nil
}
