package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/policy"
)

// OrgPolicyRecord is the persisted organisation policy.
type OrgPolicyRecord struct {
	OrgID               uuid.UUID      `json:"org_id"`
	Revision            int            `json:"revision"`
	AllowedLicenses     []string       `json:"allowed_licenses"`
	DeniedLicenses      []string       `json:"denied_licenses"`
	WarnUnknownLicenses bool           `json:"warn_unknown_licenses"`
	BlockMalicious      bool           `json:"block_malicious"`
	WarnUnpinnedActions bool           `json:"warn_unpinned_actions"`
	WarnFloatingImages  bool           `json:"warn_floating_images"`
	WarnEOLRuntimes     bool           `json:"warn_eol_runtimes"`
	BlockEOLRuntimes    bool           `json:"block_eol_runtimes"`
	SLADays             map[string]int `json:"sla_days"`
	FailOnSeverity      string         `json:"fail_on_severity"`
	UpdatedBy           *uuid.UUID     `json:"updated_by,omitempty"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

const orgPolicyCols = `org_id, revision, allowed_licenses, denied_licenses, warn_unknown_licenses, block_malicious, warn_unpinned_actions, warn_floating_images, sla_days, fail_on_severity, updated_by, updated_at, warn_eol_runtimes, block_eol_runtimes`

func scanOrgPolicy(row interface{ Scan(...any) error }) (OrgPolicyRecord, error) {
	var r OrgPolicyRecord
	var sla []byte
	err := row.Scan(&r.OrgID, &r.Revision, &r.AllowedLicenses, &r.DeniedLicenses, &r.WarnUnknownLicenses, &r.BlockMalicious, &r.WarnUnpinnedActions, &r.WarnFloatingImages, &sla, &r.FailOnSeverity, &r.UpdatedBy, &r.UpdatedAt, &r.WarnEOLRuntimes, &r.BlockEOLRuntimes)
	if err == nil {
		_ = json.Unmarshal(sla, &r.SLADays)
		if r.SLADays == nil {
			r.SLADays = map[string]int{}
		}
		if r.AllowedLicenses == nil {
			r.AllowedLicenses = []string{}
		}
		if r.DeniedLicenses == nil {
			r.DeniedLicenses = []string{}
		}
	}
	return r, err
}

// OrgPolicy returns the persisted policy or the default (revision 1) when absent.
func (s *Store) OrgPolicy(ctx context.Context, orgID uuid.UUID) (OrgPolicyRecord, error) {
	rec, err := scanOrgPolicy(s.pool.QueryRow(ctx, `SELECT `+orgPolicyCols+` FROM org_policies WHERE org_id=$1`, orgID))
	if errors.Is(err, pgx.ErrNoRows) {
		d := policy.Default()
		return OrgPolicyRecord{OrgID: orgID, Revision: d.Revision, AllowedLicenses: []string{}, DeniedLicenses: []string{}, BlockMalicious: true, SLADays: map[string]int{}}, nil
	}
	return rec, err
}

// UpsertOrgPolicy increments revision on update and persists.
func (s *Store) UpsertOrgPolicy(ctx context.Context, orgID uuid.UUID, p policy.OrgPolicy, updatedBy *uuid.UUID) (OrgPolicyRecord, error) {
	p = p.Normalize()
	slaRaw, _ := json.Marshal(p.SLADays)
	allowed := p.AllowedLicenses
	if allowed == nil {
		allowed = []string{}
	}
	denied := p.DeniedLicenses
	if denied == nil {
		denied = []string{}
	}
	rec, err := scanOrgPolicy(s.pool.QueryRow(ctx, `
		INSERT INTO org_policies (org_id, revision, allowed_licenses, denied_licenses, warn_unknown_licenses, block_malicious, warn_unpinned_actions, warn_floating_images, sla_days, fail_on_severity, updated_by, warn_eol_runtimes, block_eol_runtimes)
		VALUES ($1,1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (org_id) DO UPDATE SET
			revision = org_policies.revision + 1,
			allowed_licenses=EXCLUDED.allowed_licenses,
			denied_licenses=EXCLUDED.denied_licenses,
			warn_unknown_licenses=EXCLUDED.warn_unknown_licenses,
			block_malicious=EXCLUDED.block_malicious,
			warn_unpinned_actions=EXCLUDED.warn_unpinned_actions,
			warn_floating_images=EXCLUDED.warn_floating_images,
			sla_days=EXCLUDED.sla_days,
			fail_on_severity=EXCLUDED.fail_on_severity,
			updated_by=EXCLUDED.updated_by,
			warn_eol_runtimes=EXCLUDED.warn_eol_runtimes,
			block_eol_runtimes=EXCLUDED.block_eol_runtimes,
			updated_at=now()
		RETURNING `+orgPolicyCols,
		orgID, allowed, denied, p.WarnUnknownLicenses, p.BlockMalicious, p.WarnUnpinnedActions, p.WarnFloatingImages, string(slaRaw), p.FailOnSeverity, updatedBy, p.WarnEOLRuntimes, p.BlockEOLRuntimes))
	return rec, err
}

// PolicyEvaluation is a persisted verdict.
type PolicyEvaluation struct {
	ID             uuid.UUID       `json:"id"`
	OrgID          uuid.UUID       `json:"org_id"`
	ProjectID      uuid.UUID       `json:"project_id"`
	ScanRunID      *uuid.UUID      `json:"scan_run_id,omitempty"`
	CommitSHA      string          `json:"commit_sha"`
	PolicyRevision int             `json:"policy_revision"`
	Verdict        string          `json:"verdict"`
	ViolationCount int             `json:"violation_count"`
	WarningCount   int             `json:"warning_count"`
	Violations     json.RawMessage `json:"violations"`
	EvaluatedAt    time.Time       `json:"evaluated_at"`
}

const policyEvalCols = `id, org_id, project_id, scan_run_id, commit_sha, policy_revision, verdict, violation_count, warning_count, violations, evaluated_at`

func scanPolicyEvaluation(row interface{ Scan(...any) error }) (PolicyEvaluation, error) {
	var e PolicyEvaluation
	err := row.Scan(&e.ID, &e.OrgID, &e.ProjectID, &e.ScanRunID, &e.CommitSHA, &e.PolicyRevision, &e.Verdict, &e.ViolationCount, &e.WarningCount, &e.Violations, &e.EvaluatedAt)
	return e, err
}

func (s *Store) RecordPolicyEvaluation(ctx context.Context, e PolicyEvaluation) (PolicyEvaluation, error) {
	if len(e.Violations) == 0 {
		e.Violations = json.RawMessage(`[]`)
	}
	out, err := scanPolicyEvaluation(s.pool.QueryRow(ctx, `
		INSERT INTO policy_evaluations (org_id, project_id, scan_run_id, commit_sha, policy_revision, verdict, violation_count, warning_count, violations)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+policyEvalCols,
		e.OrgID, e.ProjectID, e.ScanRunID, e.CommitSHA, e.PolicyRevision, e.Verdict, e.ViolationCount, e.WarningCount, string(e.Violations)))
	return out, err
}

func (s *Store) ListPolicyEvaluations(ctx context.Context, orgID, projectID uuid.UUID, limit int) ([]PolicyEvaluation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `SELECT `+policyEvalCols+` FROM policy_evaluations WHERE org_id=$1 AND project_id=$2 ORDER BY evaluated_at DESC LIMIT $3`, orgID, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PolicyEvaluation{}
	for rows.Next() {
		e, err := scanPolicyEvaluation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PolicyPackagesForRun loads packages for a scan run, enriched with licenses
// from the project's latest dependency graph when available (by purl).
func (s *Store) PolicyPackagesForRun(ctx context.Context, orgID, runID uuid.UUID) ([]policy.Package, []policy.Finding, string, error) {
	if runID == uuid.Nil {
		return nil, nil, "", nil
	}
	// commit sha
	var commit string
	_ = s.pool.QueryRow(ctx, `SELECT commit_sha FROM scan_evidence WHERE org_id=$1 AND scan_run_id=$2`, orgID, runID).Scan(&commit)

	rows, err := s.pool.Query(ctx, `SELECT ecosystem, name, version, purl FROM scan_packages WHERE org_id=$1 AND scan_run_id=$2 ORDER BY purl, source_path`, orgID, runID)
	if err != nil {
		return nil, nil, commit, err
	}
	pkgs := []policy.Package{}
	licByPURL := map[string]string{}
	// Best-effort license enrichment from dependency_occurrences for same org/project: join via scan_evidence project.
	// Collect purls first, then lookup.
	type rawPkg struct{ p policy.Package }
	var raws []rawPkg
	for rows.Next() {
		var p policy.Package
		if err := rows.Scan(&p.Ecosystem, &p.Name, &p.Version, &p.PURL); err != nil {
			rows.Close()
			return nil, nil, commit, err
		}
		raws = append(raws, rawPkg{p})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, commit, err
	}
	// license lookup (optional)
	if len(raws) > 0 {
		var projectID uuid.UUID
		if err := s.pool.QueryRow(ctx, `SELECT project_id FROM scan_evidence WHERE org_id=$1 AND scan_run_id=$2`, orgID, runID).Scan(&projectID); err == nil {
			lrows, err := s.pool.Query(ctx, `
				SELECT p.purl, COALESCE(NULLIF(TRIM(o.evidence->>'license'),''),'')
				FROM dependency_occurrences o JOIN dependency_packages p ON p.id=o.dependency_package_id
				WHERE o.org_id=$1 AND o.project_id=$2 AND COALESCE(o.evidence->>'license','') <> ''`, orgID, projectID)
			if err == nil {
				defer lrows.Close()
				for lrows.Next() {
					var purl, lic string
					if err := lrows.Scan(&purl, &lic); err == nil && lic != "" {
						licByPURL[purl] = lic
					}
				}
				_ = lrows.Err()
			}
		}
	}
	for _, r := range raws {
		p := r.p
		p.License = licByPURL[p.PURL]
		pkgs = append(pkgs, p)
	}

	frows, err := s.pool.Query(ctx, `SELECT vulnerability_id, severity, package_purl, package_name, published FROM scan_findings WHERE org_id=$1 AND scan_run_id=$2 ORDER BY vulnerability_id, package_purl`, orgID, runID)
	if err != nil {
		return pkgs, nil, commit, err
	}
	defer frows.Close()
	findings := []policy.Finding{}
	// KEV enrichment best-effort.
	kevByKey := map[string]bool{}
	{
		krows, err := s.pool.Query(ctx, `
			SELECT f.package_purl, f.vulnerability_id, f.source_path
			FROM scan_findings f
			JOIN intelligence_matches m ON m.scan_finding_id=f.id AND m.org_id=f.org_id
			JOIN intelligence_items i ON i.id=m.intelligence_item_id AND i.kev_exploited
			WHERE f.org_id=$1 AND f.scan_run_id=$2`, orgID, runID)
		if err == nil {
			for krows.Next() {
				var purl, vuln, src string
				if err := krows.Scan(&purl, &vuln, &src); err == nil {
					kevByKey[purl+"|"+vuln+"|"+src] = true
				}
			}
			krows.Close()
			_ = krows.Err()
		}
	}
	for frows.Next() {
		var f policy.Finding
		var src string
		// Need source_path for kev key but not in Finding; re-query with it: adjust scan below
		_ = src
		if err := frows.Scan(&f.VulnerabilityID, &f.Severity, &f.PackagePURL, &f.PackageName, &f.Published); err != nil {
			return pkgs, nil, commit, err
		}
		// kev lookup by purl+vuln (source ignored for simplicity in this best-effort path is handled by scanning keys without src)
		for k := range kevByKey {
			// key is purl|vuln|src
			if len(k) >= len(f.PackagePURL)+1+len(f.VulnerabilityID) {
				prefix := f.PackagePURL + "|" + f.VulnerabilityID + "|"
				if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
					f.KEVExploited = true
					break
				}
			}
		}
		findings = append(findings, f)
	}
	return pkgs, findings, commit, frows.Err()
}
