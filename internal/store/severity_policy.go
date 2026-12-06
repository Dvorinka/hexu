package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/intel"
)

// SeverityPolicyRecord projects an organization's active severity and prioritization
// policy, falling back to DefaultSeverityPolicy when Customized is false.
type SeverityPolicyRecord struct {
	OrgID uuid.UUID `json:"org_id"`
	intel.SeverityPolicy
	Customized bool       `json:"customized"`
	UpdatedBy  *uuid.UUID `json:"updated_by,omitempty"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
}

const severityPolicyCols = `org_id, epss_high_threshold, epss_elevated_threshold,
	kev_min_severity, epss_high_min_severity, epss_elevated_min_severity,
	base_weight_critical, base_weight_high, base_weight_medium, base_weight_low, base_weight_unknown,
	kev_bonus, epss_max_bonus, advisory_corroboration_bonus, updated_by, updated_at`

func scanSeverityPolicyRecord(row interface{ Scan(...any) error }) (SeverityPolicyRecord, error) {
	var rec SeverityPolicyRecord
	var updatedAt time.Time
	err := row.Scan(
		&rec.OrgID,
		&rec.EPSSHighThreshold, &rec.EPSSElevatedThreshold,
		&rec.KEVMinSeverity, &rec.EPSSHighMinSeverity, &rec.EPSSElevatedMinSeverity,
		&rec.BaseWeightCritical, &rec.BaseWeightHigh, &rec.BaseWeightMedium, &rec.BaseWeightLow, &rec.BaseWeightUnknown,
		&rec.KEVBonus, &rec.EPSSMaxBonus, &rec.AdvisoryCorroborationBonus,
		&rec.UpdatedBy, &updatedAt,
	)
	if err != nil {
		return SeverityPolicyRecord{}, err
	}
	rec.Customized = true
	rec.UpdatedAt = &updatedAt
	return rec, nil
}

// SeverityPolicy returns the organization's persisted policy or DefaultSeverityPolicy.
func (s *Store) SeverityPolicy(ctx context.Context, orgID uuid.UUID) (SeverityPolicyRecord, error) {
	rec, err := scanSeverityPolicyRecord(s.pool.QueryRow(ctx, `SELECT `+severityPolicyCols+` FROM severity_policies WHERE org_id=$1`, orgID))
	if errors.Is(err, pgx.ErrNoRows) {
		return SeverityPolicyRecord{
			OrgID:          orgID,
			SeverityPolicy: intel.DefaultSeverityPolicy(),
			Customized:     false,
		}, nil
	}
	return rec, err
}

// UpsertSeverityPolicy validates and persists custom scoring thresholds and weights for an org.
func (s *Store) UpsertSeverityPolicy(ctx context.Context, orgID uuid.UUID, policy intel.SeverityPolicy, updatedBy *uuid.UUID) (SeverityPolicyRecord, error) {
	clean, err := policy.NormalizeAndValidate()
	if err != nil {
		return SeverityPolicyRecord{}, err
	}
	return scanSeverityPolicyRecord(s.pool.QueryRow(ctx, `
		INSERT INTO severity_policies (
			org_id, epss_high_threshold, epss_elevated_threshold,
			kev_min_severity, epss_high_min_severity, epss_elevated_min_severity,
			base_weight_critical, base_weight_high, base_weight_medium, base_weight_low, base_weight_unknown,
			kev_bonus, epss_max_bonus, advisory_corroboration_bonus, updated_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT (org_id) DO UPDATE SET
			epss_high_threshold=EXCLUDED.epss_high_threshold,
			epss_elevated_threshold=EXCLUDED.epss_elevated_threshold,
			kev_min_severity=EXCLUDED.kev_min_severity,
			epss_high_min_severity=EXCLUDED.epss_high_min_severity,
			epss_elevated_min_severity=EXCLUDED.epss_elevated_min_severity,
			base_weight_critical=EXCLUDED.base_weight_critical,
			base_weight_high=EXCLUDED.base_weight_high,
			base_weight_medium=EXCLUDED.base_weight_medium,
			base_weight_low=EXCLUDED.base_weight_low,
			base_weight_unknown=EXCLUDED.base_weight_unknown,
			kev_bonus=EXCLUDED.kev_bonus,
			epss_max_bonus=EXCLUDED.epss_max_bonus,
			advisory_corroboration_bonus=EXCLUDED.advisory_corroboration_bonus,
			updated_by=EXCLUDED.updated_by,
			updated_at=now()
		RETURNING `+severityPolicyCols,
		orgID,
		clean.EPSSHighThreshold, clean.EPSSElevatedThreshold,
		clean.KEVMinSeverity, clean.EPSSHighMinSeverity, clean.EPSSElevatedMinSeverity,
		clean.BaseWeightCritical, clean.BaseWeightHigh, clean.BaseWeightMedium, clean.BaseWeightLow, clean.BaseWeightUnknown,
		clean.KEVBonus, clean.EPSSMaxBonus, clean.AdvisoryCorroborationBonus, updatedBy))
}

// ResetSeverityPolicy removes org customization and returns the default policy record.
func (s *Store) ResetSeverityPolicy(ctx context.Context, orgID uuid.UUID) (SeverityPolicyRecord, error) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM severity_policies WHERE org_id=$1`, orgID); err != nil {
		return SeverityPolicyRecord{}, err
	}
	return SeverityPolicyRecord{
		OrgID:          orgID,
		SeverityPolicy: intel.DefaultSeverityPolicy(),
		Customized:     false,
	}, nil
}
