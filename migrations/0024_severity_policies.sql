-- +goose Up
-- Organization-tunable vulnerability severity escalation and prioritization weights.
CREATE TABLE severity_policies (
    org_id uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    epss_high_threshold double precision NOT NULL CHECK (epss_high_threshold > 0 AND epss_high_threshold <= 1),
    epss_elevated_threshold double precision NOT NULL CHECK (epss_elevated_threshold >= 0 AND epss_elevated_threshold < epss_high_threshold),
    kev_min_severity text NOT NULL CHECK (kev_min_severity IN ('','CRITICAL','HIGH','MEDIUM','LOW')),
    epss_high_min_severity text NOT NULL CHECK (epss_high_min_severity IN ('','CRITICAL','HIGH','MEDIUM','LOW')),
    epss_elevated_min_severity text NOT NULL CHECK (epss_elevated_min_severity IN ('','CRITICAL','HIGH','MEDIUM','LOW')),
    base_weight_critical integer NOT NULL CHECK (base_weight_critical BETWEEN 0 AND 100),
    base_weight_high integer NOT NULL CHECK (base_weight_high BETWEEN 0 AND 100),
    base_weight_medium integer NOT NULL CHECK (base_weight_medium BETWEEN 0 AND 100),
    base_weight_low integer NOT NULL CHECK (base_weight_low BETWEEN 0 AND 100),
    base_weight_unknown integer NOT NULL CHECK (base_weight_unknown BETWEEN 0 AND 100),
    kev_bonus integer NOT NULL CHECK (kev_bonus BETWEEN 0 AND 100),
    epss_max_bonus integer NOT NULL CHECK (epss_max_bonus BETWEEN 0 AND 100),
    advisory_corroboration_bonus integer NOT NULL CHECK (advisory_corroboration_bonus BETWEEN 0 AND 50),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS severity_policies;
