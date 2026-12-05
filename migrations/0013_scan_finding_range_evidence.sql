-- +goose Up
-- Queryable independent affected-range evidence for scan findings. Raw and
-- normalized artifacts remain authoritative; these columns index the verdict
-- and compact range evidence for explanation.
ALTER TABLE scan_findings
    ADD COLUMN affected_ranges jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN range_evaluation text NOT NULL DEFAULT '' CHECK (char_length(range_evaluation) <= 64);

-- +goose Down
ALTER TABLE scan_findings
    DROP COLUMN IF EXISTS range_evaluation,
    DROP COLUMN IF EXISTS affected_ranges;
