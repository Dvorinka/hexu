-- +goose Up
-- Where a finding's severity came from: an upstream rating (advisory, cvss,
-- affected, alias, informational) or HEXU's estimate (estimated_category).
-- Empty for findings stored before this column existed, or with no rating.
ALTER TABLE scan_findings
    ADD COLUMN IF NOT EXISTS severity_source text NOT NULL DEFAULT ''
        CHECK (char_length(severity_source) <= 32);

-- +goose Down
ALTER TABLE scan_findings DROP COLUMN IF EXISTS severity_source;
