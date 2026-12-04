-- +goose Up
-- Bounded scan-request retry policy. Attempt rows remain immutable evidence;
-- retry state lives on the request and never rewrites scanner output.
ALTER TABLE scan_requests
    ADD COLUMN max_attempts integer NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
    ADD COLUMN next_attempt_at timestamptz NOT NULL DEFAULT now();
DROP INDEX scan_requests_claim_idx;
CREATE INDEX scan_requests_claim_idx ON scan_requests(priority, next_attempt_at, created_at) WHERE status = 'queued';

-- +goose Down
DROP INDEX scan_requests_claim_idx;
CREATE INDEX scan_requests_claim_idx ON scan_requests(priority, created_at) WHERE status = 'queued';
ALTER TABLE scan_requests DROP COLUMN next_attempt_at;
ALTER TABLE scan_requests DROP COLUMN max_attempts;
