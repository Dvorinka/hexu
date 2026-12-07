-- +goose Up
-- Scan evidence records the commit and branch it describes. Project posture
-- (every "latest scan" rollup) follows only default-branch evidence, so
-- pull-request and feature-branch CI uploads never replace it. commit_sha is
-- a 40-hex git commit or empty; archive digests are never reported as commits.
ALTER TABLE scan_evidence
    ADD COLUMN commit_sha text NOT NULL DEFAULT ''
        CHECK (commit_sha = '' OR commit_sha ~ '^[0-9a-f]{40}$'),
    ADD COLUMN branch text NOT NULL DEFAULT '',
    ADD COLUMN on_default_branch boolean NOT NULL DEFAULT true;

-- Snapshot scans always describe a default-branch inventory commit.
UPDATE scan_evidence e
SET commit_sha = r.target->>'reference',
    branch = s.default_branch
FROM scan_requests r
JOIN repository_snapshots s ON s.id::text = r.target->>'snapshot_id'
WHERE r.id = e.scan_request_id
  AND r.target->>'kind' = 'repository-snapshot'
  AND r.target->>'reference' ~ '^[0-9a-f]{40}$';

CREATE INDEX scan_evidence_posture_idx
    ON scan_evidence(org_id, scan_type, project_id, finished_at DESC, created_at DESC)
    WHERE on_default_branch;

-- +goose Down
DROP INDEX IF EXISTS scan_evidence_posture_idx;
ALTER TABLE scan_evidence
    DROP COLUMN IF EXISTS on_default_branch,
    DROP COLUMN IF EXISTS branch,
    DROP COLUMN IF EXISTS commit_sha;
