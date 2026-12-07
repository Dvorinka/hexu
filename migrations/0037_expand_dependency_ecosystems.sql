-- +goose Up
ALTER TABLE dependency_packages DROP CONSTRAINT IF EXISTS dependency_packages_ecosystem_check;
ALTER TABLE dependency_packages ADD CONSTRAINT dependency_packages_ecosystem_check
    CHECK (ecosystem IN ('npm','golang','pypi','cargo','gem','composer','maven'));

-- Requeue any manifest parse rows left in 'queued' when their parse job failed under the narrower check.
UPDATE manifest_file_ingestions m
SET parser_status = 'not_requested',
    parser_error = '',
    updated_at = now()
FROM jobs j
WHERE m.parse_job_id = j.id
  AND m.parser_status = 'queued'
  AND j.status = 'failed';

-- +goose Down
ALTER TABLE dependency_packages DROP CONSTRAINT IF EXISTS dependency_packages_ecosystem_check;
ALTER TABLE dependency_packages ADD CONSTRAINT dependency_packages_ecosystem_check
    CHECK (ecosystem IN ('npm','golang','pypi','cargo'));
