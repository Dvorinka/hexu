-- +goose Up
-- The Wave 2 parsers (NuGet, Dart/Pub, Terraform lockfile, Dockerfile/
-- Compose, GitHub Actions) emit ecosystems and a config type that predate
-- the CHECK constraints from 0004/0037 and 0020. Production inventory and
-- dependency-parse jobs for repositories using those manifests fail with
-- SQLSTATE 23514 and retry uselessly. Widen both constraints to the full
-- emitted vocabulary (packageurl types plus the githubactions/terraform/
-- docker Hexu-native types) and requeue the affected work.

ALTER TABLE dependency_packages DROP CONSTRAINT IF EXISTS dependency_packages_ecosystem_check;
ALTER TABLE dependency_packages ADD CONSTRAINT dependency_packages_ecosystem_check
    CHECK (ecosystem IN ('npm','golang','pypi','cargo','gem','composer','maven','nuget','pub','docker','githubactions','terraform'));

ALTER TABLE repository_file_entries DROP CONSTRAINT IF EXISTS repository_file_entries_config_type_check;
ALTER TABLE repository_file_entries ADD CONSTRAINT repository_file_entries_config_type_check
    CHECK (config_type IN ('','dockerfile','terraform','kubernetes','cloudformation','docker-compose'));

-- Requeue manifest parse rows left in 'queued' when their parse job failed
-- under the narrower ecosystem check (same recovery as 0037).
UPDATE manifest_file_ingestions m
SET parser_status = 'not_requested',
    parser_error = '',
    updated_at = now()
FROM jobs j
WHERE m.parse_job_id = j.id
  AND m.parser_status = 'queued'
  AND j.status = 'failed';

-- Inventory snapshot persists failed on the narrower config_type check are
-- immutable-snapshot work; reset recent failures so the next retry commits
-- against the widened constraint instead of waiting for a fresh sync.
UPDATE jobs
SET status = 'queued',
    attempts = 0,
    started_at = NULL,
    completed_at = NULL,
    lease_owner = '',
    lease_expires_at = NULL,
    error = '',
    updated_at = now()
WHERE type = 'project.inventory'
  AND status = 'failed'
  AND created_at > now() - interval '30 days';

-- +goose Down
ALTER TABLE dependency_packages DROP CONSTRAINT IF EXISTS dependency_packages_ecosystem_check;
ALTER TABLE dependency_packages ADD CONSTRAINT dependency_packages_ecosystem_check
    CHECK (ecosystem IN ('npm','golang','pypi','cargo','gem','composer','maven'));

ALTER TABLE repository_file_entries DROP CONSTRAINT IF EXISTS repository_file_entries_config_type_check;
ALTER TABLE repository_file_entries ADD CONSTRAINT repository_file_entries_config_type_check
    CHECK (config_type IN ('','dockerfile','terraform','kubernetes','cloudformation'));
