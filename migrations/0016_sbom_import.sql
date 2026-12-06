-- +goose Up
-- Imported external SBOMs do not execute in a worker container; allow NULL
-- worker_id on synthetic audit-trail scan_runs rows while preserving FK ON DELETE RESTRICT
-- when a worker_id IS recorded.
ALTER TABLE scan_runs ALTER COLUMN worker_id DROP NOT NULL;

-- +goose Down
DELETE FROM scan_runs WHERE worker_id IS NULL;
ALTER TABLE scan_runs ALTER COLUMN worker_id SET NOT NULL;
