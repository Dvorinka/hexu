-- +goose Up
-- Track input boundary scope ("full-repository" vs narrow manifest/config
-- subsets) honestly on persisted scan evidence rows.
ALTER TABLE scan_evidence ADD COLUMN input_scope text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE scan_evidence DROP COLUMN IF EXISTS input_scope;
