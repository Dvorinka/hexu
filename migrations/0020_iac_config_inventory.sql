-- +goose Up
-- Kubernetes and CloudFormation use ordinary YAML/JSON filenames, so path-only
-- inventory cannot honestly confirm them. config-candidate rows are fetched as
-- immutable input candidates and are promoted to config only after content
-- inspection proves their document type. Terraform and Dockerfile inputs are
-- confirmed by their unambiguous names/extensions.
ALTER TABLE repository_file_entries DROP CONSTRAINT repository_file_entries_file_kind_check;
ALTER TABLE repository_file_entries ADD CONSTRAINT repository_file_entries_file_kind_check
    CHECK (file_kind IN ('other','manifest','lockfile','both','config','config-candidate'));
ALTER TABLE repository_file_entries ADD COLUMN config_type text NOT NULL DEFAULT ''
    CHECK (config_type IN ('','dockerfile','terraform','kubernetes','cloudformation'));

UPDATE repository_file_entries
SET config_type='terraform', file_kind='config'
WHERE entry_type='blob' AND file_kind <> 'manifest' AND file_kind <> 'lockfile' AND file_kind <> 'both'
  AND (lower(path) LIKE '%.tf' OR lower(path) LIKE '%.tf.json');
UPDATE repository_file_entries
SET config_type='dockerfile'
WHERE file_kind='config' AND config_type=''
  AND lower(path) ~ '(^|/)dockerfile(\.[^/]+)?$';

-- +goose Down
UPDATE repository_file_entries SET file_kind='other' WHERE file_kind='config-candidate';
ALTER TABLE repository_file_entries DROP COLUMN config_type;
ALTER TABLE repository_file_entries DROP CONSTRAINT repository_file_entries_file_kind_check;
ALTER TABLE repository_file_entries ADD CONSTRAINT repository_file_entries_file_kind_check
    CHECK (file_kind IN ('other','manifest','lockfile','both','config'));
