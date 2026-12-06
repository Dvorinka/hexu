-- +goose Up
-- Security-relevant repository configuration files are immutable scan input,
-- but they are not dependency manifests and must never enter dependency parsing.
ALTER TABLE repository_file_entries DROP CONSTRAINT repository_file_entries_file_kind_check;
ALTER TABLE repository_file_entries ADD CONSTRAINT repository_file_entries_file_kind_check
    CHECK (file_kind IN ('other','manifest','lockfile','both','config'));

-- +goose Down
ALTER TABLE repository_file_entries DROP CONSTRAINT repository_file_entries_file_kind_check;
ALTER TABLE repository_file_entries ADD CONSTRAINT repository_file_entries_file_kind_check
    CHECK (file_kind IN ('other','manifest','lockfile','both'));
