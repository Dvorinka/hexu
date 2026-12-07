-- +goose Up
CREATE INDEX IF NOT EXISTS intelligence_items_aliases_gin_idx
    ON intelligence_items USING gin (aliases)
    WHERE cardinality(aliases) > 0;

-- +goose Down
DROP INDEX IF EXISTS intelligence_items_aliases_gin_idx;
