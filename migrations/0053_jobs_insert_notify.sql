-- +goose Up
-- Wake idle job runners the moment a job row lands. Only EnqueueJob sent
-- pg_notify from application code; the push-scan, inventory, manifest-parse,
-- webhook, and transactional notification enqueue paths inserted silently,
-- so their jobs waited for the runners' 15s fallback poll. A trigger covers
-- every inserter, and PostgreSQL delivers NOTIFY at transaction commit, so
-- transactional producers (e.g. notification deliveries) wake runners only
-- once their work is actually visible.

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wake_job_runners() RETURNS trigger AS $$
BEGIN
    PERFORM pg_notify('hexu_jobs', '');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER jobs_wake_on_insert
    AFTER INSERT ON jobs
    FOR EACH ROW EXECUTE FUNCTION wake_job_runners();

-- +goose Down
DROP TRIGGER IF EXISTS jobs_wake_on_insert ON jobs;
DROP FUNCTION IF EXISTS wake_job_runners();
