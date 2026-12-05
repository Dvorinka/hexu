-- +goose Up
-- Truthful scan-event notification lane. Terminal scan transitions enqueue one
-- deduplicated control-plane job; HTTP delivery remains asynchronous and
-- at-least-once. Destination secrets use the existing AES-GCM envelope columns.
ALTER TABLE jobs ADD COLUMN dedupe_key text;
CREATE UNIQUE INDEX jobs_dedupe_key_unique ON jobs(dedupe_key) WHERE dedupe_key IS NOT NULL;

CREATE TABLE notification_destinations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name text NOT NULL,
    url text NOT NULL,
    payload_mode text NOT NULL CHECK (payload_mode IN ('generic','slack')),
    enabled boolean NOT NULL DEFAULT true,
    signing_secret_ciphertext bytea,
    signing_secret_nonce bytea,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    CHECK (payload_mode <> 'generic' OR (signing_secret_ciphertext IS NOT NULL AND signing_secret_nonce IS NOT NULL)),
    CHECK (payload_mode <> 'slack' OR (signing_secret_ciphertext IS NULL AND signing_secret_nonce IS NULL))
);

CREATE TABLE notification_rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    destination_id uuid NOT NULL REFERENCES notification_destinations(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    scan_types jsonb NOT NULL DEFAULT '[]'::jsonb,
    events jsonb NOT NULL DEFAULT '[]'::jsonb,
    min_severity text NOT NULL DEFAULT 'info' CHECK (min_severity IN ('info','warning','error','critical')),
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);
CREATE INDEX notification_rules_org_idx ON notification_rules(org_id, enabled);
CREATE INDEX notification_rules_project_idx ON notification_rules(project_id);

CREATE TABLE notification_deliveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    destination_id uuid NOT NULL REFERENCES notification_destinations(id) ON DELETE CASCADE,
    rule_id uuid REFERENCES notification_rules(id) ON DELETE SET NULL,
    scan_request_id uuid REFERENCES scan_requests(id) ON DELETE CASCADE,
    event_type text NOT NULL CHECK (event_type IN ('scan.succeeded','scan.failed','notification.test')),
    severity text NOT NULL CHECK (severity IN ('info','warning','error','critical')),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivering','retrying','succeeded','failed')),
    payload jsonb NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 10),
    response_status integer,
    error text NOT NULL DEFAULT '',
    next_retry_at timestamptz,
    last_attempt_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX notification_deliveries_scan_unique
    ON notification_deliveries(scan_request_id, destination_id, event_type)
    WHERE scan_request_id IS NOT NULL;
CREATE INDEX notification_deliveries_org_idx ON notification_deliveries(org_id, created_at DESC);
CREATE INDEX notification_deliveries_destination_idx ON notification_deliveries(destination_id, created_at DESC);
CREATE INDEX notification_deliveries_retry_idx ON notification_deliveries(status, next_retry_at) WHERE status = 'retrying';

-- One row per network attempt. These rows are append-only evidence; mutable
-- retry state is limited to the parent delivery projection.
CREATE TABLE notification_delivery_attempts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    delivery_id uuid NOT NULL REFERENCES notification_deliveries(id) ON DELETE CASCADE,
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 10),
    outcome text NOT NULL CHECK (outcome IN ('succeeded','retryable_failure','permanent_failure')),
    response_status integer,
    error text NOT NULL DEFAULT '',
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (delivery_id, attempt)
);
CREATE INDEX notification_delivery_attempts_delivery_idx ON notification_delivery_attempts(delivery_id, attempt);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION enqueue_scan_notification_job() RETURNS trigger AS $$
BEGIN
    IF NEW.status IN ('succeeded','failed') AND OLD.status IS DISTINCT FROM NEW.status THEN
        INSERT INTO jobs (org_id, project_id, type, status, priority, payload, max_attempts, dedupe_key)
        VALUES (
            NEW.org_id,
            NEW.project_id,
            'notification.scan_event',
            'queued',
            60,
            jsonb_build_object(
                'scan_request_id', NEW.id::text,
                'project_id', NEW.project_id::text,
                'event_type', 'scan.' || NEW.status
            ),
            2,
            'scan-notification:' || NEW.id::text || ':' || NEW.status
        )
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER scan_requests_notify_terminal
    AFTER UPDATE OF status ON scan_requests
    FOR EACH ROW EXECUTE FUNCTION enqueue_scan_notification_job();

-- +goose Down
DROP TRIGGER IF EXISTS scan_requests_notify_terminal ON scan_requests;
DROP FUNCTION IF EXISTS enqueue_scan_notification_job();
DROP TABLE IF EXISTS notification_delivery_attempts;
DROP TABLE IF EXISTS notification_deliveries;
DROP TABLE IF EXISTS notification_rules;
DROP TABLE IF EXISTS notification_destinations;
DROP INDEX IF EXISTS jobs_dedupe_key_unique;
ALTER TABLE jobs DROP COLUMN IF EXISTS dedupe_key;
