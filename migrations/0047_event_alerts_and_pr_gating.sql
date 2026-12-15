-- +goose Up
-- Wave 6A: five new webhook payload modes, event-driven alert deliveries with
-- deterministic per-rule deduplication, and per-project native PR gating.
-- Existing constraints were created in 0011 (payload_mode / event_type checks)
-- and replaced with named constraints in 0032; replace them the same way.

-- +goose StatementBegin
DO $$
DECLARE
    c_name text;
BEGIN
    FOR c_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'notification_destinations'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%payload_mode%'
    LOOP
        EXECUTE format('ALTER TABLE notification_destinations DROP CONSTRAINT IF EXISTS %I', c_name);
    END LOOP;
END $$;
-- +goose StatementEnd

-- Generic destinations keep a mandatory signing secret. Slack/email forbid
-- one (unchanged from 0032). The new webhook adapters (PagerDuty, Discord,
-- Teams, Linear, Jira) may carry an optional HEXU signing secret; HEXU signs
-- with it only when one is configured.
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_payload_mode_check CHECK (payload_mode IN ('generic','slack','email','pagerduty','discord','teams','linear','jira')),
    ADD CONSTRAINT notification_destinations_secret_mode_check CHECK (
        (payload_mode = 'generic' AND signing_secret_ciphertext IS NOT NULL AND signing_secret_nonce IS NOT NULL) OR
        (payload_mode IN ('slack','email') AND signing_secret_ciphertext IS NULL AND signing_secret_nonce IS NULL) OR
        (payload_mode IN ('pagerduty','discord','teams','linear','jira'))
    );

-- +goose StatementBegin
DO $$
DECLARE
    c_name text;
BEGIN
    FOR c_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'notification_deliveries'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%event_type%'
    LOOP
        EXECUTE format('ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS %I', c_name);
    END LOOP;
END $$;
-- +goose StatementEnd

ALTER TABLE notification_deliveries
    ADD CONSTRAINT notification_deliveries_event_type_check CHECK (event_type IN (
        'scan.succeeded','scan.failed','notification.test',
        'intel.kev_matched','intel.malicious_detected',
        'risk_acceptance.expiring','policy.sla_breached','digest.summary'));

-- Deterministic alert deduplication: a sweep computes one stable dedup_key
-- per (event, project, finding) / acceptance / digest day, so repeated
-- sweeps can never create a second delivery for the same rule and alert.
ALTER TABLE notification_deliveries
    ADD COLUMN dedup_key text;
CREATE UNIQUE INDEX notification_deliveries_rule_dedup_unique
    ON notification_deliveries(rule_id, dedup_key)
    WHERE dedup_key IS NOT NULL AND rule_id IS NOT NULL;

-- Opt-in native PR gating per project. Manual publish-gate calls work
-- regardless; CI ingest auto-publishes only when this is enabled (or when the
-- upload itself carries a pr_number).
ALTER TABLE projects
    ADD COLUMN pr_gate_enabled boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE projects DROP COLUMN IF EXISTS pr_gate_enabled;
DROP INDEX IF EXISTS notification_deliveries_rule_dedup_unique;
ALTER TABLE notification_deliveries DROP COLUMN IF EXISTS dedup_key;

ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_event_type_check;
ALTER TABLE notification_deliveries
    ADD CHECK (event_type IN ('scan.succeeded','scan.failed','notification.test'));

-- Destinations using the Wave 6A modes cannot exist under the old check;
-- removing them (with their rules and deliveries) restores the 0032 shape.
DELETE FROM notification_destinations
    WHERE payload_mode IN ('pagerduty','discord','teams','linear','jira');

ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_secret_mode_check,
    DROP CONSTRAINT IF EXISTS notification_destinations_payload_mode_check;
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_payload_mode_check CHECK (payload_mode IN ('generic','slack','email')),
    ADD CONSTRAINT notification_destinations_secret_mode_check CHECK (
        (payload_mode = 'generic' AND signing_secret_ciphertext IS NOT NULL AND signing_secret_nonce IS NOT NULL) OR
        (payload_mode IN ('slack','email') AND signing_secret_ciphertext IS NULL AND signing_secret_nonce IS NULL)
    );
