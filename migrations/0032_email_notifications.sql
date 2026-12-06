-- +goose Up
-- Add email (SMTP) payload mode and explicit named CHECK constraints on
-- notification_destinations without hardcoded anonymous constraint names.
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

ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_payload_mode_check CHECK (payload_mode IN ('generic','slack','email')),
    ADD CONSTRAINT notification_destinations_secret_mode_check CHECK (
        (payload_mode = 'generic' AND signing_secret_ciphertext IS NOT NULL AND signing_secret_nonce IS NOT NULL) OR
        (payload_mode IN ('slack','email') AND signing_secret_ciphertext IS NULL AND signing_secret_nonce IS NULL)
    );

-- +goose Down
ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_secret_mode_check,
    DROP CONSTRAINT IF EXISTS notification_destinations_payload_mode_check;

ALTER TABLE notification_destinations
    ADD CHECK (payload_mode IN ('generic','slack')),
    ADD CHECK (payload_mode <> 'generic' OR (signing_secret_ciphertext IS NOT NULL AND signing_secret_nonce IS NOT NULL)),
    ADD CHECK (payload_mode <> 'slack' OR (signing_secret_ciphertext IS NULL AND signing_secret_nonce IS NULL));
