-- +goose Up
-- Webhook URLs (Slack-style URLs are bearer credentials) move into the existing
-- AES-GCM envelope. The url column keeps only a redacted scheme://host display
-- value; rows created before this migration are encrypted by the API at startup.
ALTER TABLE notification_destinations
    ADD COLUMN url_ciphertext bytea,
    ADD COLUMN url_nonce bytea,
    ADD CONSTRAINT notification_destinations_url_envelope CHECK ((url_ciphertext IS NULL) = (url_nonce IS NULL));

-- +goose Down
ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_url_envelope,
    DROP COLUMN IF EXISTS url_ciphertext,
    DROP COLUMN IF EXISTS url_nonce;
