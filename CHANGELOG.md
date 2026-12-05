# Changelog

## Unreleased

### Added

- Commit-scoped push inventory: push webhooks enqueue inventory for the exact immutable `after` commit, active inventory dedupe is scoped by commit target, and force-push/manual latest-state inventory behavior remains explicit.
- Push-triggered dependency scan automation: independent `scan_on_push` project policy, snapshot-scoped control-plane orchestration jobs, materialization preflight, deterministic scan idempotency, and project UI controls.
- Notification destination URLs (Slack-style URLs are bearer credentials) are AES-GCM encrypted at rest; the `url` column keeps only a redacted scheme/host and pre-existing rows are sealed at API start.
- Scan-event notifications: webhook destinations (signed JSON or Slack-compatible), rules by project, scan type, event and severity floor, deduplicated database-trigger fan-out, SSRF-resistant redirectless delivery with deterministic backoff, append-only attempt evidence, and a Notifications page. See `docs/integrations/notifications.md`.
- Transactional adoption of the manifest-flow pending GitHub connection when the installation webhook arrives, covered by a PostgreSQL-backed `dbtest`.
- Ledger-style operator console using typed card, table, statistic, and state components.
- HEXU dependency-torque logo suite in `docs/brand/` and application favicon.
- Public-repository hygiene: README, security policy, CI, Dependabot, and metadata templates.
