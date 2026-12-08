# Changelog

## Unreleased

### Added

- Dependency scope for `yarn.lock` and `Cargo.lock`, which record none: HEXU derives it from the lockfile's dependency graph and the `package.json` or `Cargo.toml` files that declare its roots, so dev-only yarn packages stop counting as runtime and Cargo packages get `runtime`, `build`, or `development` instead of `unknown`. Applies to CI and quick scans. See `docs/architecture/scan-findings.md`.
- Dependency exposure on portfolio findings: every finding reports its scan package's `dependency_groups` and an `exposure` of `runtime` (including optional and peer), `development` (dev, test, or build only), or `unknown`. `/findings`, `/findings/packages`, and `/findings/advisories` take an `exposure` filter and count each class in their summaries; the CSV export and MCP portfolio tools carry it; the vulnerabilities page gets a dependency-scope select and a "dev only" tag. See `docs/architecture/scan-findings.md`.
- Severity provenance (`migrations/0041_finding_severity_source.sql`): every CI-ingest and quick-scan finding records whether its severity came from the advisory, CVSS, affected-package data, an alias, an informational notice, or a HEXU estimate from the RustSec category. Unrated RustSec advisories now get a `MEDIUM`/`HIGH` estimate (never `CRITICAL`) instead of `UNKNOWN`, and alias deduplication prefers an upstream rating over an estimate. `severity_source` is exposed on scan and portfolio findings, and the UI marks estimates with "est.". See `docs/architecture/scan-findings.md`.
- Confidential disclosure for GitHub security automation (`migrations/0040_automation_disclosure.sql`). The automation policy's `disclosure` (`auto`, `confidential`, `public`; default `auto`) decides how much vulnerability detail HEXU writes to GitHub. `auto` is confidential for public repositories: fix PRs read as dependency bumps on `hexu/deps/` branches with no advisory IDs, severities, KEV or EPSS signals, or security labels; HEXU opens no tracking issues (`409 disclosure_confidential`); and on the next sync or reconcile HEXU rewrites what it wrote before: issues get a neutral note and are closed, PRs (open, closed, or merged) get neutral titles and bodies, and an open PR on a `hexu/security/` branch is closed and its branch deleted so reconcile reopens the update on a `hexu/deps/` branch. A project whose GitHub client cannot be built reports that in the reconcile errors instead of skipping redaction silently. `GET /projects/{id}/automation/policy` returns `effective_disclosure`; `hexu automation apply-policy --disclosure`. See `docs/integrations/github-automation.md`.

- Portfolio-scale incremental monorepo update planning (`migrations/0034_portfolio_monorepo_updates.sql`): `/projects/:id/workspaces` change detection, scoped `target_paths` materialization & Renovate `includePaths`, `/updates/portfolio/{plan,campaigns}` sweep orchestration, sync zero-wipe safety guards, `hexu_list_{project_workspaces,portfolio_campaigns}` MCP tools, and `/updates` UI.
- Native GitLab, Gitea, and Forgejo adapters (`migrations/0033_multi_provider_adapters.sql`): PAT/OAuth2 connections, webhook receivers (`/webhooks/{gitlab,gitea,forgejo}`), encrypted secrets, and `/integrations` Studio.
- Native SMTP/STARTTLS/SMTPS email notifications (`migrations/0032_email_notifications.sql`) and non-dev `AllowedOrigins` derivation from `HEXU_PUBLIC_URL`.
- Commit-scoped push inventory: push webhooks enqueue inventory for the exact immutable `after` commit, active inventory dedupe is scoped by commit target, and force-push/manual latest-state inventory behavior remains explicit.
- Push-triggered dependency scan automation: independent `scan_on_push` project policy, snapshot-scoped control-plane orchestration jobs, materialization preflight, deterministic scan idempotency, and project UI controls.
- Notification destination URLs (Slack-style URLs are bearer credentials) are AES-GCM encrypted at rest; the `url` column keeps only a redacted scheme/host and pre-existing rows are sealed at API start.
- Scan-event notifications: webhook destinations (signed JSON or Slack-compatible), rules by project, scan type, event and severity floor, deduplicated database-trigger fan-out, SSRF-resistant redirectless delivery with deterministic backoff, append-only attempt evidence, and a Notifications page. See `docs/integrations/notifications.md`.
- Transactional adoption of the manifest-flow pending GitHub connection when the installation webhook arrives, covered by a PostgreSQL-backed `dbtest`.
- Ledger-style operator console using typed card, table, statistic, and state components.
- HEXU dependency-torque logo suite in `docs/brand/` and application favicon.
- Public-repository hygiene: README, security policy, CI, Dependabot, and metadata templates.

### Fixed

- GitHub automation read at most 500 findings per project when deciding what to open and what to close, so on a larger project findings past the first 500 looked resolved and could get PRs or issues closed as fixed. Reconcile, sync, PR and issue creation, and `@hexu ignore` now read every finding of the latest scan.
- HEXU-created GitHub labels no longer carry the description "dependency security control plane", which marked them as security labels on public repositories.
