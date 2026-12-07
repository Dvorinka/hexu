# Changelog

## Unreleased

### Added

- `hexu ci` reports the Go standard library (`pkg:golang/stdlib`) for every `go.mod` at the toolchain the build uses (`go env GOVERSION`, never below the module's `go`/`toolchain` minimum), so Go standard-library CVEs surface. Without a Go toolchain on `PATH` it warns instead of guessing from `go.mod`. Security PRs route standard-library fixes to `toolchain_upgrade_required` instead of a `go.mod` bump.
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

- HEXU's independent range check now decides OSV `ECOSYSTEM` ranges with each ecosystem's own version ordering (`github.com/google/osv-scalibr/semantic` v0.4.0, the comparators osv-scanner uses), so PyPI, Maven, RubyGems, Packagist and NuGet findings get `confirmed_ecosystem_range` or `not_affected_ecosystem_range` instead of `unaudited_unsupported_range`. Alias deduplication ranks the new verdicts like their SEMVER counterparts.
- pnpm v9 and `bun.lock` dependencies get their real scope. Every transitive package used to be `runtime`, so development-only packages such as vitest's `tinypool` counted as production. Scope now comes from the lockfile graph: each package takes the strongest scope of any path from an importer or workspace, optional peers are not followed, and pnpm's own `packageManagerDependencies` are `build`. Packages that nothing reaches are `unknown`.
- pnpm packages whose names contain an underscore (`string_decoder`, `lodash._reinterpolate`, `2fa_name`) are no longer dropped or truncated by the legacy v5 peer-suffix stripping, which now cuts only at an underscore that directly follows a full version. pnpm v5 keys with a hashed peer suffix (`/name/5.13.0_33fffc35…`) now resolve to their version instead of keeping the hash, which no advisory could match.
- The dependency parser is now `hexu-dependency-parser/4`, so the next resync re-parses stored manifests and existing inventories pick up the corrected scopes, names and Go `replace` targets.
- CVSS v4 vectors are scored exactly with FIRST's macrovector method (`github.com/pandatix/go-cvss`, the scorer osv-scanner uses) instead of a keyword approximation that, for example, rated `AV:N/AC:H/AT:N/PR:N/UI:A` with high impact CRITICAL (exact: 7.5 HIGH) and ignored threat metrics such as `E:U`.
- `go.mod` `replace` directives are applied: findings name the replacement module and version that is built, and local-directory replacements are reported as warnings instead of matching the original module.
- Quick scans and CI-ingested scans now run HEXU's independent OSV range evaluator, so their findings carry real `confirmed_*` / `not_affected_*` / `unaudited_*` verdicts instead of an unconditional `confirmed-osv-batch` label. Quick-scan idempotency keys derive from the job ID, so retried jobs no longer create duplicate scans.
- Quick scans and CI ingests record what actually ran (`control-plane-in-process` / `client-attested`) instead of a sandbox policy they never had. The scan page shows an "Execution" card for them.
- OSV `MAL-*` malicious-package reports are rated `CRITICAL` instead of falling through to a blank severity.
- Intelligence source names, licences, and attribution now describe the real feeds: the `rustsec`, `govulndb`, and `pypa` mirrors are OSV.dev per-ecosystem exports with per-record licences, `openssf-malicious` is GitHub's malware advisories by default, and `ghsa` is the newest 1,000 reviewed advisories.
- The NVD mirror pages through the whole 119-day `lastModified` window with `startIndex` and NVD rate-limit pacing, instead of keeping only the first 2,000 results. A capped sync is marked `partial` in the source revision.
- "Latest scan" now means the latest default-branch evidence. `scan_evidence` records `commit_sha`, `branch`, and `on_default_branch` (`migrations/0040_scan_evidence_branch.sql`), and every posture rollup filters on it, so pull-request and feature-branch CI uploads no longer replace a project's posture. Reports, the SBOM catalog, and the scans page no longer present 64-hex archive digests as commits.
- `commit_sha` values that are not 40-hex git commits are rejected by push webhooks and CI ingest.
- Automated security PRs no longer edit a manifest whose lockfile HEXU cannot regenerate (npm, pnpm, yarn, bun, Cargo, Poetry, uv, PDM, Pipenv, Gradle locks). Those PRs failed frozen installs or left the vulnerable version installed. Such fixes are skipped with the regeneration command and stay in the tracking issue. Go bumps go ahead only when `go.sum` already records the fixed version.
- Before proposing a fix, HEXU re-queries OSV for the target version. If the target is itself affected, it moves up to a version fixing those advisories too (up to three rounds) or refuses (`fix_target_affected`, `osv_unavailable`).
- Grouped PRs split a package installed at several majors into one target per major and refuse a single manifest pin that would cross majors (`multiple_installed_majors`).

### Security

- `@hexu close` / `@hexu ignore` PR commands check the sender's real repository permission (`write` / `maintain`) through the GitHub collaborator-permission API. `author_association` alone no longer authorizes them.
- `@hexu ignore` records an OpenVEX `affected` risk acceptance with a 90-day expiry, not a `not_affected` vulnerability claim. Automation stays suppressed until that acceptance expires.
