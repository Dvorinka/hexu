# Changelog

## v1.0.0 (2026-12-15)

Phases 8-10 shipped on database migrations `0047`..`0052` (schema
`0001`..`0052`, 52 migrations), building on the `0.3.0`/`v0.4.0` Phase 7 line
below. The `hexu.scan.v1` control plane stays offline/bounded: all new
execution runs in the isolated external workers or opt-in lanes noted below.

### Phase 8 (`v0.5.0`) - 1-click green fixes, PR gating, event alerts (`0047`, `0048`)

- **Event alerts & 8 notification payload modes** (`0047_event_alerts_and_pr_gating.sql`):
  `generic`, `slack`, `email`, `pagerduty`, `discord`, `teams`, `linear`, `jira`
  destinations with shared SSRF/retry/evidence rules; alert sweeps via
  `POST /api/v1/notifications/evaluate-alerts` cover KEV matches,
  `intel.malicious_detected`, expiring risk acceptances, SLA breaches, and
  `digest.summary`, deduplicated by deterministic `dedup_key`. See
  `docs/integrations/notifications.md`.
- **Native PR gating**: `POST /api/v1/projects/:id/policy/publish-gate` publishes
  the Org Policy verdict as a native GitHub Check Run (GitLab/Gitea/Forgejo as
  commit status + comment via `CheckRunWriter`); `.../automation/commit-status`
  publishes commit statuses. Gate text honors `effectiveDisclosure` (no advisory
  detail under confidential disclosure).
- **MIT `lockfile-regen` worker** (`0048_lockfile_regen_worker.sql`,
  `internal/updateworker/lockfile_regen.go`): sandboxed `npm`/`pnpm`/`yarn`/
  `bun`/`go`/`cargo`/`uv` regeneration (scripts disabled) producing installable
  fix PRs for lockfile-pinned ecosystems, queued via
  `POST /api/v1/projects/:id/updates/security-fix`. `AllowApply=false` remains
  the default; streamed archive spooling and scan-worker engine version probe
  caching landed alongside.

### Phase 9 (`v0.6.0`) - reachability, supply-chain signals, image scans (`0049`, `0050`)

- **Reachability analysis** (`0049_reachability_and_supply_chain_signals.sql`):
  `govulncheck` call-graph evidence plus Go/JS/Python AST import analysis in
  `hexu ci scan` (`internal/ciscan/reachability.go`); findings carry
  `reachability`/`reachability_source` (`reachable`/`imported`/`unreachable`/
  `unknown`), filterable via `?reachability=` on the API and MCP portfolio tools.
- **Supply-chain signals** (`0049`, `internal/supplychain`): EOL runtime tracking
  (`warn_eol_runtimes`/`block_eol_runtimes` org policy, `endoflife.date`-derived),
  npm/PyPI install-script and typosquat-suspect signals, and opt-in OpenSSF
  Scorecard (`POST /api/v1/projects/:id/supply-chain-signals/refresh` with
  `include_scorecard=true`; ADR 0003 superseded for this lane only).
- **Digest-pinned container image scanning** (`0050_container_image_scans.sql`):
  `registry_image_digests` records every resolved `sha256:` digest; scan workers
  run Trivy/Grype/Syft over `TargetContainerImage` — offline `oci-archive:` or
  `controlled-egress` remote digest pulls (`/connections/registries/:id/{resolve,scan,images}`).

### Phase 10 (`v1.0.0`) - enterprise hardening & scale-out (`0051`, `0052`)

- **SAML 2.0 SP** (`0051_saml_scim_and_siem.sql`): `/api/v1/auth/saml/:slug/{metadata,start,acs}`
  with the `hexu_saml_state` cookie, single-use auth states, Strict DOM signature
  verification, JIT provisioning, and group-to-team mapping.
- **SCIM 2.0 provisioning** (`0051`): `/api/v1/scim/v2/{Users,Groups}` CRUD with
  per-org `hexu_scim_` bearer tokens (hashed at rest, revocable).
- **SIEM audit streaming** (`0051`): admin-managed sinks (`webhook`, `syslog_tls`,
  `otlp_logs`) with durable cursors, delivery evidence, and on-demand flush
  (`POST /api/v1/siem/sinks/:id/flush`).
- **Posture trends & executive reporting** (`0052_posture_history_airgap_helm.sql`):
  `org_posture_snapshots` with `GET /api/v1/reports/{trends,executive}` and
  on-demand snapshot capture.
- **Signed air-gap bundles**: `hexu airgap keygen|export|verify|import`
  (`internal/airgap`) packs, Ed25519-signs, verifies, and imports offline bundles.
- **Production Helm chart**: `deployments/helm/hexu/` (chart/app `1.0.0`) alongside
  hardened Compose and systemd deployment.
- **Web console**: lazy route chunks and query tuning carried through the v1.0.0
  console; version stamped `1.0.0` across `internal/buildinfo`, the API image,
  OpenAPI (`info.version`), and `apps/web/package.json`.

## Unreleased

### Added

- Scoped intelligence matching with streaming imports: mirror syncs stream
  records in bounded batches, rebuild matches per source, and no longer load
  whole feeds into memory; OSV findings deduplicate by alias with full
  pagination (NVD 119-day window paging, GHSA newest-1,000 reviewed slice).
- Streaming local OSV mirror (`migrations/0043_osv_mirror.sql`,
  `internal/osvmirror`): per-ecosystem `all.zip` refresh over HTTP range
  requests with incremental `modified_id.csv` sync, gated by
  `HEXU_OSV_MIRROR_ECOSYSTEMS` (empty disables), status at
  `GET /api/v1/intelligence/osv-mirror`, and quick-scan matching against the
  local mirror. See `docs/architecture/vulnerability-intelligence.md` and
  `docs/operations/performance.md`.
- New ecosystem parsers under `hexu-dependency-parser/5`: GitHub Actions
  workflows, NuGet (`packages.lock.json`, `packages.config`,
  `Directory.Packages.props`, `*.csproj`/`*.fsproj`/`*.vbproj`/`*.nuspec`),
  Dart/Pub (`pubspec.lock`, `pubspec.yaml`), Terraform lock
  (`.terraform.lock.hcl`), and Dockerfile/Compose image references; yarn and
  Cargo lockfile scope derived from the lockfile dependency graph.
- NTIA minimum-element and CRA enrichment on CycloneDX 1.6 / SPDX 2.3 SBOM
  export; `internal/buildinfo` dynamic version stamping (ldflags
  `Version`/`Commit`/`BuildTime` with VCS fallback) recorded in SBOM
  creators and `/api/v1/meta`.
- Multi-forge connections and writes (`migrations/0045_connections_and_forge_writes.sql`):
  GitHub PAT, Bitbucket Cloud/Data Center, Azure DevOps, generic git, and
  OCI v2 registry connections with digest resolution and container-image
  scan queueing (`internal/provider/oci.go`, `handlers_registries.go`);
  multi-forge `WriteClient` - GitHub/GitLab/Gitea/Forgejo change requests,
  issues, comments, and commit statuses. See
  `docs/integrations/providers.md`.
- OIDC PKCE SSO (`migrations/0046_sso_and_org_policies.sql`,
  `handlers_sso.go`): per-org providers (Keycloak/Okta/Authentik/Entra
  ID/Google), JIT provisioning, group-claim-to-team mapping, single-use
  auth state, session inventory with per-session and revoke-all.
- Central Org Policy Engine (`internal/policy`, `handlers_policies.go`):
  license allow/deny lists, unknown-license warnings, malicious blocking,
  unpinned GitHub Actions and floating-image warnings, per-severity SLA
  days, `fail_on_severity`; verdicts persisted per project evaluation.
- Audit events API (`handlers_audit.go`): org-scoped JSON page plus CSV
  export with action/user/subject/text/time filters, admin/owner only;
  `hexu_list_audit_events` MCP tool. Compliance report profiles `cra`,
  `nis2`, `soc2`, `iso27001`, `ntia` (`handlers_reports.go`).
- Production fleet operations: production Compose overlay, systemd units
  (`deployments/systemd/`), per-binary Dockerfiles
  (`api`/`scan-worker`/`update-worker`/`agent-worker`/`ci`), worker
  Compose profiles (`scan-worker`/`update-worker`/`agent-worker`).
- Opt-in Sentry telemetry (`SENTRY_DSN`, `HEXU_SENTRY_CONNECT_ORIGIN`,
  `internal/telemetry/sentry.go`): envelope delivery for API panics/errors;
  unset means disabled.
- MCP server grows to 52 tools (45 read-only + 7 opt-in write):
  `hexu_list_audit_events`, `hexu_list_portfolio_findings`,
  `hexu_list_portfolio_advisories`, `hexu_list_automation_items`,
  `hexu_list_intelligence_items`, `hexu_quick_scan_project`,
  `hexu_open_security_pr`, `hexu_open_security_issue`. See
  `docs/integrations/mcp.md`.
- Wave 4-5 (in progress): layered `paper`/`ink` UI craft completion -
  `Field`/`FormGrid`/`CheckRow`/`Disclosure`/`Subpanel` form primitives,
  `SlideDrawer` inspectors, telemetry kit additions
  (`FleetCapacityMeter`, `ScanCadenceChart`, `LicenseBreakdownBar`) - and
  the Wave 4B documentation overhaul (new `providers`, `workers`,
  `enterprise`, `performance` guides; roadmap Phases 7-10).

### Changed

- Job queue wakeup: PostgreSQL `LISTEN`/`NOTIFY` (`hexu_jobs` channel)
  replaces poll-only claiming, with the existing poll interval as fallback
  (`internal/store/jobs.go`, `internal/jobs/runner.go`); scheduler and job
  leases are fenced so only the lease holder executes singleton work.
- Repository identity is scoped: push inventory targets the exact immutable
  pushed commit, unknown-project pushes carry a validated inventory target,
  and default-branch-only posture filtering (`0042`) keeps PR/topic-branch
  scans out of portfolio rollups.
- Webhook replay is atomic: admin replay (`handlers_webhook_admin.go`)
  re-delivers a verified delivery idempotently; brokered credential
  grants retry with revocation on lease loss.
- SBOM export now stamps `buildinfo` version/commit and emits NTIA/CRA
  fields; previously exported documents remain byte-identical per evidence.

### Security

- SSO secrets (OIDC client secrets, provider connection secrets, registry
  credentials) are AES-256-GCM sealed at rest (`HEXU_SECRET_KEY`, exactly
  32 bytes); public OIDC provider listing exposes slug/display name only.
- Dual-control risk acceptances: requester cannot approve; admin approval
  materializes OpenVEX assessments atomically with expiry (`0025`).
- Org policy evaluation is deterministic and revision-stamped; policy
  writes are admin-only and audited.
- Notification destinations keep the SSRF policy (HTTPS-only remote,
  metadata-address refusal before and after DNS, no redirects) for Slack,
  signed generic webhook, and SMTP email modes.

### Performance

- Bulk `COPY` dependency ingestion replaces row-by-row inserts on the
  inventory/manifest path; composite indexes (`0039_large_data_indexes.sql`)
  back portfolio findings/advisories and intelligence matching.
- Streaming OSV mirror sync bounds memory on multi-hundred-MB `all.zip`
  exports (range-read archive entries, no scratch disk).
- HTTP gzip for responses >= 1 KiB and one-year `immutable` caching for
  fingerprinted `/assets/*` (`internal/api/middleware.go`); frontend
  adaptive polling is documented in `docs/operations/performance.md`.

## [0.3.0] - 2026-12-08

### Added

- Queue cleanup automation (`maintenance.cleanup` job and `POST /api/v1/jobs/cleanup`) plus a "Clean completed" button on the Jobs page: prunes completed fast-turnover jobs, old failed jobs, terminal webhook deliveries, and aged merged/closed GitHub automation items in bounded batches while preserving `queued`, `running`, recent `failed`, and `open` records.
- Single-PR cross-ecosystem automation policy mode (`grouping: all`) across the API, CLI (`hexu automation apply-policy --grouping all`), and UI, plus a live automation posture summary and quick link inside the Integrations GitHub App card.

- Dependency scope for `yarn.lock` and `Cargo.lock`, which record none: HEXU derives it from the lockfile's dependency graph and the `package.json` or `Cargo.toml` files that declare its roots, so dev-only yarn packages stop counting as runtime and Cargo packages get `runtime`, `build`, or `development` instead of `unknown`. Applies to CI and quick scans. See `docs/architecture/scan-findings.md`.
- Dependency exposure on portfolio findings: every finding reports its scan package's `dependency_groups` and an `exposure` of `runtime` (including optional and peer), `development` (dev, test, or build only), or `unknown`. `/findings`, `/findings/packages`, and `/findings/advisories` take an `exposure` filter and count each class in their summaries; the CSV export and MCP portfolio tools carry it; the vulnerabilities page gets a dependency-scope select and a "dev only" tag. See `docs/architecture/scan-findings.md`.
- Severity provenance (`migrations/0041_finding_severity_source.sql`): every CI-ingest and quick-scan finding records whether its severity came from the advisory, CVSS, affected-package data, an alias, an informational notice, or a HEXU estimate from the RustSec category. Unrated RustSec advisories now get a `MEDIUM`/`HIGH` estimate (never `CRITICAL`) instead of `UNKNOWN`, and alias deduplication prefers an upstream rating over an estimate. `severity_source` is exposed on scan and portfolio findings, and the UI marks estimates with "est.". See `docs/architecture/scan-findings.md`.
- Confidential disclosure for GitHub security automation (`migrations/0040_automation_disclosure.sql`). The automation policy's `disclosure` (`auto`, `confidential`, `public`; default `auto`) decides how much vulnerability detail HEXU writes to GitHub. `auto` is confidential for public repositories: fix PRs read as dependency bumps on `hexu/deps/` branches with no advisory IDs, severities, KEV or EPSS signals, or security labels; HEXU opens no tracking issues (`409 disclosure_confidential`); and on the next sync or reconcile HEXU rewrites what it wrote before: issues get a neutral note and are closed, PRs (open, closed, or merged) get neutral titles and bodies, and an open PR on a `hexu/security/` branch is closed and its branch deleted so reconcile reopens the update on a `hexu/deps/` branch. A project whose GitHub client cannot be built reports that in the reconcile errors instead of skipping redaction silently. `GET /projects/{id}/automation/policy` returns `effective_disclosure`; `hexu automation apply-policy --disclosure`. See `docs/integrations/github-automation.md`.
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

- GitHub automation read at most 500 findings per project when deciding what to open and what to close, so on a larger project findings past the first 500 looked resolved and could get PRs or issues closed as fixed. Reconcile, sync, PR and issue creation, and `@hexu ignore` now read every finding of the latest scan.
- HEXU-created GitHub labels no longer carry the description "dependency security control plane", which marked them as security labels on public repositories.
- HEXU's independent range check now decides OSV `ECOSYSTEM` ranges with each ecosystem's own version ordering (`github.com/google/osv-scalibr/semantic` v0.4.0, the comparators osv-scanner uses), so PyPI, Maven, RubyGems, Packagist and NuGet findings get `confirmed_ecosystem_range` or `not_affected_ecosystem_range` instead of `unaudited_unsupported_range`. Alias deduplication ranks the new verdicts like their SEMVER counterparts.
- pnpm v9 and `bun.lock` dependencies get their real scope. Every transitive package used to be `runtime`, so development-only packages such as vitest's `tinypool` counted as production. Scope now comes from the lockfile graph: each package takes the strongest scope of any path from an importer or workspace, optional peers are not followed, and pnpm's own `packageManagerDependencies` are `build`. Packages that nothing reaches are `unknown`.
- pnpm packages whose names contain an underscore (`string_decoder`, `lodash._reinterpolate`, `2fa_name`) are no longer dropped or truncated by the legacy v5 peer-suffix stripping, which now cuts only at an underscore that directly follows a full version. pnpm v5 keys with a hashed peer suffix (`/name/5.13.0_33fffc35…`) now resolve to their version instead of keeping the hash, which no advisory could match.
- The dependency parser is now `hexu-dependency-parser/4`, so the next resync re-parses stored manifests and existing inventories pick up the corrected scopes, names and Go `replace` targets.
- CVSS v4 vectors are scored exactly with FIRST's macrovector method (`github.com/pandatix/go-cvss`, the scorer osv-scanner uses) instead of a keyword approximation that, for example, rated `AV:N/AC:H/AT:N/PR:N/UI:A` with high impact CRITICAL (exact: 7.5 HIGH) and ignored threat metrics such as `E:U`.
- `go.mod` `replace` directives are applied: findings name the replacement module and version that is built, and local-directory replacements are reported as warnings instead of matching the original module.
- Quick scans and CI-ingested scans now run HEXU's independent OSV range evaluator, so their findings carry real `confirmed_*` / `not_affected_*` / `unaudited_*` verdicts instead of an unconditional `confirmed-osv-batch` label. Quick-scan idempotency keys derive from the job ID, so retried jobs no longer create duplicate scans.
- Quick scans and CI ingests record what actually ran (`control-plane-in-process` / `client-attested`) instead of a sandbox policy they never had. The scan page shows an "Execution" card for them.
- OSV `MAL-*` malicious-package reports are rated `CRITICAL`, with severity source `malicious_package`, instead of falling through to a blank severity.
- Intelligence source names, licences, and attribution now describe the real feeds: the `rustsec`, `govulndb`, and `pypa` mirrors are OSV.dev per-ecosystem exports with per-record licences, `openssf-malicious` is GitHub's malware advisories by default, and `ghsa` is the newest 1,000 reviewed advisories.
- The NVD mirror pages through the whole 119-day `lastModified` window with `startIndex` and NVD rate-limit pacing, instead of keeping only the first 2,000 results. A capped sync is marked `partial` in the source revision.
- "Latest scan" now means the latest default-branch evidence. `scan_evidence` records `commit_sha`, `branch`, and `on_default_branch` (`migrations/0042_scan_evidence_branch.sql`), and every posture rollup filters on it, so pull-request and feature-branch CI uploads no longer replace a project's posture. Reports, the SBOM catalog, and the scans page no longer present 64-hex archive digests as commits.
- `commit_sha` values that are not 40-hex git commits are rejected by push webhooks and CI ingest.
- Automated security PRs no longer edit a manifest whose lockfile HEXU cannot regenerate (npm, pnpm, yarn, bun, Cargo, Poetry, uv, PDM, Pipenv, Gradle locks). Those PRs failed frozen installs or left the vulnerable version installed. Such fixes are skipped with the regeneration command and stay in the tracking issue. Go bumps go ahead only when `go.sum` already records the fixed version.
- Before proposing a fix, HEXU re-queries OSV for the target version. If the target is itself affected, it moves up to a version fixing those advisories too (up to three rounds) or refuses (`fix_target_affected`, `osv_unavailable`).
- Grouped PRs split a package installed at several majors into one target per major and refuse a single manifest pin that would cross majors (`multiple_installed_majors`).

### Security

- `@hexu close` / `@hexu ignore` PR commands check the sender's real repository permission (`write` / `maintain`) through the GitHub collaborator-permission API. `author_association` alone no longer authorizes them.
- `@hexu ignore` records an OpenVEX `affected` risk acceptance with a 90-day expiry, not a `not_affected` vulnerability claim. Automation stays suppressed until that acceptance expires.

### Fixed (queue & GitHub App efficiency)

- GitHub App handles (`*github.App`) are cached per credential generation on the API server with a shared pooled `http.Transport`, enabling the 1-hour installation token cache instead of decrypting PEM keys and minting a fresh JWT/token on every API call. Cache entries invalidate on App update or deletion.
- Known no-op GitHub webhooks (unsupported events, feature-branch/tag pushes, non-close/reopen PR or issue actions, bot/stranger/unmentioned comments) fast-path to `ignored` at ingestion without queuing redundant `github.webhook.process` jobs, and plain `connection.sync` jobs deduplicate against active syncs for the same connection.
- Unchanged periodic `UpdateGitHubAutomationItemStatus` sync polls advance `last_synced_at` without bumping `updated_at`, fixing auto-close for PRs resolved by newer scans.
- Portfolio automation defaults modal prefills existing policies instead of resetting to disabled defaults, and the portfolio automation feed defaults to filtering `open` items.
