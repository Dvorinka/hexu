# HEXU roadmap

Current build version `1.0.3` (schema `0001`..`0055`, 55 migrations).
Phases 0-10 are shipped; this document is the historical record plus a
short post-v1.0 horizon. The active backlog in [TODO.md](../../TODO.md) and the
machine-readable ledger in
[docs/development/execution-state.json](../development/execution-state.json)
are synced with this document.

## Phase 0 - foundation

Implemented: identity, app shell, navigation, dashboard state, GitHub App
manifest/install/reconcile flow (single-org & multi-tenant-safe shared app),
connection health, repository synchronization, webhook verification/durability,
internal jobs, repository tree inventory, bounded manifest blob ingestion,
conservative dependency parsing into Package URL-backed rows, project
inventory/detail UI, CLI foundation, deployment profile.

## Phase 1 - connection maturity

- Implemented: multi-installation reconciliation, repository selection/detail
  views, reconnect/disconnect diagnostics, GitHub Enterprise host
  configuration, provider capability interface (`internal/provider`), webhook
  delivery logs, and native GitLab, Gitea, and Forgejo adapters (OAuth +
  verified webhooks + repository sync).
- Remaining at the time: webhook event replay UI - later delivered by the
  atomic webhook replay admin API (`handlers_webhook_admin.go`, Phase 7).

## Phase 2 - dependency inventory and updates

- Implemented: static parser coverage (now `hexu-dependency-parser/5`; was
  `/4` through the 0.3.0 line) across npm (`package.json`,
  `packageManager`-aware JS lockfile preference, multi-document
  `pnpm-lock.yaml` v6/v9/v12, `package-lock.json`, `npm-shrinkwrap.json`,
  `yarn.lock` Classic & Berry, `bun.lock`), Go (`go.mod` with `replace`
  directives applied, `go.sum`), Python (`requirements*.txt`,
  `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`),
  Cargo (`Cargo.toml` workspace dependencies, `Cargo.lock`), Ruby
  (`Gemfile.lock`, `Gemfile`), PHP (`composer.lock`, `composer.json`), and
  Maven/Gradle (`pom.xml`, `build.gradle*`, `libs.versions.toml`,
  `gradle.lockfile`), plus (Phase 7) NuGet (`packages.lock.json`,
  `packages.config`, `Directory.Packages.props`, `*.csproj`/`*.fsproj`/
  `*.vbproj`/`*.nuspec`), Dart/Pub (`pubspec.lock`, `pubspec.yaml`),
  Terraform lock (`.terraform.lock.hcl`), GitHub Actions workflows, and
  Dockerfile/Compose image references. Lockfile dependency scope/exposure is
  derived from the lockfile graph (`internal/deps/lockscope.go`) where the
  format records none. Verified SPDX license normalization on npm lockfiles;
  same-ingestion parent-child dependency graph API
  (`GET /api/v1/projects/:id/dependency-graph`); cross-repository dependency
  index (`project_id`, `relationship`, `kev_only`, direct/transitive counts)
  and snapshot comparison; two-phase `hexu.update.v1` approval-gated update
  control plane (`plan`/`apply`, grouping `none`/`ecosystem`/`all`,
  schedules, sanitized policy evidence with `automerge: false`, per-attempt
  credential broker, portfolio monorepo workspaces/campaigns
  `/updates/portfolio/{plan,campaigns}`) plus MIT `hexu-update-worker`
  runtime (`cmd/hexu-update-worker`, `internal/updateworker`) and opt-in
  hardened Renovate container packaging per ADR 0002.
- Remaining: none (Phase 2 complete).

## Phase 3 - scanning, SBOM and vulnerabilities

- Implemented: `hexu.scan.v1` isolated worker contract, `bubblewrap` default
  sandbox backend (seccomp BPF, zero capabilities, cgroup limits), per-attempt
  credential broker (`brokered-read-only` / approval-gated `brokered-pr-write`)
  with automatic revocation, local `control-plane` and S3-compatible AWS
  SigV4 `object-store` artifact backends with dual-backend migration reads,
  pinned OSV-Scanner 2.3.1, Grype 0.122.1, Trivy 0.76.2 (dependency, redacted
  secret, and confirmed IaC misconfiguration scans over both manifest
  snapshots and sanitized full-repository `filesystem-archive` targets), Syft
  1.57.2 adapters, standalone/connected CI CLI & OSV quick-scan (`cmd/hexu`),
  external CycloneDX/SPDX upload & import, deterministic CycloneDX 1.6 &
  SPDX 2.3 exports (Phase 7 adds NTIA/CRA enrichment), SBOM catalog, and
  cross-scan diff hub.
- Remaining: none (Phase 3 complete).

## Phase 4 - intelligence and prioritization

- Implemented: customer-local CISA KEV, FIRST EPSS, OSV, GHSA, rolling NVD,
  RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, PyPA Advisory
  Database, and opt-in `hexu.intel.research.v1` research mirrors with full
  license/attribution/upstream provenance metadata, sanitized original
  `evidence_url` / `reference_urls` links (`0026_intelligence_evidence_links.sql`),
  bidirectional exact/alias matching, continuous re-evaluation, independent
  OSV SEMVER range verification, user-tunable severity escalation/
  prioritization policies (`/api/v1/intelligence/policy`,
  `0024_severity_policies.sql`), bulk mirror sync, source-provenance Advisory
  Feed Explorer (`GET /api/v1/intelligence/items`), matched source impact
  counts, and `/intelligence` explorer workspace. Phase 7 adds scoped
  matching with streaming imports, OSV dedup/pagination, and the local
  streaming OSV mirror (`0043`).
- Remaining: none (Phase 4 complete).

## Phase 5 - remediation, VEX, reports and agents

- Implemented: OpenVEX v0.2.0 lifecycle & export, `hexu.report.project.v1`
  JSON/CSV, `hexu.report.portfolio.v1` JSON, and filtered portfolio findings
  CSV export (`GET /api/v1/findings?format=csv`), security PRs/issues
  (`group_ecosystem`, `packages`, superseding branches). PRs are opened only
  for manifest edits that take effect without regenerating a lockfile
  (requirements files, unlocked `package.json`/`pyproject.toml`/`Cargo.toml`,
  Maven, Gradle, and Go modules whose `go.sum` already records the fix),
  after re-checking the target version against OSV; lockfile-pinned fixes
  stay in tracking issues until the update worker regenerates lockfiles
  (Phase 8 removes this limitation). Confidential disclosure for public
  repositories shipped in `0040_automation_disclosure.sql`; severity
  provenance in `0041_finding_severity_source.sql`; default-branch posture
  evidence in `0042_scan_evidence_branch.sql`. Signed webhook/SMTP email/
  Slack notifications with retry/delivery logs, governed remediation plans
  with automated verification scan reconciliation (`/remediation-plans`,
  `0023_remediation_plans.sql`), governed bulk risk-acceptance/suppression
  workflows (`0025_risk_acceptances.sql`, `/risk-acceptances`), write-capable
  isolated remediation agents (`hexu.agent.v1`, `0028_remediation_agents.sql`,
  `command`/`claude-code`/`codex` adapters in `cmd/hexu-agent-worker`,
  digest-pinned approvals, task-scoped `brokered-pr-write` credentials, live
  `/agents` console), and the official stdio MCP server (`hexu-mcp`: 45
  read-only tools + 7 opt-in write tools = 52; was 44 read-only at the
  Phase 5 snapshot).
- Remaining: none (Phase 5 complete).

## Phase 6 - scale and enterprise operations

- Implemented: CI static/security/`dbtest` workflow gates
  (`.github/workflows/ci.yml`), production operations runbook
  (`docs/operations/production-runbook.md`), Hard Protect security hardening
  (`docs/development/security.md`), organization members/teams/repository
  ACLs (`0027_teams_and_acls.sql`), OpenTelemetry OTLP/HTTP tracing +
  Prometheus `/metrics` with live PostgreSQL gauges, HA control-plane
  leadership, job lease fencing, multi-worker pool scheduling
  (`0030_ha_multi_worker_scheduling.sql`), dual-mode standalone & connected
  CI/CD CLI (`cmd/hexu`, `0031_cli_device_auth.sql`), Quiet Precision
  telemetry UI + `Cmd/Ctrl+K` palette + tabbed Settings Studio + server-side
  package/advisory grouping (`/findings/packages`, `/findings/advisories`)
  and paginated large-data filtering across scans/jobs/inventory/intelligence
  with composite PostgreSQL indexes (`0039_large_data_indexes.sql`), and
  end-to-end runtime verification (`scripts/verify`).
- Remaining: none (all planned phases delivered; evolving operationally).

## Phase 7 (`v0.4.0`) - engine depth, enterprise identity, fleet operations, UI & docs elevation

Waves 1-3 shipped the engine/security/enterprise depth; Wave 4-5 elevates
the UI craft and documentation. Schema through `0046`.

Shipped (Waves 1-3):

- **Intelligence engine**: scoped intelligence matching with streaming
  imports, OSV deduplication and full pagination (NVD 119-day window, GHSA
  newest-1,000), severity provenance (`0041`), `MAL-*` rated `CRITICAL`
  with `malicious_package` source.
- **Local OSV mirror** (`0043_osv_mirror.sql`, `internal/osvmirror`):
  streaming all.zip refresh via HTTP range requests (no scratch disk),
  incremental `modified_id.csv` sync, per-ecosystem enablement via
  `HEXU_OSV_MIRROR_ECOSYSTEMS`, status API
  (`GET /api/v1/intelligence/osv-mirror`), and quick-scan matching against
  the local mirror (`handlers_quick_scan.go`).
- **Parsers & SBOM**: `hexu-dependency-parser/5` - GitHub Actions, NuGet,
  Dart/Pub, Terraform lock, Dockerfile/Compose; NTIA minimum-element and
  CRA enrichment on CycloneDX/SPDX export; `internal/buildinfo` dynamic
  version stamping (ldflags + VCS fallback) recorded in SBOM creators.
- **Ingestion performance**: bulk `COPY` dependency ingestion, composite
  indexes (`0039`), gzip responses and one-year immutable fingerprinted
  asset caching in `internal/api/middleware.go`.
- **Job queue**: PostgreSQL `LISTEN`/`NOTIFY` wakeup
  (`internal/store/jobs.go`, `internal/jobs/runner.go`) with polling
  fallback, and lease fencing for HA scheduler leadership.
- **Repository identity & webhooks**: scoped repository identity (exact
  pushed-commit inventory, `0015`), atomic webhook replay
  (`handlers_webhook_admin.go`), brokered-credential retry hardening.
- **Audit & compliance**: audit events API with JSON/CSV export
  (`handlers_audit.go`, admin/owner only, `hexu_list_audit_events` MCP
  tool), compliance report profiles `cra`, `nis2`, `soc2`, `iso27001`,
  `ntia` (`internal/store/reports.go`, `handlers_reports.go`).
- **Multi-forge** (`0045_connections_and_forge_writes.sql`): GitHub PAT,
  Bitbucket Cloud/Data Center, Azure DevOps, generic git, OCI v2 registry
  connections (`handlers_registries.go`, digest resolution and
  container-image scan queueing), and multi-forge `WriteClient`
  (GitHub/GitLab/Gitea/Forgejo change requests, issues, commit statuses;
  read-only forges return typed `409 provider_write_unsupported`).
- **Enterprise identity** (`0046_sso_and_org_policies.sql`): OIDC PKCE SSO
  (`handlers_sso.go`) with JIT provisioning and group-claim-to-team
  mapping, session inventory/revocation, and the central Org Policy Engine
  (`internal/policy`, `handlers_policies.go`: license allow/deny,
  malicious blocking, unpinned-action/floating-image warnings, per-severity
  SLAs, `fail_on_severity`).
- **Fleet operations**: production Compose overlay, systemd units
  (`deployments/systemd/hexu-{api,scan-worker,update-worker,agent-worker}.service`),
  per-worker image Dockerfiles, opt-in Sentry telemetry (`SENTRY_DSN`,
  `internal/telemetry/sentry.go`).

Wave 4-5 (this release lane):

- **UI craft**: layered `paper`/`ink` design system completion, form
  primitives (`Field`/`FormGrid`/`CheckRow`/`Disclosure`/`Subpanel`),
  `SlideDrawer` inspectors, and the telemetry kit (`FleetCapacityMeter`,
  `ScanCadenceChart`, `LicenseBreakdownBar` joining `EcosystemSpectrum`,
  `EPSSMeter`, `BlastRadiusBar`, `RiskSpectrumBar`). See
  [visual-system.md](visual-system.md) for shipped-vs-planned status.
- **Docs elevation**: this roadmap, rewritten README/TODO/CHANGELOG/
  execution-state, new guides (`docs/integrations/providers.md`,
  `docs/operations/workers.md`, `docs/operations/enterprise.md`,
  `docs/operations/performance.md`), and corrected architecture/integration
  docs (52-tool MCP reference, parser matrix, 7-binary overview).

Exit criteria met for v1.0.0: version bumped to `1.0.0` in
`internal/buildinfo` (Phase 10, below).

## Phase 8 (`v0.5.0`) - shipped (migrations `0047`..`0048`)

1-click green fixes, PR gating, event-driven alerting — delivered with the MIT
`lockfile-regen` engine (`0048`, `POST /projects/:id/updates/security-fix`,
`AllowApply=false` default), native Check Run / commit-status gating honoring
`effectiveDisclosure` (`0047`), and event alerts + digest sweeps
(`evaluate-alerts`, `dedup_key`) across all 8 payload modes (`generic`,
`slack`, `email`, `pagerduty`, `discord`, `teams`, `linear`, `jira`) (`0047`).

Original plan:

- **Sandboxed MIT lockfile-regeneration remediation worker**: run
  `npm`/`pnpm`/`yarn`/`bun`/`go`/`cargo`/`uv` inside the isolated agent/
  update worker boundary (no AGPL Renovate dependency for the regen step)
  so lockfile-pinned fixes produce green, installable Fix PRs instead of
  tracking issues. Reuses `hexu.agent.v1`/`hexu.update.v1` leases, brokered
  credentials, and digest-pinned approvals; removes the Phase 5 "manifest
  edits only" PR restriction.
- **Native PR gating**: GitHub Check Runs and GitLab/Gitea PR diff gating
  comments driven by the Org Policy Engine verdict (`internal/policy`),
  posted via the multi-forge `WriteClient` commit-status surface.
- **Event-driven alerting**: alert pulls for CISA KEV matches, new `MAL-*`
  advisories, expiring risk acceptances, and SLA breaches (per-severity
  `sla_days`), plus periodic digest batches. New notification adapters:
  PagerDuty, Discord, Microsoft Teams, Linear, Jira - alongside existing
  Slack, signed generic webhook, and SMTP email modes, with the same SSRF
  policy and delivery-log evidence.

## Phase 9 (`v0.6.0`) - shipped (migrations `0049`..`0050`)

Reachability, image scanning, lifecycle & supply-chain signals — delivered with
`govulncheck` + Go/JS/Python AST reachability (`0049`), EOL/install-script/
typosquat signals and opt-in OpenSSF Scorecard (`0049`, ADR 0003 superseded for
the opt-in lane), and digest-pinned container image scans via
Trivy/Grype/Syft (`0050`).

Original plan:

- **Reachability**: Go `govulncheck` symbol-level reachability and
  JS/TS/Python import reachability tags on findings (call-graph evidence,
  not just version matches), exposed as `reachable`/`unreachable`/`unknown`
  alongside existing exposure (`runtime`/`development`/`unknown`).
- **Container image scanning workers**: distro/package image scans via
  existing Trivy/Grype/Syft adapters over OCI digests resolved by the
  Phase 7 registry connections; images pinned by digest (`sha256:`), never
  floating tags.
- **End-of-life tracking**: `endoflife.date` EOL dates for runtimes and
  frameworks as first-class findings/policy input (warn/block in Org
  Policy).
- **Supply-chain signals**: OpenSSF Scorecard adapter (revisiting ADR 0003
  deferral, now that full-repository archive targets exist), and
  npm/PyPI install-script and typosquat-distance signals on new
  dependencies.

## Phase 10 (`v1.0.0`) - shipped (migrations `0051`..`0052`)

Enterprise hardening & scale-out — delivered with SAML 2.0 SP and SCIM 2.0
provisioning plus SIEM audit streaming (`0051`), posture snapshots with
`GET /api/v1/reports/{trends,executive}`, Ed25519-signed air-gap bundles
(`hexu airgap`), and the production Helm chart `deployments/helm/hexu/`
(`0052`).

Original plan:

- **Identity**: SAML 2.0 service-provider support and SCIM 2.0 provisioning
  alongside OIDC SSO (JIT + group mapping, `0046`).
- **Posture history**: historical posture snapshots with executive
  SLA/MTTR burndown trend packs built on compliance-profile reports.
- **Offline/air-gap**: signed offline scanner and intelligence bundles
  (pinned engines + OSV mirror exports) for disconnected deployments.
- **SIEM streaming**: audit log streaming over Syslog, OTLP, and signed
  Webhook transports (extending the audit events API/CSV export).
- **Platform**: multi-tenant isolation hardening review and a Helm chart
  for Kubernetes installs (Compose/systemd remain first-class).

## Post-v1.0 horizon (ideas, not committed)

- Production fleet hardening of the external workers under real load, and
  private-registry credential brokering for remote container pulls.
- SAML Exclusive XML C14n live-IdP interop verification; background scheduled
  SIEM flush.
- Deeper reachability (cross-language call graphs) and richer supply-chain
  signals as the opt-in lane matures, keeping `hexu.scan.v1` offline/bounded.
- Agent apply on production remains propose-phase until a real agent CLI
  adapter is deployed in the agent-worker container (accepted operational
  limitation; requires prod secrets/access - see TODO.md).
