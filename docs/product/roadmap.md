# HEXU roadmap

## Phase 0 — foundation

Implemented: identity, app shell, navigation, dashboard state, GitHub App manifest/install/reconcile flow (single-org & multi-tenant-safe shared app), connection health, repository synchronization, webhook verification/durability, internal jobs, repository tree inventory, bounded manifest blob ingestion, conservative dependency parsing into Package URL-backed rows, project inventory/detail UI, CLI foundation, deployment profile.

## Phase 1 — connection maturity

- Implemented: multi-installation reconciliation, repository selection/detail views, reconnect/disconnect diagnostics, GitHub Enterprise host configuration, provider capability interface (`internal/provider`), webhook delivery logs, and native GitLab, Gitea, and Forgejo adapters (OAuth + verified webhooks + repository sync).
- Remaining: webhook event replay UI.

## Phase 2 — dependency inventory and updates

- Implemented: static parser coverage (`hexu-dependency-parser/3`) across npm (`package.json`, `packageManager`-aware JS lockfile preference, multi-document `pnpm-lock.yaml` v6/v9/v12, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` Classic & Berry, `bun.lock`), Go (`go.mod`, `go.sum`), Python (`requirements*.txt`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`), Cargo (`Cargo.toml` workspace dependencies, `Cargo.lock`), Ruby (`Gemfile.lock`), PHP (`composer.lock`), and Maven/Gradle (`pom.xml`, `build.gradle*`), with Package URL identities; verified SPDX license normalization on npm lockfiles; same-ingestion parent-child dependency graph API (`GET /api/v1/projects/:id/dependency-graph`); cross-repository dependency index (`project_id`, `relationship`, `kev_only`, direct/transitive counts) and snapshot comparison; two-phase `hexu.update.v1` approval-gated update control plane (`plan`/`apply`, grouping `none`/`ecosystem`/`all`, schedules, sanitized policy evidence with `automerge: false`, per-attempt credential broker, portfolio monorepo workspaces/campaigns `/updates/portfolio/{plan,campaigns}`) plus MIT `hexu-update-worker` runtime (`cmd/hexu-update-worker`, `internal/updateworker`) and opt-in hardened Renovate container packaging per ADR 0002.
- Remaining: none (Phase 2 complete).

## Phase 3 — scanning, SBOM and vulnerabilities

- Implemented: `hexu.scan.v1` isolated worker contract, `bubblewrap` default sandbox backend (seccomp BPF, zero capabilities, cgroup limits), per-attempt GitHub credential broker (`brokered-read-only` / approval-gated `brokered-pr-write`) with automatic revocation, local `control-plane` and S3-compatible AWS SigV4 `object-store` artifact backends with dual-backend migration reads, pinned OSV-Scanner 2.3.1, Grype 0.122.1, Trivy 0.76.2 (dependency, redacted secret, and confirmed IaC misconfiguration scans over both manifest snapshots and sanitized full-repository `filesystem-archive` targets), Syft 1.57.2 adapters, standalone/connected CI CLI & OSV quick-scan (`cmd/hexu`), external CycloneDX/SPDX upload & import, deterministic CycloneDX 1.6 & SPDX 2.3 exports, SBOM catalog & cross-scan diff hub.
- Remaining: none (Phase 3 complete).

## Phase 4 — intelligence and prioritization

- Implemented: customer-local CISA KEV, FIRST EPSS, OSV, GHSA, rolling NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, PyPA Advisory Database, and opt-in `hexu.intel.research.v1` research mirrors with full license/attribution/upstream provenance metadata, sanitized original `evidence_url` / `reference_urls` links (`0026_intelligence_evidence_links.sql`), bidirectional exact/alias matching, continuous re-evaluation, independent OSV SEMVER range verification, user-tunable severity escalation/prioritization policies (`/api/v1/intelligence/policy`, `0024_severity_policies.sql`), bulk mirror sync, source-provenance Advisory Feed Explorer (`GET /api/v1/intelligence/items`), matched source impact counts, and `/intelligence` explorer workspace.
- Remaining: none (Phase 4 complete).

## Phase 5 — remediation, VEX, reports and agents

- Implemented: OpenVEX v0.2.0 lifecycle & export, `hexu.report.project.v1` JSON/CSV, `hexu.report.portfolio.v1` JSON, and filtered portfolio findings CSV export (`GET /api/v1/findings?format=csv`), security PRs/issues (`group_ecosystem`, `packages`, superseding branches). PRs are opened only for manifest edits that take effect without regenerating a lockfile (requirements files, unlocked `package.json`/`pyproject.toml`/`Cargo.toml`, Maven, Gradle, and Go modules whose `go.sum` already records the fix), after re-checking the target version against OSV; lockfile-pinned fixes stay in tracking issues until the update worker regenerates lockfiles, signed webhook/SMTP email/Slack notifications with retry/delivery logs, governed remediation plans with automated verification scan reconciliation (`/remediation-plans`, `0023_remediation_plans.sql`), governed bulk risk-acceptance/suppression workflows (`0025_risk_acceptances.sql`, `/risk-acceptances`), write-capable isolated remediation agents (`hexu.agent.v1`, `0028_remediation_agents.sql`, `command`/`claude-code`/`codex` adapters in `cmd/hexu-agent-worker`, digest-pinned approvals, task-scoped `brokered-pr-write` credentials, live `/agents` console), and official stdio MCP server (`hexu-mcp`: 44 read-only tools + 7 opt-in write tools).
- Remaining: none (Phase 5 complete).

## Phase 6 — scale and enterprise operations

- Implemented: CI static/security/`dbtest` workflow gates (`.github/workflows/ci.yml`), production operations runbook (`docs/operations/production-runbook.md`), Hard Protect security hardening (`docs/development/security.md`), organization members/teams/repository ACLs (`0027_teams_and_acls.sql`), OpenTelemetry OTLP/HTTP tracing + Prometheus `/metrics` with live PostgreSQL gauges, HA control-plane leadership, job lease fencing, multi-worker pool scheduling (`0030_ha_multi_worker_scheduling.sql`), dual-mode standalone & connected CI/CD CLI (`cmd/hexu`, `0031_cli_device_auth.sql`), Quiet Precision telemetry UI + `Cmd/Ctrl+K` palette + tabbed Settings Studio + server-side package/advisory grouping (`/findings/packages`, `/findings/advisories`) and paginated large-data filtering across scans/jobs/inventory/intelligence with composite PostgreSQL indexes (`0039_large_data_indexes.sql`), and end-to-end runtime verification (`scripts/verify`).
- Remaining: none (all planned phases delivered; evolving operationally).
