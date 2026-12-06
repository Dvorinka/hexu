# HEXU roadmap

## Phase 0 — foundation (current milestone)

Implemented: identity, app shell, navigation, dashboard state, GitHub App manifest/install flow, connection health, repository synchronization, webhook verification/durability, internal jobs, repository tree inventory, bounded manifest blob ingestion, conservative dependency parsing into Package URL-backed rows, project inventory/detail UI, CLI foundation, deployment profile.

## Phase 1 — connection maturity

- multi-installation reconciliation;
- repository selection/detail views;
- reconnect/disconnect diagnostics;
- GitHub Enterprise host configuration;
- provider capability interface;
- webhook health metrics and replay;
- GitLab/Gitea/Forgejo adapters after the interface is proven.

## Phase 2 — dependency inventory and updates

- Implemented: static parser coverage across npm (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` v6/v9, `yarn.lock` Classic & Berry, `bun.lock`), Go (`go.mod`, `go.sum`), Python (`requirements*.txt`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`), Cargo (`Cargo.toml`, `Cargo.lock`), Ruby (`Gemfile.lock`), PHP (`composer.lock`), and Maven (`pom.xml`) with Package URL identities; verified SPDX license normalization on npm lockfiles; same-ingestion parent-child dependency graph API (`GET /api/v1/projects/:id/dependency-graph`); cross-repository dependency index and snapshot comparison; two-phase `hexu.update.v1` approval-gated update control plane (`plan`/`apply`, grouping `none`/`ecosystem`/`all`, schedules, sanitized policy evidence with `automerge: false`, per-attempt credential broker) plus MIT `hexu-update-worker` runtime (`cmd/hexu-update-worker`, `internal/updateworker`) and opt-in hardened Renovate container packaging (`deployments/update-worker.Dockerfile`, `deployments/docker-compose.update-worker.yml`) per ADR 0002.
- Remaining: portfolio-scale monorepo update planning.

## Phase 3 — scanning, SBOM and vulnerabilities

- Implemented: `hexu.scan.v1` isolated worker contract, `bubblewrap` default sandbox backend (seccomp BPF, zero capabilities, cgroup limits), per-attempt GitHub credential broker (`brokered-read-only` / approval-gated `brokered-pr-write`) with automatic revocation, local `control-plane` and S3-compatible AWS SigV4 `object-store` artifact backends with dual-backend migration reads, pinned OSV-Scanner 2.3.1, Grype 0.122.1, Trivy 0.76.2 (dependency, redacted secret, and confirmed IaC misconfiguration scans over both manifest snapshots and sanitized full-repository `filesystem-archive` targets), and Syft 1.57.2 adapters, external CycloneDX/SPDX upload & import, deterministic CycloneDX 1.6 & SPDX 2.3 exports, SBOM catalog & cross-scan diff hub.
- Remaining: none in Phase 3 (HA multi-worker scheduling tracked in Phase 6).

## Phase 4 — intelligence and prioritization

- Implemented: customer-local CISA KEV, FIRST EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, PyPA Advisory Database, and opt-in `hexu.intel.research.v1` research mirrors with license/attribution metadata, sanitized original `evidence_url` / `reference_urls` links (`0026_intelligence_evidence_links.sql`), bidirectional exact/alias matching, continuous re-evaluation, independent OSV SEMVER range verification, user-tunable severity escalation/prioritization policies (`/api/v1/intelligence/policy`, `0024_severity_policies.sql`), bulk mirror sync, and `/intelligence` hub filters.
- Remaining: none (Phase 4 complete).

## Phase 5 — remediation, VEX, reports and agents

- Implemented: OpenVEX v0.2.0 lifecycle & export, `hexu.report.project.v1` JSON/CSV & `hexu.report.portfolio.v1` compliance bundles, signed webhook/Slack notifications with retry/delivery logs, governed remediation plans with automated verification scan reconciliation (`/remediation-plans`, `0023_remediation_plans.sql`), governed bulk risk-acceptance/suppression workflows (`0025_risk_acceptances.sql`, `/risk-acceptances`), write-capable isolated remediation agents (`hexu.agent.v1`, `0028_remediation_agents.sql`, `command`/`claude-code`/`codex` adapters in `cmd/hexu-agent-worker`, digest-pinned approvals, task-scoped `brokered-pr-write` credentials, live `/agents` console), and official stdio MCP server (`hexu-mcp`: 37 read-only tools + 2 opt-in `agent:write` proposal/cancel tools).
- Remaining: none (Phase 5 complete).

## Phase 6 — scale and enterprise operations

- Implemented: CI static/security/`dbtest` workflow gates (`.github/workflows/ci.yml`), production operations runbook (`docs/operations/production-runbook.md`), Hard Protect security hardening (`docs/development/security.md`), organization members/teams/repository ACLs (`0027_teams_and_acls.sql`), OpenTelemetry OTLP/HTTP tracing + Prometheus `/metrics` with live PostgreSQL gauges, HA control-plane leadership, job lease fencing, multi-worker pool scheduling (`0030_ha_multi_worker_scheduling.sql`), dual-mode standalone & connected CI/CD CLI (`cmd/hexu`, `0031_cli_device_auth.sql`), Optical Atelier telemetry console + `Cmd/Ctrl+K` palette + tabbed Settings Studio, multi-repo dogfooding verification, and end-to-end runtime verification (`scripts/verify`).
- Remaining: portfolio-scale incremental planning.
