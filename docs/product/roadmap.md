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

- Implemented: parser coverage across npm, Go, Python, and Cargo with Package URL identities; verified SPDX license normalization on npm lockfiles; same-ingestion parent-child dependency graph API (`GET /api/v1/projects/:id/dependency-graph`); cross-repository dependency index and snapshot comparison; two-phase `hexu.update.v1` approval-gated update control plane (`automerge: false` enforced by policy sanitizer).
- Remaining: broader Syft/OSV-Scalibr-assisted dialect coverage and operator-deployed external Renovate worker containers per ADR 0002.

## Phase 3 — scanning, SBOM and vulnerabilities

- Implemented: `hexu.scan.v1` isolated worker contract, `bubblewrap` default sandbox backend (seccomp BPF, zero capabilities, cgroup limits), pinned OSV-Scanner 2.3.1 & Syft 1.57.2 adapters, external CycloneDX/SPDX upload & import, deterministic CycloneDX 1.6 & SPDX 2.3 exports, SBOM catalog & cross-scan diff hub.
- Remaining: Grype, Trivy, and specialized secrets/misconfiguration scanner adapters.

## Phase 4 — intelligence and prioritization

- Implemented: customer-local CISA KEV, FIRST EPSS, OSV, GHSA, and NVD mirrors with license/attribution metadata, bidirectional exact/alias matching, continuous re-evaluation, independent OSV SEMVER range verification, and `/intelligence` hub.
- Remaining: research/community adapters and user-tunable scoring policies.

## Phase 5 — remediation, VEX, reports and agents

- Implemented: OpenVEX v0.2.0 lifecycle & export, `hexu.report.project.v1` JSON/CSV & `hexu.report.portfolio.v1` compliance bundles, signed webhook/Slack notifications with retry/delivery logs, and 20-tool official read-only stdio MCP server (`hexu-mcp`).
- Remaining: write-capable isolated remediation agents with task-scoped credentials and approvals.

## Phase 6 — scale and enterprise operations

- Implemented: CI static/security/`dbtest` workflow gates (`.github/workflows/ci.yml`), production operations runbook (`docs/operations/production-runbook.md`), and end-to-end runtime verification (`scripts/verify`).
- Remaining: portfolio-scale incremental planning, HA multi-worker fleet autoscaling, OpenTelemetry metrics/tracing, and team/repository ACL granularity.
