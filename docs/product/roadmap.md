# TORQ roadmap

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

- broader parser coverage through Syft/OSV-Scalibr-assisted extraction where licenses and trust boundaries fit;
- parser hardening for additional manifest/lockfile dialects;
- direct/transitive graph edges and cross-repository blast radius;
- Renovate isolated-worker orchestration, grouping, scheduling and policies;
- no automatic merging by default.

## Phase 3 — scanning, SBOM and vulnerabilities

- isolated scan worker contract;
- OSV-Scanner, Grype, Trivy adapters;
- CycloneDX/SPDX import/export/history/comparison;
- scan engine/version/config provenance;
- vulnerability normalization and deduplication;
- license/secrets/misconfiguration scan types as implemented engine capabilities, clearly labeled.

## Phase 4 — intelligence and prioritization

- local mirrors for OSV/GHSA/NVD/KEV/EPSS with license-aware distribution classes;
- research/community source adapters with original evidence;
- continuous re-evaluation when intelligence changes;
- explainable technical severity, exploitation likelihood, relevance and confidence;
- user-tunable prioritization policies;
- first-class Intelligence feed and detail/actions.

## Phase 5 — remediation, VEX, reports and agents

- VEX lifecycle with evidence/scope/expiry/audit;
- remediation plans and Renovate execution evidence;
- reports/compliance export bundles;
- notifications;
- optional isolated agents with scoped credentials, approval gates, cancellation and audit;
- official read-only MCP server first, write actions only behind explicit scopes/approval.

## Phase 6 — scale and enterprise operations

- scan scheduling at portfolio scale;
- monorepo/incremental planning;
- high-availability worker fleets;
- object storage lifecycle/backup/restore;
- organization/team/repository ACL granularity;
- metrics/tracing and operational runbooks.
