# HEXU implementation roadmap and execution ledger

This is the human-readable source of project truth. `docs/development/execution-state.json` remains the machine-readable lane ledger; update both in the same commit whenever a milestone changes state.

Last updated: 2026-12-06
Current branch/lane: `main` until the next agent lane is created
Current focus: `isolated-remediation-agents`
Repository state: public GitHub remote `Dvorinka/hexu`; verified slices are pushed directly to `main`; PostgreSQL development container on host port `15432`.

## Operating rules

- No fake repository connections, scan results, dependency rows, intelligence data, or dead actions.
- No package-manager, repository, scanner, updater, or agent code executes inside `hexu-api`.
- KERN is a pattern source only, never a runtime dependency.
- Scanner/Renovate/agent execution belongs in isolated workers with brokered credentials, leases, timeouts, resource limits, artifact evidence, cancellation, and audit trails.
- Every schema change is a new goose migration; never edit applied migrations.
- UI-visible work is browser-verified at desktop and mobile widths before completion.
- Verification gate: `./scripts/verify`; runtime-affecting milestones also require `./scripts/verify --runtime`.

## Current implementation snapshot

Implemented and verified locally:

- Identity, organization, login, sessions, scoped API tokens, audit events.
- GitHub App manifest flow, encrypted credentials, installation webhook handling, repository synchronization.
- PostgreSQL internal job queue for trusted control-plane orchestration.
- Repository tree snapshots and manifest/lockfile discovery, including commit-scoped push inventory.
- Bounded immutable manifest blob ingestion with parser handoff evidence.
- Conservative static dependency parsers for high-confidence npm, Go, Python, and Cargo formats.
- Package URL-backed canonical packages and per-file dependency occurrences.
- Project detail inventory UI with parser outcomes, normalized dependency rows, and pagination.
- React/Vite control plane, initial HEXU identity, projects/jobs/integrations/settings/planned pages.
- `hexu` CLI foundation and Docker Compose development deployment profile, with a fail-closed production overlay requiring explicit secrets.
- Digest-verified local control-plane artifact bytes with organization/run namespacing and worker-scoped leased upload/download endpoints.
- Hardened Linux `bubblewrap` sandboxed execution for OSV-Scanner 2.3.1 and Syft 1.57.2, plus CycloneDX 1.4-1.7 / SPDX 2.2-2.3 SBOM import, deterministic CycloneDX 1.6 / SPDX 2.3 export, catalog, and diff hub.
- Customer-local CISA KEV, FIRST EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, and opt-in `hexu.intel.research.v1` intelligence mirrors with bidirectional matching, sanitized original evidence/reference links (`0026_intelligence_evidence_links.sql`), OpenVEX 0.2.0 / compliance JSON+CSV / portfolio exports, and read-only `hexu-mcp` stdio server.

- External `hexu-update-worker` binary (`cmd/hexu-update-worker`) + opt-in hardened `renovate/renovate:39.0.0` container overlay (`deployments/update-worker.Dockerfile`, `deployments/docker-compose.update-worker.yml`) implementing two-phase `hexu.update.v1` plan/apply execution, credential-broker integration, and ADR 0002 legal separation.
- Governed remediation plans and automated post-remediation verification scan reconciliation (`0023_remediation_plans.sql`, `internal/store/remediation.go`, `/api/v1/remediation-plans`, `/vulnerabilities` UI, and `hexu_list_remediation_plans`/`hexu_get_remediation_plan` MCP tools).

- User-tunable vulnerability severity escalation and prioritization scoring policies (`0024_severity_policies.sql`, `internal/intel/policy.go`, `/api/v1/intelligence/policy`, dynamic `/intelligence/matches` evaluation, `/intelligence` UI policy editor, and `hexu_get_severity_policy`).
- Governed bulk risk-acceptance, false-positive suppression, and OpenVEX triage workflows (`0025_risk_acceptances.sql`, `internal/store/risk_acceptances.go`, `/api/v1/projects/:id/risk-acceptances`, `/api/v1/risk-acceptances/*` approve/reject/cancel/revoke transitions, `/vulnerabilities` bulk workflow card, `hexu_list_risk_acceptances`/`hexu_get_risk_acceptance`).
- Organization member management, teams, and repository-level `read`/`triage`/`maintain` ACL grants (`0027_teams_and_acls.sql`, `internal/store/teams.go`, `WithProjectViewer` context filtering across org-wide queries, `/api/v1/org/members` & `/api/v1/teams*`, `/settings` team/ACL console, and 30-tool `hexu-mcp`).
- OpenTelemetry OTLP/HTTP trace export (`http/protobuf` and `http/json`), W3C `traceparent` propagation across API, job runner, and workers, Prometheus `/metrics` with live PostgreSQL operational gauges, `/api/v1/observability/status`, `/jobs` telemetry card, and 31-tool `hexu-mcp` (`internal/telemetry`, `internal/store/observability.go`, `internal/api/handlers_observability.go`).

Not implemented yet:

- object-store artifact backends, full-repository secret/arbitrary-IaC scanning;
- write-capable isolated remediation agents, HA multi-region scheduling.

## Milestone ledger

| State | Milestone | Result / next action |
| --- | --- | --- |
| [x] | Foundation | Auth, orgs, connections, projects, webhooks, jobs, CLI, deployment profile. |
| [x] | Initial visual identity/dashboard | First HEXU shell shipped. Superseded by the new user-requested restyle below. |
| [x] | Repository file inventory | Real recursive tree snapshots, stable file entries, manifest/lockfile classification. |
| [x] | Commit-scoped push inventory | Push webhooks enqueue exact immutable `after` commits; active inventory dedupe is project+commit-target scoped; first repository discovery preserves the pushed commit when it remains on the synchronized default branch. |
| [x] | Project detail inventory UI | Snapshot metadata, dependency-file table, responsive states. |
| [x] | Manifest blob ingestion | Immutable validated blob contents, per-file fetched/skipped/error evidence, parse job handoff. |
| [x] | Dependency parser foundation | High-confidence npm/Go/Python/Cargo parsing into PURL-backed rows; unsupported/non-registry evidence is explicit. |
| [x] | Scan worker contract | `hexu.scan.v1` implemented and verified; scanner execution/persistence intentionally absent. |
| [x] | Control-plane restyle | Reconciled `paper`/`ink` WCAG AA themes, `<meta name="theme-color">` sync, grouped left rail + mobile drawer, Boneyard skeletons, normalized table/diff/route polish, and honest capability ledger. |
| [x] | Scan runtime foundation | Scan persistence, capability-aware worker registration/claiming, leased heartbeats/cancellation, artifact references, terminal envelope persistence, and per-attempt GitHub credential broker (`brokered-read-only` / `brokered-pr-write`, migration `0022`). |
| [~] | Scanner adapters | OSV-Scanner 2.3.1 (`dependency-vulnerabilities`), Grype 0.122.1 (`dependency-vulnerabilities`, offline with provisioned read-only vulnerability-database engine data), Syft 1.57.2 (`sbom-analysis`), Trivy 0.76.2 (`dependency-vulnerabilities`, offline with provisioned read-only vulnerability-database engine data; Java manifest scanning covered through the main database, runtime-proven with log4shell evidence), and Trivy 0.76.2 (`secret-detection` over dependency files plus recognized config and `misconfiguration-detection` over confirmed Dockerfile/Terraform/Kubernetes/CloudFormation inputs, both with redacted observation evidence) execute under the hardened `bubblewrap` default sandbox backend (seccomp BPF, zero `CapBnd`, bounded tmpfs `/work` quota, read-only `/work/input`, cgroup `MemoryMax`/`TasksMax`/`CPUQuota`); arbitrary full-tree scanning and broader IaC coverage remain pending. |
| [x] | OpenAPI/DB test hardening | All `/api/v1` routes covered in `openapi.yaml` with automated Gin/OpenAPI route parity tests, shared `dbtest` pools, and `-race` PostgreSQL store/API tests covering scans, auth/scopes/CSRF, jobs, assessments, dependency index, and intelligence mirrors. |
| [x] | CI quality gates | GitHub CI (`verify`, PostgreSQL `dbtest`, `security`), formatting, lint, shellcheck/actionlint, OpenAPI parity, and live runtime verifiers. |
| [x] | Intelligence source mirrors | License-aware OSV, GHSA, NVD, CISA KEV, and FIRST EPSS mirrors with attribution/redistribution metadata, bidirectional exact-alias matching, bounded zip/JSON parsing, and sync state. |
| [x] | Vulnerability matching | Deterministic direct and alias intelligence matching plus independent OSV affected-range verification (`osv-scanner` + SEMVER verdicts) and org-tunable severity escalation / prioritization policies (`internal/intel/policy.go`, `0024_severity_policies.sql`, `/api/v1/intelligence/policy`). |
| [x] | Renovate boundary design | ADR 0002 & `docs/architecture/renovate-boundary.md` specify strict AGPL-3.0-only worker separation, `hexu.update.v1` contract, two-phase `plan` -> approval -> `apply` lifecycle, `automerge: false` enforcement, and verification gates. |
| [x] | Update orchestration & worker runtime | `hexu.update.v1` control plane (`internal/updatecontract`, migrations `0017`/`0021`/`0022`, `internal/store/updates.go` & `update_schedules.go` & `credential_grants.go`, `/api/v1/update-workers` + `/api/v1/update-requests` + `/api/v1/projects/:id/update-schedule` + `/api/v1/credential-grants` + `/api/v1/update-worker/*`, grouping policies, `/updates` hub, MCP read tools) plus external MIT `cmd/hexu-update-worker` / `internal/updateworker` runtime and opt-in `deployments/update-worker.Dockerfile` + `deployments/docker-compose.update-worker.yml` verified end-to-end by `scripts/verify_updates.py`. |
| [x] | Compliance & VEX reports | Deterministic OpenVEX 0.2.0 export, project JSON (`hexu.report.project.v1`) / spreadsheet-safe CSV evidence bundles, zero-fan-out org portfolio rollup (`hexu.report.portfolio.v1`), UI exports, and `hexu-mcp` read-only sync. |
| [x] | Remediation & verification | `0023_remediation_plans.sql`, `internal/store/remediation.go`, `/api/v1/projects/:id/remediation-plans` + `/api/v1/remediation-plans/*` (`queue-update`, `verify`, `cancel`), automatic reconciliation inside `CompleteScanRun` / `CancelScanRequest` / `expireScanLeases` (with alias matching and fail-closed truncation handling), `/vulnerabilities` remediation UI, 24-tool MCP sync, `-race -tags=dbtest` suites, and `scripts/verify_remediation.py`. |
| [x] | Organization & team ACLs | `0027_teams_and_acls.sql`, `internal/store/teams.go`, `WithProjectViewer` context visibility filtering across org-wide lists/rollups, `ensureProjectPermission` (`read`/`triage`/`maintain`) enforcement across repository and single-resource APIs, `/api/v1/org/members` & `/api/v1/teams*`, `/settings` member/team/ACL UI, and `scripts/verify_teams.py`. |
| [x] | OpenTelemetry & metrics | `internal/telemetry` OTLP/HTTP (`http/protobuf` & `http/json`) trace exporter + W3C `traceparent` propagation across API, job runner, and workers; Prometheus `/metrics` with live PostgreSQL operational gauges (`internal/store/observability.go`) and fail-closed production auth; `/api/v1/observability/status`; `/jobs` telemetry card; and `scripts/verify_observability.py`. |
| [x] | Read-only MCP server | Authenticated read-only access to project, inventory, dependency graph, job, scan, finding, diff, artifact-metadata, SBOM catalog, assessment, compliance report, update-request, update-schedule, credential-grant, remediation-plan, severity-policy, risk-acceptance, organization member, team ACL, and runtime observability status data (31 tools). |
| [x] | Operational defect hardening | Permanent notification failures now cancel truthfully, sandbox readiness has a 20s budget, production Compose requires explicit secrets, stale docs/binaries corrected, and vulnerability-matching ledger state is accurate. |

## Full roadmap

### Phase 0 — foundation and control plane

- [x] PostgreSQL/goose persistence and migration runtime smoke.
- [x] Gin API, auth, sessions, scoped tokens, audit events.
- [x] React/Vite operator shell.
- [x] GitHub App registration, encrypted secret storage, installation flow.
- [x] HMAC-verified durable webhooks.
- [x] Trusted internal PostgreSQL job queue.
- [x] Official CLI foundation.
- [x] Compose deployment profile.
- [x] OpenAPI route parity tests.
- [x] CI quality gates.
- [x] Production deployment hardening/runbooks (`docs/operations/production-runbook.md`).

### Phase 1 — provider and repository inventory

- [x] GitHub repository synchronization.
- [x] Recursive commit/tree snapshots.
- [x] Manifest/lockfile classification.
- [x] Project inventory API and UI.
- [x] Commit-scoped push inventory and dedupe, including exact-commit handoff through first repository synchronization.
- [x] Controlled manifest blob ingestion.
- [ ] Multi-installation and repository-selection management polish.
- [ ] Provider capability abstraction hardening.
- [ ] GitHub Enterprise configuration.
- [ ] GitLab/Gitea/Forgejo adapters after the interface is proven.

### Phase 2 — dependency inventory

- [x] npm package-lock/package.json parsing.
- [x] Go go.mod/go.sum parsing.
- [x] Python requirements/Pipfile/poetry/uv/pdm parsing.
- [x] Cargo.toml/Cargo.lock parsing.
- [x] Package URL canonical package identities.
- [x] Per-file dependency occurrences and evidence.
- [x] Project-level normalized dependency UI.
- [ ] Broader dialect coverage through trustworthy parser/SBOM tooling.
- [x] Direct/transitive dependency graph read surface (`GET /api/v1/projects/:id/dependency-graph` resolving `parent_locator -> locator` edges within the same `manifest_ingestion_id`).
- [x] Cross-repository package index and blast radius.
- [x] Dependency diff/history views.
- [~] License metadata normalization (`internal/deps/license.go` + `npm.go` extract declared SPDX expressions from npm v2/v3 lockfiles without fabricating unreported licenses; `/projects/:id` renders `<Tag>` when declared).

### Phase 3 — isolated scanning and SBOM infrastructure

- [x] `hexu.scan.v1` worker contract.
- [x] Scan request/run/artifact-reference persistence.
- [x] Worker registration, authentication, claiming, heartbeat, cancellation.
- [x] Credential broker with per-attempt read-only scoped credentials.
- [x] Controlled local control-plane artifact persistence.
- [x] Manifest-only repository snapshot materialization for dependency scans.
- [ ] Object-store artifact backend.
- [~] OSV-Scanner adapter: verified `dependency-vulnerabilities` execution path for exact OSV 2.3.1/default config/repository-snapshot dependency scans under the hardened `bubblewrap` default backend; arbitrary config and container/full-tree scanning remain pending.
- [x] Syft adapter for CycloneDX SBOM generation, including the project-page operator start action.
- [x] Grype adapter: offline `dependency-vulnerabilities` scans over manifest materialization, vulnerability database provisioned as checksum-verified read-only engine data (`scripts/ensure-grype-db`), operator engine selection, dual-backend runtime proof.
- [x] Trivy adapter: offline `dependency-vulnerabilities` scans over manifest materialization, vulnerability database provisioned as read-only engine data (`scripts/ensure-trivy-db`), operator engine selection, dual-backend runtime proof.
- [x] Trivy secret-detection adapter: offline dependency-file/recognized-config-scoped `secret-detection` scans, worker-side raw-output redaction, `hexu.scan.observations.v1` ingestion/indexing, observations API, operator start action, and scan-detail UI.
- [x] Trivy IaC misconfiguration adapter: config-file inventory/materialization boundary, content-confirmed Kubernetes/CloudFormation candidates plus Dockerfile/Terraform inputs, offline `misconfiguration-detection` scans, redacted cause evidence, file-level line-zero observations, operator start action, and scan-detail UI.
- [x] OpenSSF Scorecard evaluation/adapter decision: ADR 0003 defers adapter implementation until provider abstraction, credential brokerage, full-repository immutable targets, and repository-health taxonomy exist.
- [x] Raw output and normalized output preservation.
- [x] SBOM import/export/history/comparison: external CycloneDX 1.4-1.7 & SPDX 2.2-2.3 upload (`POST /projects/:id/sboms/import`, migration `0016`), deterministic CycloneDX 1.6 & SPDX 2.3 export (`?format=cyclonedx|spdx`), `/api/v1/sboms` catalog, `/api/v1/scan-requests/:id/sbom/diff` package comparison, and live `/sbom` UI hub.
- [x] Scan scheduling, retries, dead letters/terminal envelopes, provenance UI.

### Phase 4 — vulnerability intelligence and prioritization

- [x] License-aware OSV mirror.
- [x] GHSA mirror.
- [x] NVD mirror.
- [x] CISA KEV mirror (customer-local sync; no bundled feed data).
- [x] FIRST EPSS mirror (customer-local sync; restricted-review redistribution posture).
- [x] Source/license/provenance metadata on every synchronized intelligence record.
- [x] Deterministic vulnerability matching: exact scanner vulnerability IDs and scanner-reported CVE aliases match intelligence records; scan findings carry independent OSV affected-range evidence and SEMVER evaluation verdicts.
- [x] Continuous re-evaluation when synchronized KEV/EPSS intelligence changes.
- [x] Explainable exploit likelihood/relevance/confidence for KEV/EPSS exact-ID evidence and user-tunable severity scoring policies (`0024_severity_policies.sql`, `internal/intel/policy.go`, `/api/v1/intelligence/policy`, dynamic match re-scoring, `/intelligence` UI editor, and `hexu_get_severity_policy`).
- [x] Research/community source adapters with original evidence links (`rustsec`, `govulndb`, `openssf-malicious`, opt-in `community-research` via `HEXU_INTEL_RESEARCH_URL` / `hexu.intel.research.v1`, `0026_intelligence_evidence_links.sql` `evidence_url` + `reference_urls`, strict HTTP(S) sanitization, and `/intelligence` match links).
- [x] Intelligence feed/actions UI for source sync and prioritized exact matches.

### Phase 5 — remediation, VEX, updates, reports

- [x] VEX lifecycle: project/finding scope, OpenVEX states, governed justification/detail, expiry, actor, and audit.
- [x] Suppression/risk acceptance/false-positive workflows: cross-rescan `not_affected`/`fixed` assessments plus governed multi-finding bulk request/approval/rejection/cancellation/revocation workflows (`0025_risk_acceptances.sql`, `/api/v1/risk-acceptances/*`, `/vulnerabilities` composer/lifecycle controls, and OpenVEX audit linkage).
- [x] Renovate isolated-worker orchestration design.
- [x] Renovate execution implementation behind approval gates (`cmd/hexu-update-worker`, `internal/updateworker`, opt-in `deployments/update-worker.Dockerfile` + `deployments/docker-compose.update-worker.yml`, `hexu.update.v1` control plane, credential broker, `/updates` hub, and live runtime verifier executing `./bin/hexu-update-worker` with `automerge: false` and `allowScripts: false` enforced).
- [x] Update grouping, scheduling, policies, and evidence.
- [x] Remediation plans and verification scans.
- [x] Reports/compliance export bundles: OpenVEX v0.2.0 export (`GET /projects/:id/vex`), project compliance JSON (`hexu.report.project.v1`) and formula-safe CSV (`GET /projects/:id/report`), org-wide zero-fan-out portfolio posture (`GET /reports/portfolio`), project/vulnerabilities UI downloads, and read-only MCP sync.
- [x] Notification rules and destinations: signed webhook and Slack-compatible destinations, rules, retried at-least-once delivery, attempt evidence, UI. URLs are AES-GCM sealed at rest (migration 0012, legacy rows sealed at API start). Residual gaps: email/other channels, finding-level and digest events.
- [x] No automatic merging by default.

### Phase 6 — agents, MCP, scale

- [x] Read-only official MCP server.
- [ ] Write-capable MCP actions only behind explicit scopes and approvals.
- [ ] Agent provider abstraction.
- [ ] Isolated agent workspaces and task-specific credentials.
- [ ] Agent approval, cancellation, audit, and execution history.
- [ ] Portfolio-scale scheduling and monorepo/incremental planning.
- [~] HA worker fleets, metrics, tracing, backup/restore runbooks (OpenTelemetry OTLP/HTTP tracing, Prometheus `/metrics` + live PostgreSQL gauges, and `docs/operations/production-runbook.md` shipped; multi-region HA scheduling remains future work).
- [x] Organization/team/repository ACL granularity (`0027_teams_and_acls.sql`, `internal/store/teams.go`, `WithProjectViewer`, `/api/v1/org/members`, `/api/v1/teams*`, `requireProjectPermission`/`ensureProjectPermission`, `/settings` UI, and 30-tool `hexu-mcp`).

## Immediate execution queue

1. Implement write-capable isolated remediation agents (`isolated-remediation-agents`) with agent provider abstraction, isolated workspaces, task-specific brokered credentials, approval/cancellation/audit history, and write-capable MCP actions behind explicit scopes and approvals.
2. Implement full-repository secret / arbitrary-IaC scanning, object-store artifact backend, and HA multi-worker scheduling.

## Verification log

| Date | Milestone | Result |
| --- | --- | --- |
| 2026-12-06 | OpenTelemetry OTLP/HTTP tracing & Prometheus operational metrics | `./scripts/verify --runtime` passed (`rc=0`, zero skips); `internal/telemetry` implements W3C `traceparent` extraction/injection, OTLP/HTTP (`http/protobuf` & `http/json`) batch export with header percent-decoding, secret redaction, shutdown drain, and Prometheus 0.0.4 exposition; `internal/store/observability.go` queries live job/scan/update/worker/governance/grant/intelligence counts; `internal/api/handlers_observability.go`, `internal/jobs/runner.go`, `cmd/hexu-api/main.go`, `internal/scanworker/client.go`, and `internal/updateworker/client.go` propagate traces and enforce token/admin fail-closed `/metrics` auth; `openapi.yaml`, TS client, 31-tool `hexu-mcp` (`hexu_get_observability_status`), `/jobs` telemetry card, `/overview` ledger, `-race` unit/dbtest suites, headless Playwright QA, and live `scripts/verify_observability.py` all pass. |
| 2026-12-06 | Organization, team & repository ACL granularity | `./scripts/verify --runtime` passed (`rc=0`, zero skips); migration `0027_teams_and_acls.sql` adds `teams`, `team_members`, and `team_project_grants`; `internal/store/teams.go` implements org member management, team CRUD, repository ACL evaluation (`read`/`triage`/`maintain`, unrestricted default when ungranted), and `WithProjectViewer` context visibility filtering across all 9 org-wide list/rollup queries; `internal/api/middleware.go` & handlers enforce per-project permissions on repository and single-resource routes; `openapi.yaml`, TS client, 30-tool `hexu-mcp` (`hexu_list_org_members`, `hexu_list_teams`, `hexu_get_team`), `/settings` UI, `-race -tags=dbtest` store/API suites, headless Playwright QA, and live `scripts/verify_teams.py` all pass. |
| --- | --- | --- |
| 2026-12-06 | Research & community intelligence adapters with original evidence links | `./scripts/verify --runtime` passed (`rc=0`, zero skips); migration `0026_intelligence_evidence_links.sql` adds `evidence_url` and `reference_urls` to `intelligence_items`; `internal/intel/research.go` adds strict HTTP(S) URL sanitizers (`SanitizeEvidenceURL`, `SanitizeReferenceURLs`), `ParseRustSec`, `ParseGoVulnDB`, `ParseOpenSSFMalicious`, and fail-closed `hexu.intel.research.v1` `ParseResearchFeed`, alongside canonical links for KEV/EPSS/OSV/GHSA/NVD; `internal/config` and `internal/api/handlers_intelligence.go` wire `HEXU_INTEL_*` URL overrides plus opt-in `HEXU_INTEL_RESEARCH_URL` / `HEXU_INTEL_RESEARCH_TOKEN`; `openapi.yaml`, TS client, `/intelligence` evidence links UI, 9-source live `scripts/verify_intelligence.py`, `-race` unit/dbtest suites, and headless Playwright QA all pass. |
| 2026-12-06 | Governed bulk risk-acceptance & suppression workflows | `./scripts/verify --runtime` passed (`rc=0`, zero skips); migration `0025_risk_acceptances.sql` adds `risk_acceptance_requests`, `risk_acceptance_items`, and `finding_assessments.risk_acceptance_id`; `internal/store/risk_acceptances.go` implements canonical SHA-256 `request_digest` verification, atomic multi-finding assessment materialization, requester self-cancellation, admin-only approval/rejection/revocation preserving manual overrides; `/api/v1/projects/:id/risk-acceptances` & `/api/v1/risk-acceptances/*` enforce member vs admin RBAC and OpenVEX/expiry invariants; OpenAPI/TS client, 27-tool `hexu-mcp` (`hexu_list_risk_acceptances`, `hexu_get_risk_acceptance`), `/vulnerabilities` bulk workflow UI, `-race -tags=dbtest` store/API suites, headless Playwright QA, and extended `scripts/verify_finding_assessments.py` all pass. |
| 2026-12-06 | User-tunable severity & prioritization scoring policies | `./scripts/verify --runtime` passed (`rc=0`, zero skips); `internal/intel/policy.go` implements deterministic bounded 0-100 scoring, monotonic severity escalation floors (never downgrading scanner severity), CVSS/word normalization, and strict threshold validation; migration `0024_severity_policies.sql` + `internal/store/severity_policy.go` persist org overrides; `/api/v1/intelligence/policy` (`GET`/`PUT`/`DELETE` with admin-scope gate) and `/api/v1/intelligence/matches` (`effective_severity`, `priority_score`, `score_breakdown`, active `policy`) re-evaluate matches live; OpenAPI/TS client, 25-tool `hexu-mcp` (`hexu_get_severity_policy`), `/intelligence` policy editor UI, `-race -tags=dbtest` suites, headless Playwright QA, and extended `scripts/verify_intelligence.py` all pass. |
| 2026-12-06 | Remediation plans & verification scans | `./scripts/verify --runtime` passed (`rc=0`, zero skips); migration `0023_remediation_plans.sql` adds `remediation_plans` and `remediation_plan_items`; `internal/store/remediation.go` + `scans.go` bind baseline `dependency-vulnerabilities` findings, reconcile verification outcomes atomically in `CompleteScanRun`/`CancelScanRequest`/`expireScanLeases` (supporting CVE/GHSA alias persistence across version bumps and failing closed on truncated verification scans), `/api/v1/remediation-plans` + `POST /projects/:id/remediation-plans` + `POST /remediation-plans/:id/{queue-update,verify,cancel}` with shared `queueProjectScanRequest` helper, OpenAPI/TS client, 24-tool `hexu-mcp` (`hexu_list_remediation_plans`, `hexu_get_remediation_plan`), `/vulnerabilities` remediation plans UI, `-race -tags=dbtest` store/API suites, headless Playwright verification, and `scripts/verify_remediation.py` all pass. |
| 2026-12-06 | External `hexu-update-worker` runtime & opt-in Renovate container | `./scripts/verify --runtime` passed (`rc=0`, zero skips); added pure-MIT `internal/updateworker` + `cmd/hexu-update-worker` (zero AGPL-3.0 code linked), fail-closed `AllowApply=false` default, `BuildRenovateConfig` (`automerge: false`, `platformAutomerge: false`, `allowScripts: false`, `allowPostUpgradeCommandTemplating: false`, `onboarding: false`, `requireConfig: "ignored"`, `grouping` `packageRules`), sanitized child env stripping `HEXU_*`, `Setpgid` process-group cancellation, guaranteed brokered-token revocation & redaction, `ParseRenovatePlanReport` + `ExtractPullRequestEvidence`, opt-in hardened `deployments/update-worker.Dockerfile` (`renovate/renovate:39.0.0`) + `deployments/docker-compose.update-worker.yml` (`read_only`, `cap_drop: [ALL]`, `noexec` `/tmp` & `/work`), `internal/updateworker` `-race` tests, `docs/architecture/update-worker.md`, and live `scripts/verify_updates.py` Step 13 execution via `./bin/hexu-update-worker`. |
| 2026-12-06 | Per-attempt credential broker & update-worker materialization | `./scripts/verify --runtime` passed (`rc=0`, zero skips); `internal/github/app.go` adds uncached single-repo `CreateScopedInstallationToken` (forbidding `workflows`/`actions`/`administration`/`secrets`) and `RevokeInstallationToken`; migration `0022_credential_grants.sql` + `internal/store/credential_grants.go` track sealed grants with immediate ciphertext wipe on revoke; `/scan-worker/runs/:id/credentials{,/revoke}`, `/update-worker/runs/:id/{materialize,credentials,credentials/revoke}`, and secret-free `/credential-grants` enforce plan-phase 403, approval-gated `brokered-pr-write`, `brokered-read-only` scan tokens, automatic revocation on completion/cancel/expiry, and deterministic update-worker tar materialization; OpenAPI/TS client, 22-tool `hexu-mcp` (`hexu_list_credential_grants`), `/updates` brokered grants table, `-race -tags=dbtest` suites, browser check, and `scripts/verify_updates.py` all pass. |
| 2026-12-06 | Update grouping, scheduling, policies, and evidence | `./scripts/verify --runtime` passed (`rc=0`, zero skips); migration `0021_update_schedules.sql` adds `update_schedules` plus `update_requests.{grouping,update_schedule_id}`; `internal/updatecontract` binds `grouping` (`none`/`ecosystem`/`all`) into `input_digest`, includes `group_name` in canonical `plan_digest`, validates returned plan grouping fail-closed (`409` on ungrouped or cross-ecosystem drift), and enforces case-insensitive `hostRules` secret rejection alongside `automerge: false`; `GET/PUT /projects/:id/update-schedule`, `ProcessDueUpdateSchedules`, OpenAPI/TS client, 21-tool `hexu-mcp` (`hexu_get_update_schedule`), `/updates` UI (grouping/policy controls, schedule editor, evidence display), `-race -tags=dbtest` store/API suites, browser verification, and extended `scripts/verify_updates.py` all pass. |
| 2026-12-06 | Trivy secret-detection observations | `./scripts/verify --runtime` passed (`rc=0`, zero skips); added `hexu.scan.observations.v1`, migration `0018_scan_observations.sql`, strict observation ingestion/API, worker-side Trivy raw-output redaction (`trivy-json/v2-secret-redacted`), project/scan UI, and dual-backend fixture proofs. Runtime proof asserted one deterministic `github-pat` observation under development and bubblewrap, exact persistence/API shape, operator start/concurrency, backend/version/command log evidence, and no fixture secret bytes in raw/normalized/log artifacts or API output. Browser verification at desktop and mobile widths showed the redacted observation evidence without horizontal overflow or fixture-secret disclosure. |
| 2026-12-06 | Trivy IaC misconfiguration input expansion | `./scripts/verify --runtime` passed (`rc=0`, zero skips); migration `0020_iac_config_inventory.sql` adds explicit `config_type` and content-confirmed `config-candidate` inventory, materialization remains limited to confirmed Dockerfile/Terraform/Kubernetes/CloudFormation rows, Trivy misconfiguration evidence uses input scope `dockerfiles-terraform-kubernetes-cloudformation`, and secret evidence honestly names recognized config inputs. Runtime proof asserted deterministic 36-observation dual-backend evidence across all four input types, exact persistence/API shape, operator start, backend parity, and no verbatim cause-line disclosure. |
| 2026-12-06 | Trivy Dockerfile misconfiguration observations | `./scripts/verify --runtime` passed (`rc=0`, zero skips); implementation adds config-file inventory classification (`Dockerfile*`, migration `0019_config_file_inventory.sql`), scan-type-specific immutable materialization, offline `--scanners misconfig`, redacted `trivy-json/v2-misconfig-redacted` evidence, file-level line-zero observation semantics, operator/project UI, OpenAPI/generated client, and deterministic DS-0002/DS-0026/DS-0029 dual-backend plus operator-start proofs. Runtime proof asserted deterministic DS-0002/DS-0026/DS-0029 observations under development and bubblewrap, exact persistence/API shape, operator start, backend/version/command log evidence, file-level line-zero handling, and no verbatim Dockerfile cause lines in raw/normalized/log artifacts or API output. |
| 2026-12-06 | OpenSSF Scorecard adapter decision | ADR 0003 accepted: no `hexu.scan.v1` Scorecard adapter is implemented now because useful checks require full repository/provider API context and brokered credentials; deferral prevents fabricated partial health evidence and keeps scanner egress narrow. |
| 2026-12-06 | Operational defect hardening & drift correction | `./scripts/verify --runtime` passed (`rc=0`, zero skips); permanent/missing notification job targets now cancel instead of consuming retries or inflating failed-job attention, sandbox supervisor readiness budget is explicit at 20s, README and scan-isolation design no longer contradict shipped capabilities, `deployments/docker-compose.prod.yml` requires explicit production secrets while base Compose remains development-only, stale pre-rename `torq*` binaries were removed from ignored `bin/`, and the deterministic vulnerability-matching lane ledger was corrected to completed. |
| 2026-12-06 | Licenses, dependency graph API, CI dbtest & production runbook | `./scripts/verify --runtime` and `go test -race -tags=dbtest ./internal/store ./internal/api -count=1` passed (`rc=0`, zero skips); `internal/deps/license.go` & `npm.go` normalize declared SPDX licenses cleanly without fabrication; `Store.DependencyGraphForSnapshot` (`TestDependencyGraphForSnapshotAndLicenses`) & `GET /api/v1/projects/:id/dependency-graph` expose bounded graph nodes, same-ingestion parent-child edges, and license counts; OpenAPI/TS client, 20-tool `hexu-mcp` (`hexu_get_dependency_graph`), `/projects/:id` license tags, `.github/workflows/ci.yml` `dbtest` service job (`actionlint`-validated), and `docs/operations/production-runbook.md` all pass. |
| 2026-12-06 | Approval-gated update orchestration control plane | `./scripts/verify --runtime` passed (`rc=0`, zero skips); added `internal/updatecontract` (`hexu.update.v1`, `SanitizeRepoConfig` forcing `automerge: false` & hook stripping), migration `0017_update_orchestration.sql`, `internal/store/updates.go` (`TestUpdateOrchestrationLifecycleAndApprovalGates` `-race -tags=dbtest`), `/api/v1/update-workers` + `/api/v1/update-requests` + `/api/v1/update-worker/*` routes, OpenAPI/TS regen, 19-tool `hexu-mcp`, live `/updates` hub, and end-to-end `scripts/verify_updates.py` runtime verification. |
| 2026-12-06 | External SBOM upload & import | `./scripts/verify --runtime` passed (`rc=0`, zero skips); migration `0016_sbom_import.sql` drops NOT NULL on `scan_runs.worker_id` for workerless imported runs; `internal/sbom/import.go` strictly normalizes CycloneDX 1.4-1.7 & SPDX 2.2-2.3 JSON (`<=16 MiB`) with round-trip & fail-closed unit tests; `internal/store/sbom_import.go` (`PersistImportedSBOM` + `-race -tags=dbtest` test), `POST /api/v1/projects/:id/sboms/import` with duplicate-digest `409` idempotency, live `/sbom` upload card, and end-to-end `scripts/verify_scan_artifacts.py` import/re-export/diff verification all pass. |
| 2026-12-06 | Compliance, OpenVEX 0.2.0 & portfolio reports | `./scripts/verify --runtime` passed (`rc=0`, zero skips); `internal/reports` renders deterministic OpenVEX v0.2.0, `hexu.report.project.v1` JSON/CSV (with free-text summary formula neutralization), and unscanned-honest rollups; `internal/store` adds `ScanFindingIntelligence` and zero-fan-out `PortfolioReport` verified under `-race -tags=dbtest`; OpenAPI/TS client, 18-tool `hexu-mcp`, UI export links on Project Detail & Vulnerabilities, `docs/architecture/compliance-reports.md`, and live `scripts/verify_finding_assessments.py` compliance assertions all pass. |
| 2026-12-06 | Renovate isolated-worker boundary ADR & design | `./scripts/verify --runtime` passed (`rc=0`, zero skips); accepted ADR 0002 (`docs/architecture/decisions/0002-renovate-isolated-worker-boundary.md`) and `hexu.update.v1` architecture design (`docs/architecture/renovate-boundary.md`) isolating AGPL-3.0-only Renovate outside `hexu-api` behind two-phase `plan` -> approval -> `apply` workflows with `automerge: false` and hooks-disabled defaults; updated `/updates` boundary page and roadmaps. |
| 2026-12-06 | SPDX 2.3 SBOM export, catalog & diff hub | `./scripts/verify --runtime` passed (`rc=0`, zero skips); added deterministic `internal/sbom/spdx.go` (`SPDX-2.3` with `NOASSERTION` licenses/copyrights), `SBOMCatalog` + `ScanPackagesOnlyIn` store queries with `-race` `dbtest` proof, `?format=cyclonedx\|spdx`, `/api/v1/sboms`, `/api/v1/scan-requests/:id/sbom/diff`, live `/sbom` control-plane hub, scan-detail exports, and live `scripts/verify_scan_artifacts.py` SPDX/catalog/diff assertions. |
| 2026-12-06 | OSV/GHSA/NVD intelligence mirrors | `./scripts/verify --runtime` passed (`rc=0`, zero skips); expanded `internal/intel` with license-aware `osv` (`attribution`), `ghsa` (`attribution`), and `nvd` (`green`) source definitions plus fail-closed `ParseOSV`/`ParseGHSA`/`ParseNVD` parsers and unit tests; enabled bidirectional exact direct/alias matching in `internal/store/intelligence.go` with `-race` `dbtest` coverage, optional `HEXU_INTEL_*` config overrides/credentials, `advisory_corroborated` assessments, `/intelligence` & Overview UI updates, and 5-source live `verify_intelligence.py` proof. |
| 2026-12-06 | OpenAPI route parity & DB test hardening | `./scripts/verify --runtime` passed (`rc=0`, zero skips); documented all 7 previously missing `/api/v1` routes in `openapi.yaml` and regenerated `apps/web/src/lib/api.gen.ts`; untagged `TestOpenAPIRouteParity` and `TestOpenAPIGinParamSyntaxParity` assert exact Gin/OpenAPI route & parameter parity; shared `dbtest` pools and `-race -tags=dbtest` suites verify scan claim/backfill/cancellations/lease-expiry/retries/evidence, accounts/sessions/tokens/jobs, assessments/dependency-index/intelligence-matches, and API auth/scopes/cross-org/CSRF enforcement. |
| 2026-12-06 | Control-plane restyle & UI polish | `./scripts/verify --runtime` passed (`oxfmt`, `tsc --noEmit`, `oxlint`, `vite build`, Go checks, `backend-dbtest`, `TestSandbox*`, and all runtime verifiers). Reconciled `paper`/`ink` WCAG AA tokens, `<meta name="theme-color">` sync, grouped left rail + mobile drawer, Boneyard `.bones-page` skeletons, honest Overview capability ledger, and route/table polish across `apps/web`. Live Playwright browser inspection was skipped after the ephemeral API command was denied. |
| 2026-12-06 | S2 scanner isolation hardening | `./scripts/verify --runtime` passed; `hexu-sandbox` enforces pure-Go cBPF seccomp (`EPERM` on `io_uring_setup`/`keyctl`/`ptrace` + arch/x32 kill), `--cap-drop ALL` (`CapBnd=0`), bounded `noexec` tmpfs `/work`, read-only `/work/input`, bounded output copy-out, minimal root without `/usr`/`/lib`/`/lib64`/`/tmp`, and cgroup `CPUQuota`; `bubblewrap` is now the default worker backend (`development` opt-in). |
| 2026-12-06 | Commit-scoped push inventory | `./scripts/verify --runtime` passed; PostgreSQL dbtests proved distinct immutable commit targets coexist while same-target and blank latest-state inventory coalesce. Live realtest proof is the push of this slice through the running GitHub App webhook. |
| 2026-12-06 | Unknown-project push target preservation | `./scripts/verify --runtime` passed; focused API tests and PostgreSQL dbtests proved unknown-project pushes queue targeted synchronization, non-default branches are ignored, normalized targets match only the synchronized repository/default branch, and invalid targets fail closed. Real OSV/Syft matrix, sandbox probes, runtime smoke, assessments, intelligence, and notifications all passed. |
| 2026-12-05 | Project SBOM scan action | `./scripts/verify` and `./scripts/verify --runtime` passed. Browser verification used the real project action: POST returned 201, the scan detail rendered `sbom-analysis` with pinned Syft 1.57.2, and desktop/mobile layouts had no horizontal overflow. |
| 2026-12-05 | Syft manifest-evidence SBOM adapter | `./scripts/verify` and `./scripts/verify --runtime` passed. Real pinned Syft 1.57.2 scanned the immutable Gin manifest fixture in development and bubblewrap; both produced 8 package rows and identical normalized evidence. Raw CycloneDX is immutable; no vulnerability findings are invented. |
| 2026-12-05 | Dependency comparison and history | `./scripts/verify` and `./scripts/verify --runtime` passed. Snapshot history plus automatic/explicit dependency diffs verified for added, removed, changed, and unchanged evidence categories. |
| 2026-12-05 | CI quality gates | `./scripts/verify` and `./scripts/verify --runtime` passed; govulncheck v1.10.0 found zero reachable vulnerabilities; `pnpm audit --prod` clean; shellcheck/actionlint/golangci-lint/generated-client/format gates all pass. |
| 2026-12-05 | Cross-repository dependency index | `./scripts/verify --runtime` passed; live API verification proved exact-version portfolio indexing, latest-snapshot derivation, search/ecosystem filters, blast-radius attribution, invalid input rejection, and fixture idempotency. |
| 2026-12-05 | Push-triggered scan automation | `./scripts/verify --runtime` passed; implementation verifier drove the real `project.scan.push` job against immutable fixture evidence and asserted exact snapshot targeting, server policy, and single-scan dedupe. Desktop/mobile browser inspection passed with no horizontal overflow. |
| 2026-12-05 | Scan scheduling | `./scripts/verify --runtime` passed; live scheduler verification proved due-policy enqueue, deterministic schedule idempotency, latest-snapshot targeting, outcome metadata, cancellation, and disablement. |
| 2026-12-05 | Scan retry orchestration | `./scripts/verify --runtime` passed; live retry verification proved bounded requeue/backoff, second-attempt claiming, immutable attempt history, and terminal non-retryable failure. |
| 2026-12-05 | Read-only MCP server integration | `./scripts/verify --runtime` passed; stdio initialize/tools-list smoke passed with 15 read-only tools; live API-token scope verification passed; full backend/frontend verification passed. |
| 2026-12-04 | CycloneDX SBOM export | `./scripts/verify --runtime` passed; deterministic live export verification passed; scan-detail download action browser inspection passed on desktop/mobile with no horizontal overflow. |
| 2026-12-04 | KEV/EPSS intelligence foundation | `./scripts/verify --runtime` passed; deterministic fixture sync/match verification passed; `/intelligence` desktop/mobile browser inspection found no horizontal overflow. |
| 2026-12-04 | Finding assessments/VEX foundation | `./scripts/verify --runtime` passed; focused live API verification passed; desktop/mobile browser inspection found no horizontal overflow and rendered the assessment control. |
| 2026-12-04 | Dependency parser foundation | `./scripts/verify --runtime` passed; disposable end-to-end parser fixture passed; desktop/mobile browser inspection passed. |
| 2026-12-04 | Scan worker contract | `./scripts/verify --runtime` passed; contract unit tests passed. |
| 2026-12-04 | Control-plane restyle | `./scripts/verify --runtime` passed; desktop/mobile and light/dark browser inspection passed; 24 route/viewport combinations had no horizontal overflow. |
| 2026-12-04 | Scan runtime foundation | `./scripts/verify --runtime` passed; live PostgreSQL lifecycle verified registration, queueing, claiming, heartbeat, cancellation, terminal result, capability mismatch, duplicate idempotency conflict, and lease expiry. |
| 2026-12-04 | OSV adapter normalization slice | `./scripts/verify` passed; focused Go tests passed for command planning, controlled-egress enforcement, deterministic fixture normalization, duplicate evidence merge, PURL derivation, malformed input, and missing identity warnings. Scanner execution remains absent. |
| 2026-12-04 | Real-input scan hardening | `./scripts/verify --runtime` passed after direct real-engine probes exposed hidden-workspace scanning failure and manifest-only transitive-resolution mismatch. Adapter now uses `--no-ignore --no-resolve`; normalized source paths are stable repository-relative paths. Roadmap: `docs/development/scanning-roadmap.md`. |
| 2026-12-04 | Scan worker executable | `./scripts/verify --runtime` passed; focused tests passed for tar extraction, exact version matching, and output caps; live verification executed pinned OSV-Scanner 2.3.1 against fixture dependency evidence, uploaded verified artifacts, and persisted a successful terminal scan. This is development process isolation only, not production sandboxing. |
| 2026-12-04 | Manifest-only snapshot materialization | `./scripts/verify --runtime` passed; tar unit tests passed; live PostgreSQL verification proved deterministic regular-file-only reconstruction, exact blob contents, active-lease enforcement, and cross-worker rejection. Scanner execution remains absent. |
| 2026-12-04 | Artifact byte plane | `./scripts/verify --runtime` passed; focused store tests covered digest mismatch, size mismatch, traversal, overwrite, missing objects, bounded input, unsupported storage, and tamper detection; live PostgreSQL verification covered leased input download, output upload, cross-worker rejection, namespace rejection, integrity rejection, missing-output terminal rejection, and verified successful terminal persistence. Scanner execution and snapshot materialization remain absent. |
| 2026-12-04 | S1 real-manifest correctness matrix | `./scripts/verify --runtime` passed; immutable upstream Gin/NodeGoat/Pipenv/ripgrep manifests were scanned end-to-end through the real worker. Measured raw outputs from 10,593 to 2,531,145 bytes; zero-vulnerability scans now preserve package evidence through `--all-packages`; malformed/empty/partial/oversized output and exit-128 classification have focused tests. |
| 2026-12-04 | S2 production isolation design | Host probes confirmed bubblewrap, user/network namespaces, slirp4netns, namespace-local nft filtering, and user cgroup scopes. `docs/development/scan-isolation-design.md` records the selected backend and mandatory verification gates; implementation remains absent. |
| 2026-12-04 | S2 egress proxy component | `./scripts/verify --runtime` passed; CONNECT-only loopback proxy rejects disallowed/non-CONNECT/IP-literal targets, tunnels only exact allowlisted host/443 CONNECTs, caps tunnels, enforces deadlines, and closes active tunnels. Not integrated; production isolation remains absent. |
| 2026-12-04 | S2 bubblewrap isolation backend | `./scripts/verify --runtime` passed: 12 isolation gates verified through the real backend (egress, filesystem, privilege, memory/PID cgroup limits, OOM detection, cancellation/deadline cleanup, breakout surfaces) and the S1 matrix passes under both backends with identical package evidence. Backend is opt-in; residual gaps (seccomp, disk/CPU quota, bounding set) documented. |
| 2026-12-04 | S3 findings persistence | `./scripts/verify --runtime` passed. Migration 0006 persists normalized packages/findings atomically with succeeded results after strict validation (schema, scan type, counts, uniqueness, referential integrity, digest re-check); malformed/inconsistent normalized output is rejected 422 and leaves the run active. Read API: `/scan-requests/:id/{findings,packages}`, `/projects/:id/findings`. Matrix verifies persisted rows equal the normalized artifact for Go/npm/Python/Cargo under both isolation backends. Also fixed finding dedupe dropping per-manifest source evidence. No UI, no history/triage. |
| 2026-12-04 | S4 scan operations UI | `./scripts/verify --runtime` passed (typecheck, lint, build, Go tests, sandbox probes, matrix). Routes `/scans`, `/scans/:id`, `/vulnerabilities`; project-page admin action `POST /projects/:id/scans` (server-owned pinned engine/isolation, 404/409 guards, one active scan per project). Scan detail now returns a secret-free `runs` projection. Evidence shown with provenance; unscanned is never rendered as clean; requested isolation is labelled a contract, not proof. No artifact download endpoint, history/diff, triage, or scheduling. |
| 2026-12-04 | Artifact download and scan diff | `./scripts/verify --runtime` passed. `GET /scan-requests/:id/artifacts/:artifact_id/content` re-verifies size/SHA-256 before streaming (attachment, allowlisted content type, `X-HEXU-Artifact-SHA256`); `GET /scan-requests/:id/diff` compares persisted findings with the previous persisted scan of the same project (capped lists, exact totals). Matrix downloads every artifact of the operator-started scan and asserts exact diff totals. Project page lists recent scans. |
