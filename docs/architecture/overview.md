# HEXU architecture overview

Status: shipped through schema `0046` (build `0.3.0`, `v0.4.0` lane).
HEXU is a modular monolith control plane with isolated execution at every
untrusted boundary - no premature microservices, no scanner/updater/agent
code inside `hexu-api`.

## Processes (7 binaries)

| Binary | Role | Trust boundary |
| --- | --- | --- |
| `hexu-api` (`cmd/hexu-api`) | HTTP API + embedded SPA, auth/OIDC SSO, provider connections, webhook ingestion, PostgreSQL job queue, orchestration, reports/SBOM rendering | Holds DB credentials and `HEXU_SECRET_KEY`. Executes trusted control-plane jobs only. |
| `hexu` (`cmd/hexu`) | Dual-mode CLI: standalone `ci scan` or connected `--upload` | Client-side only; uploads redacted evidence. |
| `hexu-scan-worker` (`cmd/hexu-scan-worker`) | Leased pinned-scanner runs (OSV-Scanner, Syft, Grype, Trivy) | No DB/provider credentials; per-pool `hexu_worker_...` token. |
| `hexu-sandbox` (`cmd/hexu-sandbox`) | Isolation supervisor for the `bubblewrap` backend | Runs scanner processes under seccomp/cgroups. |
| `hexu-update-worker` (`cmd/hexu-update-worker`) | Renovate `hexu.update.v1` plan/apply (ADR 0002) | MIT worker code; `AllowApply=false` default; brokered PR credentials post-approval only. |
| `hexu-agent-worker` (`cmd/hexu-agent-worker`) | Isolated remediation agents (`hexu.agent.v1`) | Propose-first, zero credentials in propose phase. |
| `hexu-mcp` (`cmd/hexu-mcp`) | Stdio MCP server (52 tools) | Authenticated HTTP client only; never touches PostgreSQL or artifact bytes. |

PostgreSQL 16 is the system of record and the job queue
(`FOR UPDATE SKIP LOCKED` + `LISTEN`/`NOTIFY` wakeup, lease fencing,
HA scheduler leadership via `control_plane_leases`).

## Core domains

- identity: orgs, users, memberships, Argon2id passwords, hashed sessions,
  scoped API tokens, OIDC SSO providers/JIT/group mapping (`0046`), teams
  and repository ACLs (`read`/`triage`/`maintain`);
- connections: multi-forge provider state (`internal/provider`:
  `RepoClient` read surface + `WriteClient` change-request/issue/status
  writers), GitHub App manifests/installations, OCI registry connections;
- projects & inventory: content-addressed commit/tree snapshots, classified
  manifest/lockfile/config blobs, exact pushed-commit targeting;
- dependency inventory: pure static parsers (`hexu-dependency-parser/5`,
  `internal/deps`) into canonical Package URL rows with scope/exposure,
  parent-child graphs, bulk-`COPY` ingestion;
- scans: `hexu.scan.v1` contract, capability/table-stakes worker registry,
  leased attempts/heartbeats/cancellation, immutable artifacts (local
  control-plane or S3 object-store), normalized findings/observations;
- intelligence: customer-local mirrors (KEV, EPSS, OSV, GHSA, NVD,
  RustSec, Go vuln DB, OpenSSF malicious, PyPA, opt-in research) plus the
  streaming local OSV mirror (`0043`, `internal/osvmirror`), deterministic
  bidirectional matching, severity policy, org policy engine (`0046`);
- updates & automation: `hexu.update.v1` approval-gated plans, schedules,
  portfolio campaigns, confidential-disclosure fix PRs/issues;
- remediation: OpenVEX assessments, remediation plans + verification scans,
  bulk risk acceptances (dual-control), agent tasks;
- notifications, reports (incl. compliance profiles), audit events,
  SBOM catalog/diff.

Canonical packages/advisories are normalized across repositories; raw
payloads remain immutable evidence with source/ingestion timestamps,
transformer versions, license metadata, and deduplicated cross-references.

## Provider abstraction

A provider owns authentication, installation management, repository
discovery/metadata, branch/file access, webhook verification, and (where
supported) pull/merge requests, issues, comments, and commit statuses.
`internal/provider.RepoClient` covers sync, recursive tree inventory,
blob ingestion, and full-repo archive scans for GitHub App, GitHub PAT,
GitLab, Gitea, Forgejo, Bitbucket, Azure DevOps, and generic git.
`WriteClient` surfaces (`ChangeRequestWriter`, `IssueWriter`,
`CommitStatusWriter`, `FileContentReader`) are implemented by GitHub,
GitLab, and Gitea/Forgejo clients; Bitbucket, Azure DevOps, and generic
git return typed `409 provider_write_unsupported`. OCI v2 registries use
the dedicated `OCIClient` (`GET /v2/` ping, Bearer challenge, digest
resolution). Manual/sync inventory resolves the default-branch head;
push-driven inventory resolves the immutable pushed `after` commit.

## Scanner abstraction

Engines are independent worker-side adapters behind `hexu.scan.v1`
(`internal/scancontract`): immutable targets, canonical input digests,
artifact references, mandatory isolation/resource limits, credential
modes, leases/heartbeats, cancellation, engine provenance, terminal
envelopes. Pinned adapters: OSV-Scanner 2.3.1, Grype 0.122.1, Trivy
0.76.2, Syft 1.57.2. Results preserve raw output plus normalized findings;
secret/misconfiguration observations use the separate
`hexu.scan.observations.v1` schema. Unimplemented scan types are planned
capabilities, never pretend support. See
[scanner-adapters.md](scanner-adapters.md) and
[scan-worker.md](scan-worker.md).

## Intelligence abstraction

Structured syncers mirror OSV/GHSA/NVD/KEV/EPSS and per-ecosystem OSV
exports with license/provenance metadata and bounded streaming imports.
The local OSV mirror streams `all.zip` archives via HTTP range requests
and applies incremental `modified_id.csv` deltas. Matching is exact and
bidirectional (direct ID or alias intersection) - no fuzzy or ML
confidence. Facts, speculation, and AI interpretation stay in separate
fields; original evidence is never replaced by generated summaries.

## Background execution

PostgreSQL queue with `FOR UPDATE SKIP LOCKED`, priority, bounded retries,
`LISTEN`/`NOTIFY` wakeup with poll fallback, and lease fencing for
singleton scheduler work across HA replicas. Inventory dedupe is scoped by
project + normalized commit target. Scanner/updater/agent execution uses
the leased-worker boundary: capability-registered workers, heartbeats,
cancellation, artifact references, terminal envelopes, brokered
short-lived credentials with automatic revocation.

## Security boundaries

- untrusted repository/package code never executes in `hexu-api`;
  dependency parsing is static file-format parsing only;
- sessions/API tokens are opaque and stored hashed; OIDC uses PKCE with
  single-use state;
- provider/SSO/registry/notification secrets are AES-256-GCM encrypted
  (`HEXU_SECRET_KEY`, exactly 32 bytes);
- webhooks are HMAC-verified (GitHub/GitLab/Gitea/Forgejo/Bitbucket/Azure)
  before processing; replay is atomic and idempotent;
- org isolation and project ACLs are enforced at every query;
- state-changing cookie requests require allowed origins; security
  headers are defaults;
- audit records cover authentication, token, provider, policy, and
  synchronization actions; suppressions require reason, scope, expiry,
  actor, and (for risk acceptances) a second approver.

## Trade-offs

- PostgreSQL queue over a message broker: fewer moving parts and
  transactional consistency; `LISTEN`/`NOTIFY` removes poll latency
  without a broker dependency.
- Direct pgx/sql scanning rather than sqlc: follows proven KERN patterns;
  documented deviation, revisit once the schema stabilizes.
- React 19/Tailwind 4 in `apps/web`; TypeScript pinned by
  `openapi-typescript` peer ranges.
- MIT license for HEXU itself: maximum self-hosting/adoption
  compatibility. Integrated tools and data retain separate licenses
  (ADR 0002 for Renovate; `docs/research/licensing.md`).
- `internal/buildinfo` stamps version/commit/build-time via ldflags with
  VCS fallback, so SBOM creators and `/api/v1/meta` never hardcode a
  release string.
