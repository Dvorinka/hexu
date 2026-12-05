# HEXU initial architecture

Date: 2026-12-03. Status: foundation implemented; advanced domains designed but not yet built.

## Shape

HEXU starts as a modular monolith with isolated execution planned at the boundary where untrusted work appears. This avoids premature microservices while keeping scanner/agent trust separate.

Current processes:

- `hexu-api`: HTTP API, web UI static assets, authentication, provider connections, webhook ingestion, internal orchestration jobs.
- PostgreSQL: system of record and initial job queue.
- `hexu`: official CLI.
- Future untrusted workers: scanner, SBOM, dependency-resolution, Renovate and agent execution. These must never share the control-plane database or network trust domain.

## Implemented core domains

- identity: orgs, users, memberships, sessions, API tokens;
- connections: provider installation state, capabilities, error/health;
- projects: repository inventory imported from provider installations;
- repository inventory: content-addressed commit/tree snapshots, file entries, dependency manifest and lockfile classifications;
- dependency inventory: immutable manifest blobs, conservative parser evidence, canonical Package URL package identities, and per-file dependency occurrences;
- webhook deliveries: durable evidence and processing status;
- jobs: typed background work with priority, attempts, errors and timing;
- audit events: org-scoped security-relevant actions.

## Target domains

Connections, projects, dependencies, dependency edges, canonical packages, scans, scan artifacts, SBOMs, vulnerabilities, advisories, intelligence items, intelligence observations, updates, remediation plans, VEX statements, policies, agents, agent runs, notifications, reports, integrations and audit events.

Canonical packages/advisories must be normalized across repositories. Raw source payloads remain immutable evidence. Records need source timestamps, ingestion timestamps, transformer versions, license metadata and deduplicated cross-references.

## Provider abstraction

A provider implementation owns authentication, installation management, repository discovery/metadata, branch/file access, pull-request operations, commit status, webhook verification/processing, comments/labels and permission inspection. The GitHub implementation resolves recursive git trees through installation tokens. Manual and synchronization-driven inventory resolves the current default-branch head; push-driven inventory resolves the immutable pushed `after` commit so a busy inventory queue cannot silently drop that commit. Controlled blob ingestion and static dependency parsing remain separate orchestrated steps. Capabilities are explicit because providers differ. GitHub App is the first implementation; no provider-specific assumptions belong in scanner, graph, policy or intelligence modules.

## Scanner abstraction

Engines are independent adapters. The implemented `hexu.scan.v1` contract in `internal/scancontract` defines immutable targets, canonical input digests, artifact references, mandatory isolation/resource limits, credential modes, leases, heartbeats, cancellation, engine provenance, and terminal output envelopes. The scan runtime persists scan intent, capability-aware worker registration, leased attempts, heartbeats, cancellation, terminal envelopes, and artifact references without executing scanners. Results preserve raw output plus normalized findings. Initial engines should be OSV-Scanner, Syft, Grype and Trivy. Unimplemented scan types must be represented as planned capabilities, not pretend support. Scanner binaries and adapters are still absent.

## Intelligence abstraction

Structured syncers mirror OSV.dev, GHSA, NVD, KEV and EPSS. Community/research adapters may ingest RSS, vendor blogs, researcher publications, mailing lists and other lawful public sources. Facts, speculation and AI interpretation are separate fields and visually separate in the product. Original evidence is never replaced by generated summaries.

## Background execution

The foundation uses a PostgreSQL queue with `FOR UPDATE SKIP LOCKED`, priority, attempts, bounded retry and terminal errors. Active repository-inventory rows dedupe by project plus normalized commit target rather than project alone: untargeted latest-state inventory still coalesces, while distinct immutable push heads coexist and retries of the same head do not multiply. This is suitable for trusted control-plane orchestration. Scanner/updater execution uses the scan runtime boundary: capability-registered isolated workers, leased attempts, heartbeats, cancellation, artifact references, and terminal envelopes. Disposable execution environments, artifact-byte object storage, credential brokering, and scanner adapters remain separate milestones.

## Security boundaries

- untrusted repository/package code never executes in `hexu-api`; dependency parsing is static file-format parsing only;
- sessions/API tokens are opaque and stored hashed;
- GitHub App private keys/webhook secrets are AES-256-GCM encrypted;
- webhooks are HMAC-verified before persistence-dependent processing;
- org isolation is enforced at every query;
- state-changing cookie requests require allowed origins;
- security headers and least-privilege GitHub permissions are defaults;
- audit records cover authentication, token, provider and synchronization actions;
- suppression/ignore decisions will require reason, scope, expiry and actor.

## Trade-offs

- PostgreSQL queue chosen over a message broker: fewer moving parts and transactional consistency; less suitable for very high-volume execution later.
- Direct pgx/sql scanning initially rather than sqlc: follows proven KERN implementation and keeps the first milestone small. This is a documented deviation from the default tdvorak stack; evaluate sqlc once the schema stabilizes.
- React 19/Tailwind 4 chosen because KERN proves the pairing and React skill guidance is current. TypeScript remains 5.9 because `openapi-typescript` declares a `^5.x` peer dependency.
- MIT license chosen for HEXU itself: maximum self-hosting/adoption compatibility. Integrated tools and data retain separate licenses.
