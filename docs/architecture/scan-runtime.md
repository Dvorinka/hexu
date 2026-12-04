# Scan runtime foundation

Date: 2026-12-04. Status: control-plane orchestration implemented; scanner binaries and adapters deliberately absent.

## Purpose

The scan runtime is the bridge between `torq.scan.v1` and future isolated scanner adapters. It persists scan intent, registers workers, leases work, renews heartbeats, propagates cancellation, records terminal envelopes, and stores artifact references. It does not execute OSV-Scanner, Syft, Grype, Trivy, package managers, repository hooks, or agent code.

## Trust domains

`torq-api` owns authentication, tenant isolation, scan intent, worker tokens, leases, and evidence metadata. It remains trusted control-plane code.

A scan worker is external isolated infrastructure. It authenticates with an opaque `torq_scanworker_` bearer token. PostgreSQL stores only the SHA-256 token hash and display prefix. Workers have no database access and no direct provider credential access.

Artifact rows are references only. Artifact bytes must live in the declared control-plane/object-store backend. PostgreSQL never stores inline artifact bytes, signed URLs, repository credentials, scanner cache credentials, or provider tokens.

## Schema

Migration `0005_scan_runtime.sql` adds:

- `scan_workers`: org-scoped isolated worker identity, status, hashed token, declared `scan_types` capability, trust tier, registration actor, and liveness metadata.
- `scan_requests`: immutable scan intent plus status, canonical input digest, idempotency key, priority, timeout, cancellation reason, and requester.
- `scan_runs`: one leased worker attempt with attempt number, lease id/expiry, heartbeat, immutable work envelope, terminal result envelope, and timestamps.
- `scan_artifacts`: content-addressed input/output artifact references associated with a request and optionally a run.

The input digest is computed by `internal/scancontract` before insertion. The claim path re-computes and validates it before constructing the work envelope. A mismatch is a control-plane integrity error, not scan data.

## Worker capabilities

Worker registration requires `capabilities.scan_types` with one or more valid `torq.scan.v1` scan types. Claiming uses that capability as a database predicate: a worker that does not declare a scan type cannot lease it. Capability declarations are admission control only; they do not prove a scanner binary exists. Adapter evidence still comes only from terminal result envelopes.

## Lifecycle

1. An administrator creates scan intent through `POST /api/v1/scan-requests`.
2. The API validates the immutable target, exact engine provenance, input artifact references, isolation policy, priority, timeout, and idempotency key using the scan contract.
3. The request is persisted as `queued` with its input artifact references in one transaction.
4. An isolated worker calls `POST /api/v1/scan-worker/claim` with its worker token.
5. The control plane selects queued work by priority and creation time using `FOR UPDATE SKIP LOCKED`, creates a scan run and lease, seals the immutable work envelope, marks the request `running`, and returns only the work envelope.
6. The worker renews the lease through `POST /api/v1/scan-worker/runs/:id/heartbeat`. Renewal derives the timeout from the stored scan request; workers cannot extend their own timeout.
7. Operator cancellation through `POST /api/v1/scan-requests/:id/cancel` immediately cancels queued work. Running work becomes `cancelling`; the next heartbeat returns `cancel=true` and the reason.
8. The worker submits a terminal `ResultEnvelope` through `POST /api/v1/scan-worker/runs/:id/result`. The server validates contract shape, path/run identity, organization, input digest, active lease, and exact engine name/version/configuration evidence before persisting the result and artifact references atomically.
9. Lease expiry is a hard bound. The trusted internal job runner reconciles expired runs without scanner evidence: operator-cancelled runs become `cancelled`; otherwise they become `failed` with `lease expired` and no result envelope.

## API boundaries

Operator routes:

- `GET/POST /api/v1/scan-workers`
- `POST /api/v1/scan-workers/:id/disable`
- `GET/POST /api/v1/scan-requests`
- `GET /api/v1/scan-requests/:id`
- `POST /api/v1/scan-requests/:id/cancel`

Worker routes use worker tokens rather than user sessions or user API tokens:

- `POST /api/v1/scan-worker/claim`
- `POST /api/v1/scan-worker/runs/:id/heartbeat`
- `POST /api/v1/scan-worker/runs/:id/result`

The worker token is shown once at registration. Disabling a worker prevents further claims, heartbeats, and result submission.

## Credential broker boundary

The only accepted credential modes remain `none` and `brokered-read-only`. No broker implementation exists yet, and no credential grant table or API pretends otherwise. A future broker must issue per-attempt, narrowly scoped, short-lived read-only credentials outside the immutable work payload. Direct provider tokens must never appear in scan requests, work envelopes, artifacts, logs, or result envelopes.

## Implemented now

- scan runtime PostgreSQL schema;
- scan worker registration, listing, disabling, hashed-token authentication, scan-type capabilities;
- scan request validation/persistence/idempotency conflict handling;
- artifact reference persistence without object bytes;
- capability-aware atomic claiming;
- immutable leased work envelopes;
- heartbeats with server-owned timeout renewal;
- cooperative cancellation plus lease-expiry reconciliation;
- terminal result validation and atomic result/artifact persistence;
- OpenAPI contract and generated TypeScript types.

## Still absent by design

- scanner binaries and adapter implementations;
- object storage service for artifact bytes;
- credential broker implementation;
- scan findings database model;
- retry policy beyond multiple manual attempts;
- scan creation UI.

Those are later milestones. Nothing in this runtime fabricates scanner support, scan findings, object bytes, or credential issuance.
