# Scan runtime foundation

Date: 2026-12-04. Status: control-plane orchestration, the local control-plane artifact byte plane, and manifest-only snapshot materialization are implemented; credential brokering, production scanner isolation, findings persistence, and scan UI deliberately remain absent.

## Purpose

The scan runtime is the bridge between `hexu.scan.v1` and future isolated scanner adapters. It persists scan intent, registers workers, leases work, renews heartbeats, propagates cancellation, verifies immutable artifact bytes, records terminal envelopes, and stores artifact references. It does not execute OSV-Scanner, Syft, Grype, Trivy, package managers, repository hooks, or agent code.

## Trust domains

`hexu-api` owns authentication, tenant isolation, scan intent, worker tokens, leases, artifact-byte admission, and evidence metadata. It remains trusted control-plane code.

A scan worker is external isolated infrastructure. It authenticates with an opaque `hexu_scanworker_` bearer token. PostgreSQL stores only the SHA-256 token hash and display prefix. Workers have no database access and no direct provider credential access.

Artifact rows are references only. PostgreSQL never stores inline artifact bytes, signed URLs, repository credentials, scanner cache credentials, or provider tokens. The `control-plane` storage backend is implemented as a local digest-verified filesystem byte plane. The `object-store` value remains reserved contract vocabulary and is rejected as unimplemented.

## Local artifact byte plane

`internal/artifacts` implements the first honest byte backend:

- root configured by `HEXU_ARTIFACT_DIR`, defaulting to `./data/artifacts`;
- Compose persists it in the `hexu-artifacts` volume at `/var/lib/hexu/artifacts`;
- objects are private regular files written through a temporary file, fsynced, and atomically hard-linked into place;
- input is bounded at the declared size plus one byte before writing;
- SHA-256 and exact size are computed server-side and must match the reference before commit;
- immutable keys cannot be overwritten by different bytes; identical bytes make a retry idempotent;
- missing objects, symlink/non-regular final objects, digest mismatch, size mismatch, uppercase keys, absolute paths, dot segments, repeated slashes, backslashes, and traversal are rejected;
- `object-store` references are rejected until a real backend exists.

Contract keys are lowercase relative keys. Scan-worker access additionally uses deployment namespaces:

- organization artifacts live below `orgs/<org uuid>/`;
- output artifacts for one run live below `orgs/<org uuid>/scan-runs/<run uuid>/`.

The namespace policy prevents one leased worker from using artifact keys owned by another organization or scan run. It is not a replacement for the digest or lease checks.

## Schema

Migration `0005_scan_runtime.sql` adds:

- `scan_workers`: org-scoped isolated worker identity, status, hashed token, declared `scan_types` capability, trust tier, registration actor, and liveness metadata.
- `scan_requests`: immutable scan intent plus status, canonical input digest, idempotency key, priority, timeout, cancellation reason, and requester.
- `scan_runs`: one leased worker attempt with attempt number, lease id/expiry, heartbeat, immutable work envelope, terminal result envelope, and timestamps.
- `scan_artifacts`: content-addressed input/output artifact references associated with a request and optionally a run.

No schema migration was required for the byte plane. The input digest is computed by `internal/scancontract` before insertion. The claim path re-computes and validates it before constructing the work envelope. A mismatch is a control-plane integrity error, not scan data.

## Worker capabilities

Worker registration requires `capabilities.scan_types` with one or more valid `hexu.scan.v1` scan types. Claiming uses that capability as a database predicate: a worker that does not declare a scan type cannot lease it. Capability declarations are admission control only; they do not prove a scanner binary exists. Adapter evidence still comes only from verified terminal result envelopes.

## Lifecycle

1. An administrator creates scan intent through `POST /api/v1/scan-requests`.
2. The API validates the immutable target, exact engine provenance, input artifact references, isolation policy, priority, timeout, and idempotency key using the scan contract.
3. Every declared control-plane input artifact must already exist in the organization's namespace and must verify exactly against digest and size. Missing or corrupt bytes reject the scan request rather than queueing impossible work. `object-store` input references are rejected as unimplemented.
4. The request is persisted as `queued` with its input artifact references in one transaction.
5. An isolated worker calls `POST /api/v1/scan-worker/claim` with its worker token.
6. The control plane selects queued work by priority and creation time using `FOR UPDATE SKIP LOCKED`, creates a scan run and lease, seals the immutable work envelope, marks the request `running`, and returns only the work envelope.
7. For a `repository-snapshot` target, the worker may reconstruct dependency input through `GET /api/v1/scan-worker/runs/:id/materialize`. The control plane verifies snapshot identity and exact commit match, rejects truncated/error inventory, requires every manifest/lockfile ingestion to have fetched immutable blob bytes, revalidates blob integrity, bounds aggregate size by the leased artifact limit, and returns a deterministic tar containing regular files only. This is manifest-only reconstruction, not a full git checkout, and uses no provider credentials.
8. The worker reads leased input bytes through `GET /api/v1/scan-worker/runs/:id/artifacts/input?key=...&sha256=...`. The server requires an active lease, an exact key/digest pair present in that run's work envelope, organization key namespacing, and successful digest/size re-verification before streaming.
9. The worker uploads output bytes through `POST /api/v1/scan-worker/runs/:id/artifacts` using `X-Hexu-Artifact-Kind`, `X-Hexu-Artifact-Key`, `X-Hexu-Artifact-SHA256`, `X-Hexu-Artifact-Size-Bytes`, and optional `X-Hexu-Artifact-Schema` headers. Only `raw-output`, `normalized-output`, and `execution-log` are accepted. The key must belong to the active organization/run namespace and the size must fit the leased isolation artifact limit.
10. The worker renews the lease through `POST /api/v1/scan-worker/runs/:id/heartbeat`. Renewal derives the timeout from the stored scan request; workers cannot extend their own timeout.
11. Operator cancellation through `POST /api/v1/scan-requests/:id/cancel` immediately cancels queued work. Running work becomes `cancelling`; the next heartbeat returns `cancel=true` and the reason.
12. The worker submits a terminal `ResultEnvelope` through `POST /api/v1/scan-worker/runs/:id/result`. Before persistence, the server validates contract shape, path/run identity, organization, input digest, active lease, exact engine name/version/configuration evidence, artifact kind labels, run-scoped output namespaces, and actual digest/size-verified raw/normalized/log bytes. Successful scans therefore cannot persist merely by referencing missing or corrupt output objects.
13. Lease expiry is a hard bound. The trusted internal job runner reconciles expired runs without scanner evidence: operator-cancelled runs become `cancelled`; otherwise they become `failed` with `lease expired` and no result envelope.

## Automation orchestration

Recurring schedules and scan-on-push policies create scan intent through the same server-pinned construction as operator-started dependency scans. They are control-plane orchestration only; neither path executes scanner or repository code in `hexu-api`.

Default-branch push webhooks for known active projects enqueue repository inventory for the exact immutable `after` commit. Active inventory jobs dedupe by project plus normalized commit target: repeated delivery of the same commit coalesces, while distinct pushed commits can both be inventoried even if another inventory is active. If the repository has not yet been synchronized, the push queues repository synchronization with the exact branch and immutable commit as an internal inventory target. When synchronization confirms the repository and the pushed branch is still its default branch, that exact commit is inventoried; otherwise discovery conservatively falls back to normal latest-state inventory. Successful repository inventory and manifest ingestion then enqueue `project.scan.push` jobs when the project's dependency-vulnerability policy has `scan_on_push` enabled. The job payload carries the exact immutable snapshot id. Active scan-evaluation jobs dedupe by project plus snapshot payload, while the scan request itself uses deterministic `push-<project>-<snapshot>` idempotency. The evaluator re-checks project and policy state, rejects truncated/error/blob-incomplete snapshots as a no-op, and skips a snapshot already targeted by manual, recurring, or push scan intent. Distinct snapshots remain distinct inputs; automation does not silently collapse separate pushes into an older scan target.

Recurring schedules remain independent: `enabled` controls timed scans, while `scan_on_push` controls inventory-triggered scans. Both use server-owned OSV engine provenance and isolation policy and leave all execution to isolated scan workers.

## API boundaries

Operator routes:

- `GET/POST /api/v1/scan-workers`
- `POST /api/v1/scan-workers/:id/disable`
- `GET/POST /api/v1/scan-requests`
- `GET /api/v1/scan-requests/:id`
- `POST /api/v1/scan-requests/:id/cancel`

Worker routes use worker tokens rather than user sessions or user API tokens:

- `POST /api/v1/scan-worker/claim`
- `GET /api/v1/scan-worker/runs/:id/materialize`
- `GET /api/v1/scan-worker/runs/:id/artifacts/input`
- `POST /api/v1/scan-worker/runs/:id/artifacts`
- `POST /api/v1/scan-worker/runs/:id/heartbeat`
- `POST /api/v1/scan-worker/runs/:id/result`

The worker token is shown once at registration. Disabling a worker prevents further claims, heartbeats, artifact access, and result submission. There are no signed URLs and no credentials in artifact URLs.

## Credential broker boundary

Migration `0022_credential_grants.sql` implements the per-attempt credential broker (`POST /api/v1/scan-worker/runs/:id/credentials`, `POST /api/v1/scan-worker/runs/:id/credentials/revoke`, and secret-free audit listing `GET /api/v1/credential-grants`). Scan workers only accept `none` or `brokered-read-only`; `brokered-read-only` mints an uncached single-repository GitHub installation token with `{"contents":"read"}` (rejecting workflow, actions, administration, and secrets permissions fail-closed), seals it at rest with AES-256-GCM while active, caps its TTL to the worker lease, and automatically revokes the GitHub token plus wipes ciphertext on worker revocation, run completion, request cancellation, or lease/TTL expiry. Direct provider tokens never appear in scan requests, work envelopes, artifacts, logs, or result envelopes.

## Implemented now

- scan runtime PostgreSQL schema;
- scan worker registration, listing, disabling, hashed-token authentication, scan-type capabilities;
- per-attempt credential broker with single-repo read-only scoped tokens and automatic revocation/wipe;
- scan request validation/persistence/idempotency conflict handling;
- local control-plane artifact bytes with traversal safety, bounded writes, digest/size verification, atomic publication, immutable overwrite behavior, and private file permissions;
- organization/run artifact key namespacing;
- worker-scoped leased input download, output upload, and manifest-only snapshot materialization endpoints;
- input artifact existence/integrity validation before scan queueing;
- terminal success gating on verified raw and normalized bytes;
- capability-aware atomic claiming;
- immutable leased work envelopes;
- heartbeats with server-owned timeout renewal;
- cooperative cancellation plus lease-expiry reconciliation;
- terminal result validation and atomic result/artifact-reference persistence;
- OpenAPI contract and generated TypeScript types;
- recurring and push-triggered dependency-scan orchestration with snapshot-scoped idempotency.

## Still absent by design

- object-store artifact backend;
- multi-provider credential brokerage beyond GitHub Apps.

Those are later milestones. The separate worker executable is documented in `scan-worker.md`; this control plane still does not execute scanner code. Nothing here fabricates object-store support or unbrokered provider credentials.
