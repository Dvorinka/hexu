# Scan runtime foundation

Date: 2026-12-06. Status: control-plane orchestration, local `control-plane` and S3-compatible `object-store` artifact byte planes, dual-backend read migration, manifest-only snapshot materialization, isolated adapters, findings/observations persistence, and per-attempt GitHub credential brokerage are implemented.

## Purpose

The scan runtime is the bridge between `hexu.scan.v1` and future isolated scanner adapters. It persists scan intent, registers workers, leases work, renews heartbeats, propagates cancellation, verifies immutable artifact bytes, records terminal envelopes, and stores artifact references. It does not execute OSV-Scanner, Syft, Grype, Trivy, package managers, repository hooks, or agent code.

## Trust domains

`hexu-api` owns authentication, tenant isolation, scan intent, worker tokens, leases, artifact-byte admission, and evidence metadata. It remains trusted control-plane code.

A scan worker is external isolated infrastructure. It authenticates with an opaque `hexu_scanworker_` bearer token. PostgreSQL stores only the SHA-256 token hash and display prefix. Workers have no database access and no direct provider credential access.

Artifact rows are references only. PostgreSQL never stores inline artifact bytes, signed URLs, object-store secrets, repository credentials, scanner cache credentials, or provider tokens. Both `control-plane` (local digest-verified filesystem) and `object-store` (S3-compatible AWS Signature Version 4) storage backends are implemented. Workers never receive S3 credentials or presigned URLs: control-plane API handlers verify, stream, and store bytes through the configured backend.

## Multi-backend artifact byte plane (`control-plane` & `object-store`)

`internal/artifacts` implements both storage backends under one content-addressed, digest-verified contract:

- **`control-plane` backend (local filesystem)**:
  - root configured by `HEXU_ARTIFACT_DIR`, defaulting to `./data/artifacts` when `HEXU_ARTIFACT_STORAGE=control-plane`;
  - Compose persists it in the `hexu-artifacts` volume at `/var/lib/hexu/artifacts`;
  - objects are private regular files written through a temporary file, fsynced, and atomically hard-linked into place via `os.Root` confinement.
- **`object-store` backend (S3-compatible AWS SigV4)**:
  - pure-Go `AWS4-HMAC-SHA256` signer (`internal/artifacts/sigv4.go`) and backend (`internal/artifacts/s3.go`) supporting MinIO, AWS S3, Ceph RGW, Garage, and RustFS via `HEXU_ARTIFACT_STORAGE=object-store` + `HEXU_ARTIFACT_S3_*`;
  - supports path-style (`HEXU_ARTIFACT_S3_PATH_STYLE=true` default) and virtual-hosted routing plus optional `HEXU_ARTIFACT_S3_KEY_PREFIX`;
  - rejects plaintext `http://` outside development unless `HEXU_ARTIFACT_S3_ALLOW_INSECURE_HTTP=true` and refuses HTTP redirects so signed `Authorization` headers never leak;
  - spools untrusted streams in memory up to 8 MiB (or private mode-`0600` temp files above 8 MiB), enforces immutability via `HEAD` + `If-None-Match: *`, and allows empty `HEXU_ARTIFACT_DIR` on stateless API pods;
- **Shared integrity & dual-backend migration invariants**:
  - input is bounded at declared `size_bytes + 1` and verified for exact SHA-256 and byte count before commit or download;
  - immutable keys cannot be overwritten by differing bytes (`409 artifact_conflict`); identical bytes make retries idempotent;
  - configuring both `HEXU_ARTIFACT_STORAGE=object-store` and `HEXU_ARTIFACT_DIR` routes new writes to S3 while continuing to read/verify legacy `control-plane` rows transparently during migration.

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
3. Every declared input artifact must already exist in the organization's namespace under a configured backend (`control-plane` or `object-store`) and must verify exactly against digest and size. Missing, tampered, or unconfigured backend bytes reject the scan request rather than queueing impossible work.
4. The request is persisted as `queued` with its input artifact references in one transaction.
5. An isolated worker calls `POST /api/v1/scan-worker/claim` with its worker token.
6. The control plane selects queued work by priority and creation time using `FOR UPDATE SKIP LOCKED`, creates a scan run and lease, seals the immutable work envelope, marks the request `running`, and returns only the work envelope.
7. For a `repository-snapshot` target, the worker may reconstruct dependency input through `GET /api/v1/scan-worker/runs/:id/materialize`. The control plane verifies snapshot identity and exact commit match, rejects truncated/error inventory, requires every manifest/lockfile ingestion to have fetched immutable blob bytes, revalidates blob integrity, bounds aggregate size by the leased artifact limit, and returns a deterministic tar containing regular files only. This is manifest-only reconstruction, not a full git checkout, and uses no provider credentials.
8. For a `filesystem-archive` target (queued by `POST /api/v1/projects/:id/scans?scope=full-repository` downloading the commit tarball from GitHub or by `POST /api/v1/projects/:id/scans/archive` accepting a bounded `.tar` or `.tar.gz`), `hexu-api` runs `SanitizeRepositoryArchive` (`internal/inventory/archive.go`) before enqueueing: gzip and tar expansion are capped (`64 MiB` compressed/payload, `128 MiB` expanded, `8 MiB` per file, `20,000` files), `.git/` metadata, symlinks, devices, FIFOs, and hardlinks are stripped, path traversal and duplicates fail closed, and only a deterministic PAX regular-file tar is written as an immutable `input` artifact on the configured `control-plane` or `object-store` backend. Workers claim the work under `trivyscanner.FullRepositoryIsolation()` (`MaxArtifactBytes: 128 MiB`, `MaxMemoryMiB: 1536`, `MaxDiskMiB: 512`), download via `/artifacts/input`, execute offline Trivy `secret` or `misconfig` scans inside `bubblewrap` without narrow-scope warnings, and record `input_scope = "full-repository"` in `scan_evidence`.
9. The worker reads leased input bytes through `GET /api/v1/scan-worker/runs/:id/artifacts/input?key=...&sha256=...`. The server requires an active lease, an exact key/digest pair present in that run's work envelope, organization key namespacing, and successful digest/size re-verification before streaming.
10. The worker uploads output bytes through `POST /api/v1/scan-worker/runs/:id/artifacts` using `X-Hexu-Artifact-Kind`, `X-Hexu-Artifact-Key`, `X-Hexu-Artifact-SHA256`, `X-Hexu-Artifact-Size-Bytes`, and optional `X-Hexu-Artifact-Schema` headers. Only `raw-output`, `normalized-output`, and `execution-log` are accepted. The key must belong to the active organization/run namespace and the size must fit the leased isolation artifact limit.
11. The worker renews the lease through `POST /api/v1/scan-worker/runs/:id/heartbeat`. Renewal derives the timeout from the stored scan request; workers cannot extend their own timeout.
12. Operator cancellation through `POST /api/v1/scan-requests/:id/cancel` immediately cancels queued work. Running work becomes `cancelling`; the next heartbeat returns `cancel=true` and the reason.
13. The worker submits a terminal `ResultEnvelope` through `POST /api/v1/scan-worker/runs/:id/result`. Before persistence, the server validates contract shape, path/run identity, organization, input digest, active lease, exact engine name/version/configuration evidence, artifact kind labels, run-scoped output namespaces, and actual digest/size-verified raw/normalized/log bytes. Successful scans therefore cannot persist merely by referencing missing or corrupt output objects.
14. Lease expiry is a hard bound. The trusted internal job runner reconciles expired runs without scanner evidence: operator-cancelled runs become `cancelled`; otherwise they become `failed` with `lease expired` and no result envelope.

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
- `POST /api/v1/projects/:id/scans` (`?scope=manifest|full-repository`)
- `POST /api/v1/projects/:id/scans/archive`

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
- local `control-plane` and S3-compatible `object-store` artifact bytes with AWS SigV4 signing, traversal safety, bounded writes, digest/size verification, atomic publication, immutable overwrite behavior, and dual-backend migration reads;
- organization/run artifact key namespacing;
- worker-scoped leased input download, output upload, and manifest-only snapshot materialization endpoints;
- sanitized full-repository `filesystem-archive` ingestion (GitHub tarball download via `scope=full-repository` and direct `.tar`/`.tar.gz` archive upload via `POST /api/v1/projects/:id/scans/archive`) with regular-file-only PAX sanitization and `full-repository` observation evidence scoping;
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

- multi-provider credential brokerage beyond GitHub Apps.

The separate worker executables are documented in `scan-worker.md`, `update-worker.md`, and `agent-worker.md`; this control plane still does not execute scanner, updater, or agent code directly. Nothing here uses unbrokered provider credentials or passes object-store secrets/presigned URLs to isolated workers.
