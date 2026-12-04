# Next-agent handoff: scan execution infrastructure


> Status update, later on 2026-12-04: the artifact byte plane described below is now implemented and verified. Treat sections recommending it as historical context. Manifest-only repository snapshot materialization is also implemented and verified. The initial worker executable is now implemented and verified for one narrow development slice. Production isolation remains the next security-critical backend design; findings persistence is the next data-plane slice.
Date: 2026-12-04. Audience: the next implementation agent. This document assumes no chat history.

## Current repository truth

Workspace: `/home/tdvorak/Desktop/PROG+HTML/TORQ`. Local-only repository. Do not push. Current local `main` after the OSV adapter slice is `3f59719`.

Implemented and verified:

- identity/org/session/API-token/auth audit foundation;
- GitHub App connections, encrypted credentials, webhooks, repository synchronization;
- immutable repository snapshots and manifest/lockfile inventory;
- conservative npm/Go/Python/Cargo dependency parsers and Package URL-backed rows;
- project inventory UI;
- completed control-plane visual redesign;
- `torq.scan.v1` contract in `internal/scancontract`;
- scan runtime in migration `0005_scan_runtime.sql`, `internal/store/scans.go`, `internal/api/handlers_scans.go`;
- scan worker registration/authentication, capability-aware claiming, heartbeats, cancellation, lease reaping, terminal envelope persistence;
- OSV-Scanner worker-side command planning and deterministic normalization in `internal/scanner/osvscanner`.

Not implemented:

- scanner execution;
- artifact bytes storage/download/upload;
- repository snapshot materialization for workers;
- isolated scan worker executable;
- credential broker implementation;
- exact engine configuration materialization;
- engine version verification at execution time;
- findings persistence;
- scan scheduling UI;
- Syft/Grype/Trivy adapters.

Do not claim otherwise in UI, docs, API text, or memory.

## Non-negotiable invariants

- No scanner, package-manager, repository-hook, updater, or agent code executes inside `torq-api`.
- Workers never receive database access or long-lived provider credentials.
- Artifact references are metadata only until a real artifact-byte backend exists; do not fake object storage by stuffing bytes into JSON.
- Work envelopes remain immutable after `input_digest` sealing.
- Workers cannot extend their own timeout. Lease expiry is a hard cancellation bound.
- Scanner evidence requires immutable raw output plus normalized output for success.
- Missing scanner output must not become fake findings.
- Every schema change is a new migration. Existing migrations are immutable locally now.
- Commit trailer: `Authored By: TDvorak <info@tdvorak.dev>`.
- Update `TODO.md`, `docs/development/execution-state.json`, and `HANDOFF.md` together.

## Immediate technical blocker

The scan runtime can lease work, and the OSV adapter can plan/normalize, but no worker can honestly execute because inputs and outputs have no byte plane.

A `repository-snapshot` target currently identifies inventory metadata. It does not provide the worker with repository files. Input `ArtifactRef` rows likewise reference object keys that do not yet resolve to bytes. Output artifacts cannot be uploaded. Therefore the next slice is not “run OSV-Scanner”. The next slice is the minimum artifact/materialization plane.

## Recommended next vertical slice: artifact byte plane

Goal: make existing artifact references resolvable without weakening tenant/isolation boundaries.

### Suggested implementation shape

1. Add a control-plane artifact store configuration:
   - development root such as `./data/artifacts`;
   - configurable root through `TORQ_ARTIFACT_DIR`;
   - no database byte storage;
   - path resolution must reject traversal and enforce lowercase relative contract keys.
2. Implement internal artifact storage package, suggested `internal/artifacts`:
   - `Put(ctx, ref, reader) (sha256,size,error)`;
   - `Open(ctx, ref) (io.ReadCloser,error)`;
   - write to temporary file, fsync/rename atomically;
   - verify SHA-256 and size before committing;
   - never trust client-supplied digest without verification;
   - storage backend `control-plane` maps to local root;
   - `object-store` remains unsupported until implemented.
3. Add authenticated operator/worker byte endpoints only where required:
   - worker upload endpoint for artifacts belonging to its active leased run;
   - worker download endpoint for input artifacts belonging to its active leased run;
   - operator download endpoint for already persisted artifacts if needed later;
   - no signed URLs and no credentials in URLs.
4. Extend `scan_artifacts` only if needed with a verification/state column. Prefer avoiding schema change unless the state machine needs it. A new migration is mandatory if columns change.
5. Runtime verification must prove:
   - upload bytes hash-match stored reference;
   - wrong digest/size is rejected;
   - traversal key cannot escape root;
   - worker cannot read/write artifacts for another worker/run/org;
   - terminal success persists only after referenced raw/normalized bytes exist.

### Deliberate simplification

For the first implementation, input artifacts can be limited to worker-uploaded or test-created artifacts. Repository snapshot materialization can remain the following slice. Do not block the artifact plane on full git checkout logic.

## Following vertical slice: repository snapshot materialization

Goal: let a worker materialize the immutable snapshot identified by the scan target.

Options, in increasing complexity:

1. Manifest-only source reconstruction:
   - use `repository_blobs` plus `repository_file_entries` to write dependency manifests/lockfiles into a disposable tree;
   - adequate for OSV dependency scanning because OSV primarily scans lockfiles/SBOMs;
   - much smaller than a full git checkout;
   - must preserve exact relative paths and reject symlink/path traversal semantics.
2. Full repository archive materialization:
   - requires provider archive/download access and brokered credentials;
   - do not implement before credential broker design.

Recommended path: implement manifest-only materialization first for `repository-snapshot` dependency scans. Store the materialized tree as an input artifact or treat it as ephemeral worker input. The scan target remains the immutable snapshot, so evidence still points to the snapshot id/commit SHA.

API design will likely need a worker-scoped snapshot-manifest export endpoint:

- `POST /api/v1/scan-worker/runs/:id/materialize` or `GET /api/v1/scan-worker/runs/:id/input`
- active lease required;
- target must be `repository-snapshot`;
- server streams a deterministic archive or JSON file list plus blob contents;
- no database access in worker;
- byte size bounded before writing.

Decide archive format conservatively. A plain tar stream is appropriate only if paths/modes are strictly constrained. JSON base64 is simpler but wasteful. Prefer tar with explicit regular files only, no symlinks, no device entries, normalized relative paths.

## Following vertical slice: isolated worker executable

Only after artifact/materialization exists, create `cmd/torq-scan-worker`.

Minimum behavior:

1. Load worker token from environment or mode-0600 config; never hardcode.
2. Claim work through `POST /api/v1/scan-worker/claim`.
3. Validate returned work envelope independently.
4. Verify `osv-scanner` exists and `osv-scanner --version` exactly matches `work.Engine.Version` or a documented compatible version policy. Exact match is safer initially.
5. Materialize input into a disposable directory.
6. Execute argv returned/derived from `internal/scanner/osvscanner.SourceCommand` using `os/exec` with:
   - no shell;
   - deadline/context;
   - stdout/stderr byte caps;
   - memory/PID isolation delegated to runtime platform if available;
   - network restrictions enforced externally where possible.
7. Heartbeat in a separate goroutine at the lease interval; stop on cancellation.
8. Normalize raw output using `internal/scanner/osvscanner.Normalize`.
9. Upload raw output and normalized output as artifact bytes.
10. Submit terminal result envelope only after artifact digests/sizes are verified.
11. Never continue after lease expiry.

Initial execution isolation can be documented as process-level development isolation only if honestly labeled. Do not call it production isolation. Production isolation needs a runtime backend: container, Firecracker, bubblewrap, or equivalent. Prefer rootless container execution if available, but do not make Docker socket access part of the worker trust domain without design.

## Credential broker boundary

No credential broker exists. For dependency scans using already-ingested manifest blobs, `credential_mode=none` is sufficient. That is the correct first path.

Do not implement provider token passthrough. A future broker must issue short-lived, per-run, read-only credentials. It must record scope, expiry, revocation, and audit evidence. Direct GitHub installation tokens must never be placed in a work envelope.

## Known pitfalls from previous implementation

- `TORQ_BOOTSTRAP_PASSWORD` is the correct env var, not `TORQ_BOOTSTRAP_PASS`.
- `docker exec` fixture inserts require `-i`; otherwise heredoc input silently does not reach `psql`.
- PostgreSQL compose host port is `15432`.
- `ON CONFLICT` behavior with partial unique indexes should use plain `ON CONFLICT DO NOTHING` unless inference is explicitly correct.
- Do not perform lease-expiry reconciliation inside a transaction that may roll back after a conflict; previous implementation fixed this by making reaping independent.
- OSV raw JSON contains many fields beyond adapter structs. Do not use `DisallowUnknownFields` for raw scanner output.
- OSV duplicate sparse rows must not overwrite richer duplicate rows.
- OSV vulnerability scans need egress to `api.osv.dev` unless an offline database mode is explicitly designed.
- OpenAPI-generated TypeScript types must be regenerated after API shape changes with `cd apps/web && pnpm generate`.

## Verification expectations

Before committing any next slice:

```bash
./scripts/verify
```

For runtime-affecting changes:

```bash
./scripts/verify --runtime
```

Add focused tests for non-trivial logic. For artifact storage, tests must cover digest mismatch, size mismatch, traversal, overwrite behavior, missing object, and bounded input. For worker endpoints, use live PostgreSQL verification or store tests when available.

Browser verification is required only for visible UI changes.

## Ledger instructions

When the artifact byte plane is complete:

- keep `scanner-adapters` as `in_progress` unless OSV truly executes end-to-end;
- document exactly which scan types/materialization modes work;
- do not mark Syft/Grype/Trivy complete;
- update `docs/architecture/scanner-adapters.md` and `docs/architecture/scan-runtime.md`;
- append a checkpoint to `HANDOFF.md`;
- update memory in `~/agent-memory` and push memory only, not TORQ.

## Stop conditions

Stop and document rather than faking if:

- no honest byte plane can be implemented;
- OSV-Scanner cannot be executed without weakening isolation;
- exact engine/config provenance cannot be represented;
- artifact bytes cannot be digest-verified;
- repository snapshot materialization would require direct provider credentials before a broker exists.

Implementation uncertainty is not a user blocker. Choose the conservative local/self-hosted design and continue.
