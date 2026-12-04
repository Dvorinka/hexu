# Scan worker executable

Date: 2026-12-04. Status: initial OSV-Scanner worker implemented and verified end-to-end for one narrow development slice. This is process-level development isolation only; it is not production sandboxing.

## Execution truth

`cmd/torq-scan-worker` is a separate executable. Scanner code does not run inside `torq-api`, and the worker has no database access or provider credentials. It authenticates only with its opaque scan-worker token.

The implemented slice is exactly:

- scan type: `dependency-vulnerabilities`;
- target: immutable `repository-snapshot`;
- input: manifest/lockfile-only materialization already ingested by the control plane;
- engine: OSV-Scanner exactly `2.3.1`;
- engine configuration: the explicit default-config contract, SHA-256 of canonical `{}` (`44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`);
- network requirement: controlled egress to `api.osv.dev` declared in the work envelope.

Anything outside that slice is rejected or fails honestly. Syft, Grype, Trivy, arbitrary OSV configuration, offline vulnerability databases, full repository checkout scanning, container scanning, and findings persistence remain absent.

## Worker lifecycle

1. Load configuration from `TORQ_SCAN_WORKER_TOKEN` or a JSON config that is not readable by group or others. `TORQ_SCAN_WORKER_SERVER`, `TORQ_SCAN_WORKER_OSV_SCANNER`, `TORQ_SCAN_WORKER_WORK_DIR`, `TORQ_SCAN_WORKER_CONFIG`, `TORQ_SCAN_WORKER_POLL_INTERVAL`, and `TORQ_SCAN_WORKER_ONCE` control local behavior.
2. Claim work with `POST /api/v1/scan-worker/claim` and independently validate the complete `torq.scan.v1` envelope.
3. Refuse any engine configuration digest other than the explicit default-config digest. Arbitrary configuration materialization does not exist yet.
4. Execute `osv-scanner --version` and require an exact version match. Compatible-version policy is deliberately absent in the initial implementation.
5. Start lease supervision before input preparation. Heartbeats renew the server-owned lease; cancellation or heartbeat failure cancels execution. A watchdog tracks the latest server-returned expiry, so lease renewal can extend execution without letting the worker choose its own deadline. Clock synchronization is required between control plane and worker.
6. Download the manifest-only tar through the active leased materialization endpoint, verify its digest header, and extract only regular files. Traversal, absolute paths, duplicates, non-regular entries, truncation, and aggregate oversize are rejected.
7. Plan the adapter argv (`--no-ignore --no-resolve --all-packages` for manifest-only input) with `internal/scanner/osvscanner.SourceCommand` and execute it with `os/exec` in a disposable mode-0700 workspace. No shell is used.
8. Treat OSV exit code `0` as clean success and `1` as successful scan evidence with vulnerability matches. Exit `128` with the OSV `No package sources found` diagnostic means the scanner wrote no raw JSON; the worker records a non-retryable `scanner_no_package_sources` failure rather than pretending an empty scan succeeded. Other exit codes remain retryable `scanner_exit` failures.
9. Cap scanner stdout/stderr at 1 MiB each and bound raw/normalized output by the envelope limits.
10. Normalize raw JSON through the deterministic adapter normalization.
11. Upload immutable raw output, normalized output, and execution log through digest-verified worker artifact endpoints.
12. Submit the terminal result envelope only after upload acceptance. Failed scans carry structured errors; cancelled scans carry the lease/cancellation reason.

## Isolation boundary

Implemented now:

- separate executable and process;
- disposable per-run workspace with private permissions;
- no shell invocation;
- no database credentials;
- no provider credentials;
- input tar path validation;
- stdout/stderr and artifact byte caps;
- server-owned lease and cancellation supervision.

Explicitly not enforced yet:

- read-only root filesystem;
- no-new-privileges;
- memory and PID limits;
- network egress restriction to `api.osv.dev`;
- container, bubblewrap, Firecracker, or equivalent sandboxing;
- production multi-tenant worker isolation.

Therefore this executable is suitable for the verified self-hosted development path and controlled experimentation. It must not be represented as production isolation. A production worker requires a runtime backend that enforces the full `IsolationPolicy`, especially network egress, memory, PID, filesystem, and privilege constraints.

## Runtime verification engine

`scripts/ensure-osv-scanner` downloads pinned OSV-Scanner `2.3.1` into `.cache/tools` when needed. The Linux SHA-256 is hardcoded in the script and verified before use; the binary is never committed. `./scripts/verify --runtime` uses that real engine against fixture dependency evidence and then runs the immutable upstream real-manifest matrix in `scripts/real-manifest-matrix.json` through the complete TORQ worker path. No scanner test double is used for the end-to-end proof. Matrix output measurements are written to `.cache/real-manifest-matrix-report.json`; exact finding counts and output bytes can change as OSV vulnerability data evolves, while immutable input hashes and minimum package-count assertions remain stable.
