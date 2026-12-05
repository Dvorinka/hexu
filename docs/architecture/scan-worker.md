# Scan worker executable

Date: 2026-12-05. Status: OSV-Scanner dependency scanning and Syft manifest-evidence SBOM generation are implemented and verified end-to-end. The default backend is process-level development isolation; an opt-in enforced `bubblewrap` backend exists for both slices (see Isolation boundary).

## Execution truth

`cmd/hexu-scan-worker` is a separate executable. Scanner code does not run inside `hexu-api`, and the worker has no database access or provider credentials. It authenticates only with its opaque scan-worker token.

The implemented slices are exactly:

- scan type `dependency-vulnerabilities` with OSV-Scanner exactly `2.3.1`, controlled egress to `api.osv.dev`, and manifest/lockfile-only snapshot input;
- scan type `sbom-analysis` with Syft exactly `1.57.2`, offline `artifact-only` or `none` network policy, and the same manifest/lockfile-only snapshot input;
- target: immutable `repository-snapshot`;
- engine configuration: the explicit default-config contract, SHA-256 of canonical `{}` (`44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`).

Anything outside those slices is rejected or fails honestly. Syft SBOM generation is manifest-evidence generation only: it is not full-repository scanning and not container-image scanning. Grype, Trivy, arbitrary engine configuration, offline vulnerability databases, full repository checkout scanning, and container scanning remain absent.

## Worker lifecycle

1. Load configuration from `HEXU_SCAN_WORKER_TOKEN` or a JSON config that is not readable by group or others. `HEXU_SCAN_WORKER_SERVER`, `HEXU_SCAN_WORKER_OSV_SCANNER`, `HEXU_SCAN_WORKER_SYFT`, `HEXU_SCAN_WORKER_WORK_DIR`, `HEXU_SCAN_WORKER_CONFIG`, `HEXU_SCAN_WORKER_POLL_INTERVAL`, and `HEXU_SCAN_WORKER_ONCE` control local behavior.
2. Claim work with `POST /api/v1/scan-worker/claim` and independently validate the complete `hexu.scan.v1` envelope.
3. Refuse any engine configuration digest other than the explicit default-config digest. Arbitrary configuration materialization does not exist yet.
4. Execute the selected engine version endpoint and require an exact version match. Compatible-version policy is deliberately absent in the initial implementation.
5. Start lease supervision before input preparation. Heartbeats renew the server-owned lease; cancellation or heartbeat failure cancels execution. A watchdog tracks the latest server-returned expiry, so lease renewal can extend execution without letting the worker choose its own deadline. Clock synchronization is required between control plane and worker.
6. Download the manifest-only tar through the active leased materialization endpoint, verify its digest header, and extract only regular files. Traversal, absolute paths, duplicates, non-regular entries, truncation, and aggregate oversize are rejected.
7. Plan the adapter argv (`--no-ignore --no-resolve --all-packages` for manifest-only input) with `internal/scanner/osvscanner.SourceCommand` and execute it with `os/exec` in a disposable mode-0700 workspace. No shell is used.
8. Treat OSV exit code `0` as clean success and `1` as successful scan evidence with vulnerability matches. Exit `128` with the OSV `No package sources found` diagnostic means the scanner wrote no raw JSON; the worker records a non-retryable `scanner_no_package_sources` failure rather than pretending an empty scan succeeded. Other exit codes remain retryable `scanner_exit` failures.
9. Cap scanner stdout/stderr at 1 MiB each and bound raw/normalized output by the envelope limits.
10. Normalize raw JSON through the deterministic adapter normalization.
11. Upload immutable raw output, normalized output, and execution log through digest-verified worker artifact endpoints.
12. Submit the terminal result envelope only after upload acceptance. Failed scans carry structured errors; cancelled scans carry the lease/cancellation reason.

## Isolation boundary

Two backends exist, selected by `HEXU_SCAN_WORKER_ISOLATION_BACKEND`:

- `development` (the **default**): plain `os/exec` in a private disposable workspace. No network, filesystem, privilege, memory, or PID enforcement. The worker logs a warning at startup and every execution log says so. Not for untrusted input.
- `bubblewrap`: the enforced Linux backend for the narrow OSV slice. The worker runs a preflight at startup (all required tools present, `systemd-run --user --scope` with memory/task limits works, `podman unshare` works, CA bundle exists, supervisor binary present) and **refuses to claim work** if anything fails. It never falls back to `development`.

### Enforced by the `bubblewrap` backend (each verified, see below)

- Scanner runs inside `systemd-run --user --scope` with `MemoryMax` and `TasksMax` from the leased policy and `MemorySwapMax=0`. Policies without sane limits are rejected. A kernel OOM kill is detected (`Result=oom-kill`) and recorded as non-retryable `scanner_oom_killed`, because bwrap otherwise reports exit 1, which OSV uses for "vulnerabilities found".
- A rootless user+network namespace (`podman unshare` + `unshare --net`) with a private mount namespace. Inside it `hexu-sandbox` brings up loopback, installs a default-drop `nft` output policy that allows only loopback and one TCP port on the slirp4netns gateway `10.0.2.2` (the egress proxy), and only then releases bubblewrap through a readiness handshake.
- `slirp4netns` provides the only uplink. The egress proxy (`egressproxy.go`, runs in the worker process on host loopback) is CONNECT-only for exact allowlisted `host:443`.
- bubblewrap with `--unshare-all`, new UID/GID 1000, `--disable-userns --assert-userns-disabled`, `--new-session`, `--die-with-parent`, cleared environment, read-only `/usr`, `/lib`, `/lib64`, engine binary, and `/etc/ssl/certs`; `--remount-ro /`. Only `/work` is writable and it is mounted `noexec,nosuid,nodev`. There is no `/tmp`; `TMPDIR=/work/tmp`.
- Cancellation, deadline, heartbeat failure: process group and the whole cgroup scope are SIGKILLed; `slirp4netns` and the proxy are stopped; the failed scope is reset.
- Sandbox setup failures (supervisor exit 70, spawn errors) are `sandbox_failed`, never mistaken for scanner results.

### Known residual gaps (be explicit about these)

- No seccomp filter (`Seccomp: 0` inside the sandbox). Mitigated by zero effective/permitted/inheritable/ambient capabilities, `no_new_privs`, and disabled nested user namespaces; the capability **bounding set** is not reduced.
- No disk quota on `/work`; a scanner can fill the workspace filesystem. Put `HEXU_SCAN_WORKER_WORK_DIR` on a quota-limited filesystem.
- No CPU limit (not part of `IsolationPolicy`).
- Host `/usr`, `/lib`, `/lib64` are visible read-only.
- Linux only; requires rootless Podman user namespaces, `slirp4netns`, `nft`, bubblewrap, and a systemd user manager with delegated cgroup controllers. Single-host, single-tenant-worker design; not a multi-tenant hardening claim against kernel exploits.
- The `development` backend remains the default.

### Verification

`./scripts/verify --runtime` runs `TestSandbox*` (a purpose-built probe binary executed as the scanner through the real backend) and then the S1 real-manifest matrix under **both** backends. Probe results are recorded in `docs/development/scan-isolation-design.md`.

## Runtime verification engine

`scripts/ensure-osv-scanner` downloads pinned OSV-Scanner `2.3.1` and `scripts/ensure-syft` downloads pinned Syft `1.57.2` into `.cache/tools` when needed. The Linux SHA-256 is hardcoded in the script and verified before use; the binary is never committed. `./scripts/verify --runtime` uses that real engine against fixture dependency evidence and then runs the immutable upstream real-manifest matrix in `scripts/real-manifest-matrix.json` through the complete HEXU worker path. No scanner test double is used for the end-to-end proof. Matrix output measurements are written to `.cache/real-manifest-matrix-report.json`; exact finding counts and output bytes can change as OSV vulnerability data evolves, while immutable input hashes and minimum package-count assertions remain stable.
