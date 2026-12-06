# Scan worker executable

Date: 2026-12-06. Status: OSV-Scanner, Grype, and Trivy dependency scanning, Trivy secret detection, Trivy IaC misconfiguration detection, and Syft manifest-evidence SBOM generation are implemented and verified end-to-end. The default backend on Linux is the enforced `bubblewrap` sandbox backend; `development` process isolation is an explicit opt-in mode (see Isolation boundary).

## Execution truth

`cmd/hexu-scan-worker` is a separate executable. Scanner code does not run inside `hexu-api`, and the worker has no database access or provider credentials. It authenticates only with its opaque scan-worker token.

The implemented slices are exactly:

- scan type `dependency-vulnerabilities` with OSV-Scanner exactly `2.3.1`, controlled egress to `api.osv.dev`, and manifest/lockfile-only snapshot input;
- scan type `dependency-vulnerabilities` with Grype exactly `0.122.1`, offline `artifact-only` or `none` network policy, the same manifest/lockfile-only snapshot input, and the checksum-verified vulnerability database provisioned as read-only engine data;
- scan type `sbom-analysis` with Syft exactly `1.57.2`, offline `artifact-only` or `none` network policy, and the same manifest/lockfile-only snapshot input;
- scan type `secret-detection` with Trivy exactly `0.76.2`, offline `artifact-only` or `none` network policy, over dependency manifests, lockfiles, Dockerfiles, Terraform, and content-confirmed Kubernetes/CloudFormation input. Secret evidence is never whole-repository coverage;
- scan type `misconfiguration-detection` with Trivy exactly `0.76.2`, offline `artifact-only` or `none` network policy, over confirmed Dockerfile, Terraform, Kubernetes, and CloudFormation input. Misconfiguration evidence is not arbitrary/full-IaC coverage;
- target: immutable `repository-snapshot`;
- engine configuration: the explicit default-config contract, SHA-256 of canonical `{}` (`44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`).

Anything outside those slices is rejected or fails honestly. Syft SBOM generation, Grype/Trivy dependency scanning, and Trivy secret/misconfiguration detection are bounded-input operations only: they are not full-repository scanning, full-IaC scanning, or container-image scanning. Arbitrary engine configuration, full repository checkout scanning, IaC scanning beyond the confirmed input types, and container scanning remain absent.

## Worker lifecycle

1. Load configuration from `HEXU_SCAN_WORKER_TOKEN` or a JSON config that is not readable by group or others. `HEXU_SCAN_WORKER_SERVER`, `HEXU_SCAN_WORKER_OSV_SCANNER`, `HEXU_SCAN_WORKER_SYFT`, `HEXU_SCAN_WORKER_GRYPE`, `HEXU_SCAN_WORKER_GRYPE_DB_DIR`, `HEXU_SCAN_WORKER_WORK_DIR`, `HEXU_SCAN_WORKER_CONFIG`, `HEXU_SCAN_WORKER_POLL_INTERVAL`, and `HEXU_SCAN_WORKER_ONCE` control local behavior.
2. Claim work with `POST /api/v1/scan-worker/claim` and independently validate the complete `hexu.scan.v1` envelope.
3. Refuse any engine configuration digest other than the explicit default-config digest. Arbitrary configuration materialization does not exist yet.
4. Execute the selected engine version endpoint and require an exact version match. Compatible-version policy is deliberately absent in the initial implementation.
5. Start lease supervision before input preparation. Heartbeats renew the server-owned lease; cancellation or heartbeat failure cancels execution. A watchdog tracks the latest server-returned expiry, so lease renewal can extend execution without letting the worker choose its own deadline. Clock synchronization is required between control plane and worker.
6. Download the manifest-only tar through the active leased materialization endpoint, verify its digest header, and extract only regular files. Traversal, absolute paths, duplicates, non-regular entries, truncation, and aggregate oversize are rejected.
7. Plan the adapter argv (`--no-ignore --no-resolve --all-packages` for manifest-only input) with `internal/scanner/osvscanner.SourceCommand` and execute it with `os/exec` in a disposable mode-0700 workspace. No shell is used.
8. Treat OSV exit code `0` as clean success and `1` as successful scan evidence with vulnerability matches. Exit `128` with the OSV `No package sources found` diagnostic means the scanner wrote no raw JSON; the worker records a non-retryable `scanner_no_package_sources` failure rather than pretending an empty scan succeeded. Other exit codes remain retryable `scanner_exit` failures.
9. Cap scanner stdout/stderr at 1 MiB each and bound raw/normalized output by the envelope limits.
10. Normalize raw JSON through the deterministic adapter normalization. For `secret-detection` and `misconfiguration-detection`, transform the raw Trivy document before upload into redacted artifacts (`trivy-json/v2-secret-redacted` or `trivy-json/v2-misconfig-redacted`): file-content context and scanner messages that can embed input lines are removed because they can expose credentials.
11. Upload immutable raw/redacted engine output, normalized output, and execution log through digest-verified worker artifact endpoints.
12. Submit the terminal result envelope only after upload acceptance. Failed scans carry structured errors; cancelled scans carry the lease/cancellation reason.

## Isolation boundary

Two backends exist, selected by `HEXU_SCAN_WORKER_ISOLATION_BACKEND`:

- `bubblewrap` (the **default**): the enforced Linux backend for the OSV-Scanner and Syft slices. The worker runs a preflight at startup (all required tools present, `systemd-run --user --scope` with memory/task/CPU limits works, `podman unshare` works, CA bundle exists, supervisor binary present) and **refuses to claim work** if anything fails. It never falls back to `development`.
- `development` (explicit opt-in): plain `os/exec` in a private disposable workspace. No network, filesystem, privilege, seccomp, memory, CPU, disk, or PID enforcement. The worker logs a warning at startup and every execution log says so. Not for untrusted input.

### Enforced by the `bubblewrap` backend (each verified, see below)

- Scanner runs inside `systemd-run --user --scope` with `MemoryMax`, `TasksMax`, and `CPUQuota` (`max_cpu_millicores`) from the leased policy and `MemorySwapMax=0`. Policies without sane resource limits are rejected before launch. A kernel OOM kill is detected (`Result=oom-kill`) and recorded as non-retryable `scanner_oom_killed`, because bwrap otherwise reports exit 1, which OSV uses for "vulnerabilities found".
- A rootless user+network namespace (`podman unshare` + `unshare --net --mount`) with a private mount namespace. Inside it `hexu-sandbox` brings up loopback, installs a default-drop `nft` output policy that allows only loopback and one TCP port on the slirp4netns gateway `10.0.2.2` (the egress proxy) for `controlled-egress` — or blocks all non-loopback network egress with no proxy/uplink for `none`/`artifact-only` — and only then releases bubblewrap through a readiness handshake.
- `slirp4netns` provides the only uplink when `controlled-egress` is requested. The egress proxy (`egressproxy.go`, runs in the worker process on host loopback) is CONNECT-only for exact allowlisted `host:443`.
- Bounded workspace disk quota: `hexu-sandbox` mounts a size-limited (`size=MaxDiskMiBm`), `noexec,nosuid,nodev` tmpfs staging directory as `/work`, binds `/work/input` read-only (`--ro-bind`), and copies only the declared single regular output file back out bounded by `max_output_bytes`/`max_artifact_bytes` (oversize exits `71`, mapped to `raw_output_too_large`).
- bubblewrap with `--unshare-all`, new UID/GID 1000, `--cap-drop ALL` (zero effective, permitted, inheritable, ambient, and bounding capabilities), `--seccomp 3` (pure-Go cBPF filter enforcing native architecture, killing x32 ABI calls on amd64, and denying privileged/namespace-escape/kernel-surface syscalls including `ptrace`, `bpf`, `io_uring_*`, `userfaultfd`, `mount`, `unshare`, `setns`, and `keyctl` with `EPERM`), `--disable-userns --assert-userns-disabled`, `--new-session`, `--die-with-parent`, cleared environment, read-only `/etc/ssl/certs` and engine binary; `--remount-ro /`. The sandbox root exposes only `scanbin`, `etc`, `work`, `proc`, and `dev` (no `/usr`, `/lib`, `/lib64`, or `/tmp`; `TMPDIR=/work/tmp`).
- Cancellation, deadline, heartbeat failure: process group and the whole cgroup scope are SIGKILLed; `slirp4netns` and the proxy are stopped; the failed scope is reset.
- Sandbox setup failures (supervisor exit 70, spawn errors) are `sandbox_failed`, never mistaken for scanner results.

### Known residual boundaries (be explicit about these)

- Seccomp uses a denylist of dangerous syscalls (`EPERM`) rather than a per-engine minimal allowlist, so normal Go runtime/file/socket syscalls remain available inside the sandbox.
- Workspace disk quota uses a bounded `tmpfs` mount; tmpfs data shares kernel memory accounting with `MemoryMax`, so `max_disk_mib` and `max_memory_mib` should be sized consistently for large manifests.
- Linux only; requires rootless Podman user namespaces, `slirp4netns`, `nft`, bubblewrap, and a systemd user manager with delegated cgroup controllers (`memory`, `pids`, `cpu`). Single-host, single-tenant-worker design; not a hypervisor/VM boundary against kernel exploits.

### Verification

`./scripts/verify --runtime` runs `TestSandbox*` (a purpose-built probe binary executed as the scanner through the real backend) and then the S1 real-manifest matrix under **both** backends. Probe results are recorded in `docs/development/scan-isolation-design.md`.

## Runtime verification engine

`scripts/ensure-osv-scanner` downloads pinned OSV-Scanner `2.3.1`, `scripts/ensure-syft` downloads pinned Syft `1.57.2`, `scripts/ensure-trivy` downloads pinned Trivy `0.76.2`, and `scripts/ensure-grype` downloads pinned Grype `0.122.1` into `.cache/tools` when needed. `scripts/ensure-grype-db` provisions the Grype vulnerability database through the pinned engine's own vendor update path (`grype db update`), which resolves the publisher's database document, verifies the archive checksum before import, and installs `6/vulnerability.db` + `6/import.json`. `scripts/ensure-trivy` and `scripts/ensure-trivy-db` provision pinned Trivy `0.76.2` and its OCI vulnerability database the same trust-class way; the Java index database is deliberately not provisioned because manifest-only scanning never encounters jar artifacts (pom.xml coverage comes from the main database). Grype re-validates the database hash on every scan start and rejects databases older than its 120-hour validation window, so worker hosts must re-run the provisioning script within that window. In the `bubblewrap` backend each database directory is mounted read-only at `/engine-data` with a pinned offline environment (`GRYPE_DB_CACHE_DIR`/`TRIVY_CACHE_DIR`, auto-update and application-update checks disabled, offline scan enforced); scanning itself uses no network at all. The Linux SHA-256 is hardcoded in the script and verified before use; the binary is never committed. `./scripts/verify --runtime` uses that real engine against fixture dependency evidence and then runs the immutable upstream real-manifest matrix in `scripts/real-manifest-matrix.json` through the complete HEXU worker path. No scanner test double is used for the end-to-end proof. Matrix output measurements are written to `.cache/real-manifest-matrix-report.json`; exact finding counts and output bytes can change as OSV vulnerability data evolves, while immutable input hashes and minimum package-count assertions remain stable.
