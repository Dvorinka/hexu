# Scan execution isolation design

> **Historical / superseded (2026-12-15):** This is a Dec 4 design document
> kept as historical context; its "nothing implemented yet" status is stale -
> the `bubblewrap` backend, seccomp filtering, and cgroup limits described
> here as future work have since shipped. Current truth lives in
> [docs/architecture/scan-worker.md](../architecture/scan-worker.md) and
> [docs/product/roadmap.md](../product/roadmap.md). Do not plan work from
> this file.

Date: 2026-12-04. Status: design only. Nothing in this document is implemented yet, and the current worker remains development process isolation only.

## Threat model

Treat the scanner process as potentially compromised while it parses attacker-controlled manifests and lockfiles. A compromised scanner must not be able to:

- read the worker token, provider credentials, database credentials, unrelated files, or other tenants' artifacts;
- reach arbitrary internet addresses, host loopback services, cloud metadata, LAN services, or exfiltration endpoints;
- persist outside its disposable workspace, escape resource bounds, fork unboundedly, or survive cancellation;
- weaken firewall, mount, privilege, or namespace restrictions from inside the scan.

The control plane and worker supervisor remain trusted. The scanner engine binary is pinned and verified, but engine trust is not a substitute for isolation because the engine parses hostile input.

## Host capability evidence

This workstation has the primitives needed for the selected design:

- bubblewrap `/usr/bin/bwrap` is installed;
- rootless user and network namespaces work (`kernel.unprivileged_userns_clone=1`);
- `slirp4netns` is installed and successfully created a user-space `tap0` network in a test namespace;
- `nft` rules can be installed inside that user/network namespace;
- a namespace-local output policy allowed only the test proxy port on `10.0.2.2` and blocked both external `1.1.1.1:443` and other host ports;
- `systemd-run --user --scope` successfully created a cgroup scope with `MemoryMax` and `TasksMax`;
- the pinned OSV-Scanner binary is statically linked.

These probes originally proved only host primitives. They are historical context: the integrated backend described below now exists and is verified by `./scripts/verify --runtime`.

## Chosen backend: bubblewrap plus user-space networking

Use bubblewrap as the initial production isolation backend, not the Docker socket. Reasons:

- OSV-Scanner is a static binary, so a minimal root filesystem is practical.
- bubblewrap needs no daemon and does not require exposing the Docker socket to the worker trust domain.
- user namespaces, network namespaces, mount namespaces, PID namespaces, and no-new-privileges are enforced in the scan process subtree.
- systemd user scopes already enforce cgroup memory and task limits on this host without root.

Rootless Podman remains a valid later alternative, especially if scanners need full images or complex runtime dependencies. It is not the first backend because image construction/distribution, network topology, and rootless runtime behavior add moving parts that are unnecessary for the initial static OSV binary.

## Required architecture

### 1. Sandbox supervisor

Add a small trusted supervisor, preferably `cmd/hexu-sandbox` or a tightly separated subcommand of the worker. It must not parse scanner output or dependency manifests. Its only jobs are namespace setup, firewall setup, process launch, synchronization, and cleanup.

The worker invokes the supervisor with an explicit argv and environment. Shell interpretation is prohibited. The supervisor owns exact synchronization because network setup has a race: `slirp4netns` cannot configure the namespace until a process in that namespace exists, and the scanner must not start before networking and firewall rules are complete.

Implementation must prove one of these synchronization mechanisms before integration:

1. bubblewrap `--block-fd`, `--info-fd`, or `--json-status-fd` coordination;
2. a namespace-aware supervisor re-exec protocol using pipes and `/proc/<pid>/ns`;
3. another exact protocol reviewed in code.

A shell script or sleep-based race is not acceptable.

### 2. Network isolation and egress policy

The scanner runs in a new network namespace with no host network interfaces. `slirp4netns` supplies user-space connectivity through `tap0` after the namespace exists.

The worker runs a local CONNECT-only egress proxy bound to `127.0.0.1` on an ephemeral port. The proxy:

- accepts only `CONNECT api.osv.dev:443` for the initial OSV dependency-scanning slice;
- rejects every other host, port, method, and non-CONNECT request;
- uses explicit connect/read/write timeouts and byte/copy limits where applicable;
- does not log request bodies or bearer material;
- does not decrypt TLS; OSV TLS remains end-to-end.

Inside the scan network namespace, install a default-drop output policy before executing the scanner:

- allow loopback traffic required by the namespace;
- allow TCP from the scan namespace to `10.0.2.2:<ephemeral proxy port>` only;
- drop every other TCP, UDP, ICMP, DNS, host-loopback, LAN, metadata-service, and internet flow.

`10.0.2.2` is the slirp host gateway. The host probe showed that a loopback-only host listener is reachable through that address when host loopback is enabled. The namespace firewall is still required because slirp itself does not constrain egress.

The scanner environment sets `HTTPS_PROXY` and `HTTP_PROXY` to `http://10.0.2.2:<ephemeral-port>` and clears all unrelated environment. `NO_PROXY` must not bypass the policy. If OSV-Scanner or a future engine ignores proxy environment variables, direct egress fails closed.

The scanner must execute as a non-root UID inside the user namespace without `CAP_NET_ADMIN`. It must not be able to alter or delete the nftables rules. The trusted pre-scan setup may use namespace-root capabilities, but those capabilities must be dropped before scanner execution.

### 3. Filesystem isolation

Use a minimal read-only root filesystem containing only required inputs:

- exact pinned static engine binary, bound read-only;
- required CA certificate bundle, bound read-only if the engine needs system roots;
- disposable scan workspace mounted writable with `noexec`, `nosuid`, and `nodev` semantics where supported;
- no worker token file, provider credentials, database configuration, Docker/Podman socket, host home directory, SSH agent, or unrelated artifact tree.

The workspace is the only writable scan input/output location. It must be created mode `0700`, size-bounded where the filesystem supports it, and deleted after artifact upload or failure. Executing files written into the scan workspace must be impossible. Engine output paths remain fixed by the supervisor rather than scanner-controlled paths.

### 4. Privilege and namespace restrictions

The scan process must run with:

- user, network, mount, PID, IPC, UTS, and preferably cgroup namespaces;
- non-root UID/GID inside the user namespace;
- no-new-privileges;
- no user namespace creation inside the scan (`--disable-userns` and `--assert-userns-disabled` where supported);
- no shell;
- no host-controlled supplementary credentials;
- process-group or scope termination on cancellation, timeout, heartbeat loss, or worker shutdown.

Seccomp is implemented as additional hardening. The pure-Go cBPF filter is tested against the pinned scanner path and documented in the implementation-status section rather than silently changing the contract.

### 5. Resource limits

Wrap the sandbox supervisor in a `systemd-run --user --scope` cgroup scope, or an equivalently verified cgroup mechanism, before scan execution. The initial implementation must enforce at least:

- `MemoryMax` from `IsolationPolicy.MaxMemoryMiB`;
- `TasksMax` from `IsolationPolicy.MaxPids`;
- explicit cleanup of the scope and namespace on success, failure, cancellation, and worker exit.

CPU limits are enforced through the cgroup scope as hardening. If systemd user scopes are unavailable, the backend reports itself unavailable rather than silently scanning without memory/PID/CPU enforcement.

### 6. Cancellation and cleanup

The existing server-owned lease remains authoritative. On cancellation, timeout, heartbeat failure, or terminal scan completion, the worker must kill the entire cgroup/process group, not only the direct scanner child. It must also stop `slirp4netns`, close the egress proxy, remove the namespace artifacts, and delete the disposable workspace.

Cleanup failure must be reported in the execution log or terminal error when it can leave resources behind. Cleanup must never convert a truthful failed scan into a successful one.

## Verification requirements

S2 is not complete until all of the following are automated against the real OSV scan path:

1. Direct TCP to an external IP such as `1.1.1.1:443` fails inside the scan namespace.
2. Direct TCP to host-loopback ports other than the egress proxy fails.
3. UDP/DNS egress fails.
4. The proxy rejects CONNECT requests for `example.com`, loopback addresses, link-local metadata addresses, and non-443 ports.
5. The proxy allows only `api.osv.dev:443`, and the pinned OSV scan succeeds through it.
6. The scanner cannot write outside its workspace and cannot execute files written into the workspace.
7. `/proc/self/status` or an equivalent probe shows non-root execution without `CAP_NET_ADMIN`; attempting to alter the firewall from the scan user fails.
8. Further user-namespace creation is disabled.
9. Memory and fork-bomb probes terminate within configured cgroup limits without killing the worker.
10. Cancellation/timeout terminates the scanner, its children, `slirp4netns`, and proxy tasks; repeated scans do not leak processes, namespaces, scopes, or workspaces.
11. The existing S1 real-manifest matrix still passes with unchanged artifact integrity and normalized evidence.
12. Breakout checks confirm absence of Docker/Podman sockets, provider credentials, worker token files, host home mounts, and database configuration inside the scan filesystem.

No claim of production isolation is valid until these behaviors are implemented and verified. Merely launching bubblewrap is insufficient.

## Implementation order

1. Implement and unit-test the CONNECT-only egress proxy.
2. Implement a namespace/sandbox supervisor proof that synchronizes bubblewrap, `slirp4netns`, nftables, non-root execution, and scanner argv without shell races.
3. Add cgroup scope integration and resource-limit probes.
4. Integrate the backend into `cmd/hexu-scan-worker` behind explicit backend availability detection.
5. Add automated egress, filesystem, privilege, resource, cancellation, cleanup, and breakout verification.
6. Re-run the S1 real-manifest matrix under the enforced backend and update all docs with measured truth.

Only after step 6 may documentation describe the scan worker as production-isolated for the narrow OSV dependency-scanning slice.

## Implementation status

2026-12-04 (S2 backend implemented and verified for the narrow OSV slice): steps 1-6 of the implementation order are complete. `cmd/hexu-sandbox`, `internal/scanworker/sandbox.go`, and the opt-in `bubblewrap` backend exist; `scripts/verify --runtime` runs the probes below plus the S1 matrix under both backends.

Verification gates, all automated through the real backend path (`internal/scanworker/sandbox_isolation_test.go` + `testdata/sandboxprobe`):

| # | Gate | Result |
| - | ---- | ------ |
| 1 | TCP to `1.1.1.1:443`, `8.8.8.8:53`, metadata IP, slirp DNS | blocked (timeout) |
| 2 | TCP to a host-loopback listener via `10.0.2.2` on a non-proxy port | blocked |
| 3 | UDP DNS to slirp/public, `net.LookupHost` | blocked |
| 4 | Proxy CONNECT to `example.com:443`, `127.0.0.1:443`, `169.254.169.254:443`, `api.osv.dev:8443` | 403 |
| 5 | Proxy CONNECT `api.osv.dev:443`; pinned OSV scan | allowed; scan succeeds |
| 6 | Writes to `/etc`, `/usr`, `/`, `/scanbin`, `/tmp`; executing bytes written to `/work` or `/work/tmp` | denied (`/work` writable, `noexec`) |
| 7 | uid/gid 1000, `CapEff/CapPrm/CapInh/CapAmb` all zero, `NoNewPrivs=1`, `nft`/`ip` mutation, `mount(2)` | non-root, no caps, mutation denied |
| 8 | Nested `unshare(CLONE_NEWUSER)` | `EINVAL` |
| 9 | 64 MiB memory limit vs allocating probe; `TasksMax=32` vs 600-fork probe | OOM-killed at 48 MiB and reported `OOMKilled`; 5-6 children started, ~595 forks refused; worker unaffected |
| 10 | Cancel and deadline with live children | returns in ~2.6 s; no surviving scanner, `hexu-sandbox`, extra `slirp4netns`, or leaked scope |
| 11 | S1 matrix under `bubblewrap` | identical package counts and normalized sizes to `development` (e.g. NodeGoat 1091 packages / 345 findings, normalized 345,192 bytes both); raw JSON differs by tens of bytes because scanner-visible paths are `/work/input` |
| 12 | Docker/Podman sockets, `/home`, `/root`, `/var`, `/run/user`, `/sys`, env containing HEXU/TOKEN/DATABASE/SECRET/XDG/DBUS | absent; root contains only the bound mounts; 2 visible PIDs |

Also verified: sandbox preflight passes on this host and rejects a missing supervisor; a policy without memory/PID/CPU/disk limits is rejected before launch.

### 2026-12-06 S2 hardening update (seccomp, bounding set, disk quota, CPU quota, default backend)

`bubblewrap` is now the default worker isolation backend (`development` is explicit opt-in). Additional automated probe verification gates in `internal/scanworker/sandbox_isolation_test.go`:

| # | Gate | Result |
| - | ---- | ------ |
| 13 | Capability bounding set (`CapBnd`) and minimal root | `CapBnd=0000000000000000`; root exposes only `dev,etc,proc,scanbin,work` (no `/usr`, `/lib`, `/lib64`, `/tmp`) |
| 14 | Seccomp cBPF filter (`Seccomp=2`, `Seccomp_filters=1`) vs `io_uring_setup`, `keyctl`, `ptrace` | all return `EPERM` inside the sandbox; unit tests verify wrong-arch and x32 ABI kill rules |
| 15 | Bounded tmpfs workspace disk quota (`MaxDiskMiB=32`) vs 1 MiB write loop | stops at `32 MiB` with `no space left on device` (`ENOSPC`) without `OOMKilled` |
| 16 | Read-only `/work/input` mount over writable `/work` | write to `/work/input/hexu-probe-ro` fails with `read-only file system`; bounded regular-file output copy-out enforces `max_output_bytes` |
| 17 | Cgroup CPU quota (`MaxCPUMillicores=200` -> `CPUQuota=20%`) vs 2 busy goroutines for 1500 ms | throttled to `cpu_ms=305` in `wall_ms=1591` |

Remaining architectural boundaries (denylist seccomp rather than per-engine allowlist, tmpfs disk-vs-RAM coupling, Linux rootless prerequisites, single-host non-VM trust boundary) are recorded in `docs/architecture/scan-worker.md`.
