# Workers: deploying & scaling the isolated executors

HEXU runs untrusted execution in three external workers. The control plane
(`hexu-api`) never executes scanner, updater, or agent code; workers hold
no PostgreSQL credentials and pull leases, materialization, and short-lived
brokered credentials over HTTPS with per-pool scoped tokens.

| Worker | Binary | Lease API | Default apply gate |
| --- | --- | --- | --- |
| Scan | `hexu-scan-worker` (+ `hexu-sandbox`) | `/api/v1/scan-worker/*` (`hexu_worker_...`) | n/a (read-only brokered tokens) |
| Update | `hexu-update-worker` | `/api/v1/update-worker/*` (`hexu_updateworker_...`) | `ALLOW_APPLY=false` |
| Agent | `hexu-agent-worker` | `/api/v1/agent-worker/*` (`hexu_agentworker_...`) | `ALLOW_APPLY=false`, propose-first |

## Compose (`--profile scan-worker|update-worker|agent-worker`)

The Compose files use **per-worker profiles** (there is no single
`workers` profile). Run the full fleet with:

```sh
docker compose -f deployments/docker-compose.yml \
  -f deployments/docker-compose.prod.yml \
  --profile scan-worker --profile update-worker --profile agent-worker \
  up -d
```

Each profile starts only its service (`deployments/scan-worker.Dockerfile`,
`update-worker.Dockerfile`, `agent-worker.Dockerfile`). Required env per
worker (see `deployments/docker-compose*.yml`):

- `HEXU_<KIND>_WORKER_SERVER` (default `http://api:8080` in Compose),
  `HEXU_<KIND>_WORKER_TOKEN` (mint in Settings -> Workers; never reuse
  across kinds or pools).
- Update worker only: `HEXU_UPDATE_WORKER_RENOVATE` (binary name inside
  the container, default `renovate`), `HEXU_UPDATE_WORKER_WORK_DIR=/work`,
  `HEXU_UPDATE_WORKER_ALLOW_APPLY=false` (keep false until approval flow
  is exercised deliberately).
- Scan worker only: `HEXU_SCAN_WORKER_CONCURRENCY` (1-16 slots, must match
  the registered `max_concurrency`).

Scale by launching more worker processes/containers with distinct tokens
in the same `pool` (default `default`) - claiming is capability- and
pool-aware, and `/api/v1/fleet/status` reports capacity/demand per pool.

## systemd fleet

`deployments/systemd/` ships units for the API and all three workers:

```sh
install -m644 deployments/systemd/hexu-*.service /etc/systemd/system/
# /etc/hexu/{api,scan-worker,update-worker,agent-worker}.env  (mode 0600, owned by hexu)
systemctl daemon-reload
systemctl enable --now hexu-api hexu-scan-worker hexu-update-worker hexu-agent-worker
```

Units run as `User=hexu` with `NoNewPrivileges`, `PrivateTmp`,
`ProtectSystem=strict`, `ProtectHome`, and `ReadWritePaths=/var/lib/hexu/work`
(workers) / `/var/lib/hexu` (API). Binaries install to `/usr/local/bin/`
via `just backend-build` output.

## Scan worker isolation (`bubblewrap` + seccomp)

`hexu-scan-worker` defaults to the enforced `bubblewrap` backend
(`cmd/hexu-sandbox` supervisor); `development` is an explicit opt-in with
no enforcement and must never process untrusted input. The startup
preflight refuses to claim work unless present: `bwrap`,
`systemd-run --user --scope` with delegated cgroup controllers
(memory/pids/cpu), rootless user namespaces (`podman unshare`),
`slirp4netns`, `nft`, CA bundle, and the `hexu-sandbox` binary.

Per run it enforces: rootless user+network namespace, default-drop `nft`
egress with a CONNECT-only allowlist proxy for `api.osv.dev`
(`controlled-egress`) or no uplink (`none`/`artifact-only`), pure-Go cBPF
seccomp (`EPERM` on `ptrace`/`bpf`/`io_uring`/`userfaultfd`/`mount`/
`unshare`/`keyctl`, x32 killed on amd64), `--cap-drop ALL` (`CapBnd=0`),
`no_new_privileges`, read-only `/work/input`, size-bounded `noexec` tmpfs
`/work`, minimal root (`scanbin`/`etc`/`work`/`proc`/`dev` only), and
cgroup `MemoryMax`/`TasksMax`/`CPUQuota` with OOM detection
(`scanner_oom_killed`, never mistaken for "vulnerabilities found").
Pinned engines: OSV-Scanner 2.3.1, Syft 1.57.2, Grype 0.122.1,
Trivy 0.76.2 (exact version + config-digest checks before every run).

Offline engine data (Grype/Trivy DBs) is provisioned outside scans and
mounted read-only at `/engine-data`:

```sh
scripts/ensure-osv-scanner scripts/ensure-syft scripts/ensure-grype scripts/ensure-trivy
scripts/ensure-grype-db   # re-run within Grype's 120h freshness window
scripts/ensure-trivy-db
```

Residual boundaries are documented in
[docs/architecture/scan-worker.md](../architecture/scan-worker.md)
(denylist seccomp, tmpfs/memory coupling, Linux rootless prerequisites,
single-host non-VM boundary).

## Update & agent workers

- Update worker runs the external Renovate binary under
  `hexu.update.v1`: credential-free `plan` always; `apply` only after
  admin approval of the exact plan digest, with sanitized config
  (`automerge: false`, hooks disabled) and a short-lived brokered
  PR-write token. Opt-in hardened image:
  `deployments/docker-compose.update-worker.yml` +
  `deployments/update-worker.Dockerfile` (ADR 0002 legal separation).
- Agent worker runs `command`/`claude-code`/`codex` adapters in fresh
  mode-0700 workspaces (`hexu.agent.v1`): propose phase has zero
  credentials; apply requires digest-pinned human approval and mints
  task-scoped `brokered-pr-write` grants, auto-revoked on completion.

## Offline scanner / OSV mirror setups

- Scan workers with `artifact-only`/`none` network policy need no egress:
  provision engine DBs (`ensure-grype-db`, `ensure-trivy-db`) and let the
  control plane auto-sync intelligence mirrors, or point
  `HEXU_OSV_MIRROR_URL` at a local/file mirror and enable
  `HEXU_OSV_MIRROR_ECOSYSTEMS` so quick scans match locally.
- Air-gap bundle signing/export is Phase 10; today, mirror the OSV export
  (`fileSource` in `internal/osvmirror/source.go`) and vendor pinned
  scanner binaries with `scripts/ensure-*` on the worker host.

## Draining & upgrades

Drain a worker (Settings/Jobs UI or
`POST /api/v1/scan-workers/{id}/drain`) so in-flight leases finish with
heartbeats while new claims stop, upgrade binaries, then re-enable.
Expired leases requeue bounded attempts automatically; cancelled runs
cannot submit results after cancellation.
