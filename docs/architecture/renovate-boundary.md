# Renovate isolated-worker boundary design (`hexu.update.v1`)

Date: 2026-12-06. Status: accepted design (`ADR 0002`); `hexu.update.v1` control-plane contract, Postgres store (`0017_update_orchestration.sql`, `0021_update_schedules.sql`, `0022_credential_grants.sql`), API routes (including `/projects/:id/update-schedule`, `/update-worker/runs/:id/materialize`, `/update-worker/runs/:id/credentials{,/revoke}`, and `/credential-grants`), grouping enforcement (`none`/`ecosystem`/`all`), sanitized policy persistence, live `/updates` UI, 22-tool MCP (`hexu_list_update_requests`, `hexu_get_update_schedule`, `hexu_list_credential_grants`), and `scripts/verify_updates.py` runtime gate are implemented. Operator-deployed external Renovate worker containers remain external runtime components per ADR 0002.

## Architectural & legal isolation

Per [ADR 0002](decisions/0002-renovate-isolated-worker-boundary.md), Renovate (`AGPL-3.0-only`) must never live inside `hexu-api`, `apps/web`, or any shared Go/TypeScript binary. Instead:

- `hexu-api` orchestrates update intent, approval state, audit logging, brokered short-lived credentials, and immutable output artifact persistence.
- `hexu-update-worker` runs unmodified upstream Renovate in a separate container/process runtime provisioned only by operators who opt into automated updates.
- Workers hold zero database credentials and receive per-attempt leased envelopes over HTTPS/HTTP (`Authorization: Bearer hexu_updateworker_...`).

## Execution phases and state machine

Updates follow a two-phase lifecycle to ensure write credentials are never exposed during untrusted dependency resolution or dry-run planning:

```text
proposed (plan job succeeded)
   ├──▶ rejected (operator/policy rejection)
   └──▶ approved (admin/owner approves plan_digest)
           └──▶ queued ──▶ running (apply lease)
                             ├──▶ pr_opened (immutable PR URL + commit SHA recorded)
                             ├──▶ failed    (structured terminal error)
                             └──▶ cancelled (explicit operator cancel or lease expiry)
```

### Phase A: `plan` (dry-run, zero write credentials)

- **Input**: immutable `repository-snapshot` or read-only shallow snapshot, explicit update grouping policy, and canonical `input_digest`.
- **Network**: `controlled-egress` restricted strictly to declared package registries (e.g., `registry.npmjs.org`, `proxy.golang.org`, `pypi.org`, `index.crates.io`) and explicitly no write git API access.
- **Credentials**: `credential_mode = "none"` or read-only private registry brokered tokens (`brokered-read-only`).
- **Output**: immutable `plan-output` artifact (`hexu.update.plan.v1` schema) listing exact `{ package_name, ecosystem, from_version, to_version, update_type, branch, source_path, risk_notes, group_name }` candidates plus canonical `plan_digest`. Worker-reported `group_name` values must satisfy the leased `grouping` policy (`none`, `ecosystem`, or `all`).

### Phase B: `apply` (approval-gated pull request creation)

- **Gate**: only an approved `plan_digest` may be claimed as an `apply` run. Any mutation to repository manifests or approval policy invalidates the prior `plan_digest`.
- **Materialization & Credentials**: `GET /api/v1/update-worker/runs/:id/materialize` reconstructs regular-file-only manifest/lockfile tars from immutable repository blobs; `POST /api/v1/update-worker/runs/:id/credentials` mints an ephemeral single-repository brokered token (`brokered-pr-write` with `contents: write` and `pull_requests: write` only; `plan` phase strictly refused `403`), seals it at rest while active, caps TTL to the lease timeout, and revokes it via `DELETE /installation/token` plus ciphertext wipe on `/credentials/revoke`, run completion, operator cancellation, or TTL expiry. Tokens explicitly omit workflow (`actions`/`workflows`) and repository-admin permissions.
- **Safety defaults**: `automerge: false` enforced unconditionally by the worker wrapper regardless of upstream repository `renovate.json` configuration (`ignored` / stripped with warning). Repository lifecycle hooks and arbitrary post-upgrade shell scripts (`postUpgradeTasks`) are disabled by default and rejected by config preflight.

## Contract envelope (`hexu.update.v1`)

Analogous to [scan-worker-contract.md](scan-worker-contract.md):

- `WorkEnvelope`: `contract`, `update_request_id`, `update_run_id`, `org_id`, `project_id`, `phase` (`plan` | `apply`), `idempotency_key`, `engine` (`renovate` + exact pinned version + sanitized policy digest), `policy` (sanitized JSON), `grouping` (`none` | `ecosystem` | `all`), `target` (`repository-snapshot`), `approved_plan_digest` (required for `apply`), `isolation`, `lease`, `timeout_seconds`, `input_digest`.
- `IsolationPolicy`: `disposable_workspace: true`, `read_only_root_filesystem: true`, `no_new_privileges: true`, `automerge_forbidden: true`, `hooks_disabled: true`, `max_memory_mib`, `max_pids`, `max_cpu_millicores`, `max_disk_mib`, explicit `network_policy` & `allowed_egress`.
- `ResultEnvelope`: `status` (`succeeded` | `failed` | `cancelled`), immutable `raw_output`, `normalized_output`, `execution_log`, `plan_digest` (for `plan`), `pull_request` (`number`, `url`, `head_sha`, `branch` for `apply`), structured retryable/non-retryable `errors`.

## Isolation & audit requirements

- Workspace cleanup is mandatory on every exit path, cancellation, heartbeat loss, or lease expiry.
- Every worker spawn runs under rootless user/network namespaces, default-drop `nft` firewalling, minimal filesystem mounts, `CapBnd=0`, seccomp syscall filtering, and cgroup resource limits.
- Every state change (`update.plan_queued`, `update.plan_ready`, `update.approved`, `update.rejected`, `update.apply_queued`, `update.pr_opened`, `update.cancelled`) writes an immutable org-scoped audit event attributing actor, repository, plan digest, and credential lease ID.

## Mandatory verification gates before implementation lands

Implementation will not ship without:

1. Unit tests proving `automerge` and `postUpgradeTasks` stripping/rejection even when present in repository configuration.
2. PostgreSQL `-race -tags=dbtest` tests proving `apply` rejects unapproved or mismatched `plan_digest` envelopes (`ErrConflict`).
3. Live sandbox probes proving zero write git token access during `plan`, egress blocking outside declared registry hosts, and automatic credential revocation / workspace destruction on cancellation.
