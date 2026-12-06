# Isolated update worker runtime (`hexu-update-worker`)

Date: 2026-12-06. Status: implemented (`cmd/hexu-update-worker`, `internal/updateworker`, `deployments/update-worker.Dockerfile`, `deployments/docker-compose.update-worker.yml`).

## Overview

`hexu-update-worker` is HEXU's MIT-licensed out-of-process update worker binary implementing the [ADR 0002](decisions/0002-renovate-isolated-worker-boundary.md) and [`hexu.update.v1`](renovate-boundary.md) boundary. It links zero AGPL-3.0 code and holds zero PostgreSQL or GitHub App credentials.

Instead of embedding Renovate inside `hexu-api`, operators who opt into automated dependency updates deploy `hexu-update-worker` beside an external upstream `renovate` executable (or inside `deployments/update-worker.Dockerfile`).

## Execution flow

1. **Lease claim**: `POST /api/v1/update-worker/claim` claims a queued `plan` or operator-approved `apply` envelope (`WorkEnvelope`).
2. **Apply safety gate**: Before contacting the credential broker or spawning Renovate, `Runner.ExecuteWork` fails closed (`apply_disabled`) whenever `phase == "apply"` and `HEXU_UPDATE_WORKER_ALLOW_APPLY` is unset/false (the default).
3. **Disposable workspace**: Each run uses a fresh mode-`0700` directory under `HEXU_UPDATE_WORKER_WORK_DIR` with separate `repo`, `renovate-cache`, and `tmp` subdirectories, always deleted on exit (`defer os.RemoveAll`).
4. **Phase preparation**:
   - `plan`: calls `GET /api/v1/update-worker/runs/{id}/materialize`, verifies `X-Hexu-Materialization-SHA256`, and unpacks regular-file-only manifests (`inventory.ValidateRepositoryPath`, size capped to leased `MaxDiskMiB` / 32 MiB) into `repo`. Zero write credentials are requested or passed.
   - `apply`: calls `POST /api/v1/update-worker/runs/{id}/credentials` to mint an ephemeral single-repository scoped GitHub installation token (`contents: write`, `pull_requests: write`; workflows/admin forbidden), and registers guaranteed revocation (`POST /credentials/revoke`) on exit.
5. **Config hardening (`BuildRenovateConfig`)**:
   - Sanitizes leased `WorkEnvelope.Policy` via `updatecontract.SanitizeRepoConfig`.
   - Appends grouping `packageRules` matching `work.Grouping` (`ecosystem` or `all`).
   - Unconditionally enforces `automerge: false`, `platformAutomerge: false`, `onboarding: false`, `requireConfig: "ignored"`, `allowScripts: false`, `allowPostUpgradeCommandTemplating: false`, `reportType: "file"`, and `reportPath`.
   - Sets `platform: "local"` + `dryRun: "lookup"` (or `"extract"` when `network_policy == "none"`) for `plan`, and `platform: "github"` (without `dryRun`) for `apply`.
6. **Subprocess isolation & supervision**:
   - Executes `HEXU_UPDATE_WORKER_RENOVATE` directly (`exec.Command`, no shell) in its own process group (`Setpgid: true`).
   - Builds an explicit environment allowlist (`PATH`, `HOME`, `TMPDIR`, TLS/proxy vars, `RENOVATE_CONFIG_FILE`, `RENOVATE_*` disables), stripping all `HEXU_*` parent environment variables and passing `RENOVATE_TOKEN` **only** during `apply`.
   - Renews leases on `lease.heartbeat_interval_seconds`; operator cancellation (`cancel: true`), lease expiry, or `timeout_seconds` kills `-pid` immediately via `SIGKILL` and submits `cancelled`.
7. **Fail-closed report parsing & secret redaction**:
   - `plan`: parses the Renovate JSON report via `ParseRenovatePlanReport`, validates `PlanArtifact`, enforces `updatecontract.ValidatePlanGrouping`, computes canonical `plan_digest`, and submits `succeeded`.
   - `apply`: extracts and validates immutable `PullRequestEvidence` (`number`, `url`, 40-hex `head_sha`, `branch`) via `ExtractPullRequestEvidence`, echoes `approved_plan_digest`, revokes the brokered token immediately, and submits `succeeded` (or `failed` if PR evidence is incomplete).
   - Worker and brokered tokens are redacted (`[REDACTED]`) from all error messages and cancellation reasons before logging or reporting.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `HEXU_UPDATE_WORKER_SERVER` | `http://localhost:18080` | Control-plane base URL |
| `HEXU_UPDATE_WORKER_TOKEN` | _(or mode-0600 JSON config)_ | `hexu_updateworker_...` bearer token |
| `HEXU_UPDATE_WORKER_CONFIG` | `~/.config/hexu-update-worker/config.json` | Optional mode-0600 JSON `{"server","token"}` |
| `HEXU_UPDATE_WORKER_RENOVATE` | `renovate` | Path/name of external Renovate binary |
| `HEXU_UPDATE_WORKER_WORK_DIR` | `~/.cache/hexu-update-worker` | Disposable workspace parent directory |
| `HEXU_UPDATE_WORKER_POLL_INTERVAL` | `5s` | Idle poll interval (`1s`..`60s`) |
| `HEXU_UPDATE_WORKER_ONCE` | `false` | Claim/execute at most one run then exit |
| `HEXU_UPDATE_WORKER_ALLOW_APPLY` | `false` | Opt-in gate required to accept `apply` runs |

## Opt-in container deployment

```bash
HEXU_UPDATE_WORKER_TOKEN=hexu_updateworker_... \
docker compose -f deployments/docker-compose.yml -f deployments/docker-compose.update-worker.yml up --build -d update-worker
```

The compose overlay runs `deployments/update-worker.Dockerfile` (`renovate/renovate:39.0.0` + static `hexu-update-worker` binary) as non-root `1000:1000` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, `noexec`/`nosuid`/`nodev` tmpfs mounts (`/tmp`, `/work`), `mem_limit: 1024m`, `pids_limit: 64`, and `cpus: "1.0"`.
