# HEXU Production Operations Runbook

Date: 2026-12-15. Authoritative operational guide for running HEXU in production. Schema `0001`..`0052` (52 migrations); see also [workers.md](workers.md), [enterprise.md](enterprise.md), and [performance.md](performance.md).

## 1. Deployment topology

HEXU separates control-plane state from untrusted parser, scanner, and update execution:

1. **`hexu-api`** (`cmd/hexu-api`): stateless Go/Gin HTTP service + embedded static SPA (`apps/web/dist`) + lease-fenced internal control-plane job runner (GitHub sync, repository tree inventory, scheduled/push scan enqueueing, notification delivery). Multiple `hexu-api` replicas coordinate singleton pollers and stale-lease cleanup through PostgreSQL `control_plane_leases` while executing queued jobs concurrently across replicas (`HEXU_INSTANCE_ID`, `HEXU_REGION`, `HEXU_JOB_CONCURRENCY`, `HEXU_JOB_LEASE_TTL`, `HEXU_SCHEDULER_LEASE_TTL`, `HEXU_WORKER_STALE_AFTER`). Holds database credentials, GitHub App keys, and `HEXU_SECRET_KEY`.
2. **PostgreSQL 16**: sole durable system of record (users, orgs, installations, immutable snapshots/blobs, dependency occurrences, scan requests/runs/findings/evidence, intelligence mirrors, OpenVEX assessments, update requests/runs, control-plane leases, audit events).
3. **Isolated scan workers** (`cmd/hexu-scan-worker` + `cmd/hexu-sandbox`): execute only inside isolated containers/hosts, pull work over HTTPS (`Authorization: Bearer hexu_worker_...`) matched by `pool` (`worker_pool`) up to `HEXU_SCAN_WORKER_CONCURRENCY` (1–16 slots per worker, registered `max_concurrency`), run pinned `osv-scanner` (`2.3.1`), `grype` (`0.122.1`), `trivy` (`0.76.2`), and `syft` (`1.57.2`), hold **zero PostgreSQL or GitHub credentials**.
4. **Isolated update & remediation agent workers (`hexu.update.v1` / ADR 0002 & `hexu.agent.v1`)**: operator-deployed external runtimes (`cmd/hexu-update-worker` + opt-in `deployments/update-worker.Dockerfile` / `deployments/docker-compose.update-worker.yml` wrapping `renovate/renovate:39.0.0`, plus `cmd/hexu-agent-worker` supporting `command`/`claude-code`/`codex` adapters) pulling leases via `/api/v1/update-worker/*` (`Authorization: Bearer hexu_updateworker_...`) and `/api/v1/agent-worker/*` (`Authorization: Bearer hexu_agentworker_...`). `plan`/`propose` run credential-free (`ALLOW_APPLY=false` by default); `apply` runs only after operator approval of the exact immutable digest with `automerge: false` and repository hooks disabled.
5. **MCP server (`cmd/hexu-mcp`)**: optional local/operator stdio client authenticating exclusively over HTTP API tokens (never direct PostgreSQL access; **52 tools: 45 read-only by default plus 7 opt-in write tools** gated on `HEXU_MCP_ENABLE_WRITE=true` and server-side scopes, never `/approve`). Full reference: [docs/integrations/mcp.md](../integrations/mcp.md).

Deployment shapes: production Compose overlay
(`deployments/docker-compose.yml` + `deployments/docker-compose.prod.yml`,
workers behind the per-worker profiles `scan-worker`/`update-worker`/
`agent-worker` - there is no single `workers` profile), systemd fleet
(`deployments/systemd/hexu-{api,scan-worker,update-worker,agent-worker}.service`
with `/etc/hexu/*.env` environment files, `User=hexu`, `ProtectSystem=strict`,
`ReadWritePaths=/var/lib/hexu/work`), or the production Helm chart
(`deployments/helm/hexu/`, chart/app version `1.0.0`: API deployment + service
+ ingress/HPA/PDB/NetworkPolicy, configmap/secret, and scan/update/agent
worker deployments):

```sh
helm upgrade --install hexu deployments/helm/hexu \
  --namespace hexu --create-namespace \
  -f deployments/helm/hexu/values.yaml
```

Keep the same invariants on Kubernetes as on Compose/systemd: workers hold no
PostgreSQL credentials, `ALLOW_APPLY=false` by default, and secrets come from
the chart-managed/external secret source — never committed values. For
disconnected installs, move data with Ed25519-signed air-gap bundles
(`hexu airgap keygen|export|verify|import`, see
[ci-cd.md](../integrations/ci-cd.md)) and mirror the OSV export/vendor pinned
engines inside the bundle source. Binary prerequisites per worker host are in
[workers.md](workers.md); env-var reference is section 6 below.

## 2. Linux `bubblewrap` sandbox prerequisites

`hexu-scan-worker` defaults to `-sandbox=bubblewrap` (`internal/scanworker`). Hosts running isolated scan workers must satisfy:

- Linux kernel with unprivileged user namespaces enabled (`sysctl kernel.unprivileged_userns_clone=1` where applicable, AppArmor profile allowing `bwrap` if restricted on Ubuntu 24.04+/26.04+).
- `bwrap` installed in `PATH` and `hexu-sandbox` co-located alongside `hexu-scan-worker` (or explicit `-sandbox-bin`).
- Pinned scanner binaries installed outside `/work`: `osv-scanner` (`2.3.1`) and `syft` (`1.57.2`).
- Sandbox guarantees enforced per invocation (`internal/scanworker` + `cmd/hexu-sandbox`):
  - Pure-Go cBPF seccomp filter (`EPERM` on `io_uring_setup`, `keyctl`, `ptrace`; architecture/x32 enforcement).
  - `--cap-drop ALL` (`CapBnd=0`), `no_new_privileges: true`.
  - Read-only `/work/input` manifest staging, bounded `noexec` tmpfs `/work` disk quota, minimal filesystem without host `/tmp`, and cgroup `MemoryMax`/`TasksMax`/`CPUQuota` bounds.

Verification command on a worker host:

```bash
GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go test -v ./internal/scanworker -run TestSandbox
```

## 3. PostgreSQL backup, restore & schema migrations

### Embedded `goose` migrations

- Migrations (`migrations/*.sql`) are embedded in `hexu-api` (`migrations.FS`) and applied forward-only at API startup (`store.Migrate`).
- Never edit previously shipped migration files or run down migrations in production. Take a logical backup **before** upgrading `hexu-api` across schema releases.

### Online backup (`pg_dump`)

```bash
pg_dump \
  --format=custom \
  --compress=6 \
  --no-owner \
  --no-acl \
  --file="hexu-$(date -u +%Y%m%dT%H%M%SZ).dump" \
  "$DATABASE_URL"
```

### Verified restore drill (`pg_restore`)

Restore into a clean target database before restarting `hexu-api` (so embedded `goose` reconciles any newer binary migrations cleanly):

```bash
createdb -h "$PGHOST" -U hexu hexu_restore
pg_restore \
  --dbname="postgres://hexu:${PGPASSWORD}@${PGHOST}:5432/hexu_restore?sslmode=require" \
  --clean \
  --if-exists \
  --no-owner \
  --no-acl \
  --exit-on-error \
  hexu-YYYYMMDDTHHMMSSZ.dump
```

Also back up external `HEXU_ARTIFACT_DIR` storage (when using local `control-plane` persistence) or enable S3 versioning/replication on `HEXU_ARTIFACT_S3_BUCKET` (when using `HEXU_ARTIFACT_STORAGE=object-store`) on the same snapshot window so immutable SHA-256 artifact references remain consistent with `scan_artifacts` rows.

### S3-compatible object-store artifacts & zero-downtime migration

- Configure S3-compatible persistence (`MinIO`, AWS S3, Ceph RGW, Garage, RustFS) with:
  - `HEXU_ARTIFACT_STORAGE=object-store`
  - `HEXU_ARTIFACT_S3_ENDPOINT=https://s3.example.invalid` (outside `HEXU_ENV=development`, plain `http://` fails closed unless `HEXU_ARTIFACT_S3_ALLOW_INSECURE_HTTP=true`)
  - `HEXU_ARTIFACT_S3_BUCKET`, `HEXU_ARTIFACT_S3_REGION` (default `us-east-1`), `HEXU_ARTIFACT_S3_ACCESS_KEY_ID`, `HEXU_ARTIFACT_S3_SECRET_ACCESS_KEY`, optional `HEXU_ARTIFACT_S3_SESSION_TOKEN` and `HEXU_ARTIFACT_S3_KEY_PREFIX`, and `HEXU_ARTIFACT_S3_PATH_STYLE` (`true` default for S3-compatible hosts; `false` for AWS virtual-hosted buckets).
- **Least-privilege IAM**: restrict the bucket/prefix policy to `s3:GetObject`, `s3:PutObject`, `s3:HeadObject` (`s3:ListBucket` on prefix only); delete/bucket-admin permissions are never needed or used by `hexu-api`. Never issue S3 credentials or presigned URLs to isolated workers.
- **Zero-downtime migration from `HEXU_ARTIFACT_DIR`**: leave `HEXU_ARTIFACT_DIR` mounted while switching `HEXU_ARTIFACT_STORAGE=object-store` and setting `HEXU_ARTIFACT_S3_*`. New scan artifacts and SBOM imports write to `object-store`, while existing `control-plane` references continue streaming and digest-verifying from `HEXU_ARTIFACT_DIR` until all historical rows are retained or synced to S3 under `orgs/<org_id>/...` and updated in DB. Once no `control-plane` rows remain needed, unset `HEXU_ARTIFACT_DIR` for stateless `hexu-api` pods.

## 4. Secret & credential rotation

1. **Application encryption key (`HEXU_SECRET_KEY`)**: encrypts stored GitHub App private keys and OAuth/integration secrets via AES-256-GCM (`internal/secrets`). Rotate carefully during maintenance windows after re-encrypting stored `github_connections` secrets or re-connecting installations.
2. **Operator/CI API tokens (`hexu_tok_...`)**: create replacement tokens in `/settings` (scoped `read`, `write`, or `admin`), deploy updated CI/`hexu-mcp` configs, then revoke legacy tokens (`DELETE /api/v1/auth/tokens/:id`).
3. **Scan & update worker tokens (`hexu_worker_...`, `hexu_updateworker_...`)**: register a new named worker, roll the worker fleet configuration, verify heartbeats online, then disable the retiring worker (`POST /api/v1/scan-workers/:id/disable` or `POST /api/v1/update-workers/:id/disable`).
4. **GitHub App webhook secret & private key**: rotate in GitHub App settings and update `HEXU_GITHUB_WEBHOOK_SECRET` / installation secrets synchronously so HMAC-SHA256 webhook verification does not drop events.
5. **Notification signing secrets**: webhook/Slack destinations support per-destination signing secret rotation from `/notifications` without downtime.

## 5. Health, queues & dead-letter monitoring

- **Liveness / readiness / Prometheus metrics**:
  - `GET /healthz`: unauthenticated process health (`{"ok":true}`).
  - `GET /readyz`: database readiness check (exclude unready instances from load balancers).
  - `GET /api/v1/meta`: build version and API surface verification.
  - `GET /metrics`: Prometheus `0.0.4` runtime HTTP, job, OTLP exporter, and live PostgreSQL operational gauges. In production, set `HEXU_METRICS_TOKEN` for scraper `Authorization: Bearer` authentication; without a token, `/metrics` fails closed (`401`/`403`) unless called by an org admin/owner session or `admin`-scoped token.
- **OpenTelemetry OTLP/HTTP trace export (Maple-compatible)**:
  - Set `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`), `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf` (or `http/json`; gRPC is unsupported), `OTEL_SERVICE_NAME=hexu-api`, `OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20<ingest-key>`, and optional `HEXU_OTEL_SAMPLE_RATIO` (`0.0`-`1.0`).
  - W3C `traceparent` headers propagate across HTTP requests, background `jobs.Runner` executions, and isolated worker API calls; runtime export health is visible at `GET /api/v1/observability/status` and `/jobs` without exposing secrets.
- **Control-plane job queues (`/jobs` & `internal/jobs`)**:
  - Watch for recurring failures or exhausted retry attempts (`status = failed`) on `github.sync`, `repository.inventory`, `project.scan.schedule`, `project.scan.push`, and `notification.deliver`.
  - Inspect terminal failure messages in `/jobs`; transient GitHub rate limits or unreachable endpoints retry automatically up to bounded `max_attempts`.
- **Scan & update worker leases & HA rolling upgrades (`/jobs`, `/scans`, `/updates`)**:
  - Control-plane HA replicas coordinate via `HEXU_INSTANCE_ID`, `HEXU_REGION` (optional lowercase slug), `HEXU_JOB_CONCURRENCY` (1–32), `HEXU_JOB_LEASE_TTL` (10s–30m, default 2m), `HEXU_SCHEDULER_LEASE_TTL` (3s–5m, default 15s), and `HEXU_WORKER_STALE_AFTER` (15s–30m, default 90s). Active scheduler leadership, per-pool capacity (`hexu_worker_pool_capacity`), active runs (`hexu_worker_pool_active_runs`), queued demand (`hexu_worker_pool_queued_scans`), and `hexu_scheduler_is_leader` are exposed via `GET /api/v1/fleet/status`, `GET /api/v1/observability/status`, `/metrics`, and `/jobs`.
  - Workers register with `pool` (default `default`), optional `region`, and `max_concurrency` (1–16; match `HEXU_SCAN_WORKER_CONCURRENCY` on `hexu-scan-worker`). For zero-disruption rolling upgrades or maintenance, drain a scan worker (`POST /api/v1/scan-workers/:id/drain` or Drain in `/jobs`) so in-flight runs finish with valid heartbeats while new claims stop, then upgrade and re-enable (`POST /api/v1/scan-workers/:id/enable`).
  - Monitor worker `last_seen_at` timestamps and stale/expired run leases; expired leases automatically requeue bounded attempts or mark runs failed without leaving ghost locks, and stale online workers transition to `offline` after `HEXU_WORKER_STALE_AFTER`.
  - Cancelled runs signal cancellation on the worker's next `/heartbeat` call and forbid result acceptance after cancellation.
- **Notification dead-letter deliveries (`/notifications`)**:
  - Failed webhook/Slack deliveries persist attempt counts, HTTP status, and error details; use `/notifications` destination test delivery to validate connectivity after endpoint recovery.
- **Vulnerability intelligence freshness (`/intelligence`)**:
  - Track `last_synced_at` and sync errors across CISA KEV, FIRST EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, and optional community research mirrors (`HEXU_INTEL_*` URL overrides plus optional `HEXU_INTEL_RESEARCH_URL` / `HEXU_INTEL_RESEARCH_TOKEN`).
- **Organization, team & repository ACLs (`/settings`, migration `0027_teams_and_acls.sql`)**:
  - Organization roles follow `owner > admin > member`; admins/owners retain org-wide authority and can create organization members, manage teams, and grant team permissions (`read`, `triage`, `maintain`), while sole-owner demotion is blocked (`409`).
  - Repositories without rows in `team_project_grants` remain accessible to organization members under default member triage semantics; once one or more team grants exist on a repository, non-admin access requires membership in a team holding the required `read` (view/exports), `triage` (risk-acceptance proposals), or `maintain` (scans/update plans/remediation/VEX overrides) permission across both repository routes and org-wide list/portfolio rollups.

## 6. Environment variable reference (production)

All variables are validated at startup in `internal/config`; invalid values
fail closed. Key production variables:

| Variable | Required / default | Notes |
| --- | --- | --- |
| `HEXU_ENV` | `production` | Non-development rejects default secrets and requires explicit `HEXU_ALLOWED_ORIGINS` unless derivable from `HEXU_PUBLIC_URL`. |
| `HEXU_DATABASE_URL`, `HEXU_DB_MAX_CONNS` | required; pool default 16, clamped 4..64 | Size pool per replica: `replicas x HEXU_DB_MAX_CONNS` must stay under PostgreSQL `max_connections` (minus admin headroom). See [performance.md](performance.md). |
| `HEXU_SECRET_KEY` | required, exactly 32 bytes | AES-256-GCM for provider/SSO/registry/notification secrets. Rotation requires re-encryption window (section 4). |
| `HEXU_PUBLIC_URL`, `HEXU_ALLOWED_ORIGINS` | required in prod | Public base URL for webhooks/OIDC redirects; origins default to the public URL outside development. |
| `HEXU_BOOTSTRAP_*` | required in prod | First admin email/password/org; password >= 12 chars, non-default, in production. |
| `HEXU_HTTP_ADDR`, `HEXU_WEB_DIR` | `:18080`; embedded SPA | |
| `HEXU_SESSION_TTL` | 14d default | Cookie session lifetime; sessions are inventoried/revocable (0046). OIDC providers are configured in-DB (Settings -> SSO), not env vars. See [enterprise.md](enterprise.md). |
| `HEXU_JOB_CONCURRENCY` (1-32), `HEXU_JOB_LEASE_TTL` (10s-30m), `HEXU_SCHEDULER_LEASE_TTL` (3s-5m), `HEXU_WORKER_STALE_AFTER` (15s-30m), `HEXU_INSTANCE_ID`, `HEXU_REGION`, `HEXU_JOB_POLL_INTERVAL` | HA coordination | `LISTEN`/`NOTIFY` wakeup makes poll interval a fallback only. |
| `HEXU_OSV_MIRROR_ECOSYSTEMS`, `HEXU_OSV_MIRROR_URL`, `HEXU_OSV_MIRROR_INTERVAL`, `HEXU_OSV_MIRROR_FULL_REFRESH` | mirror off when ecosystems empty | Local streaming OSV mirror (0043). See [performance.md](performance.md). |
| `HEXU_INTEL_*_URL`, `HEXU_INTEL_GHSA_TOKEN`, `HEXU_INTEL_NVD_API_KEY`, `HEXU_INTEL_RESEARCH_URL`/`TOKEN`, `HEXU_AUTO_SYNC_INTELLIGENCE` | mirrors optional | Upstream overrides for offline setups; credentials are sent only to their own upstream. |
| `HEXU_ARTIFACT_STORAGE`, `HEXU_ARTIFACT_DIR`, `HEXU_ARTIFACT_S3_*` | `control-plane` default | `object-store` requires endpoint/bucket/region/keys; HTTPS enforced outside development. |
| `HEXU_METRICS_TOKEN` | recommended | Bearer for `/metrics`; without it, prod scrape is admin/session-gated. |
| `OTEL_EXPORTER_OTLP_*`, `HEXU_OTEL_SAMPLE_RATIO`, `HEXU_OTEL_FLUSH_INTERVAL` | optional | OTLP/HTTP tracing (protobuf or JSON; gRPC unsupported). |
| `SENTRY_DSN`, `HEXU_SENTRY_CONNECT_ORIGIN` | optional (disabled when unset) | Opt-in Sentry envelope delivery (`internal/telemetry/sentry.go`). |
| `HEXU_SCAN_WORKER_*`, `HEXU_UPDATE_WORKER_*`, `HEXU_AGENT_WORKER_*` | per-worker hosts | Server URL, pool token, concurrency, `ALLOW_APPLY=false` defaults. See [workers.md](workers.md). |
| `HEXU_MCP_ENABLE_WRITE` | `false` | Exposes the 7 MCP write tools (still scope-gated server-side). |

## 7. Security posture (summary)

- Workers hold no PostgreSQL or long-lived provider credentials; they
  receive short-lived brokered tokens per lease, auto-revoked on
  completion/cancel/expiry.
- All stored secrets are AES-256-GCM sealed with `HEXU_SECRET_KEY`;
  API responses expose redacted/scheme-host-only forms.
- Production containers run read-only filesystems with dropped
  capabilities; systemd units add `NoNewPrivileges`, `PrivateTmp`,
  `ProtectSystem=strict`, `ProtectHome`.
- OIDC SSO is PKCE with single-use state; JIT/group mapping is admin
  configured (0046). Audit events record auth, token, provider, policy,
  and admin actions; export via `GET /api/v1/audit-events?format=csv`.
- Full detail: [docs/development/security.md](../development/security.md)
  and [enterprise.md](enterprise.md).
