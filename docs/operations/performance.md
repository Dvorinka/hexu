# Performance tuning

The measured bottlenecks in HEXU are intelligence sync/matching, dependency
ingestion, job wakeup latency, and payload transfer. This guide covers the
knobs that exist today; every value below is validated at startup in
`internal/config` unless noted.

## Local OSV mirror (`HEXU_OSV_MIRROR_ECOSYSTEMS`)

The streaming OSV mirror (migration `0043`, `internal/osvmirror`) avoids
per-scan OSV API calls for quick scans and keeps matching local:

- Set `HEXU_OSV_MIRROR_ECOSYSTEMS` to the ecosystems you parse:
  `npm,pypi,go,maven,cargo,rubygems,composer,githubactions,nuget,pub`
  (aliases like `golang`/`gem` are normalized). Empty disables the mirror
  entirely - leave it unset on small installs.
- Full refresh streams each ecosystem's `all.zip` via HTTP range requests
  (no scratch disk, bounded memory); incremental sync applies only
  `modified_id.csv` deltas newer than the stored cursor.
- Tune cadence with `HEXU_OSV_MIRROR_INTERVAL` (validated 5m-24h) and
  `HEXU_OSV_MIRROR_FULL_REFRESH` (24h-30d);
  `HEXU_OSV_MIRROR_URL` can point at a local mirror/`file://` source for
  offline hosts. Watch `GET /api/v1/intelligence/osv-mirror` for cursor
  lag.

## Job queue: `LISTEN`/`NOTIFY` + lease fencing

- Job runners wake immediately on PostgreSQL `NOTIFY hexu_jobs`
  (`internal/store/jobs.go`, `internal/jobs/runner.go`) instead of waiting
  for the poll tick; `HEXU_JOB_POLL_INTERVAL` remains as a fallback if the
  `LISTEN` connection drops.
- Lease fencing: singleton scheduler work runs only on the replica holding
  `control_plane_leases`; tune `HEXU_SCHEDULER_LEASE_TTL` (3s-5m, default
  15s), `HEXU_JOB_LEASE_TTL` (10s-30m, default 2m), and
  `HEXU_WORKER_STALE_AFTER` (15s-30m, default 90s) together - stale-after
  must exceed heartbeat intervals on your slowest workers.
- `HEXU_JOB_CONCURRENCY` (1-32) sizes in-process orchestration workers per
  replica. Claiming uses `FOR UPDATE SKIP LOCKED`, so more replicas scale
  linearly until PostgreSQL saturates.

## Database pool sizing

- `HEXU_DB_MAX_CONNS` defaults to 16 and is clamped to 4..64.
- Budget: `sum(replicas x HEXU_DB_MAX_CONNS) + workers/admin headroom`
  must stay below PostgreSQL `max_connections`. Example: 3 API replicas x
  16 = 48; keep `max_connections >= 100` for deploys and `pg_dump` bursts.
- Ingestion uses bulk `COPY` for dependency occurrences; composite indexes
  (`0039_large_data_indexes.sql`) back portfolio findings/advisories and
  intelligence matching - if match rebuilds lag, check index bloat on
  `intelligence_items`/`scan_findings` before raising the pool.

## Streaming intelligence imports

Mirror syncs (`internal/intel`) stream and batch:
KEV/EPSS/OSV/GHSA/NVD/RustSec/GoVulnDB/OpenSSF-malicious/PyPA archives are
parsed record-by-record with per-entry/per-archive size bounds, fail
closed on malformed counts/duplicates, and rebuild scoped matches
atomically per source. NVD pages the full 119-day window (2,000/page,
6s spacing unauthenticated, 1s with `HEXU_INTEL_NVD_API_KEY`); GHSA keeps
the newest 1,000 reviewed advisories by design. For slow uplinks, prefer
the local OSV mirror over repeatedly syncing the full `osv` mirror.

## HTTP: gzip + immutable asset caching

`internal/api/middleware.go` compresses responses >= 1 KiB when the client
accepts gzip (pooled writers, no redirect following side effects) and
serves fingerprinted `/assets/*` with
`Cache-Control: public, max-age=31536000, immutable`. Keep the SPA built
with hashed asset names (default Vite output) so the one-year cache stays
correct; API responses remain uncacheable by default
(`private, no-store` on reports/exports).

## Frontend adaptive polling

Console pages refresh on visibility-aware intervals (pause when the tab is
hidden, back off on unchanged etags) rather than fixed tight loops; heavy
lists are server-paginated at 25 rows with server-side grouping
(`/findings/packages`, `/findings/advisories`,
`/intelligence/matches`), so client memory stays flat on large portfolios.
If a deployment sits behind a slow proxy, raise intervals in the route
components instead of disabling polling - stale worker lease states are
surfaced via `GET /api/v1/fleet/status` either way.

## Worker throughput checklist

1. Match `HEXU_SCAN_WORKER_CONCURRENCY` to host CPU/RAM per slot;
   `max_concurrency` registered at claim time must equal it.
2. Size sandbox `max_disk_mib` and `max_memory_mib` consistently (tmpfs
   workspace shares memory accounting).
3. Re-provision Grype DB inside its 120-hour freshness window
   (`scripts/ensure-grype-db`); stale DBs fail scans honestly.
4. Watch `hexu_worker_pool_*` Prometheus gauges: queued demand rising
   while capacity is idle means pool/region mismatch, not slow workers.


## v1.0.0: streamed archives, engine caching & frontend tuning

- **Streamed archive/spool handling**: full-repository scan archives and
  materialization tars stream through bounded on-disk spools while hashing
  (`internal/api/scan_materialization.go`, `handlers_scan_start.go`), and heavy
  intelligence mirrors already spool to disk (`internal/intel.FetchToSpool`) —
  memory no longer scales with archive size.
- **Engine version probe caching**: scan workers cache pinned-engine version
  probes per engine path (`internal/scanworker/engine.go`), so the
  exact-version check is paid once per process instead of per run.
- **Immediate worker re-claim**: a scan slot that completes a run claims the
  next queued job immediately (`internal/scanworker/run.go` `runSlot`) instead
  of sleeping to the poll interval; `LISTEN`/`NOTIFY` wakeup covers idle slots.
- **Frontend query tuning & lazy chunks**: heavy lists stay server-paginated
  and grouped (`/findings/packages`, `/findings/advisories`), and routes load
  as lazy chunks (`React.lazy` + `Suspense` in `apps/web/src/main.tsx`) so the
  initial bundle stays small while fingerprinted assets keep the one-year
  immutable cache.
