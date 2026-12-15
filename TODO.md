# HEXU active backlog

Synced with [docs/product/roadmap.md](docs/product/roadmap.md). Shipped
history (Phases 0-10, schema `0001`..`0055`, build `1.0.3`, v1.0.3) lives in the
roadmap and [CHANGELOG.md](CHANGELOG.md); the machine-readable ledger is
[docs/development/execution-state.json](docs/development/execution-state.json).
Update all three in the same commit when a milestone changes state.

Last updated: 2026-12-15 (v1.0.3 shipped, Phases 0-10 plus post-v1.0 fixes through schema `0055`).

## Operating rules

- No fake repository connections, scan results, dependency rows, intelligence
  data, or dead actions.
- No package-manager, repository, scanner, updater, or agent code executes
  inside `hexu-api`; execution belongs in the isolated external workers.
- KERN is a pattern source only, never a runtime dependency.
- Every schema change is a new goose migration; never edit applied migrations.
- Verification gate: `just test`; runtime-affecting milestones also require
  `./scripts/verify --runtime`.

## Shipped: Phases 8-10 (v1.0.0, migrations `0047`..`0052`)

- [x] Phase 8 (`v0.5.0`): MIT `lockfile-regen` worker + security-fix endpoint
  (`0048`), native Check Run / commit-status PR gating honoring
  `effectiveDisclosure` (`0047`), event alerts (`evaluate-alerts`, `digest`,
  `dedup_key`) and PagerDuty/Discord/Teams/Linear/Jira adapters (8 payload
  modes total) (`0047`).
- [x] Phase 9 (`v0.6.0`): `govulncheck` + Go/JS/Python AST reachability
  (`0049`), EOL/install-script/typosquat signals and opt-in OpenSSF Scorecard
  (`0049`), digest-pinned container image scanning via Trivy/Grype/Syft
  (`0050`).
- [x] Phase 10 (`v1.0.0`): SAML 2.0 SP, SCIM 2.0 provisioning, SIEM audit
  streaming (`0051`); posture trends & executive reporting, Ed25519-signed
  air-gap bundles (`hexu airgap`), production Helm chart
  `deployments/helm/hexu/` (`0052`).
- [x] Post-v1.0 fix (`0054`): widen `dependency_packages.ecosystem` and
  `repository_file_entries.config_type` CHECK constraints to the full Wave-2
  parser vocabulary (nuget/pub/docker/githubactions/terraform,
  docker-compose) and requeue failed parse/inventory jobs; production logs
  showed SQLSTATE 23514 retry loops on those manifests.
- [x] Post-v1.0 fix (`0053`): `jobs` INSERT trigger wakes runners via
  `pg_notify` for every enqueue path (push-scan, inventory, manifest parse,
  webhook, transactional notifications), not only `EnqueueJob`.
- [x] Phase 7 (`v0.4.0`) UI craft & docs elevation (schema through `0046`).

## Post-v1.0 operational follow-ups

- [x] Deploy external scan/update/agent workers to production (CT911,
  2026-12-15): scan worker as host systemd service (bubblewrap/podman
  sandbox, nested-container shim shipped), update/agent workers as
  Compose services with `ALLOW_APPLY=false`; end-to-end sandboxed scan
  verified on prod (67 findings). Remaining: exercise update/agent
  approval flows under real load and scanner/DB refresh cadence.
- [x] Private-registry credential brokering for remote container-image pulls
  (`0055`): lease-scoped grants (`registry_credential_grants`), broker
  endpoints on the scan-worker leg, engine env injection inside the
  sandbox, revocation on completion; secret never persisted or logged
  (see `docs/operations/workers.md`).
- [x] Background scheduled SIEM flush (`HEXU_SIEM_FLUSH_INTERVAL`, default
  5m on the leader tick; on-demand flush unchanged).
- [x] Exclusive XML C14n live-IdP interop for the SAML 2.0 SP: replaced the
  custom DOM normalization with spec Exclusive/Inclusive C14N + full
  XMLDSig verification (enveloped digest + SignedInfo signature),
  byte-verified against libxml2 including externally-signed assertions,
  and smoke-tested end-to-end against production with an independent
  libxml2/OpenSSL-signed assertion through the real ACS flow
  (2026-12-15; drill provider/user removed after verification).
- [x] Engine DB freshness on CT911: weekly `hexu-scanner-refresh.timer`
  re-runs the pinned ensure-* scripts and restarts the scan worker only
  when artifacts change.
- [x] Exercise apply phase on production (2026-12-15): plan approved,
  apply-capable worker with `ALLOW_APPLY=true` (temporarily) drove real
  Renovate to open PRs with brokered credentials; drill PRs closed and
  branches deleted, `ALLOW_APPLY=false` restored. Bugs found and fixed:
  WORK_DIR envs, tail-ring buffers, Renovate stdout diagnostics,
  `minimumReleaseAge` status-check aborts, evidence recovery via
  GitHub API (`pr_opened` end-to-end). Agent apply remains
  propose-phase on prod (no agent CLI deployed) - accepted operational
  limitation: deploying a real agent CLI adapter and exercising apply
  end-to-end requires production secrets/container access beyond this
  closeout lane; until then agent tasks stay propose-first and no apply
  is claimed or faked.
- [x] Update-worker dependency bumps exercised under real load (apply
  drill, PRs created/closed, evidence validated) and OSV/intelligence
  sync cadence verified in production (56 successful syncs/7d at last
  check); continuing as steady-state operations.
