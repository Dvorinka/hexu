# TORQ handoff — 2026-12-03

## Shipped

Initial greenfield foundation in `/home/tdvorak/Desktop/PROG+HTML/TORQ`:

- Go/Gin control-plane API with PostgreSQL/goose migrations.
- React/Vite app shell with TORQ identity, light/dark theme, dashboard, projects, jobs, integrations, settings, and explicitly labeled planned capability pages.
- GitHub App manifest registration/callback flow, encrypted PEM/webhook-secret storage, installation webhook processing, repository synchronization into real project rows.
- HMAC-verified durable webhook deliveries, duplicate-delivery guard, database-backed jobs with `SKIP LOCKED` and bounded retries.
- argon2id password auth, hashed sessions/API tokens, login rate limiting, CSRF origin checks, security headers, audit events.
- `torq` CLI: login/health/projects/jobs/connections.
- Deployment profile in `deployments/docker-compose.yml` and multi-stage `deployments/api.Dockerfile`.
- Research and architecture docs under `docs/`, including mandatory `docs/architecture/kern-reuse-analysis.md`.

## Validation performed

- `go test ./...` — passed.
- `go vet ./...` — passed.
- `pnpm typecheck` — passed.
- `pnpm lint` — passed (`oxlint`, zero warnings/errors).
- `pnpm build` — passed.
- `openapi-typescript` generation — passed with TypeScript 5.9.3.
- PostgreSQL 16 Docker migration smoke — migration `0001_init.sql` applied.
- Runtime smoke on `:18080` — `/healthz` 200, `/readyz` 200, login 200, authenticated `/auth/me` 200.

## Important decisions/gotchas

- TypeScript 7 is not used because `openapi-typescript` currently declares `typescript ^5.x` and crashes on TS 7 compiler APIs.
- Development secret fallback must be exactly 32 bytes; an earlier 31-byte default caused startup failure and was corrected.
- Compose publishes PostgreSQL on host port `15432` because port `5432` is already occupied on this workstation.
- KERN was used as an engineering pattern source only. TORQ has no runtime dependency on KERN.
- Renovate is AGPL-3.0-only; orchestration boundary requires care/legal review before embedding or commercial distribution.
- OSV aggregate data is mixed-license; intelligence records require source/license provenance.

## 2026-12-03 autonomous-loop checkpoint

Added:

- `docs/development/autonomous-loop.md`, `docs/development/execution-state.json`, `scripts/autonomy-lock`, and `scripts/verify`.
- T3 scheduled task `TORQ autonomous implementation loop`, every 30 minutes. It is unbound, resumes from repository state, uses the repo lock, and does not push.
- TORQ visual identity: hex-nut/rotor logo, self-hosted IBM Plex fonts, machined teal/brass light+dark themes, command-deck dashboard, connected count rail, responsive mobile layout, and redesigned login.
- Development API port moved to `18080` because workstation port `8080` is occupied by a non-TORQ service. Vite proxy, CLI defaults, env examples, compose host mapping, and config defaults were updated.

Validation since checkpoint:

- `./scripts/verify` passed after visual and port changes.
- Browser verification used local API + Vite on `18080/5173`; overview rendered and login succeeded. Desktop light/dark and mobile widths were inspected. Small responsive/grid corrections were made after inspection.
- The delegated `repository-file-inventory` lane was reviewed, repaired, validated and merged into the local inventory branch. It is ready for local merge back to `main` after final ledger commit.


## 2026-12-04 repository inventory checkpoint

Added migration `0002_repository_inventory.sql` plus inventory implementation:

- `repository_snapshots` stores org/project-scoped commit+tree snapshots with truncation/error evidence and derived entry/manifest/lockfile counts.
- `repository_file_entries` stores immutable per-snapshot tree entries with blob SHA, size, mode, ecosystem and manifest/lockfile classification.
- GitHub installation clients resolve repository default branch, branch head commit/tree and recursive git trees without executing repository or package-manager code.
- Repository synchronization enqueues deduplicated `project.inventory` jobs; active-job dedupe uses a partial unique index and retries the completion race.
- `GET /api/v1/projects/:id/inventory` exposes the latest observed snapshot and dependency-file entries. OpenAPI and generated TypeScript types are synchronized.
- Manifest detection covers npm/pnpm/yarn/bun, Go, Cargo, Python packaging, Pub, Maven/Gradle/SBT, RubyGems, Composer and NuGet file names. Detection is discovery metadata only; parsing is still intentionally absent.
- Refreshes of a previously seen commit/tree update `updated_at`; latest-inventory reads order by observation time rather than first insertion time.

Validation for this checkpoint:

- `./scripts/verify` passed in the inventory worktree.
- `./scripts/verify --runtime` passed; PostgreSQL applied migration 2 and contains the inventory tables/indexes.
- No browser verification was required for this slice because it adds API/backend inventory plumbing only; the operator-facing project detail page is the next ledger item.


## 2026-12-04 project detail inventory UI checkpoint

Added `/projects/:id` using the real projects and inventory APIs:

- Repository rows now navigate to project detail pages instead of making the repository name only an external link.
- Project detail shows provider synchronization metadata, latest observed snapshot, commit/tree evidence, truncation state, entry/manifest/lockfile counts, and dependency-file paths with ecosystem/kind/size/blob evidence.
- Missing projects, missing snapshots, and snapshots without dependency files use explicit empty states; no parsing or scanner data is fabricated.
- Browser verification used a disposable `torq_ui_verify` database with bootstrap login and clearly named fixture rows. Populated and empty inventory states were checked; the disposable database was dropped afterward.
- Desktop `1280x800` and iPhone SE `375x667` inspection passed after fixing mobile page-header wrapping and responsive dependency-table columns.

Validation for this checkpoint:

- `pnpm typecheck` and `pnpm lint` passed during iteration.
- `./scripts/verify --runtime` passed after the final UI state.


## 2026-12-04 manifest blob ingestion checkpoint

Added migration `0003_manifest_blob_ingestion.sql` plus controlled ingestion:

- `repository_blobs` stores immutable, org-scoped provider blob bytes only after size, decoded-size, SHA-256, and git object-id validation. Blob content is never serialized through the API.
- `manifest_file_ingestions` stores per-file fetched/skipped/error evidence, byte limits, blob references, parse job links, and honest parser handoff state.
- Inventory now fetches only detected manifest/lockfile blobs, sequentially and under `TORQ_MANIFEST_MAX_BYTES` (default 4 MiB, bounded 16 KiB–8 MiB). Known-oversized files are skipped before download; no package-manager/repository code executes in `torq-api`.
- Parse handoff jobs are deduplicated while queued/running and complete as `deferred` until `dependency-parser-foundation` exists; no dependency rows are fabricated.
- Snapshot refreshes now preserve stable file-entry ids through set-based upserts because ingestion rows reference them.
- Project detail shows ingestion counts, per-file state/error evidence, SHA-256 provenance, and parser handoff. Mobile dependency rows are carded rather than clipped; the theme bootstrap moved to CSP-compatible `/theme.js`.

Validation for this checkpoint:

- `./scripts/verify` passed.
- `./scripts/verify --runtime` passed after the final UI/static-serving changes.
- Disposable PostgreSQL integration validated migration 3, stable entry ids on repeated snapshots, content-addressed dedupe, corrupt-digest rejection, ingestion views, and parse-job enqueueing.
- Browser verification used disposable `torq_ui_verify` fixture data. Desktop `1440x1000` and mobile `390x844` populated states covered fetched/deferred, skipped, error, and pending rows; empty-inventory state passed at both widths. The mobile table defect was fixed and re-inspected. The disposable API process/database were removed afterward.

## 2026-12-04 dependency parser foundation checkpoint

Added migration `0004_dependency_inventory.sql` plus the first normalized dependency inventory slice:

- `dependency_packages` stores org-scoped canonical package identities keyed by Package URL. `dependency_occurrences` stores per-file observations tied to project, snapshot, immutable file entry, ingestion, parser version, locator, requirement, resolved version, integrity, relationship, scope and structured evidence.
- `internal/deps` performs pure static parsing only. Supported high-confidence inputs are npm `package-lock.json`/`npm-shrinkwrap.json`/`package.json`, Go `go.mod`/`go.sum`, Python `requirements*.txt`/`requirements.in`/`Pipfile.lock`/`poetry.lock`/`uv.lock`/`pdm.lock`, and Cargo `Cargo.toml`/`Cargo.lock`.
- Package-manager code is not executed. Non-registry, workspace/path/git-backed, malformed or otherwise ambiguous entries are skipped with parser warnings when the file itself does not prove a canonical registry package identity. Unsupported formats terminate as `unsupported` rather than retrying or fabricating rows.
- Parse jobs validate both SHA-256 and git object identity before parsing, replace occurrences transactionally for retry safety, clear stale rows on terminal errors, and store parser warnings/detail separately from terminal parser errors.
- `GET /api/v1/projects/:id/inventory` now includes parser detail/counts, portfolio-in-snapshot dependency summaries, bounded dependency occurrence pages, and per-ingestion row counts. OpenAPI and generated TypeScript types are synchronized.
- Project detail now shows normalized dependency rows with PURLs, versions, relationships, scopes, source files and evidence, plus per-file parser detail and normalized-row counts. The planned dependency-inventory copy no longer claims that no rows exist.

Validation for this checkpoint:

- `./scripts/verify` passed.
- `./scripts/verify --runtime` passed; migration 4 applied cleanly to PostgreSQL.
- Disposable PostgreSQL fixture integration exercised real parse jobs end to end: 3 files parsed, 1 unsupported, 6 canonical packages and 6 occurrences across golang/npm/pypi; invalid pagination returned 400. The disposable database/API/web processes were removed afterward.
- Browser verification used the same fixture through Vite. Desktop and mobile normalized-dependency and dependency-file states were inspected; mobile cards remained readable and browser console errors were absent.

## 2026-12-04 scan worker contract checkpoint

Added `internal/scancontract` and `docs/architecture/scan-worker-contract.md`:

- `torq.scan.v1` is a pure contract package. It does not execute scanners, schedule scans, persist scan requests, or fabricate scanner capability.
- Work envelopes require immutable targets, exact engine/version/config provenance, canonical input digests, bounded input artifacts, explicit timeout, lease/heartbeat metadata, priority, attempt, organization/project identity, and idempotency keys.
- Artifact references are content-addressed and reject inline/URL/credential-bearing or path-traversing references. Input, input-SBOM, raw output, normalized output, log, and error artifact kinds are represented.
- Isolation is mandatory: disposable workspace, read-only root filesystem, no-new-privileges, bounded output/artifacts/memory/PIDs, explicit credential mode, and explicit network policy. Controlled egress accepts only bare lowercase hostnames.
- Cancellation notices and terminal result envelopes validate the success/failure/cancellation invariants. Successful scans require immutable raw and normalized artifacts; failed scans require structured errors; cancelled scans require reasons.
- Input digests are stable across artifact/egress ordering and retry metadata, but change when scan-relevant input changes.

Also added root `TODO.md` as the human-readable implementation roadmap/execution ledger. Future milestones must update `TODO.md`, `docs/development/execution-state.json`, and this handoff together. `docs/development/autonomous-loop.md` now requires reading and maintaining all three.

Validation for this checkpoint:

- `./scripts/verify --runtime` passed.
- `internal/scancontract` unit tests passed, including digest stability, unsafe artifact rejection, immutable target enforcement, mandatory isolation, controlled egress validation, cancellation validation, and terminal output invariants.

Scanner persistence, worker registration, credential brokering, object storage, scanner binaries, and scan findings remain intentionally absent. They belong to later scan persistence/adapters milestones.


## 2026-12-04 control-plane restyle checkpoint

Replaced the initial machined teal/brass interface with the visual system documented in `docs/product/visual-system.md`:

- New geometric Q logo and favicon: dependency loop, torque-vector tail, central pivot. The previous hex-nut/gear-like direction is gone.
- Self-hosted Space Grotesk interface typography and JetBrains Mono data typography; IBM Plex was removed.
- Graphite, near-monochrome light/dark themes with cyan reserved for evidence/brand motion, blue for live work, red for faults.
- Persistent grouped left rail on desktop: Operate, Inventory, Risk, Automation, with Settings/operator identity pinned below. Mobile uses a bounded grouped menu.
- Overview now centers on an explicit evidence pipeline: implemented provider/inventory/parser stages, contracted isolated scanning, and planned intelligence/remediation. This is implementation truth, not fabricated scan data.
- Projects, jobs, and integrations now include real count rails derived from loaded API state. Jobs copy explicitly states that metrics reflect the latest 100 rows; integrations labels recent webhook faults as recent.
- Login, panels, tables, forms, status chips, empty states, mobile navigation, and responsive dependency cards were restyled as one system.
- `.playwright-mcp/` was added to `.gitignore` for local browser-verification artifacts.

Validation for this checkpoint:

- `./scripts/verify --runtime` passed.
- Browser verification used disposable `torq_restyle_verify` PostgreSQL data and fixture inventory/dependency rows. Desktop light/dark overview, login, projects, and project detail were inspected, plus mobile dark overview/menu/project detail. Browser console had no errors after authentication.
- A route sweep checked 12 routes at desktop `1440x1000` and mobile `390x844`: 24 route/viewport combinations had no horizontal overflow.
- The disposable browser, API, Vite process, and database were removed afterward.

One mobile defect was found during inspection — long repository names clipped in project detail headers. It was fixed by allowing the page-header body to shrink to the viewport and re-verified with no document overflow.


## 2026-12-04 scan runtime foundation checkpoint

Implemented the trusted control-plane half of scanning in migration `0005_scan_runtime.sql`, `internal/store/scans.go`, and `internal/api/handlers_scans.go`; documented in `docs/architecture/scan-runtime.md`.

- Scan workers register per org with one-time opaque `torq_scanworker_` tokens; PostgreSQL stores only SHA-256 token hashes. Registration requires valid declared `capabilities.scan_types`.
- Scan requests persist immutable `torq.scan.v1` intent: target, exact engine provenance, isolation, input digest, idempotency key, priority, timeout, and input artifact references. Duplicate idempotency returns a controlled 409.
- Claiming is capability-aware and atomic with `FOR UPDATE SKIP LOCKED`. It creates one leased run and seals/persists the exact immutable work envelope.
- Heartbeats renew leases using the server-stored timeout, not worker-supplied duration. Operator cancellation is visible on heartbeat. Terminal result envelopes validate identity, digest, active lease, exact engine evidence, status invariants, and artifact kind labels before persisting atomically with output references.
- The trusted internal job runner now reconciles expired leases. Cancellation requested before expiry becomes `cancelled`; otherwise expiry becomes `failed` with no result envelope rather than fabricated scanner evidence.
- Artifact rows are references only. Object bytes, a real object-store backend, credential broker implementation, scanner binaries/adapters, findings model, and scan UI remain absent by design.

Live PostgreSQL verification covered worker registration, scan queueing, capability mismatch not being claimed, duplicate idempotency conflict, claim envelope issuance, heartbeat renewal, operator cancellation propagation, terminal cancellation persistence, controlled failure result persistence, and lease-expiry reconciliation.

Runtime inspection exposed and fixed three important defects before completion: workers could originally influence lease duration; result artifact kinds were not constrained to their envelope fields; and lease-expiry reconciliation performed inside a conflicting transaction could be rolled back. The reaper is now independent and verified.


## 2026-12-04 OSV adapter normalization checkpoint

Started `scanner-adapters` with the first truthful worker-side slice in `internal/scanner/osvscanner`; documented in `docs/architecture/scanner-adapters.md`.

- `SourceCommand` validates `torq.scan.v1` and plans only an OSV-Scanner v2 dependency source scan: repository-snapshot target, exact `osv-scanner` engine identity, controlled egress including `api.osv.dev`, and explicit JSON output path. It does not execute a process.
- `Normalize` converts OSV JSON to deterministic `torq.scan.normalized.v1`: package evidence, Package URLs, finding aliases/groups/severity/fixed versions/call analysis, warnings, stable ordering, and duplicate-row evidence merging.
- Fixture tests cover documented OSV output shape with extra raw fields, duplicate sparse rows, grouped GHSA/GO aliases, npm scoped-package PURL encoding, malformed input, and missing identity warnings.
- End-to-end scanning remains impossible and unclaimed: artifact-byte storage/download/upload, snapshot materialization, isolated worker executable, exact config materialization, engine version verification, and findings persistence are still missing.


## 2026-12-04 next-agent scan execution handoff

A detailed no-chat-history implementation brief now exists at `docs/development/next-agent-scan-execution.md`. It defines the correct next sequence: artifact byte plane first, manifest-only repository snapshot materialization second, isolated scan worker executable third. Do not jump directly to running OSV-Scanner; the current scan targets and artifact references do not yet resolve to bytes.


## 2026-12-04 artifact byte plane checkpoint

Implemented the first honest artifact byte backend in `internal/artifacts`, wired through `TORQ_ARTIFACT_DIR`, Compose, OpenAPI, and the scan worker API. This completes the prerequisite called out by `docs/development/next-agent-scan-execution.md`; it does not implement scanner execution or snapshot materialization.

- Control-plane artifact bytes live outside PostgreSQL under a configurable local root. Writes are bounded at declared size plus one byte, fsynced, atomically published, private (`0600`/`0700`), digest/size verified, immutable for conflicting bytes, and idempotent for identical retries. `os.Root` confinement plus contract key validation rejects traversal, absolute paths, uppercase keys, repeated separators, backslashes, and non-regular final objects. `object-store` remains explicitly unsupported.
- Scan input artifact references must be organization-namespaced and must already verify before scan request persistence. Workers can download only exact key/digest pairs present in their active leased work envelope. Output uploads require the active lease, raw/normalized/log kind, run-scoped key namespace, declared digest/size, and the leased artifact byte limit.
- Successful terminal results are rejected before persistence if referenced raw or normalized bytes are missing, corrupt, wrongly sized, wrongly digested, outside the run namespace, or use the unimplemented object-store backend. Only after byte verification does `CompleteScanRun` persist result and artifact references atomically.
- No schema migration was required. Compose now uses a persistent `torq-artifacts` volume. This is a local control-plane byte plane suitable for the self-hosted development slice; it is not a distributed object-store service.

Validation for this checkpoint:

- `./scripts/verify --runtime` passed.
- Focused artifact tests covered digest mismatch, short and oversized inputs, traversal/unsafe keys, immutable overwrite behavior, missing objects, tamper detection, unsupported storage, exact round trips, and private permissions.
- Live PostgreSQL verification covered exact leased input download, wrong-digest input rejection, cross-worker upload/download rejection, digest/size/traversal/foreign-namespace upload rejection, missing normalized output terminal rejection, continued active lease after that rejection, verified output upload, successful terminal persistence, and operator-visible artifact metadata.

The next slice is manifest-only repository snapshot materialization. Do not implement `cmd/torq-scan-worker` before workers can honestly materialize the immutable snapshot input.

## 2026-12-04 manifest-only snapshot materialization checkpoint

Implemented worker-scoped repository-snapshot input reconstruction without provider credentials or database access in the worker.

- `GET /api/v1/scan-worker/runs/:id/materialize` requires the run's active lease and a `repository-snapshot` target. The server verifies org/project/snapshot identity, exact target commit SHA, non-truncated inventory, complete fetched manifest/lockfile ingestion state, immutable git blob integrity, and the leased aggregate artifact byte bound.
- The response is a deterministic tar stream containing regular files only: sorted repository-relative paths, fixed mode/time, exact manifest and lockfile bytes, no symlinks, devices, or provider checkout. Partial inventory is rejected with `materialization_incomplete` rather than silently scanning a subset.
- This is intentionally manifest-only reconstruction using `repository_file_entries`, `manifest_file_ingestions`, and `repository_blobs`. It is suitable for the initial OSV dependency-scanning path, but it is not a full repository archive and does not execute scanner code.

Validation for this checkpoint:

- `./scripts/verify --runtime` passed.
- Focused tar tests covered deterministic ordering, regular-file-only output, exact contents, traversal rejection, duplicates, and size mismatch.
- Live PostgreSQL verification inserted immutable snapshot/blob/ingestion fixtures, claimed the scan, fetched identical materialization twice, validated exact tar members and bytes, and rejected access by a different worker.

The next slice is `cmd/torq-scan-worker` with honest process-level development isolation clearly labeled. Production isolation remains a separate runtime-backend design.

## 2026-12-04 scan worker executable checkpoint

Implemented `cmd/torq-scan-worker` and completed the first real end-to-end scanner execution path. This is a narrow verified slice, not general production scanning.

- The worker loads its token from environment or a group/other-unreadable JSON config, claims and independently validates `torq.scan.v1` work, enforces exact OSV-Scanner `2.3.1`, and enforces the explicit default-config digest (`sha256("{}")`). Arbitrary engine configuration materialization remains absent.
- Lease supervision starts before input preparation. Heartbeats renew server-owned leases, operator cancellation cancels execution, heartbeat failure cancels execution, and a watchdog follows the latest server-returned lease expiry. The worker cannot choose its own timeout.
- The worker downloads the digest-verified manifest-only tar, rejects unsafe/non-regular/duplicate/oversized entries, extracts into a private disposable directory, executes adapter argv with `os/exec` and no shell, caps stdout/stderr, bounds output artifacts, normalizes OSV JSON, uploads raw/normalized/log evidence, and submits the terminal envelope.
- OSV exit `0` is clean success; exit `1` is successful evidence with vulnerability matches. Other exits currently fail honestly, including `128` for no packages found.
- The adapter defect was corrected after live execution: OSV-Scanner `2.3.1` requires `--output`, not `--output-file`. Runtime proof uses the real pinned engine, not a test double.

Validation for this checkpoint:

- `./scripts/verify --runtime` passed.
- Focused tests covered safe tar extraction, traversal/absolute/duplicate rejection, exact engine version matching, and output caps.
- Live verification registered/claimed real scan work, materialized fixture dependency files, executed pinned OSV-Scanner `2.3.1` against `github.com/gogo/protobuf v1.3.1`, contacted `api.osv.dev`, uploaded digest-verified artifacts, persisted terminal success, and confirmed normalized evidence for the fixture package.

Isolation truth: this is process-level development isolation only. It does not enforce network egress restrictions, read-only root filesystem, no-new-privileges, memory limits, or PID limits. Do not represent it as production isolation. The next scanning slice should be production isolation design/implementation or findings persistence; scan scheduling UI, Syft/Grype/Trivy, object-store backend, and credential broker remain absent.

## 2026-12-04 real-input scan hardening checkpoint

Direct real-engine probing exposed two fixture-blind defects before they became false scan claims. First, OSV-Scanner found no package sources when input lived under a hidden workspace such as `.cache`; the adapter now passes `--no-ignore`, and runtime verification intentionally places the worker workspace under `.cache`. Second, manifest-only input is not a full source checkout, so package-manager transitive resolution would be misleading and toolchain-dependent; the adapter now passes `--no-resolve`. Normalized evidence also rewrites workspace-local absolute scanner paths into stable repository-relative paths while immutable raw output remains unchanged.

Direct upstream probes covered Gin `v1.7.7` `go.mod`/`go.sum` and OWASP NodeGoat `package-lock.json` (1091 package rows, approximately 2.3 MiB raw output). These were direct engine probes, not yet automated end-to-end TORQ scans. The durable scanning roadmap is `docs/development/scanning-roadmap.md`; next implementation focus is S1 automated real-manifest matrix, then S2 production isolation.

Validation: `./scripts/verify --runtime` passed.

## 2026-12-04 S1 real-manifest correctness checkpoint

Completed the automated real-input correctness matrix. This is end-to-end TORQ worker evidence, not direct engine probing.

- `scripts/real-manifest-matrix.json` pins four upstream cases by immutable commit, tree SHA, file path, and file SHA-256: Gin `v1.7.7` `go.mod`/`go.sum`, OWASP NodeGoat `package-lock.json`, pypa/pipenv `Pipfile.lock`, and BurntSushi/ripgrep `Cargo.lock`.
- `./scripts/verify --runtime` now downloads or cache-validates those exact bytes, inserts immutable snapshot/blob evidence, queues real scans, lets `cmd/torq-scan-worker` claim/materialize/execute/upload/terminate, and verifies raw, normalized, and execution-log artifacts. The worker workspace remains under hidden `.cache`, so the matrix also exercises `--no-ignore` in the real path.
- Measured through the worker: Go exit `1`, 21 packages, 196 findings, raw 1,069,877 bytes; npm exit `1`, 1091 packages, 345 findings, raw 2,531,145 bytes; Python exit `0`, 85 packages, 0 findings, raw 18,454 bytes; Cargo exit `0`, 64 packages, 0 findings, raw 10,593 bytes. Exact findings/output sizes are measurements only because OSV data evolves; immutable input hashes and minimum package counts are the stable assertions.
- The adapter now passes `--all-packages` because OSV JSON otherwise omits package rows without vulnerability matches. Normalized empty package/finding arrays encode as arrays rather than `null`.
- OSV exit `128` semantics are decided: when accompanied by `No package sources found`, it means no raw scan JSON exists, so the worker records non-retryable `scanner_no_package_sources` failure rather than fabricating a successful empty scan. Other nonzero exits remain `scanner_exit` failures.
- Focused regression coverage now includes malformed/empty output, partially parseable rows, oversized raw output, duplicate `go.mod`/`go.sum` rows, stable repository-relative paths, and exit-128 classification.

Validation: `./scripts/verify --runtime` passed. S1 is complete for this matrix. Production isolation remains absent and is the next scanning milestone (S2); do not claim production scanning until egress, filesystem, privilege, memory, PID, cancellation, and breakout behavior are enforced and verified.

## 2026-12-04 S2 production isolation design checkpoint

Completed the design phase for production scan isolation. This is deliberately documentation and capability evidence only; no production isolation is implemented yet.

- Host probes confirmed the required primitives: bubblewrap, unprivileged user/network namespaces, `slirp4netns`, namespace-local `nft` rules, and `systemd-run --user --scope` memory/task limits. A probe namespace allowed only the intended proxy port on `10.0.2.2` and blocked external TCP plus other host ports.
- `docs/development/scan-isolation-design.md` selects bubblewrap over the Docker socket for the static OSV binary. The design requires synchronized namespace setup, a loopback CONNECT-only proxy for `api.osv.dev:443`, default-drop namespace egress, a minimal read-only filesystem, non-root/no-new-privileges execution, disabled nested user namespaces, cgroup memory/PID limits, exact cancellation cleanup, and automated breakout verification.
- Rootless Podman remains a possible later backend for image-dependent scanners, but it is not the first implementation path.
- Production isolation must not be claimed until egress, filesystem, privilege, memory, PID, cancellation, cleanup, and breakout probes all pass through the real worker path and the S1 matrix still passes.

Validation: design documentation plus host capability probes only. No scanning behavior changed in this slice.

## 2026-12-04 S2 egress proxy checkpoint

Implemented the first concrete production-isolation component in `internal/scanworker/egressproxy.go`. It is not wired into scans yet.

- Loopback-only CONNECT proxy with exact allowlisted host/`443` matching; initial intended target is `api.osv.dev:443`.
- Ordinary HTTP proxy requests, disallowed hosts, non-443 ports, IP literals including metadata addresses, malformed targets, and unsafe allowlist entries are rejected.
- Concurrent tunnels are capped, tunnel deadlines are applied, and proxy shutdown closes active hijacked tunnels.
- Focused tests cover rejection behavior, successful end-to-end tunnel bytes, unsafe allowlist entries, and active-tunnel cleanup.

Validation: `./scripts/verify --runtime` passed. This does not change scan execution and does not provide production isolation. Namespace setup, nft enforcement, filesystem isolation, cgroup scopes, cancellation cleanup, and breakout verification remain absent.

## 2026-12-04 S2 bubblewrap isolation backend checkpoint

Implemented and verified an opt-in enforced isolation backend for the narrow OSV slice (`TORQ_SCAN_WORKER_ISOLATION_BACKEND=bubblewrap`, supervisor `cmd/torq-sandbox`, `internal/scanworker/sandbox.go`). Full description and residual gaps: `docs/architecture/scan-worker.md`; gate results table: `docs/development/scan-isolation-design.md`.

- Worker preflight fails closed; no fallback to development execution. `development` is still the default.
- Probes run a static test binary as the scanner through the real backend: egress blocked except proxy-allowlisted `api.osv.dev:443`, read-only root, `noexec` workspace, zero capabilities, no nested userns, cgroup memory/PID limits enforced, OOM kills detected (`scanner_oom_killed`, because bwrap reports exit 1 which OSV uses for "vulns found"), cancel/deadline leaves no processes/scopes.
- Bugs found by the probes and fixed: bwrap root tmpfs was writable (added `--remount-ro /`), `/tmp` tmpfs was executable (removed; `TMPDIR=/work/tmp`), workspace was executable (noexec bind in the supervisor mount namespace).
- S1 matrix now runs under both backends in `scripts/verify --runtime`; package evidence is identical. Raw JSON differs by tens of bytes (paths `/work/input`).
- Gotcha: long verification must run detached (`setsid nohup`), or the tool shell kills it.
- Residual gaps: no seccomp, bounding set unreduced, no disk/CPU quota, host `/usr` visible read-only, Linux/rootless only.

## 2026-12-04 S3 findings persistence checkpoint

Normalized OSV evidence is now persisted and queryable (migration `0006_scan_findings.sql`, `internal/store/findings.go`, `internal/api/scan_evidence.go`, `internal/api/handlers_findings.go`). Full rules, merge semantics, and API: `docs/architecture/scan-findings.md`.

- `CompleteScanRun` takes `*ScanEvidenceInput`; a succeeded result cannot be stored without evidence. The handler re-hashes the normalized artifact, decodes it strictly, and rejects inconsistent output with 422 (run stays active).
- Findings are per `(package purl, vulnerability id, source path)`; no cross-manifest or cross-run merging. Fixed an S1 bug where the normalizer deduped by purl+id only and lost the second manifest's source path.
- `GET /projects/:id/findings` with `evidence: null` means *unscanned*, never *clean*.
- `scripts/verify_scan_artifacts.py` asserts persisted rows equal the normalized artifact for all four ecosystems under both backends, and that bad normalized artifacts are rejected.
- Not done: scan UI (S4), history/diff, triage/suppression, severity normalization, store-level Go tests against a disposable Postgres (still only runtime-smoke coverage).

## 2026-12-04 S4 scan operations UI checkpoint

Operators can now run and inspect OSV dependency scans from the UI (`docs/development/scanning-roadmap.md` S4).

- `POST /projects/:id/scans` (admin) queues the pinned OSV scan for the latest complete snapshot; engine/config/isolation are server-owned (`osvscanner.PinnedVersion`, `DefaultIsolation`). 404 unknown project; 409 for no/incomplete snapshot, no dependency files, or an already active scan (`scan_request_id` returned).
- `GET /scan-requests/:id` now includes a secret-free `runs` projection (attempts, errors, summary; no lease id or envelopes).
- UI: `/scans`, `/scans/:id`, `/vulnerabilities`, project-page scan panel. Unscanned is shown as unscanned, requested isolation is labelled a contract, and no artifact download is offered because no endpoint exists.
- `scripts/verify_scan_artifacts.py` covers the start path (404/409/succeeded run/runs projection) under bubblewrap. `TORQ_VERIFY_KEEP_FIXTURE=1` keeps the fixture for manual UI inspection.
- Follow-up: operator artifact download (digest re-verified before streaming, attachment-only, allowlisted content type), scan-to-scan findings diff `GET /scan-requests/:id/diff` (previous persisted scan of the same project; capped lists with exact totals), and a recent-scans list on the project page. Runtime matrix verifies downloads and exact diff totals.
- Not done: triage/suppression, scheduling.

## Pending queue

1. Multi-installation and repository-selection management polish.
2. Provider abstraction hardening before GitLab/Gitea/Forgejo.
3. Triage/suppression on top of S4; the OSV worker path, S1 matrix, opt-in S2 bubblewrap backend, and S3 findings persistence exist, but S2 residual gaps, Syft/Grype/Trivy, scan UI, object-store backend, and brokered credentials remain absent.
4. Object-store artifact backend and credential broker implementation; local control-plane artifact bytes now exist, but brokered credentials do not.
5. Renovate orchestration design and AGPL boundary review.
6. OSV/GHSA/NVD/KEV/EPSS intelligence syncers with license-aware storage.
7. MCP read-only interface and CLI expansion.
8. OpenAPI parity tests and DB-backed store integration tests.

## Environment state

- Local Docker container `torq-postgres` is running with database `torq` on host port `15432`.
- No remote was created; do not push.
- No secrets were committed. `.env` is ignored; `.env.example` contains development placeholders only.
