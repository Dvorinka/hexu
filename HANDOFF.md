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

## Pending queue

1. Multi-installation and repository-selection management polish.
2. Provider abstraction hardening before GitLab/Gitea/Forgejo.
3. Isolated scan/update worker contract; never execute untrusted repository/package code in `torq-api`.
4. Syft/OSV-Scanner/Grype/Trivy adapters and normalized dependency inventory.
5. Renovate orchestration design and AGPL boundary review.
6. OSV/GHSA/NVD/KEV/EPSS intelligence syncers with license-aware storage.
7. MCP read-only interface and CLI expansion.
8. OpenAPI parity tests and DB-backed store integration tests.

## Environment state

- Local Docker container `torq-postgres` is running with database `torq` on host port `15432`.
- No remote was created; do not push.
- No secrets were committed. `.env` is ignored; `.env.example` contains development placeholders only.
