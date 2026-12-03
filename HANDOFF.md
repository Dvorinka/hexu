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

## Pending queue

1. Multi-installation and repository-selection management polish.
2. Provider abstraction hardening before GitLab/Gitea/Forgejo.
3. Repository file snapshot ingestion and manifest/lockfile discovery.
4. Isolated scan/update worker contract; never execute untrusted repository/package code in `torq-api`.
5. Syft/OSV-Scanner/Grype/Trivy adapters and normalized dependency inventory.
6. Renovate orchestration design and AGPL boundary review.
7. OSV/GHSA/NVD/KEV/EPSS intelligence syncers with license-aware storage.
8. MCP read-only interface and CLI expansion.
9. OpenAPI parity tests and DB-backed store integration tests.
10. Browser/visual verification. T3 preview workflow preferred because this workstation has historical Playwright/Chrome issues.

## Environment state

- Local Docker container `torq-postgres` is running with database `torq` on host port `15432`.
- No remote was created; do not push.
- No secrets were committed. `.env` is ignored; `.env.example` contains development placeholders only.
