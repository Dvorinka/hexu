# HEXU agent notes

HEXU is a greenfield self-hosted dependency-intelligence control plane. See [docs/product/roadmap.md](docs/product/roadmap.md) and architecture documentation under [docs/](docs/).

## Verification

- Backend: `just backend-test` (`go test ./...`, `go vet ./...`)
- Backend build: `just backend-build`
- Frontend: `just web-test` (`pnpm typecheck`, `pnpm lint`, `pnpm build`)
- Full local verification: `just test`
- Start PostgreSQL: `just compose-up`
- Run API: `just api`
- Run web dev server: `just web`

Go commands use `GOTMPDIR=$PWD/.cache/go-tmp` and `GOCACHE=$HOME/.cache/go-build` as encoded in `justfile` to keep temp build directories inside the workspace cache.

## Current constraints

- No fake scan results, fake repository connections, or dead action buttons.
- HEXU must remain independently installable; KERN is a source of patterns, not a runtime dependency.
- Scanner/update execution must eventually run in isolated workers. The current job runner is control-plane-internal and intentionally executes only trusted orchestration jobs.
