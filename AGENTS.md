# HEXU agent notes

HEXU is a greenfield self-hosted dependency-intelligence control plane. Authoritative product brief: `/home/tdvorak/.t3/userdata/attachments/efb4c5f4-b27c-42d9-b7ad-57936fba0a17-9d0c820c-b1c2-4da6-ace6-08502aa99ec8-txt.txt`.

## Verification

- Backend: `just backend-test` (`go test ./...`, `go vet ./...`)
- Backend build: `just backend-build`
- Frontend: `just web-test` (`pnpm typecheck`, `pnpm lint`, `pnpm build`)
- Full local verification: `just test`
- Start PostgreSQL: `just compose-up`
- Run API: `just api`
- Run web dev server: `just web`

`/tmp` is small on this workstation. Go commands should use `GOTMPDIR=$PWD/.cache/go-tmp` and `GOCACHE=$HOME/.cache/go-build` as encoded in `justfile`.

## Current constraints

- Do not push. Local commits only for the initial milestone.
- No fake scan results, fake repository connections, or dead action buttons.
- HEXU must remain independently installable; KERN is a source of patterns, not a runtime dependency.
- Scanner/update execution must eventually run in isolated workers. The current job runner is control-plane-internal and intentionally executes only trusted orchestration jobs.
