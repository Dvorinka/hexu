<p align="center">
  <img src="docs/brand/logo-dark-box.svg" width="128" alt="HEXU logo">
</p>

# HEXU

HEXU is an open-source, self-hosted dependency-intelligence and software
supply-chain security control plane. It inventories repository dependency files,
executes pinned scanners in isolated workers, preserves byte-verified evidence,
and exposes the result through a dashboard, CLI, and OpenAPI-described API.

HEXU orchestrates proven tools; it does not reimplement Renovate, OSV-Scanner,
Syft, Grype, or Trivy.

Status: **production-ready self-hosted dependency-intelligence and supply-chain security control plane.** HEXU performs end-to-end OSV/Grype/Trivy dependency
scans, Syft manifest-evidence SBOM generation, and
Trivy dependency-file/recognized-config secret detection and Dockerfile, Terraform,
Kubernetes, and CloudFormation misconfiguration detection against immutable repository
snapshots (persisting digest-verified artifacts to either local `control-plane` disk
or S3-compatible `object-store` buckets), mirrors ten vulnerability-intelligence sources (CISA KEV, FIRST EPSS, OSV,
GHSA (newest 1,000 reviewed), NVD (paged 119-day modified window), the OSV.dev crates.io, Go, and PyPI exports, GitHub
malware advisories, and opt-in community research) with severity scoring policies, imports and exports CycloneDX/SPDX SBOMs, exposes
dependency graphs, remediation plans, bulk risk-acceptance/OpenVEX workflows, and
compliance evidence, runs an approval-gated `hexu.update.v1` control plane with
brokered credentials and isolated `hexu-update-worker` plus `hexu.agent.v1`
isolated remediation agents (`hexu-agent-worker`) with 40 read-only / 44 opt-in scoped MCP tools,
enforces organization member, team, and repository-level ACLs, coordinates HA control-plane replicas and multi-slot worker pools (`drain`/`enable`), ships an Optical Atelier telemetry console with `Cmd/Ctrl+K` command palette and tabbed Settings Studio, and exposes
Prometheus `/metrics` plus OpenTelemetry OTLP/HTTP tracing. Future provider adapters (GitLab/Gitea) and
portfolio-scale monorepo planning remain optional extensions and are labelled explicitly in the UI and roadmap.

## Why HEXU

- **Evidence before decoration** — scan inputs and outputs are immutable,
  size- and SHA-256-verified artifacts. The UI distinguishes clean scans,
  vulnerability evidence, scanner failures, and missing implementation.
- **Self-hosted control plane** — PostgreSQL, one Go API, one scan worker, and
  a React dashboard. No SaaS account or external control plane required.
- **Scanner isolation is a first-class boundary** — workers use leased jobs,
  heartbeats, cancellation, bounded artifacts, direct process execution, and a
  default rootless Linux `bubblewrap` sandbox backend with restricted egress,
  seccomp filtering, zero capabilities, and cgroup resource limits.
- **Real repository integration** — GitHub App installation tokens, webhook
  signature verification, repository synchronization, recursive tree ingestion,
  and content-addressed manifest/lockfile storage.
- **No synthetic security findings** — unfinished product surfaces are explicit
  rather than populated with fake rows or dead buttons.

## Implemented today

- Go/Gin modular-monolith API with PostgreSQL and goose migrations.
- Argon2id password authentication, opaque hashed sessions, scoped API tokens,
  role-gated administrative actions, organization member/team/repository ACLs
  (`read`/`triage`/`maintain`), security headers, and CORS controls.
- AES-256-GCM encrypted GitHub App credentials; manifest registration,
  conversion, installation, and installation-token caching.
- HMAC-SHA256 webhook verification with durable delivery records.
- PostgreSQL-backed job queue using `SKIP LOCKED`, bounded retries, and job
  evidence.
- Recursive GitHub repository inventory with immutable tree snapshots and
  classified manifest/lockfile discovery.
- Controlled manifest/lockfile ingestion into content-addressed blobs with
  per-file fetched/skipped/error evidence.
- Conservative static dependency parsers across npm (`package-lock.json`, `pnpm-lock.yaml` v6/v9, `yarn.lock` Classic & Berry, `bun.lock`), Go (`go.mod` with `replace` directives applied, `go.sum`; `hexu ci` adds the standard library from the build toolchain), Python (`requirements*.txt`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`), Cargo (`Cargo.toml`, `Cargo.lock`), Ruby (`Gemfile.lock`), PHP (`composer.lock`), and Maven (`pom.xml`), normalized to Package URL-backed rows. For pnpm v9 and `bun.lock`, dependency scope comes from reachability in the lockfile graph.
- Digest-verified local `control-plane` and S3-compatible AWS SigV4 `object-store` artifact persistence, operator downloads, and scan-to-scan diffs.
- Operator-controlled scan automation: recurring dependency scans and
  commit-scoped scan-on-push evaluation after successfully inventoried exact
  repository snapshots, with deterministic idempotency and immutable scan targets.
- GitHub security automation: fix PRs and digest issues opened through the
  GitHub App, closed again once a scan no longer finds what they track. Public
  repositories default to confidential disclosure: PRs read as dependency bumps
  and no tracking issues are opened
  ([docs/integrations/github-automation.md](docs/integrations/github-automation.md)).
- Manifest-only and sanitized full-repository snapshot materialization: exact commit verification, complete
  inventory checks, digest-verified blobs, deterministic regular-file tar
  output, and no provider checkout inside the scanner.
- OSV-Scanner 2.3.1, Syft 1.57.2, Grype 0.122.1, and Trivy 0.76.2 worker paths with pinned binary/config
  digests, bounded output, immutable raw output, normalized package/finding
  persistence, and honest exit-code semantics.
- Default Linux `bubblewrap` isolation backend using rootless namespaces,
  seccomp cBPF filtering, `CapBnd=0`, no-new-privileges, read-only `/work/input`,
  bounded `noexec` tmpfs `/work`, cgroup memory/PID/CPU limits, and an
  allowlisted CONNECT proxy for `api.osv.dev` (plus explicit opt-in `development` mode).
- Hard Protect security architecture ([docs/development/security.md](docs/development/security.md)): Argon2id dummy timing protection, bounded rate limiters, least-privilege scopes, HTTP hardening headers, SSRF/redirect guards, and hardened read-only production containers.
- React/Vite Optical Atelier operator console (`Cmd/Ctrl+K` command palette, pure-SVG telemetry widgets, tabbed Settings Studio) covering overview, projects, inventory, scans,
  scan evidence, vulnerabilities, SBOM hub, intelligence, updates, agents, integrations, jobs, and settings.
- Dual-mode `hexu` CLI (`hexu ci scan` standalone/serverless or connected `--upload` via `hexu connect` browser device flow), `action.yml`, CI container, and Docker Compose deployment profile.

## Quickstart

Requires Go 1.27+, Node 24+, pnpm 12+, PostgreSQL 16+, Docker, and `just`.

```sh
cp .env.example .env
just compose-up
just api          # terminal 1 — http://localhost:18080
just web          # terminal 2 — http://localhost:5173
```

Development bootstrap credentials default to
`admin@hexu.local` / `hexu-admin-password`. Override them outside local
development.

Verify the complete local path:

```sh
just test                 # backend + frontend static verification
./scripts/verify --runtime # sandbox probes, Postgres, API, artifacts, OSV/Syft worker proof
```

Or run standalone CI scanning directly without running the server:

```sh
go run ./cmd/hexu ci scan . --fail-on high --sarif hexu.sarif --sbom hexu.cdx.json
# connect CLI to a live HEXU instance via browser device auth:
go run ./cmd/hexu connect --url http://localhost:18080
```

The runtime gate exercises real manifest matrices for Go/Gin, NodeGoat,
pipenv, and ripgrep in both development and bubblewrap backends.

## Deployment

The production Compose profile fails closed unless secrets and the public URL are explicit.
Generate real values; do not reuse the examples below:

```sh
export HEXU_POSTGRES_PASSWORD='generate-a-long-random-database-password'
export HEXU_SECRET_KEY='generate-exactly-32-random-bytes!!'
export HEXU_BOOTSTRAP_PASSWORD='generate-a-long-random-admin-password'
export HEXU_PUBLIC_URL='https://hexu.example.invalid'
docker compose -f deployments/docker-compose.yml -f deployments/docker-compose.prod.yml up --build -d
```

`just compose-up` uses only the base Compose file for local PostgreSQL development and
does not require these production variables. The base file runs the API in development mode;
the production overlay is required for deployment and fails closed without explicit secrets.

GitHub requires the webhook URL to be publicly reachable, so live App creation
needs a public HTTPS `HEXU_PUBLIC_URL`; localhost manifest creation is rejected
by GitHub. The flow creates an app per HEXU instance through GitHub's manifest
mechanism; a single shared public app would require centralizing private keys
and webhook traffic, which contradicts the self-hosted security model.

## Components

| Path | What it is |
| --- | --- |
| `cmd/hexu-api` | Control-plane API, auth, integrations, jobs, scan orchestration |
| `cmd/hexu` | Dual-mode CLI & serverless CI security scanner (`hexu ci scan`, `hexu connect`) |
| `cmd/hexu-scan-worker` | External scan worker for leased scan runs |
| `cmd/hexu-update-worker` | External MIT update worker running isolated Renovate `hexu.update.v1` plan/apply runs |
| `cmd/hexu-agent-worker` | External isolated remediation agent runner (`command`, `claude-code`, `codex`) |
| `cmd/hexu-sandbox` | Isolation supervisor and sandbox execution helper |
| `cmd/hexu-mcp` | Official stdio MCP server (40 read-only tools default; 4 opt-in scoped write tools) |
| `internal/` | API, inventory, parsers, scan contract, worker, artifact, GitHub, auth packages |
| `apps/web` | React 19 + Vite + TypeScript operator console |
| `migrations/` | Versioned PostgreSQL schema |
| `deployments/` | Compose and container deployment assets |
| `docs/` | Architecture, product, operations, research, and execution-state documentation |

## Documentation

| Doc | Contents |
| --- | --- |
| [docs/development/execution-state.json](docs/development/execution-state.json) | Machine-readable implementation ledger |
| [docs/product/roadmap.md](docs/product/roadmap.md) | Remaining product phases |
| [docs/product/visual-system.md](docs/product/visual-system.md) | Interface and brand rules |
| [docs/architecture/scan-worker.md](docs/architecture/scan-worker.md) | Scanner contract, artifacts, and isolation boundary |
| [docs/architecture/update-worker.md](docs/architecture/update-worker.md) | External `hexu-update-worker` runtime and Renovate container profile |
| [docs/architecture/agent-worker.md](docs/architecture/agent-worker.md) | Isolated remediation agent runtime (`hexu.agent.v1`) and credential broker |
| [docs/integrations/ci-cd.md](docs/integrations/ci-cd.md) | Dual-mode CI/CD CLI (`hexu ci scan`), device auth, `.hexu.yml`, and GitHub/GitLab/KERN setup |
| [docs/research/licensing.md](docs/research/licensing.md) | Third-party scanner/data license constraints |
| [TODO.md](TODO.md) | Working milestone ledger |

## Security

See [SECURITY.md](SECURITY.md). Do not open public issues for exploitable
vulnerabilities.

## License

MIT — see [LICENSE](LICENSE). Third-party scanner and vulnerability-data
licenses remain with their respective projects and are documented in
`docs/research/licensing.md`.

HEXU replaced the original TORQ codename after a pre-publication trademark
screen prior to release; treat the rename notice as engineering context
rather than legal clearance before commercial use.
