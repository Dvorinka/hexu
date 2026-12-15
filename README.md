<p align="center">
  <img src="docs/brand/logo-dark-box.svg" width="128" alt="HEXU logo">
</p>

# HEXU

HEXU is an open-source, self-hosted dependency-intelligence and software
supply-chain security control plane. It inventories repository dependency files
across multiple forges, executes pinned scanners in isolated workers,
preserves byte-verified evidence, matches it against customer-local
vulnerability intelligence, and exposes the result through a dashboard, CLI,
API, and MCP server.

HEXU orchestrates proven tools; it does not reimplement Renovate,
OSV-Scanner, Syft, Grype, or Trivy inside the control plane. Scanner and
updater execution run outside `hexu-api` in leased, sandboxed workers.

Status: **v1.0.0 — production-ready self-hosted control plane (schema
`0001`..`0055`, 55 migrations, build version `1.0.2`).** Phases 0–10 are
shipped; all shipped phases are described in
[docs/product/roadmap.md](docs/product/roadmap.md), with release notes in
[CHANGELOG.md](CHANGELOG.md).

## Why HEXU

- **Evidence before decoration** - scan inputs and outputs are immutable,
  size- and SHA-256-verified artifacts. The UI distinguishes clean scans,
  vulnerability evidence, scanner failures, and missing implementation.
- **Self-hosted control plane** - PostgreSQL, a Go API, external workers, and
  a React dashboard. No SaaS account or external control plane required.
- **Scanner isolation is a first-class boundary** - workers use leased jobs,
  heartbeats, cancellation, bounded artifacts, direct process execution, and a
  default rootless Linux `bubblewrap` sandbox backend with restricted egress,
  seccomp filtering, zero capabilities, and cgroup resource limits.
- **Real repository integration** - GitHub App/PAT, GitLab, Gitea, Forgejo,
  Bitbucket, Azure DevOps, and generic-git connections, webhook signature
  verification, repository synchronization, recursive tree ingestion, and
  content-addressed manifest/lockfile storage.
- **No synthetic security findings** - unfinished product surfaces are
  explicit rather than populated with fake rows or dead buttons.

## Verified capabilities

| Area | Shipped |
| --- | --- |
| Dependency parsing (`hexu-dependency-parser/5`) | npm, Go, Python, Cargo, Ruby, PHP, Maven/Gradle, NuGet, Dart/Pub, Terraform lock, GitHub Actions, Dockerfile/Compose - normalized to Package URL rows with scope/exposure derivation |
| Scanning | Pinned OSV-Scanner 2.3.1, Grype 0.122.1, Trivy 0.76.2, Syft 1.57.2 in `hexu-scan-worker`; manifest-only and sanitized full-repository archive inputs; server-side OSV quick scans; `govulncheck` + Go/JS/Python AST reachability on CI findings (`reachable`/`imported`/`unreachable`/`unknown`, migration `0049`); digest-pinned container-image scans via Trivy/Grype/Syft (`TargetContainerImage`, migration `0050`) |
| Intelligence | Customer-local KEV, EPSS, OSV, GHSA, NVD, RustSec, Go vuln DB, OpenSSF malicious, PyPA mirrors; scoped/streaming sync; streaming local OSV mirror (migration `0043`) with quick-scan matching |
| SBOM | Deterministic CycloneDX 1.6 and SPDX 2.3 export with NTIA/CRA enrichment, external CycloneDX/SPDX import, catalog and cross-scan diff |
| Updates & automation | Approval-gated `hexu.update.v1` via isolated `hexu-update-worker` (Renovate boundary, ADR 0002) plus the MIT `lockfile-regen` engine (`AllowApply=false` default, `POST /api/v1/projects/:id/updates/security-fix`, migration `0048`); confidential-by-default fix PRs/issues, multi-forge writes, native Check Run / commit-status PR gating via `POST /api/v1/projects/:id/policy/publish-gate` honoring `effectiveDisclosure` (migration `0047`) |
| Remediation | Governed remediation plans with verification scans, OpenVEX lifecycle, bulk risk acceptances (dual-control), isolated `hexu-agent-worker` propose/apply agents |
| Enterprise | OIDC PKCE SSO, SAML 2.0 SP (`/api/v1/auth/saml/:slug/{metadata,start,acs}`, `hexu_saml_state` cookie, Strict DOM signature verification) and SCIM 2.0 provisioning (`/api/v1/scim/v2/{Users,Groups}`, `hexu_scim_` tokens) (migration `0051`); sessions inventory, org/team/project ACLs, central Org Policy Engine, audit events API + CSV, SIEM audit streaming (`webhook`/`syslog_tls`/`otlp_logs`), posture trends & executive reporting (`/api/v1/reports/{trends,executive}`, migration `0052`), compliance profiles (`cra`, `nis2`, `soc2`, `iso27001`, `ntia`) |
| Operations | HA scheduler leases and `LISTEN/NOTIFY` job wakeups, lease fencing, multi-slot worker pools with drain/enable, Prometheus `/metrics`, OTLP tracing, opt-in Sentry (`SENTRY_DSN`); event alerts & digest sweeps (`evaluate-alerts`, `dedup_key`) to 8 notification payload modes; opt-in supply-chain signals (EOL/install-script/typosquat, OpenSSF Scorecard via `include_scorecard=true`); Ed25519-signed air-gap bundles via `hexu airgap`; production Helm chart `deployments/helm/hexu/` alongside hardened Compose + systemd |
| Access | React console, dual-mode `hexu` CLI (standalone CI or `--upload`), OpenAPI-described API, stdio MCP server (52 tools: 45 read-only + 7 opt-in write) |

## Provider support

| Provider | Read / sync | Webhook | Write (PRs/issues/status) | Notes |
| --- | --- | --- | --- | --- |
| GitHub App | yes | `POST /api/v1/webhooks/github` | yes | Manifest flow, installation tokens, shared-app support |
| GitHub PAT | yes | `POST /api/v1/webhooks/github-pat` | yes | Token-based connection |
| GitLab | yes | `POST /api/v1/webhooks/gitlab` | yes | PAT/OAuth, self-hosted base URL |
| Gitea | yes | `POST /api/v1/webhooks/gitea` | yes | PAT/OAuth |
| Forgejo | yes | `POST /api/v1/webhooks/forgejo` | yes | Gitea-compatible client |
| Bitbucket Cloud/Data Center | yes | `POST /api/v1/webhooks/bitbucket` | no (`409 provider_write_unsupported`) | Read-only |
| Azure DevOps | yes | `POST /api/v1/webhooks/azuredevops` | no | Read-only |
| Generic Git | yes | n/a | no | HTTPS git with optional username/token |
| OCI v2 registries | registry connections | n/a | n/a | Digest resolution (`GET /v2/`, Bearer challenge) for container-image scan queueing |

Step-by-step setup: [docs/integrations/providers.md](docs/integrations/providers.md).

## Binaries

| Path | What it is |
| --- | --- |
| `cmd/hexu-api` | Control-plane API, auth/SSO, integrations, jobs, orchestration |
| `cmd/hexu` | Dual-mode CLI & serverless CI security scanner (`hexu ci scan`, `hexu connect`, `hexu airgap keygen|export|verify|import`) |
| `cmd/hexu-scan-worker` | External scan worker for leased scan runs |
| `cmd/hexu-update-worker` | External MIT update worker running isolated Renovate `hexu.update.v1` plan/apply and the MIT `lockfile-regen` engine |
| `cmd/hexu-agent-worker` | External isolated remediation agent runner (`command`, `claude-code`, `codex`) |
| `cmd/hexu-sandbox` | Isolation supervisor and sandbox execution helper |
| `cmd/hexu-mcp` | Official stdio MCP server (52 tools: 45 read-only + 7 opt-in write) |

## Quickstart

Requires Go 1.27+, Node 24+, pnpm 12+, PostgreSQL 16+, Docker, and `just`.

```sh
cp .env.example .env
just compose-up                # PostgreSQL only (host port 15432)
just api                       # terminal 1 - http://localhost:18080
just web                       # terminal 2 - http://localhost:5173
```

Development bootstrap credentials default to `admin@hexu.local` /
`hexu-admin-password`. Override them outside local development.

Full local stack via Compose (the worker profiles are per-worker in the
Compose files; there is no single `workers` profile):

```sh
docker compose -f deployments/docker-compose.yml up -d postgres api
docker compose -f deployments/docker-compose.yml --profile scan-worker --profile update-worker --profile agent-worker up -d
```

Verify the complete local path:

```sh
just test                  # backend + frontend static verification
./scripts/verify --runtime # sandbox probes, Postgres, API, artifacts, worker proof
```

Or run standalone CI scanning directly without running the server:

```sh
go run ./cmd/hexu ci scan . --fail-on high --sarif hexu.sarif --sbom hexu.cdx.json
go run ./cmd/hexu connect --url http://localhost:18080
```

## Deployment

The production Compose profile fails closed unless secrets and the public
URL are explicit. Generate real values; do not reuse the examples:

```sh
export HEXU_POSTGRES_PASSWORD='generate-a-long-random-database-password'
export HEXU_SECRET_KEY='generate-exactly-32-random-bytes!!'
export HEXU_BOOTSTRAP_PASSWORD='generate-a-long-random-admin-password'
export HEXU_PUBLIC_URL='https://hexu.example.invalid'
docker compose -f deployments/docker-compose.yml -f deployments/docker-compose.prod.yml up --build -d
docker compose -f deployments/docker-compose.yml -f deployments/docker-compose.prod.yml \
  --profile scan-worker --profile update-worker --profile agent-worker up -d
```

systemd units for the API and all three workers live in
`deployments/systemd/`; the production Helm chart lives in
`deployments/helm/hexu/`. See
[docs/operations/production-runbook.md](docs/operations/production-runbook.md),
[docs/operations/workers.md](docs/operations/workers.md), and
[docs/operations/enterprise.md](docs/operations/enterprise.md).

## Documentation

| Doc | Contents |
| --- | --- |
| [docs/product/roadmap.md](docs/product/roadmap.md) | Shipped phases 0-10 (v1.0.0) and post-v1.0 horizon |
| [TODO.md](TODO.md) | Active backlog synced with the roadmap |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |
| [docs/development/execution-state.json](docs/development/execution-state.json) | Machine-readable implementation ledger |
| [docs/product/visual-system.md](docs/product/visual-system.md) | `paper`/`ink` design system and telemetry kit |
| [docs/architecture/overview.md](docs/architecture/overview.md) | System shape, binaries, boundaries |
| [docs/architecture/scanner-adapters.md](docs/architecture/scanner-adapters.md) | Scanner adapter contracts |
| [docs/architecture/sbom-export.md](docs/architecture/sbom-export.md) | CycloneDX/SPDX export and NTIA/CRA enrichment |
| [docs/architecture/vulnerability-intelligence.md](docs/architecture/vulnerability-intelligence.md) | Mirrors, OSV mirror, matching |
| [docs/architecture/scan-worker.md](docs/architecture/scan-worker.md) | Scanner contract, artifacts, and isolation boundary |
| [docs/integrations/mcp.md](docs/integrations/mcp.md) | MCP server: all 52 tools |
| [docs/integrations/ci-cd.md](docs/integrations/ci-cd.md) | Dual-mode CI/CD CLI, `.hexu.yml`, exit codes |
| [docs/integrations/notifications.md](docs/integrations/notifications.md) | All 8 notification payload modes, event alerts, and SSRF rules |
| [docs/integrations/providers.md](docs/integrations/providers.md) | GitHub/GitLab/Gitea/Forgejo/Bitbucket/Azure/generic-git/OCI setup |
| [docs/integrations/github-automation.md](docs/integrations/github-automation.md) | Confidential disclosure, fix PRs and tracking issues |
| [docs/operations/production-runbook.md](docs/operations/production-runbook.md) | Production operations, env vars, backup/restore |
| [docs/operations/workers.md](docs/operations/workers.md) | Deploying and scaling the three workers |
| [docs/operations/enterprise.md](docs/operations/enterprise.md) | SSO, RBAC, org policy, audit, compliance profiles |
| [docs/operations/performance.md](docs/operations/performance.md) | OSV mirror, job queue, DB pool, caching, polling tuning |
| [docs/development/security.md](docs/development/security.md) | Hard Protect security architecture |
| [docs/research/licensing.md](docs/research/licensing.md) | Third-party scanner/data license constraints |

## Security

See [SECURITY.md](SECURITY.md). Do not open public issues for exploitable
vulnerabilities.

## License

MIT - see [LICENSE](LICENSE). Third-party scanner and vulnerability-data
licenses remain with their respective projects and are documented in
`docs/research/licensing.md`.

HEXU replaced the original TORQ codename after a pre-publication trademark
screen prior to release; treat the rename notice as engineering context
rather than legal clearance before commercial use.
