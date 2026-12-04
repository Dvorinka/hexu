# TORQ

TORQ is an open-source, self-hosted dependency-intelligence and software-supply-chain security control plane.

The long-term product connects repositories, orchestrates proven scanners and Renovate, normalizes dependency inventories, mirrors vulnerability intelligence locally, prioritizes real exposure, and coordinates auditable remediation. TORQ is not intended to reimplement Renovate, Trivy, Grype, Syft, or OSV-Scanner.

## Current milestone

Implemented foundation:

- Go/Gin modular-monolith API;
- PostgreSQL persistence with goose migrations;
- argon2id password authentication, opaque hashed sessions, scoped API tokens;
- encrypted GitHub App credential storage using AES-256-GCM;
- GitHub App manifest registration and installation flow;
- HMAC-SHA256 webhook verification and durable delivery records;
- PostgreSQL-backed background job queue with `SKIP LOCKED` claiming and bounded retries;
- `torq.scan.v1` worker contract plus scan runtime persistence for scan requests, capability-registered workers, leased runs, heartbeats, cancellation, terminal result envelopes, digest-verified local artifact bytes, manifest-only snapshot materialization, and a narrow OSV-Scanner worker execution path;
- GitHub installation repository synchronization into real project rows;
- content-addressed repository tree snapshots with manifest/lockfile discovery and a project inventory API;
- bounded manifest/lockfile blob ingestion with immutable content-addressed blob evidence and explicit parser handoff state;
- conservative static parsers for high-confidence npm, Go, Python, and Cargo manifest/lockfile formats, producing Package URL-backed dependency occurrences without executing package-manager code;
- project detail pages exposing synchronization state, latest snapshot evidence, discovered dependency files, parser outcomes, and normalized dependency rows;
- React/Vite application shell with TORQ-specific visual identity, navigation, instrumented dashboard, projects, integrations, jobs and settings;
- official `torq` CLI foundation;
- Docker Compose deployment profile.


The current scan worker is verified only for dependency-vulnerability scans of manifest-only repository snapshots using OSV-Scanner exactly 2.3.1 with the explicit default-config digest. Default execution is process-level development isolation; set `TORQ_SCAN_WORKER_ISOLATION_BACKEND=bubblewrap` for the enforced Linux backend with its documented residual gaps; see `docs/architecture/scan-worker.md`.

Explicitly not implemented yet: production scanner isolation, additional scanner adapters, scan findings persistence, object-store artifact backends, credential broker implementation, scan findings, vulnerability matching, SBOM ingestion, intelligence mirroring, dependency graph edges, cross-repository blast radius, Renovate orchestration, agents, MCP tools, reports, notifications, scan UI, and multi-provider support beyond GitHub. The UI labels these areas as planned and does not fabricate data.

## Development

Project state and the full execution roadmap are tracked in [TODO.md](TODO.md).


```bash
cp .env.example .env
just compose-up
just api          # terminal 1
just web          # terminal 2
```

Open `http://localhost:5173`. The development API listens on `http://localhost:18080` because port 8080 is commonly occupied on this workstation. Development bootstrap credentials default to `admin@torq.local` / `torq-admin-password`; override them in real deployments.

Verification:

```bash
just test
```

## Deployment

Compose expects a 32-byte `TORQ_SECRET_KEY` and a strong bootstrap password:

```bash
export TORQ_SECRET_KEY='01234567890123456789012345678901'
export TORQ_BOOTSTRAP_PASSWORD='replace-with-a-long-random-password'
docker compose -f deployments/docker-compose.yml up --build -d
```

## License

MIT. Third-party tool and vulnerability-data licenses are documented in `docs/research/licensing.md`; they remain separate from TORQ's own license.
