# Scanning roadmap

> **Historical / superseded (2026-12-15):** This is a Dec 4 design document
> kept as historical context. The shipped scan-worker contract, isolation
> backend, and current sequencing live in
> [docs/architecture/scan-worker.md](../architecture/scan-worker.md) and
> [docs/product/roadmap.md](../product/roadmap.md). Do not plan work from
> this file.

Date: 2026-12-04. This roadmap tracks the path from the current narrow development worker to production dependency-intelligence scanning. Status language must remain exact.

## Current truth

Implemented and verified:

- control-plane scan runtime, leases, cancellation, terminal envelopes;
- digest-verified local artifact bytes;
- deterministic manifest-only snapshot materialization;
- `cmd/hexu-scan-worker` for OSV-Scanner `2.3.1`, Grype `0.122.1`, and Trivy `0.76.2` dependency scans; Syft `1.57.2` manifest-evidence SBOM generation; and Trivy `0.76.2` manifest/lockfile-scoped secret detection, repository-snapshot targets, explicit default config digests;
- the hardened Linux `bubblewrap` backend as default, with process-level development isolation only as explicit opt-in.

Real-engine probing exposed and corrected two important adapter defects:

1. `--no-ignore` is required because hidden worker workspaces such as `~/.cache` otherwise cause OSV-Scanner to find no package sources.
2. `--no-resolve` is required because manifest-only input is not a full source checkout; package-manager transitive resolution would otherwise be misleading and toolchain-dependent.

Normalized output now rewrites workspace-local absolute source paths to stable repository-relative paths. Raw scanner output remains immutable and unchanged.

Automated end-to-end HEXU worker proof now exists in `scripts/real-manifest-matrix.json` and `scripts/verify_scan_artifacts.py`. The matrix downloads immutable upstream manifest bytes by commit-pinned URL and SHA-256, inserts them as immutable snapshot/blob evidence, queues real scan requests, lets `cmd/hexu-scan-worker` claim/materialize/execute/upload/terminate, and verifies raw, normalized, and execution-log artifacts.

Measured on 2026-12-04 through the real worker path:

- Go, `gin-gonic/gin@84d927b8ad57ed9e1cda240b41fa2eed55066103`, `go.mod` + `go.sum`: exit `1`, 21 package rows, 196 findings, raw 1,069,877 bytes, normalized 94,148 bytes.
- npm, `OWASP/NodeGoat@c5cb68a7084e4ae7dcc60e6a98768720a81841e8`, `package-lock.json`: exit `1`, 1091 package rows, 345 findings, raw 2,531,145 bytes, normalized 345,192 bytes.
- Python, `pypa/pipenv@b9406c43e767c246e37682b00f4dc9ee5ba3e1a7`, `Pipfile.lock`: exit `0`, 85 package rows, 0 findings, raw 18,454 bytes, normalized 14,996 bytes.
- Cargo, `BurntSushi/ripgrep@3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f`, `Cargo.lock`: exit `0`, 64 package rows, 0 findings, raw 10,593 bytes, normalized 9,954 bytes.

These counts are measurements, not immutable assertions. OSV vulnerability data evolves, so the matrix asserts scan success, exact immutable input hashes, artifact shape/integrity, stable repository-relative paths, minimum package counts, and minimum findings only for the intentionally vulnerable Go/npm cases. `--all-packages` is required because OSV JSON otherwise omits zero-vulnerability package rows.

## Milestones

### S1 — Real-input correctness hardening

Goal: make the existing narrow worker truthful on real dependency manifests.

- Add an automated real-manifest verification matrix using immutable upstream commits or vendored minimal manifests.
- Measure raw/normalized output sizes for npm, Go, Python, and Cargo examples.
- Decide honest semantics for OSV exit `128` when a repository genuinely has no packages.
- Add regression coverage for hidden workspaces, `--no-ignore`, `--no-resolve`, duplicate `go.mod`/`go.sum` rows, and stable relative paths.
- Add tests for malformed, empty, oversized, and partially parseable real scanner output.

Status: completed for the initial four-ecosystem matrix. This does not imply production isolation.

### S2 — Production isolation backend

Goal: enforce the contract instead of merely declaring it.

- Choose the isolation primitive: rootless container, bubblewrap, or another explicitly reviewed backend.
- Enforce controlled egress to `api.osv.dev`; no implicit full-host network access.
- Enforce read-only root filesystem, writable disposable workspace, no-new-privileges, memory limits, PID limits, and process-group termination.
- Keep the Docker socket outside the worker trust domain unless a separate design proves otherwise.
- Verify breakout, egress, resource-limit, cancellation, and non-root behavior.

Status: implemented and runtime-verified for the current scanner slices; residual trust-boundary limitations are documented in `docs/architecture/scan-worker.md`.

### S3 — Findings persistence

Goal: persist normalized scan evidence without replacing immutable raw artifacts.

- Design schema for scan packages, findings, aliases, fixed versions, source paths, and scanner warnings.
- Preserve exact scan-run provenance and idempotent retries.
- Decide how duplicate vulnerability rows across manifests merge without losing source evidence.
- Expose read APIs with org/project authorization.

Status: implemented and runtime-verified for the narrow OSV slice. Migration 0006 (`scan_evidence`, `scan_packages`, `scan_findings`), strict atomic ingestion inside the terminal-result transaction, and read endpoints exist; see `docs/architecture/scan-findings.md`. Merge decision: findings are kept per source path (never merged across manifests or runs); this also fixed an S1 normalization defect that dropped source evidence for the same package in several manifests. No UI, no cross-scan history, no triage state.

### S4 — Scan operations UI

Goal: make scans operable without inventing confidence.

- Scan request creation/status/cancellation UI.
- Artifact metadata and download/view flow where authorized.
- Findings browsing only after findings persistence exists.
- Clear display of failed, cancelled, partial-input, and unsupported scans.

Status: implemented and extended beyond the original OSV slice. Routes: `/scans`, `/scans/:id`, `/vulnerabilities`, operator artifact download, scan-to-scan package-vulnerability diffs, and project-page dependency/SBOM/secret/config start actions. Secret and Dockerfile misconfiguration scans render `GET /scan-requests/:id/observations` instead of package findings. The server owns engine/config/isolation and enforces per-scan-type concurrency; scan scheduling currently remains dependency-scan-only. The runtime matrix verifies operator start paths, 404/409 behavior, artifact digests, secret-free `runs` projections, exact evidence persistence, and diff totals. Not done: triage/suppression for observations or cross-run secret posture.

### S5 — Engine configuration and version provenance

Goal: move beyond the explicit default-config-only contract if needed.

- Define canonical engine configuration documents and digest semantics.
- Materialize exact config bytes into the isolated workspace.
- Keep exact version verification default; document any future compatibility policy as a contract change.

Status: default-config contract implemented; arbitrary config materialization absent.

### S6 — Additional scanner adapters

Goal: add scanners only when they can be honestly executed and normalized.

- Syft SBOM generation.
- Grype vulnerability scanning.
- Trivy filesystem/config scanning where appropriate.
- Offline database acquisition, update provenance, license review, cache isolation, and deterministic evidence handling.

Status: Syft `sbom-analysis`, Grype `dependency-vulnerabilities`, Trivy `dependency-vulnerabilities`, Trivy `secret-detection`, and Trivy `misconfiguration-detection` are implemented over scan-type-specific immutable materialization. None is full-repository or container-image scanning. Secret and misconfiguration detection use the separate `hexu.scan.observations.v1` evidence shape with worker-side redaction and explicit narrow input scopes. Project operators can start dependency, SBOM, secret, and IaC configuration scans from the project page; scheduling currently remains dependency-scan-only with the default engine.

### S7 — Artifact/object storage and credential broker

Goal: remove control-plane-local scaling and credential limitations.

- Implement object-store artifact backend without weakening immutability or tenant namespaces.
- Implement brokered, short-lived, read-only credentials for full repository checkout use cases.
- Record scope, expiry, revocation, and audit evidence.

Status: object-store and broker absent; local control-plane bytes and credential-less manifest scanning work.

## Immediate queue

1. Close S2 residual gaps (seccomp, disk quota, CPU limit, bounding set) and decide whether `bubblewrap` becomes the worker default.
2. ~~S4 scan operations UI~~ done for the OSV slice, including artifact download and scan diff.
3. ~~Broaden scan-input expansion beyond Dockerfiles~~ done for confirmed Kubernetes/Terraform/CloudFormation misconfiguration input; proceed to update grouping/policies. Full-repository secret scanning still requires broader file ingestion.
