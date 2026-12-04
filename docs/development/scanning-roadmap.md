# Scanning roadmap

Date: 2026-12-04. This roadmap tracks the path from the current narrow development worker to production dependency-intelligence scanning. Status language must remain exact.

## Current truth

Implemented and verified:

- control-plane scan runtime, leases, cancellation, terminal envelopes;
- digest-verified local artifact bytes;
- deterministic manifest-only snapshot materialization;
- `cmd/torq-scan-worker` for OSV-Scanner `2.3.1`, repository-snapshot dependency scans, explicit default config digest;
- process-level development isolation only.

Real-engine probing exposed and corrected two important adapter defects:

1. `--no-ignore` is required because hidden worker workspaces such as `~/.cache` otherwise cause OSV-Scanner to find no package sources.
2. `--no-resolve` is required because manifest-only input is not a full source checkout; package-manager transitive resolution would otherwise be misleading and toolchain-dependent.

Normalized output now rewrites workspace-local absolute source paths to stable repository-relative paths. Raw scanner output remains immutable and unchanged.

Direct upstream probes, not yet full TORQ end-to-end scans:

- Gin `v1.7.7` `go.mod`/`go.sum`: real OSV execution produced raw output and vulnerability evidence.
- OWASP NodeGoat `package-lock.json`: real OSV execution found 1091 package rows and produced approximately 2.3 MiB of raw output.

These probes are evidence that real manifests can exceed small fixture assumptions. They are not yet automated end-to-end TORQ scan proof.

## Milestones

### S1 — Real-input correctness hardening

Goal: make the existing narrow worker truthful on real dependency manifests.

- Add an automated real-manifest verification matrix using immutable upstream commits or vendored minimal manifests.
- Measure raw/normalized output sizes for npm, Go, Python, and Cargo examples.
- Decide honest semantics for OSV exit `128` when a repository genuinely has no packages.
- Add regression coverage for hidden workspaces, `--no-ignore`, `--no-resolve`, duplicate `go.mod`/`go.sum` rows, and stable relative paths.
- Add tests for malformed, empty, oversized, and partially parseable real scanner output.

Status: in progress. Initial defects fixed; matrix not yet automated end-to-end.

### S2 — Production isolation backend

Goal: enforce the contract instead of merely declaring it.

- Choose the isolation primitive: rootless container, bubblewrap, or another explicitly reviewed backend.
- Enforce controlled egress to `api.osv.dev`; no implicit full-host network access.
- Enforce read-only root filesystem, writable disposable workspace, no-new-privileges, memory limits, PID limits, and process-group termination.
- Keep the Docker socket outside the worker trust domain unless a separate design proves otherwise.
- Verify breakout, egress, resource-limit, cancellation, and non-root behavior.

Status: not implemented. Current worker is development-only.

### S3 — Findings persistence

Goal: persist normalized scan evidence without replacing immutable raw artifacts.

- Design schema for scan packages, findings, aliases, fixed versions, source paths, and scanner warnings.
- Preserve exact scan-run provenance and idempotent retries.
- Decide how duplicate vulnerability rows across manifests merge without losing source evidence.
- Expose read APIs with org/project authorization.

Status: not implemented.

### S4 — Scan operations UI

Goal: make scans operable without inventing confidence.

- Scan request creation/status/cancellation UI.
- Artifact metadata and download/view flow where authorized.
- Findings browsing only after findings persistence exists.
- Clear display of failed, cancelled, partial-input, and unsupported scans.

Status: not implemented.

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

Status: not implemented.

### S7 — Artifact/object storage and credential broker

Goal: remove control-plane-local scaling and credential limitations.

- Implement object-store artifact backend without weakening immutability or tenant namespaces.
- Implement brokered, short-lived, read-only credentials for full repository checkout use cases.
- Record scope, expiry, revocation, and audit evidence.

Status: object-store and broker absent; local control-plane bytes and credential-less manifest scanning work.

## Immediate queue

1. Finish S1 automated real-manifest matrix.
2. Design S2 isolation backend before calling scanning production-ready.
3. Implement S3 findings persistence.
4. Implement S4 only after real evidence exists.
