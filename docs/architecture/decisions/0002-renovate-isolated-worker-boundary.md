# ADR 0002: Renovate isolated-worker and AGPL-3.0-only boundary

Status: accepted, 2026-12-06.

## Context

HEXU is MIT-licensed control-plane software (`hexu-api`, `hexu`, `hexu-scan-worker`, `hexu-mcp`, `hexu-sandbox`, `apps/web`). Dependency remediation and update proposals require running Renovate (`AGPL-3.0-only`) against untrusted third-party repository configurations (`renovate.json`), package-manager lockfiles, and external package registries. Embedding Renovate into `hexu-api`, shelling out directly inside the API trust domain, or distributing AGPL code linked into the MIT control plane creates unacceptable licensing ambiguity and exposes the control-plane database and credentials to untrusted dependency resolution.

## Decision

1. **Strict process, network, and licensing separation**: Renovate runs unmodified only inside an isolated worker runtime (`hexu-update-worker`) distributed and deployed as an independent OS process / OCI runtime boundary. `hexu-api` never imports, embeds, links, or directly executes Renovate code or Node dependencies.
2. **Versioned control-plane contract (`hexu.update.v1`)**: The control plane communicates with `hexu-update-worker` exclusively over leased, authenticated HTTP endpoints analogous to `hexu.scan.v1`, using canonical input digests and immutable artifact uploads rather than shared volumes or shared database credentials.
3. **Two-phase gated execution**:
   - Phase A (`plan`): dry-run execution using read-only manifest/repository evidence and allowlisted registry metadata egress (`controlled-egress`). Produces an immutable proposed update plan artifact without write repository tokens.
   - Operator approval gate: an authorized admin/owner explicitly approves a specific sealed plan digest (`proposed -> approved -> queued`).
   - Phase B (`apply`): opens or updates branches/pull requests using a short-lived, per-attempt brokered credential scoped exclusively to the target repository and blocked from modifying CI workflows or repository settings.
4. **No silent auto-merging**: `automerge` is `false` and forced off at contract validation by default so automated remediation never merges dependency changes unattended.

## Consequences

- HEXU remains MIT-licensed and deployable without Renovate enabled or bundled (`hexu-update-worker` is optional and separately packaged).
- Organizations enabling updates must provide an isolated container/VM/bubblewrap runner host meeting Linux namespace/cgroup bounds, plus network egress allowlists for target package registries.
- Operators gain full auditability, immutable dry-run evidence, explicit approval gates, and immediate lease-based cancellation before write tokens are ever minted.
