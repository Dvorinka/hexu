# Scan worker contract v1

Date: 2026-12-04. Status: contract implemented in `internal/scancontract` and consumed by the scan runtime; scanner execution deliberately absent.

## Purpose

Scanner and updater execution is hostile-adjacent work. Repository contents, package metadata, scanner engines, and network access must never share the `hexu-api` trust domain. `hexu.scan.v1` is the versioned boundary that a future isolated worker uses before HEXU runs OSV-Scanner, Syft, Grype, Trivy, Scorecard, Renovate, or an agent executable.

The contract is intentionally smaller than a worker implementation. It defines what the control plane may ask, what isolation must exist, how cancellation works, how immutable artifacts are referenced, and what a terminal result must prove.

## Non-negotiable boundaries

- `hexu-api` never executes scanner binaries, package-manager commands, repository hooks, install scripts, or agent code.
- Workers never receive direct database access or long-lived provider credentials.
- Credential material is either absent (`none`) or brokered per attempt as read-only, narrowly scoped, short-lived access (`brokered-read-only`).
- Workspaces are disposable. Root filesystems are read-only and `no_new_privileges` is mandatory.
- Network policy is explicit: `none`, `artifact-only`, or `controlled-egress` with bare lowercase hostnames. URLs, wildcard hosts, credentials, and implicit egress are invalid.
- Mutable scan targets are invalid. Branches, tags, floating image names, repository URLs, and local paths are not scan input.
- Artifact references are content-addressed metadata only. They never contain inline bytes, signed URLs, usernames, passwords, tokens, traversal segments, or absolute paths.
- Missing heartbeats or lease expiry are cancellation even when a cancellation notice cannot be delivered.

## Work envelope

`WorkEnvelope` is immutable once `input_digest` is sealed. Required identity fields are scan request, scan run, organization, project, idempotency key, scan type, engine, target, isolation policy, timeout, lease, priority, attempt, and input digest.

The canonical input digest covers:

- contract version;
- organization and project;
- scan type;
- engine name, exact version, and configuration digest;
- immutable target kind/reference;
- input artifact references, order-independent;
- network/credential mode and sorted controlled-egress hostnames.

It deliberately excludes run id, request id, lease, timeout, priority, and attempt. Reordering input artifacts or egress hostnames must not change the digest; changing scan-relevant input must.

Timeout is bounded at 30 seconds through 2 hours. Leases heartbeat every 5–60 seconds. Priority is 1–1000. Attempt is 1–10. Input artifact count is capped at 16. Mandatory `IsolationPolicy` resource limits require `max_memory_mib` (128–32768), `max_pids` (16–4096), `max_cpu_millicores` (100–64000), and `max_disk_mib` (64–65536).

Supported scan type vocabulary is exhaustive for the current product contract: dependency vulnerabilities, container vulnerabilities, filesystem vulnerabilities, SBOM analysis, license risks, secret detection, misconfiguration detection, repository security posture, package supply-chain risks, and malicious package intelligence. Listing a scan type here does not mean HEXU implements it yet; adapters must advertise real support separately.

## Targets

Targets are immutable references:

- `repository-snapshot`: snapshot id plus lowercase 40-character commit SHA;
- `repository-blob`: lowercase 40-character git blob SHA;
- `sbom-artifact` or `filesystem-archive`: lowercase SHA-256 content digest;
- `container-image`: `sha256:` plus the lowercase image digest.

A target carries no clone URL or credential. Repository access, when required, is provisioned by the credential broker outside the envelope payload and bounded by the isolation policy.

## Artifacts

`ArtifactRef` contains kind, storage backend, relative key, lowercase SHA-256, byte size, media type, and optional schema. Artifact kinds are `input`, `input-sbom`, `raw-output`, `normalized-output`, `execution-log`, and `error-output`.

The initial storage vocabulary is `control-plane` and `object-store`. Keys are lowercase relative object keys with no empty, current-directory, parent-directory, backslash, NUL, or URL syntax. Individual artifacts are capped at 512 MiB by the contract; deployments may choose lower limits.

## Cancellation

`CancellationNotice` contains the scan run id, lease id, operator/policy reason, and deadline. Workers must stop collection, preserve partial diagnostics where safe, and return `cancelled` promptly. They must not treat cancellation as retryable engine failure.

Cancellation is also implicit when:

- the lease expires;
- heartbeats cannot be renewed;
- the control plane revokes the lease;
- the run exceeds its timeout.

The worker never decides that a run is uncancellable.

## Terminal result envelope

`ResultEnvelope` is terminal-only: `succeeded`, `failed`, or `cancelled`.

A successful result requires:

- matching scan request/run/org identity and input digest;
- exact engine name/version/configuration digest;
- database version when the engine uses one;
- valid start/finish timestamps;
- immutable raw output artifact;
- immutable normalized output artifact;
- non-negative summary counts.

Raw output preserves scanner evidence. Normalized output is adapter-owned stable JSON and is required even when no findings exist. A scanner exit code alone is not a scan result.

A failed result requires at least one structured error with stable machine-readable code, human-readable message, and retryability. A cancelled result requires a cancellation reason. Partial raw/log artifacts may be attached to failed or cancelled runs when they are immutable and content-addressed.

## Implementation state

Implemented now:

- Go types and validation in `internal/scancontract`;
- canonical input digest sealing;
- artifact key/digest/media validation;
- mandatory isolation and egress validation;
- cancellation notice validation;
- terminal result validation;
- unit tests for digest stability, unsafe references, mandatory isolation, immutable targets, success/failure/cancellation invariants.

Runtime implementation is documented in `docs/architecture/scan-runtime.md`. Still absent by design:

- scanner binaries and adapters;
- object storage implementation for artifact bytes;
- credential broker implementation;
- scan findings database model.

Those belong to later adapter/infrastructure milestones and must conform to this contract rather than inventing ad hoc execution payloads.
