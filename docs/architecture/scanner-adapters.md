# Scanner adapter boundary

Date: 2026-12-04. Status: OSV-Scanner command planning and fixture normalization implemented; scanner execution remains absent.

## Adapter rule

A scanner adapter is worker-side code. It may plan an engine command and normalize immutable raw output, but it must not run inside `torq-api`, must not receive database access, and must not weaken the scan envelope's isolation policy.

The first adapter package is `internal/scanner/osvscanner`. It currently provides two separable pieces:

1. `SourceCommand`: validates a `torq.scan.v1` work envelope and returns the explicit OSV-Scanner v2 source-scan argv.
2. `Normalize`: parses OSV-Scanner JSON into deterministic `torq.scan.normalized.v1` evidence and a result-summary shape compatible with the scan contract.

No function in the package executes `osv-scanner`.

## OSV-Scanner v2 command plan

Supported initial slice:

- scan type: `dependency-vulnerabilities` only;
- target: `repository-snapshot` only;
- engine: `osv-scanner` only;
- network: `controlled-egress` including bare hostname `api.osv.dev`.

The planned command is:

```text
osv-scanner scan source --format json --output-file <raw-output> -r <disposable-source-dir>
```

The worker executor must materialize the immutable repository snapshot into a disposable directory, enforce the envelope's isolation policy, verify the actual engine version, enforce output/artifact/memory/PID limits, heartBeat while running, upload artifact bytes, and submit the terminal result envelope. Those executor responsibilities are not implemented yet.

OSV dependency scanning is rejected for `network_policy=none` or `artifact-only` unless a future offline database mode is explicitly designed. The adapter must not silently pretend vulnerability evidence is current without OSV data access.

## Normalized output

`torq.scan.normalized.v1` is intentionally smaller than raw OSV output. Raw output remains immutable scanner evidence; normalized output contains stable operator/indexing fields:

- packages: ecosystem, name, version, Package URL, source path/type, dependency groups;
- findings: vulnerability id, aliases, summary, severity, timestamps, fixed versions, grouping ids, call-analysis state when present, package identity, and source path;
- warnings for rows that lack required package/vulnerability identity;
- deterministic ordering and deduplication.

Repeated scanner rows are merged rather than overwritten, so a sparse duplicate cannot erase richer evidence. Package URLs are derived only from scanner-reported ecosystem/name/version. Missing identities become warnings; the adapter does not invent packages or vulnerabilities.

The fixture test uses the documented OSV-Scanner JSON shape with realistic additional OSV fields, duplicate rows, grouped GHSA/GO aliases, fixed-version extraction, npm scoped-package PURL encoding, and call-analysis evidence.

## Execution blockers still open

A real scan cannot honestly run yet. Required next infrastructure:

- isolated worker executable that claims heartbeats/cancellation correctly;
- exact engine configuration materialization or an explicit default-config contract;
- engine version verification before execution;
- scan result ingestion into a findings model.

The local control-plane artifact byte plane and manifest-only repository snapshot materialization now exist: workers can download leased input artifacts, upload digest-verified output artifacts, and cannot complete successful scans by referencing missing or corrupt bytes. `object-store` remains unimplemented. Those remaining items must be implemented before claiming end-to-end OSV scanning. Syft, Grype, and Trivy adapters remain pending after the OSV path is executable.
