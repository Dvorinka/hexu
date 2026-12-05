# Scanner adapter boundary

Date: 2026-12-05. Status: OSV-Scanner dependency scanning and Syft manifest-evidence SBOM generation are implemented through the worker adapter dispatch. An opt-in enforced `bubblewrap` isolation backend exists (see `scan-worker.md`) but is not the default. Arbitrary engine config materialization, full-repository/image scanning, and Grype/Trivy adapters remain absent.

## Adapter rule

A scanner adapter is worker-side code. It may plan an engine command and normalize immutable raw output, but it must not run inside `hexu-api`, must not receive database access, and must not weaken the scan envelope's isolation policy.

`internal/scanner/osvscanner` provides two separable pieces:

1. `SourceCommand`: validates a `hexu.scan.v1` work envelope and returns the explicit OSV-Scanner v2 source-scan argv.
2. `Normalize`: parses OSV-Scanner JSON into deterministic `hexu.scan.normalized.v1` evidence and a result-summary shape compatible with the scan contract.

`cmd/hexu-scan-worker` owns adapter dispatch and process execution. Adapter packages do not execute scanner binaries.

## OSV-Scanner v2 command plan

Supported initial slice:

- scan type: `dependency-vulnerabilities` only;
- target: `repository-snapshot` only;
- engine: `osv-scanner` exactly `2.3.1` for the verified worker path;
- configuration: explicit default-config contract, SHA-256 of canonical `{}`;
- network: `controlled-egress` including bare hostname `api.osv.dev`.

The planned command is:

```text
osv-scanner scan source --format json --output <raw-output> --no-ignore --no-resolve --all-packages -r <disposable-input-dir>
```

`--no-resolve` is deliberate: manifest-only input is not a full source checkout, so OSV must not invoke package-manager transitive resolution or imply source-level reachability. `--no-ignore` is deliberate: materialization contains only declared dependency manifests, and ignore-file or hidden-workspace filtering must not silently discard scanner input. `--all-packages` is deliberate: OSV JSON otherwise omits package rows that have no vulnerability matches, which would make a successful zero-vulnerability scan indistinguishable from scanning nothing. The exact `--output` spelling is required for OSV-Scanner `2.3.1`; the first live execution exposed and fixed the earlier incorrect `--output-file` plan. This is why adapter command tests are not sufficient evidence by themselves.

OSV dependency scanning is rejected for `network_policy=none` or `artifact-only` unless a future offline database mode is explicitly designed. The adapter must not silently pretend vulnerability evidence is current without OSV data access.

## Syft CycloneDX command plan

Supported slice:

- scan type: `sbom-analysis` only;
- target: `repository-snapshot` only;
- input: the existing manifest/lockfile-only materialization, not a full repository checkout and not a container image;
- engine: `syft` exactly `1.57.2` for the verified worker path;
- configuration: explicit default-config contract, SHA-256 of canonical `{}`;
- network: `artifact-only` or `none`; generation is offline and no egress host is fabricated.

The planned command is:

```text
syft scan dir:<disposable-input-dir> --base-path <disposable-input-dir> --output cyclonedx-json=<raw-output> --source-name repository-snapshot-<snapshot-id> --source-version <commit-sha>
```

Normalization keeps package rows only, derives ecosystem from scanner-reported Package URLs, preserves stable repository-relative manifest paths, and emits an empty findings array. SBOM generation is not vulnerability assessment; HEXU does not invent findings for it.

## Normalized output

`hexu.scan.normalized.v1` is intentionally smaller than raw OSV output. Raw output remains immutable scanner evidence; normalized output contains stable operator/indexing fields:

- packages: ecosystem, name, version, Package URL, source path/type, dependency groups;
- findings: vulnerability id, aliases, summary, severity, timestamps, fixed versions, grouping ids, call-analysis state when present, package identity, and source path;
- warnings for rows that lack required package/vulnerability identity;
- deterministic ordering and deduplication.

Repeated scanner rows are merged rather than overwritten, so a sparse duplicate cannot erase richer evidence. Package URLs are derived only from scanner-reported ecosystem/name/version. Missing identities become warnings; the adapter does not invent packages or vulnerabilities.

## Implemented execution slice

The worker executable now verifies exact engine version and default-config digest, materializes manifest/lockfile bytes, executes OSV-Scanner outside `hexu-api`, normalizes output, uploads raw/normalized/log artifacts, and submits the terminal envelope. Runtime verification uses real OSV-Scanner `2.3.1` and network access to `api.osv.dev` against fixture dependency evidence for `github.com/gogo/protobuf v1.3.1`.

This does not mean production scanning is complete. The execution environment is process-level development isolation only. It does not enforce read-only root filesystem, no-new-privileges, memory/PID limits, or network egress restrictions. See `docs/architecture/scan-worker.md` before operating it.

## Execution blockers still open

- production isolation backend enforcing the complete isolation contract;
- arbitrary engine configuration materialization, if ever needed beyond the explicit default-config contract;
- findings ingestion for scanners other than OSV-Scanner (OSV ingestion is implemented: see `scan-findings.md`);
- scan scheduling/UI and operator-facing scan evidence browsing;
- Grype and Trivy adapters; Syft full-repository/image scanning beyond the manifest-evidence slice.

Do not claim those pieces exist until implemented and verified.
