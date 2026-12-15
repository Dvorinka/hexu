# Scanner adapter boundary

Date: 2026-12-15. Status: OSV-Scanner, Grype, and Trivy dependency scanning, Trivy secret detection, and Syft manifest-evidence SBOM generation are implemented through the worker adapter dispatch under the default Linux `bubblewrap` isolation backend (explicit opt-in `development` mode remains available for non-Linux development; see `scan-worker.md`). Full-repository archive scanning (sanitized regular-file tar inputs for secret/misconfiguration lanes, migration `0029`) and server-side OSV quick scans (which match the streaming local OSV mirror, migration `0043`) are shipped. Container-image scanning workers remain Phase 9 work (see `docs/product/roadmap.md`); OCI registry connections already resolve image digests for queueing.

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

## Grype command plan

Supported slice:

- scan type: `dependency-vulnerabilities` only;
- target: `repository-snapshot` only;
- input: the existing manifest/lockfile-only materialization, not a full repository checkout and not a container image;
- engine: `grype` exactly `0.122.1` for the verified worker path;
- configuration: explicit default-config contract, SHA-256 of canonical `{}`; the adapter's pinned environment is part of the command plan, not user configuration;
- network: `artifact-only` or `none`; scanning is fully offline and no egress host is fabricated.

The planned command is:

```text
grype dir:<disposable-input-dir> --output json --file <raw-output>
```

Grype needs its multi-gigabyte vulnerability database, which cannot be downloaded inside a scan: the isolation policy is offline and per-scan acquisition would be unbounded repeated egress. The database is therefore **provisioned engine data**, the same trust class as the pinned engine binary: `scripts/ensure-grype-db` downloads the publisher's archive listed in the official `grype.anchore.io` database listing, verifies the listing's SHA-256 before extraction, and installs it under `.cache/tools/grype-db` (or the worker host's configured directory). Inside the sandbox the directory is a fixed read-only mount at `/engine-data` and the pinned environment (`GRYPE_DB_CACHE_DIR`, `GRYPE_DB_AUTO_UPDATE=false`, `GRYPE_DB_AUTO_UPDATE`'s sibling `GRYPE_CHECK_FOR_APP_UPDATE=false`) forbids all in-scan network activity. Grype itself re-validates the database hash on every startup, so a corrupted or swapped provisioned database fails the scan rather than silently producing evidence. Freshness is an operational contract: Grype rejects databases older than its 120-hour validation window, so worker hosts must re-run `scripts/ensure-grype-db` within that window; runtime verification does so automatically.

Normalization is honest about two Grype evidence limitations. First, Grype JSON carries only matched (vulnerable) packages, so normalized package rows cover vulnerable packages only — never invented zero-vulnerability rows. Second, the embedded cataloger reads `go.mod` direct requirements but does not treat `go.sum` as a transitive package closure (the same manifest-evidence boundary Syft has), so Go vulnerability coverage is direct-requirement coverage; lockfile ecosystems with complete dependency closures such as npm `package-lock.json` are covered transitively. The complete dependency inventory remains HEXU's manifest-parsed evidence. Grype performs its own version-constraint matching internally, so findings record no HEXU-independent range evaluation; the raw constraint evidence stays in the immutable raw artifact. Aliases are the scanner-reported related vulnerability ids (for example the CVE behind a GHSA), and fixed versions come only from explicit `fixed` state.

## Trivy command plan

- engine: `trivy` exactly `0.76.2` for the verified worker path;
- target: HEXU's manifest/lockfile-only materialization as a filesystem scan;
- vulnerability scanning uses `--scanners vuln`; secret and Dockerfile misconfiguration detection are separate scan-type slices below;
- output: pinned JSON schema version 2 written to the raw artifact path.

```text
trivy fs --scanners vuln --offline-scan --skip-db-update --skip-java-db-update --skip-check-update --format json --output <raw-output> --quiet <disposable-input-dir>
```

Trivy needs its vulnerability database (approximately 1.8 GiB extracted), which cannot be downloaded inside a scan for the same reason as Grype's: it is **provisioned engine data** through `scripts/ensure-trivy-db`, the pinned engine's own vendor download path over the publisher OCI registry, installed under `.cache/tools/trivy-db` (or the worker host's configured directory). Inside the sandbox the directory is the same fixed read-only mount at `/engine-data`, and the pinned environment (`TRIVY_CACHE_DIR`, `TRIVY_OFFLINE_SCAN=true`) plus the pinned `--offline-scan`/`--skip-*-update` flags forbid all in-scan network activity; offline scans against the read-only mount are runtime-verified byte-identical to writable-cache scans. Freshness is an operational contract exactly as with Grype: worker hosts re-run `scripts/ensure-trivy-db` regularly; runtime verification does so automatically. The Java index database is deliberately not provisioned (`--skip-java-db-update`): it exists only to identify compiled jar artifacts by hash, and HEXU's manifest-only materialization never contains jars, so provisioning it would be dead weight. Java manifest scanning is fully covered through the main vulnerability database — the runtime proof asserts the permanent log4shell advisory (CVE-2021-44228) from a pinned `pom.xml` fixture. If a future lane adds binary artifact inputs, java-db provisioning must be revisited.

Normalization is honest about the shape of Trivy evidence. Unlike Grype, Trivy's per-target package inventory covers all detected manifest/lockfile packages, so normalized package rows reflect Trivy's real inventory; rows without a version (for example the Go root module) are omitted with a warning because they carry no matchable identity. Vulnerability ids are reported exactly as Trivy emits them (CVE-first), no aliases are invented, CWE weakness classes stay in the raw artifact because the normalized schema has no honest slot for them, fixed versions come only from Trivy's own `FixedVersion` field (comma-separated values split), and published/modified timestamps pass through unchanged. Trivy performs its own constraint matching internally, so findings record no HEXU-independent range evaluation.


## Trivy secret-detection command plan

Supported slice:

- scan type: `secret-detection` only;
- target: `repository-snapshot` only;
- input: dependency manifests, lockfiles, Dockerfiles, Terraform, and content-confirmed Kubernetes/CloudFormation configuration. This is deliberately explicit in evidence as `dependency-manifest-lockfiles-dockerfiles-terraform-kubernetes-cloudformation`; HEXU does not claim whole-repository secret coverage;
- engine: `trivy` exactly `0.76.2` for the verified worker path;
- configuration: explicit default-config contract, SHA-256 of canonical `{}`;
- network: `artifact-only` or `none`; scanning is offline. Secret detection uses no vulnerability database and therefore provisions no engine data directory.

```text
trivy fs --scanners secret --offline-scan --skip-db-update --skip-java-db-update --skip-check-update --format json --output <raw-output> --quiet <disposable-input-dir>
```

Secret findings are not package-version vulnerability findings. They therefore use `hexu.scan.observations.v1`, not `hexu.scan.normalized.v1`: rule id, kind, category, title, severity, source path, line range, scanner-native offset, and a canonical `[redacted]` match marker. The result summary's generic `finding_count` is the observation count; `package_count` is zero.

Redaction is part of the worker evidence boundary before upload. Trivy masks the causing secret, but its `Code.Lines` context is verbatim file content and can expose a different neighboring secret; even the remainder of a masked match line cannot be trusted to distinguish harmless syntax from another credential. The worker therefore removes all line-content objects, replaces matches with `[redacted]`, and persists the artifact as schema `trivy-json/v2-secret-redacted`. This is no longer byte-identical scanner output; it is the immutable redacted engine-output evidence artifact, while rule/location/engine provenance remain intact. Operators can rotate or revoke a suspected credential from the location evidence without HEXU retaining the secret.

Ingestion strictly validates the observation schema, scan type, input scope, result-summary counts, unique locations, bounded text, line/offset sanity, and explicit redaction markers. Migration `0018_scan_observations.sql` indexes rows separately in `scan_observations`; they are never forced into `scan_findings` or exposed as vulnerabilities.

## Trivy IaC misconfiguration command plan

Supported slice:

- scan type: `misconfiguration-detection` only;
- target: `repository-snapshot` only;
- input: confirmed Dockerfile, Terraform, Kubernetes, and CloudFormation config entries only, explicit in evidence as `dockerfiles-terraform-kubernetes-cloudformation`; this is not arbitrary or full-IaC coverage;
- engine: `trivy` exactly `0.76.2`; built-in policies ship in the pinned binary, so no engine-data provisioning is needed;
- network: `artifact-only` or `none`; scanning is offline.

Migration `0020_iac_config_inventory.sql` makes the inventory boundary explicit. `Dockerfile*` and `*.tf`/`*.tf.json` are confirmed by unambiguous paths. Kubernetes and CloudFormation use generic YAML/JSON filenames, so narrow path heuristics create `config-candidate` rows only; immutable blob ingestion then proves `apiVersion`+`kind` or CloudFormation template identity before promoting the row to `config` with `config_type=kubernetes|cloudformation`. Unrecognized candidates become `other` and are never scan input. Materialization includes only rows with a non-empty confirmed `config_type`.

```text
trivy fs --scanners misconfig --offline-scan --skip-db-update --skip-java-db-update --skip-check-update --format json --output <raw-output> --quiet <disposable-input-dir>
```

Failing rows normalize into `hexu.scan.observations.v1` with kind `misconfiguration`. File-level rows use line zero rather than invented locations. Before persistence the worker redacts `Message` and cause-code content into schema `trivy-json/v2-misconfig-redacted`, because Trivy can embed verbatim Dockerfile command lines that may contain credentials even when the evaluated policy is unrelated. Rule id, title, severity, path, and line evidence remain intact.

## Normalized output

`hexu.scan.normalized.v1` is intentionally smaller than raw package-scan output. Non-package observations use the separate schema documented above. Raw output remains immutable scanner evidence; normalized output contains stable operator/indexing fields:

- packages: ecosystem, name, version, Package URL, source path/type, dependency groups;
- findings: vulnerability id, aliases, summary, severity, timestamps, fixed versions, grouping ids, call-analysis state when present, package identity, and source path;
- warnings for rows that lack required package/vulnerability identity;
- deterministic ordering and deduplication.

Repeated scanner rows are merged rather than overwritten, so a sparse duplicate cannot erase richer evidence. Package URLs are derived only from scanner-reported ecosystem/name/version. Missing identities become warnings; the adapter does not invent packages or vulnerabilities.

## Implemented execution slice

The worker executable verifies exact engine version and default-config digest, materializes manifest/lockfile bytes, executes pinned OSV-Scanner `2.3.1`, Syft `1.57.2`, Grype `0.122.1`, or Trivy `0.76.2` outside `hexu-api`, normalizes output, uploads raw/normalized/log artifacts, and submits the terminal envelope. On Linux, the default `bubblewrap` backend enforces rootless namespaces, default-drop `nft` egress + CONNECT-only `api.osv.dev` proxy (or offline `artifact-only` for Syft), seccomp cBPF filtering, zero capabilities including `CapBnd`, bounded `noexec` tmpfs `/work` disk quota, read-only `/work/input`, and systemd user scope memory/PID/CPU limits. See `docs/architecture/scan-worker.md` for full operational prerequisites and boundaries.

## Full-repository and quick-scan lanes

- `filesystem-archive` targets: provider tarballs are downloaded
  redirect-safely and sanitized (`internal/inventory/archive.go`:
  symlink/device/`.git` stripping, traversal/duplicate guards, bounded
  streaming, deterministic regular-file tar). Secret-detection and
  misconfiguration lanes run over these archives in addition to
  manifest-only snapshots; evidence records `input_scope` honestly.
- OSV quick scans: server-side `POST /api/v1/projects/{id}/scans/quick`
  runs HEXU's own OSV range evaluator over the latest persisted snapshot
  dependencies - against the streaming local OSV mirror when enabled
  (`HEXU_OSV_MIRROR_ECOSYSTEMS`), otherwise the OSV API - and records
  real `confirmed_*`/`not_affected_*` verdicts plus `severity_source`.
  Quick scans are control-plane work, not worker lanes, and are labeled
  with their actual execution mode in scan evidence.
- CI-ingested scans (`hexu ci scan --upload`) follow the same normalized
  evidence path with client-attested provenance; default-branch uploads
  become posture, PR/topic-branch uploads are gated but not posture
  (`0042`).

## Execution blockers still open

- arbitrary engine configuration materialization, if ever needed beyond the explicit default-config contract;
- findings ingestion for future scanners beyond OSV-Scanner, Syft, Grype, and Trivy package scans plus the Trivy observation lanes;
- container-image scanning (Phase 9: Trivy/Grype/Syft over OCI digests from registry connections) and Syft image/full-repository SBOM beyond the manifest-evidence slice. Full-repository secret/misconfiguration archive scanning is shipped (`0029_scan_input_scope.sql`, `filesystem-archive` targets). OpenSSF Scorecard remains deferred per ADR 0003 until Phase 9 revisits it with full-repository targets.

Do not claim those pieces exist until implemented and verified.
